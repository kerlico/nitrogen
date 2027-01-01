#include "session.hpp"
#include "candidate_registry.hpp"
#include "slot_stream.hpp"

#include "kerlico/core/domain.hpp"
#include "kerlico/core/listener.hpp"
#include "flow.hpp"
#include "tcp_stream.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <list>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace kerlico::nitrogen {

#ifdef KERLICO_NITROGEN_TEST_WORKER_START
void before_worker_start();
#endif

namespace {

constexpr int64_t kMsToNs = 1'000'000LL;
constexpr int64_t kSecToNs = 1'000'000'000LL;
constexpr int64_t kHandshakeDeadlineNs = 10LL * kSecToNs;
constexpr int64_t kOpeningDeadlineNs = 10LL * kSecToNs;
constexpr int64_t kEndpointCooldownNs = 1500LL * kMsToNs;
constexpr int64_t kDefaultIdleProbeMinNs = 10LL * kSecToNs;
constexpr int64_t kDefaultIdleProbeMaxNs = 30LL * kSecToNs;
constexpr int64_t kActiveTelemetryMinNs = 8LL * kSecToNs;
constexpr int64_t kActiveTelemetryMaxNs = 18LL * kSecToNs;

int64_t now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

uint64_t random_u64() noexcept {
    uint64_t v = 0;
    (void)RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v));
    return v;
}

// Inclusive bounds keep probe and rekey deadlines within their allowed range.
int64_t random_range_i64(int64_t lo, int64_t hi) noexcept {
    if (hi <= lo) return lo;
    const uint64_t span = static_cast<uint64_t>(hi - lo) + 1ULL;
    return lo + static_cast<int64_t>(random_u64() % span);
}

// Jitters `base_ns` uniformly by ±25% (`[0.75 * base_ns, 1.25 * base_ns]`).
int64_t jitter_25pct_ns(int64_t base_ns) noexcept {
    if (base_ns <= 4) return std::max<int64_t>(1, base_ns);
    const int64_t quarter = base_ns / 4;
    return std::max<int64_t>(1, random_range_i64(base_ns - quarter, base_ns + quarter));
}

// Idle-silence liveness cadence: uses a wide `10..30 s` uniform random walk per slot
// when `probeIntervalMs` is at its default, or ±25% around an explicit `probeIntervalMs`.
int64_t compute_idle_probe_delay_ns(const ValidatedNitrogenConfig& cfg) noexcept {
    if (cfg.probe_interval_explicit) {
        return jitter_25pct_ns(int64_t(cfg.probe_interval_ms) * kMsToNs);
    }
    return random_range_i64(kDefaultIdleProbeMinNs, kDefaultIdleProbeMaxNs);
}

// Soft rekey time budget: 90% of `rekey_seconds` with ±10% jitter (`[81%, 99%]`),
// strictly clamped below `hard_ns`.
int64_t compute_soft_rekey_offset_ns(uint32_t rekey_seconds) noexcept {
    const int64_t hard_ns = int64_t(rekey_seconds) * kSecToNs;
    const int64_t lo = (hard_ns * 81) / 100;
    const int64_t hi = (hard_ns * 99) / 100;
    int64_t soft = random_range_i64(std::max<int64_t>(1, lo), std::max<int64_t>(1, hi));
    if (soft >= hard_ns && hard_ns > 1) soft = hard_ns - 1;
    return soft;
}

struct WorkerTask {
    std::atomic<bool> finished{false};
    CompactThread thread;
};

struct FastSlotTable {
    std::array<std::shared_ptr<SlotStream>, kMaxDataSlots + 1> slots{};
    uint8_t negotiated_count{0};
    uint16_t mtu{kDefaultLinkMtu};
    uint32_t usable_mask{0};
    bool has_session{false};
    bool data_ready{false};
    bool use_rel_tx{false};
    uint64_t rel_epoch{0};
};

std::atomic<uint64_t> g_next_link_instance_id{1};

// Per-thread staging state active only inside a `PeerLinkTxWave` scope.
// Holds shared ownership of touched `SlotStream`, `FastSlotTable`, and drop counters
// (never raw `NitrogenPeerLink*` pointers) and releases all `shared_ptr` references
// on wave exit so idle threads never retain retired sessions.
struct TxWaveContext {
    static constexpr size_t kMaxLinkEntries = 8;
    static constexpr size_t kFlowHintSlots = 16;
    static constexpr size_t kMaxSlotBuckets = 16;
    static constexpr size_t kMaxStagedPerSlot = 32;
    static constexpr size_t kHeadroomMarginPackets = 192;
    static constexpr size_t kHeadroomMarginBytes = 256 * 1024;

    struct FlowSlotHint {
        uint64_t sig{0};
        uint32_t usable_mask{0};
        uint8_t slot{0};
    };

    struct LinkEntry {
        uint64_t instance_id{0};
        uint64_t fast_table_gen{0};
        std::shared_ptr<const FastSlotTable> tbl;
        std::array<FlowSlotHint, kFlowHintSlots> hints{};
    };

    struct SlotBucket {
        std::shared_ptr<SlotStream> slot;
        std::shared_ptr<const FastSlotTable> tbl;
        std::shared_ptr<std::atomic<uint64_t>> drops_counter;
        std::vector<PreparedSlotRecord> records;
        size_t staged_bytes{0};
    };

    std::array<LinkEntry, kMaxLinkEntries> links{};
    size_t link_count{0};
    std::array<SlotBucket, kMaxSlotBuckets> buckets{};
    size_t bucket_count{0};
    bool hook_registered{false};

    static TxWaveContext& tls() noexcept {
        thread_local TxWaveContext ctx;
        return ctx;
    }

    static void flush_hook() noexcept {
        tls().flush_and_release_all();
    }

    void ensure_registered() noexcept {
        if (!hook_registered) {
            hook_registered = PeerLinkTxWave::register_flush_hook(&TxWaveContext::flush_hook);
        }
    }

    static void flush_slot_bucket(SlotBucket& b) noexcept {
        if (!b.slot || b.records.empty()) {
            b.records.clear();
            b.staged_bytes = 0;
            return;
        }
        size_t dropped = 0;
        bool was_closed = false;
        b.slot->enqueue_prepared_batch(b.records, &dropped, &was_closed);
        if (was_closed) {
            bool migrated = false;
            if (b.tbl && b.tbl->negotiated_count > 0) {
                for (uint8_t s = 1; s <= b.tbl->negotiated_count; ++s) {
                    const auto& cand = b.tbl->slots[s];
                    if (cand && cand != b.slot &&
                        !cand->closed.load(std::memory_order_relaxed) &&
                        !cand->draining.load(std::memory_order_relaxed)) {
                        size_t fb_dropped = 0;
                        bool fb_closed = false;
                        cand->enqueue_prepared_batch(b.records, &fb_dropped, &fb_closed);
                        if (!fb_closed) {
                            dropped = fb_dropped;
                            migrated = true;
                        }
                        break;
                    }
                }
            }
            if (!migrated) {
                for (auto& it : b.records) {
                    SlotStream::recycle_local_buffer(std::move(it.rec.body));
                }
                dropped = b.records.size();
            }
        }
        if (dropped > 0 && b.drops_counter) {
            b.drops_counter->fetch_add(dropped, std::memory_order_relaxed);
        }
        b.records.clear();
        b.staged_bytes = 0;
    }

    void flush_matching_slot(const SlotStream* target) noexcept {
        for (size_t i = 0; i < bucket_count; ++i) {
            if (buckets[i].slot.get() == target) {
                flush_slot_bucket(buckets[i]);
                return;
            }
        }
    }

    bool try_stage(const std::shared_ptr<SlotStream>& target,
                   const std::shared_ptr<const FastSlotTable>& tbl,
                   const std::shared_ptr<std::atomic<uint64_t>>& drops_counter,
                   uint8_t ip_kind,
                   std::span<const uint8_t> ip_packet,
                   uint64_t sig) {
        if (!hook_registered) return false;
        if (target->closed.load(std::memory_order_relaxed)) {
            flush_matching_slot(target.get());
            return false;
        }
        const size_t q_pkts = target->atomic_queued_packets.load(std::memory_order_relaxed);
        const size_t q_bytes = target->atomic_queued_bytes.load(std::memory_order_relaxed);
        if (q_pkts + kHeadroomMarginPackets >= kMaxSlotIpQueuePackets ||
            q_bytes + kHeadroomMarginBytes + ip_packet.size() >= kMaxSlotIpQueueBytes) {
            // Near queue ceiling: flush prior staged packets in FIFO order and let caller
            // perform synchronous single-packet admission for exact return status.
            flush_matching_slot(target.get());
            return false;
        }

        SlotBucket* dst = nullptr;
        for (size_t i = 0; i < bucket_count; ++i) {
            if (buckets[i].slot.get() == target.get()) {
                dst = &buckets[i];
                break;
            }
        }
        if (dst == nullptr) {
            if (bucket_count >= kMaxSlotBuckets) {
                flush_slot_bucket(buckets[0]);
                buckets[0].slot = target;
                buckets[0].tbl = tbl;
                buckets[0].drops_counter = drops_counter;
                dst = &buckets[0];
            } else {
                dst = &buckets[bucket_count++];
                dst->slot = target;
                dst->tbl = tbl;
                dst->drops_counter = drops_counter;
                if (dst->records.capacity() < kMaxStagedPerSlot) {
                    dst->records.reserve(kMaxStagedPerSlot);
                }
            }
        }

        dst->staged_bytes += ip_packet.size();
        dst->records.push_back(
            PreparedSlotRecord{SlotStream::prepare_data_record(ip_kind, ip_packet), sig});
        if (dst->records.size() >= kMaxStagedPerSlot) {
            flush_slot_bucket(*dst);
        }
        return true;
    }

    void flush_and_release_all() noexcept {
        for (size_t i = 0; i < bucket_count; ++i) {
            flush_slot_bucket(buckets[i]);
            buckets[i].slot.reset();
            buckets[i].tbl.reset();
            buckets[i].drops_counter.reset();
        }
        bucket_count = 0;
        for (size_t i = 0; i < link_count; ++i) {
            links[i].tbl.reset();
            links[i].instance_id = 0;
            links[i].fast_table_gen = 0;
        }
        link_count = 0;
        hook_registered = false;
    }
};

class NitrogenPeerLink final : public PeerLink, public BgpByteChannel {
public:
    NitrogenPeerLink(const LinkSpec& spec, const ValidatedNitrogenConfig& cfg, Stats& stats)
        : instance_id_(g_next_link_instance_id.fetch_add(1, std::memory_order_relaxed)),
          spec_(spec),
          cfg_(cfg),
          uplink_bytes_counter_(stats.counter_handle("link>>>" + spec.name + ">>>traffic>>>uplink")),
          downlink_bytes_counter_(
              stats.counter_handle("link>>>" + spec.name + ">>>traffic>>>downlink")),
          tx_queue_drops_ptr_(std::make_shared<std::atomic<uint64_t>>(0)),
          fast_mtu_(cfg.mtu) {
        uint64_t keys[2]{};
        (void)RAND_bytes(reinterpret_cast<uint8_t*>(keys), sizeof(keys));
        hash_k0_ = keys[0];
        hash_k1_ = keys[1];
        OPENSSL_cleanse(keys, sizeof(keys));
        bgp_tx_ring_.resize(kBgpTxRingCapacity, 0);
        bgp_rx_ring_.resize(kBgpRxQueueCapacity, 0);

        LinkReliabilityConfig rx_rel_cfg = cfg_.reliability;
        if (!rx_rel_cfg.enabled) {
            rx_rel_cfg.window_ms = 5;
            rx_rel_cfg.jitter_buffer_ms = 0;
        }
        rel_sender_ = std::make_unique<ReliabilitySender>(
            cfg_.reliability,
            [this](uint8_t kind, std::span<const uint8_t> body, uint32_t fh,
                   uint8_t stripe_ord, bool prefer_diverse) {
                return enqueue_reliable_record(kind, body, fh, stripe_ord, prefer_diverse);
            });
        rel_receiver_ = std::make_unique<ReliabilityReceiver>(
            rx_rel_cfg, [this](std::span<const uint8_t> pkt) {
                rx_packets_.fetch_add(1, std::memory_order_relaxed);
                fire_packet_sink(pkt);
            });
    }

    ~NitrogenPeerLink() override {
        stop();
    }

    bool start(std::string& error) {
        if (!stop_pipe_.open()) {
            error = "link " + spec_.name + ": failed to open StopPipe";
            return false;
        }

        const bool has_listen =
            (spec_.mode == LinkMode::Listen || spec_.mode == LinkMode::Both);
        const bool has_dial =
            (spec_.mode == LinkMode::Dial || spec_.mode == LinkMode::Both);

        if (has_listen) {
            if (spec_.p2p_enabled && !spec_.accept) {
                error = "link " + spec_.name + ": p2p listener requires accept callback";
                stop_pipe_.reset();
                return false;
            }
            if (!spec_.accept) {
                const uint16_t bind_port =
                    (spec_.listen_port != 0) ? spec_.listen_port : spec_.port;
                listener_fd_ = bind_and_listen_tcp(spec_.listen, bind_port, error);
                if (listener_fd_ < 0) {
                    error = "link " + spec_.name + ": " + error;
                    stop_pipe_.reset();
                    return false;
                }
            }
        }

        try {
            if (cfg_.reliability.enabled) {
                if (rel_receiver_) rel_receiver_->start();
                if (rel_sender_) rel_sender_->start();
            }

            maint_thread_ = CompactThread([this]() { maintenance_loop(); });
            if (has_listen) {
                acceptor_thread_ = CompactThread([this]() { acceptor_loop(); });
            }
            if (has_dial) {
                dialer_thread_ = CompactThread([this]() { dialer_loop(); });
            }
        } catch (const std::exception&) {
            stop();
            error = "link " + spec_.name + ": failed to start worker thread";
            return false;
        }
        return true;
    }

    // PeerLink

    bool send_ip_packet(std::span<const uint8_t> ip_packet, uint32_t flow_hash) override {
        if (stopped_.load(std::memory_order_acquire)) return false;

        const bool in_wave = PeerLinkTxWave::active();
        TxWaveContext::LinkEntry* wave_link = nullptr;
        std::shared_ptr<const FastSlotTable> owned_tbl;
        const FastSlotTable* tbl_raw = nullptr;

        if (in_wave) {
            auto& wctx = TxWaveContext::tls();
            wctx.ensure_registered();
            if (wctx.hook_registered) {
                const uint64_t cur_gen = fast_table_gen_.load(std::memory_order_acquire);
                for (size_t i = 0; i < wctx.link_count; ++i) {
                    if (wctx.links[i].instance_id == instance_id_) {
                        wave_link = &wctx.links[i];
                        break;
                    }
                }
                if (wave_link == nullptr && wctx.link_count < TxWaveContext::kMaxLinkEntries) {
                    wave_link = &wctx.links[wctx.link_count++];
                    wave_link->instance_id = instance_id_;
                }
                if (wave_link != nullptr) {
                    if (!wave_link->tbl || wave_link->fast_table_gen != cur_gen) {
                        wave_link->tbl = load_fast_table();
                        wave_link->fast_table_gen = cur_gen;
                        wave_link->hints.fill({});
                    }
                    tbl_raw = wave_link->tbl.get();
                }
            }
        }
        if (tbl_raw == nullptr) {
            owned_tbl = load_fast_table();
            tbl_raw = owned_tbl.get();
        }
        if (tbl_raw == nullptr || !tbl_raw->has_session || !tbl_raw->data_ready) return false;
        const uint8_t ip_kind = validate_ip_packet(ip_packet, tbl_raw->mtu);
        if (ip_kind == 0) return false;

        const uint64_t sig = compute_flow_signature(hash_k0_, hash_k1_, ip_packet, flow_hash);
        if (tbl_raw->use_rel_tx && rel_sender_) {
            const uint32_t sig32 = static_cast<uint32_t>(sig ^ (sig >> 32)) | 1u;
            return rel_sender_->send_packet(ip_packet, sig32, tbl_raw->rel_epoch);
        }

        std::shared_ptr<SlotStream> target;
        if (tbl_raw->negotiated_count == 0) {
            target = tbl_raw->slots[0];
        } else {
            const uint32_t usable_mask = tbl_raw->usable_mask;
            if (usable_mask == 0) return false;
            uint8_t idx = 0;
            if (std::popcount(usable_mask) == 1) {
                idx = static_cast<uint8_t>(std::countr_zero(usable_mask));
            } else {
                if (wave_link != nullptr && sig != 0) {
                    const auto& h =
                        wave_link->hints[static_cast<size_t>(sig & (TxWaveContext::kFlowHintSlots - 1))];
                    if (h.sig == sig && h.usable_mask == usable_mask &&
                        h.slot >= 1 && h.slot <= tbl_raw->negotiated_count) {
                        idx = h.slot;
                    }
                }
                if (idx == 0) {
                    const auto read_slot_qbytes = [](const void* ctx, uint8_t s) noexcept -> size_t {
                        const auto* t = static_cast<const FastSlotTable*>(ctx);
                        if (s >= 1 && s <= t->negotiated_count && t->slots[s]) {
                            return t->slots[s]->atomic_queued_bytes.load(std::memory_order_relaxed);
                        }
                        return 0;
                    };
                    idx = flow_cache_.pick_slot_balanced(sig, usable_mask, read_slot_qbytes, tbl_raw);
                    if (wave_link != nullptr && sig != 0 && idx >= 1 &&
                        idx <= tbl_raw->negotiated_count) {
                        wave_link->hints[static_cast<size_t>(sig & (TxWaveContext::kFlowHintSlots - 1))] =
                            TxWaveContext::FlowSlotHint{sig, usable_mask, idx};
                    }
                }
            }
            if (idx < 1 || idx > tbl_raw->negotiated_count) return false;
            target = tbl_raw->slots[idx];
        }
        if (!target) return false;

        if (wave_link != nullptr) {
            if (TxWaveContext::tls().try_stage(target, wave_link->tbl, tx_queue_drops_ptr_,
                                               ip_kind, ip_packet, sig)) {
                return true;
            }
        }

        size_t dropped_in_slot = 0;
        QueuedDataRecord prepared = SlotStream::prepare_data_record(ip_kind, ip_packet);
        if (target->enqueue_prepared_single(std::move(prepared), sig, &dropped_in_slot)) {
            if (dropped_in_slot > 0) {
                add_tx_queue_drops(dropped_in_slot);
            }
            return true;
        }
        if (dropped_in_slot > 0) {
            add_tx_queue_drops(dropped_in_slot);
        }
        // Only migrate to another slot if `target` concurrently closed. When the assigned
        // slot is live, never spill individual packets onto a different TCP carrier stream.
        if (target->closed.load(std::memory_order_acquire) && tbl_raw->negotiated_count > 0) {
            for (uint8_t s = 1; s <= tbl_raw->negotiated_count; ++s) {
                const auto& cand = tbl_raw->slots[s];
                if (cand && cand != target &&
                    !cand->closed.load(std::memory_order_relaxed) &&
                    !cand->draining.load(std::memory_order_relaxed)) {
                    size_t fb_drops = 0;
                    QueuedDataRecord fb_rec = SlotStream::prepare_data_record(ip_kind, ip_packet);
                    const bool ok = cand->enqueue_prepared_single(std::move(fb_rec), sig, &fb_drops);
                    if (fb_drops > 0) {
                        add_tx_queue_drops(fb_drops);
                    }
                    if (ok) {
                        return true;
                    }
                    break;
                }
            }
        }
        add_tx_queue_drops(1);
        return false;
    }

    uint16_t effective_mtu() const override {
        return fast_mtu_.load(std::memory_order_relaxed);
    }

    bool fast_data_ready() const noexcept override {
        return fast_data_ready_.load(std::memory_order_acquire);
    }

    bool fast_congested() const noexcept override {
        auto tbl = load_fast_table();
        if (!tbl || !tbl->has_session || !tbl->data_ready) return false;
        const int64_t now = now_ns();
        if (tbl->negotiated_count == 0) {
            return tbl->slots[0] ? tbl->slots[0]->is_congested(now) : true;
        }
        bool any_live = false;
        for (uint8_t s = 1; s <= tbl->negotiated_count; ++s) {
            const auto& slot = tbl->slots[s];
            if (slot && !slot->closed.load(std::memory_order_relaxed)) {
                any_live = true;
                if (!slot->is_congested(now)) {
                    return false;
                }
            }
        }
        return any_live;
    }

    void set_packet_sink(PacketSinkFn sink) override {
        auto wrapped = sink ? std::make_shared<const PacketSinkFn>(std::move(sink)) : nullptr;
        std::lock_guard<std::mutex> lock(cb_mu_);
        packet_sink_ptr_ = std::move(wrapped);
        packet_sink_gen_.fetch_add(1, std::memory_order_release);
    }

    void set_state_callback(StateCallbackFn on_state) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        state_callback_ = std::move(on_state);
    }

    BgpByteChannel& bgp_channel() override { return *this; }

    LinkMetrics metrics() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return snapshot_metrics_locked();
    }

    void set_telemetry_enabled(bool enabled) override {
        telemetry_enabled_.store(enabled, std::memory_order_relaxed);
    }

    void stop() override {
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
        stop_pipe_.signal();
        if (spec_.cancel_io) {
            spec_.cancel_io();
        }

        std::vector<std::shared_ptr<SlotStream>> active_streams;
        std::vector<std::shared_ptr<InboundStream>> pending_ios;
        {
            std::lock_guard<std::mutex> lock(mu_);
            stopping_ = true;
            for (auto& s : slots_) {
                if (s) {
                    s->active_in_session.store(false, std::memory_order_release);
                    active_streams.push_back(s);
                    s.reset();
                }
            }
            pending_ios = candidates_.collect(std::nullopt);
            if (dial_opening_stream_) {
                pending_ios.push_back(std::move(dial_opening_stream_));
            }
            dial_opening_ = false;
            session_opening_ = false;
            OPENSSL_cleanse(dial_opening_nonce_.data(), dial_opening_nonce_.size());
            has_session_ = false;
            session_is_dialer_ = false;
            negotiated_count_ = 0;
            session_open_.store(false, std::memory_order_release);
            metrics_.state = LinkHealthState::Down;
            metrics_.active_role = LinkActiveRole::None;
            metrics_.control_up = false;
            metrics_.data_ready = false;
            metrics_.active_data_slots = 0;
            pinned_endpoint_.clear();
            publish_fast_table_locked();
        }

        for (auto& s : active_streams) {
            s->request_close();
        }
        for (auto& io : pending_ios) {
            io->abort();
        }

        wake_dialer();
        {
            std::lock_guard<std::mutex> mlock(maint_wait_mu_);
        }
        maint_cv_.notify_all();

        if (acceptor_thread_.joinable() && !acceptor_thread_.is_current_thread()) {
            acceptor_thread_.join();
        }
        if (dialer_thread_.joinable() && !dialer_thread_.is_current_thread()) {
            dialer_thread_.join();
        }
        if (maint_thread_.joinable() && !maint_thread_.is_current_thread()) {
            maint_thread_.join();
        }

        join_all_workers();

        if (rel_sender_) rel_sender_->stop();
        if (rel_receiver_) rel_receiver_->stop();

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!bgp_tx_ring_.empty()) {
                OPENSSL_cleanse(bgp_tx_ring_.data(), bgp_tx_ring_.size());
            }
            if (!bgp_rx_ring_.empty()) {
                OPENSSL_cleanse(bgp_rx_ring_.data(), bgp_rx_ring_.size());
            }
            tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
            rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
            candidates_.reset_listener();
        }
        OPENSSL_cleanse(&hash_k0_, sizeof(hash_k0_));
        OPENSSL_cleanse(&hash_k1_, sizeof(hash_k1_));

        if (listener_fd_ >= 0) {
            ::close(listener_fd_);
            listener_fd_ = -1;
        }
        stop_pipe_.reset();
    }

    // BgpByteChannel

    size_t try_write(std::span<const uint8_t> bytes) override {
        if (bytes.empty() || stopped_.load(std::memory_order_acquire)) return 0;

        std::shared_ptr<SlotStream> s0;
        size_t accepted = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!session_open_.load(std::memory_order_relaxed)) return 0;
            const uint64_t credit_anchor = std::min(tx_base_, tx_acked_);
            const uint64_t in_flight = tx_next_ - credit_anchor;
            if (in_flight >= kBgpTxRingCapacity) return 0;
            accepted =
                std::min(bytes.size(), static_cast<size_t>(kBgpTxRingCapacity - in_flight));
            for (size_t i = 0; i < accepted; ++i) {
                bgp_tx_ring_[(tx_next_ + i) & (kBgpTxRingCapacity - 1)] = bytes[i];
            }
            tx_next_ += accepted;
            s0 = slots_[0];
        }
        if (s0) {
            s0->notify_bgp_tx();
        }
        return accepted;
    }

    size_t try_read(std::span<uint8_t> out) override {
        if (out.empty()) return 0;

        size_t drained = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            const size_t avail = static_cast<size_t>(rx_next_ - rx_read_offset_);
            if (avail == 0) return 0;
            drained = std::min(out.size(), avail);
            for (size_t i = 0; i < drained; ++i) {
                const size_t idx = (rx_read_offset_ + i) & (kBgpRxQueueCapacity - 1);
                out[i] = bgp_rx_ring_[idx];
                bgp_rx_ring_[idx] = 0;
            }
            rx_read_offset_ += drained;
            maybe_enqueue_bgp_ack_locked(slots_[0], /*force_current=*/false);
        }
        return drained;
    }

    bool session_open() const override {
        return session_open_.load(std::memory_order_acquire);
    }

    uint64_t session_epoch() const override {
        return session_epoch_.load(std::memory_order_acquire);
    }

    void reset_session() override {
        if (stopped_.load(std::memory_order_acquire)) return;

        std::vector<std::shared_ptr<SlotStream>> to_close;
        std::optional<LinkMetrics> state_snap;
        bool was_open = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            was_open = has_session_ || session_open_.load(std::memory_order_relaxed);
            tear_down_session_locked(to_close, state_snap);
        }

        for (auto& s : to_close) {
            s->request_close();
        }
        wake_dialer();
        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (was_open) {
            fire_bgp_event();
        }
    }

    void set_event_callback(std::function<void()> on_event) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        bgp_event_callback_ = std::move(on_event);
    }

private:
    // Callback helpers

    void add_tx_queue_drops(uint64_t n) noexcept {
        if (n > 0 && tx_queue_drops_ptr_) {
            tx_queue_drops_ptr_->fetch_add(n, std::memory_order_relaxed);
        }
    }

    std::shared_ptr<const FastSlotTable> load_fast_table() const noexcept {
        while (fast_table_latch_.test_and_set(std::memory_order_acquire)) {
        }
        auto snap = fast_table_;
        fast_table_latch_.clear(std::memory_order_release);
        return snap;
    }

    void publish_fast_table_locked() noexcept {
        auto next = std::make_shared<FastSlotTable>();
        next->has_session = has_session_;
        next->data_ready = has_session_ && metrics_.data_ready;
        next->negotiated_count = has_session_ ? negotiated_count_ : 0;
        next->mtu = has_session_ ? negotiated_mtu_ : cfg_.mtu;
        next->usable_mask = usable_data_slot_mask_locked();
        next->use_rel_tx = has_session_ && negotiated_reliability_ && cfg_.reliability.enabled;
        next->rel_epoch = active_rel_epoch_;
        if (has_session_) {
            for (uint8_t s = 0; s <= negotiated_count_; ++s) {
                next->slots[s] = slots_[s];
            }
        }
        fast_mtu_.store(next->mtu, std::memory_order_relaxed);
        fast_data_ready_.store(next->data_ready, std::memory_order_release);
        while (fast_table_latch_.test_and_set(std::memory_order_acquire)) {
        }
        fast_table_ = std::move(next);
        fast_table_latch_.clear(std::memory_order_release);
        fast_table_gen_.fetch_add(1, std::memory_order_release);
    }

    void fire_packet_sink(std::span<const uint8_t> pkt) {
        if (stopped_.load(std::memory_order_acquire)) return;
        std::shared_ptr<const PacketSinkFn> fn;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            fn = packet_sink_ptr_;
        }
        if (fn && *fn) (*fn)(pkt);
    }

    void fire_state_callback(const LinkMetrics& snap) {
        if (stopped_.load(std::memory_order_acquire)) return;
        StateCallbackFn fn;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            fn = state_callback_;
        }
        if (fn) fn(snap);
    }

    void fire_bgp_event() {
        if (stopped_.load(std::memory_order_acquire)) return;
        std::function<void()> fn;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            fn = bgp_event_callback_;
        }
        if (fn) fn();
    }

    void wake_dialer() noexcept {
        {
            std::lock_guard<std::mutex> dlock(dialer_wait_mu_);
        }
        dialer_cv_.notify_all();
    }

    // Worker lifecycle

    template <class Task>
    static bool launch_thread(CompactThread& thread, Task task) {
        try {
#ifdef KERLICO_NITROGEN_TEST_WORKER_START
            before_worker_start();
#endif
            thread = CompactThread(std::move(task));
            return true;
        } catch (const std::bad_alloc&) {
            return false;
        } catch (const std::system_error&) {
            return false;
        }
    }

    // Allocate the list node before creating a joinable thread. Publishing
    // the node with splice cannot allocate or invalidate the worker's pointer.
    template <class Task>
    [[nodiscard]] bool spawn_worker(Task task) {
        reap_finished_workers();
        std::list<WorkerTask> pending;
        try {
            pending.emplace_back();
        } catch (const std::bad_alloc&) {
            return false;
        }
        std::lock_guard lock(workers_mu_);
        if (stopped_.load(std::memory_order_acquire)) return false;
        auto* worker = &pending.front();
        auto run = [worker, task = std::move(task)]() mutable {
            task();
            worker->finished.store(true, std::memory_order_release);
        };
        if (!launch_thread(worker->thread, std::move(run))) return false;
        workers_.splice(workers_.end(), pending);
        return true;
    }

    // Never join while holding workers_mu_. Shutdown joins the acceptor and
    // dialer first, so no producer can publish another worker during the drain.
    void join_workers(bool finished_only) {
        std::list<WorkerTask> batch;
        {
            std::lock_guard lock(workers_mu_);
            for (auto it = workers_.begin(); it != workers_.end();) {
                auto current = it++;
                if (finished_only && !current->finished.load(std::memory_order_acquire)) continue;
                if (current->thread.is_current_thread()) continue;
                batch.splice(batch.end(), workers_, current);
            }
        }
        for (auto& worker : batch) {
            if (worker.thread.joinable()) worker.thread.join();
        }
    }

    void reap_finished_workers() { join_workers(true); }
    void join_all_workers() { join_workers(false); }

    uint64_t register_candidate_watch(const std::shared_ptr<InboundStream>& io,
                                      int64_t deadline_ns) {
        bool abort_now = false;
        uint64_t id = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_acquire)) {
                abort_now = true;
            } else {
                id = candidates_.watch(io, deadline_ns);
            }
        }
        if (abort_now && io) {
            io->abort();
        }
        return id;
    }

    bool try_acquire_pending_handshake(int fd, std::optional<PeerIpKey>& peer) {
        PeerIpKey key{};
        peer.reset();
        if (extract_peer_ip_key(fd, key)) peer = key;

        std::lock_guard lock(mu_);
        return !stopping_ && !stopped_.load(std::memory_order_relaxed) &&
               candidates_.reserve_listener(peer);
    }

    void maybe_enqueue_bgp_ack_locked(const std::shared_ptr<SlotStream>& s0,
                                      bool force_current = false) {
        if (!s0 || s0->closed.load(std::memory_order_relaxed)) return;
        const uint64_t max_adv =
            rx_read_offset_ + (kBgpRxQueueCapacity - kBgpTxRingCapacity);
        const uint64_t target_ack = std::min(rx_next_, max_adv);
        if (target_ack > last_acked_rx_ || (force_current && target_ack > 0)) {
            uint8_t ack_body[8];
            write_be64(ack_body, target_ack);
            if (s0->enqueue_control(kRecordBgpAck, ack_body)) {
                if (target_ack > last_acked_rx_) {
                    last_acked_rx_ = target_ack;
                }
            }
        }
    }

    // Metrics & State machine

    uint32_t usable_data_slot_mask_locked() const noexcept {
        uint32_t mask = 0;
        if (!has_session_ || negotiated_count_ == 0) return 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed) &&
                !slots_[s]->draining.load(std::memory_order_relaxed)) {
                mask |= (1u << s);
            }
        }
        // Fallback: if the only live data slot is currently marked draining during
        // candidate handshake, keep using it until the replacement cuts over.
        if (mask == 0) {
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                    mask |= (1u << s);
                }
            }
        }
        return mask;
    }

    uint32_t uncongested_data_slot_mask_locked(int64_t now) const noexcept {
        uint32_t mask = 0;
        if (!has_session_ || negotiated_count_ == 0) return 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->is_congested(now)) {
                mask |= (1u << s);
            }
        }
        return mask;
    }

    bool compute_all_data_congested_locked(int64_t now) const noexcept {
        if (!has_session_ || !metrics_.data_ready) return false;
        if (negotiated_count_ == 0) {
            return slots_[0] ? slots_[0]->is_congested(now) : true;
        }
        bool any_live = false;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                any_live = true;
                if (!slots_[s]->is_congested(now)) {
                    return false;
                }
            }
        }
        return any_live;
    }

    std::shared_ptr<SlotStream> select_target_slot(uint64_t flow_sig,
                                                   uint8_t stripe_ordinal,
                                                   bool prefer_diverse_carrier,
                                                   uint64_t disjoint_group_key = 0) {
        const int64_t now = now_ns();
        uint8_t cur_count = 0;
        uint32_t usable_mask = 0;
        uint32_t uncongested_mask = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || !metrics_.data_ready) return nullptr;
            cur_count = negotiated_count_;
            if (cur_count == 0) {
                return (slots_[0] && !slots_[0]->closed.load(std::memory_order_relaxed))
                           ? slots_[0]
                           : nullptr;
            }
            usable_mask = usable_data_slot_mask_locked();
            uncongested_mask = uncongested_data_slot_mask_locked(now) & usable_mask;
        }

        if (usable_mask == 0) return nullptr;
        // Keep flow-to-slot assignment pinned to `usable_mask` for primary traffic so
        // transient TX queue occupancy does not flap a TCP flow across carrier streams.
        const uint32_t primary_mask =
            (disjoint_group_key != 0 && uncongested_mask != 0) ? uncongested_mask : usable_mask;
        const uint8_t primary_idx = flow_cache_.pick_slot(flow_sig, primary_mask);
        if (primary_idx < 1 || primary_idx > kMaxDataSlots) return nullptr;

        std::lock_guard<std::mutex> lock(mu_);
        if (!has_session_ || primary_idx > negotiated_count_) return nullptr;

        auto is_usable = [&](uint8_t idx) noexcept -> bool {
            return idx >= 1 && idx <= negotiated_count_ && ((usable_mask & (1u << idx)) != 0) &&
                   slots_[idx] && !slots_[idx]->closed.load(std::memory_order_relaxed);
        };

        // Per-FEC-group / per-1+1-pair slot disjointness: prevent multiple shards of the same
        // group from colliding onto one slot even when `uncongested_mask` changes mid-group.
        if (disjoint_group_key != 0 && negotiated_count_ >= 2 && std::popcount(usable_mask) >= 2) {
            DisjointSlotGroup* tracker = nullptr;
            for (auto& entry : disjoint_slot_groups_) {
                if (entry.key == disjoint_group_key) {
                    tracker = &entry;
                    break;
                }
            }
            if (tracker == nullptr) {
                tracker = &disjoint_slot_groups_[disjoint_slot_cursor_];
                disjoint_slot_cursor_ =
                    (disjoint_slot_cursor_ + 1) & (disjoint_slot_groups_.size() - 1);
                tracker->key = disjoint_group_key;
                tracker->used_mask = 0;
                tracker->primary_slot = 0;
            }

            uint32_t cand_mask = 0;
            if (uncongested_mask != 0) {
                cand_mask = uncongested_mask & ~tracker->used_mask;
                if (cand_mask == 0) {
                    if (stripe_ordinal == 1 && std::popcount(uncongested_mask) < 2) {
                        // Only 1 uncongested slot exists and copy 0 already took it; place copy 1
                        // on a distinct usable slot so 1+1 duplication stays slot-diverse.
                        cand_mask = usable_mask & ~tracker->used_mask;
                    }
                    if (cand_mask == 0) {
                        tracker->used_mask = 0;
                        cand_mask = uncongested_mask;
                    }
                }
            } else {
                cand_mask = usable_mask & ~tracker->used_mask;
                if (cand_mask == 0) {
                    tracker->used_mask = 0;
                    cand_mask = usable_mask;
                }
            }

            std::array<uint8_t, kMaxDataSlots> cand_ring{};
            size_t cand_n = 0;
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (((cand_mask & (1u << s)) != 0) && is_usable(s)) {
                    cand_ring[cand_n++] = s;
                }
            }
            if (cand_n > 0) {
                uint8_t chosen = cand_ring[0];
                if (stripe_ordinal == 0 && ((cand_mask & (1u << primary_idx)) != 0) &&
                    is_usable(primary_idx)) {
                    chosen = primary_idx;
                } else {
                    size_t anchor = 0;
                    for (size_t i = 0; i < cand_n; ++i) {
                        if (cand_ring[i] >= primary_idx) {
                            anchor = i;
                            break;
                        }
                    }
                    chosen = cand_ring[(anchor + stripe_ordinal) % cand_n];
                    if (prefer_diverse_carrier && tracker->primary_slot >= 1 &&
                        tracker->primary_slot <= negotiated_count_ &&
                        slots_[tracker->primary_slot]) {
                        const std::string& p_ep = slots_[tracker->primary_slot]->endpoint_name;
                        if (!p_ep.empty() && slots_[chosen]->endpoint_name == p_ep) {
                            for (size_t off = 0; off < cand_n; ++off) {
                                const uint8_t alt = cand_ring[(anchor + stripe_ordinal + off) % cand_n];
                                if (!slots_[alt]->endpoint_name.empty() &&
                                    slots_[alt]->endpoint_name != p_ep) {
                                    chosen = alt;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (tracker->primary_slot == 0) {
                    tracker->primary_slot = chosen;
                }
                tracker->used_mask |= (1u << chosen);
                return slots_[chosen];
            }
        }

        // Build the active rotation ring (`uncongested` slots first; fall back to `usable` slots
        // only when every slot is congested, or when `stripe_ordinal >= 1` needs >= 2 distinct
        // slots and only 1 slot is uncongested).
        uint32_t ring_mask = (uncongested_mask != 0) ? uncongested_mask : usable_mask;
        if (stripe_ordinal > 0 && std::popcount(ring_mask) < 2 && std::popcount(usable_mask) >= 2) {
            ring_mask = usable_mask;
        }

        std::array<uint8_t, kMaxDataSlots> ring{};
        size_t ring_n = 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (((ring_mask & (1u << s)) != 0) && is_usable(s)) {
                ring[ring_n++] = s;
            }
        }
        if (ring_n == 0) {
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (is_usable(s)) ring[ring_n++] = s;
            }
        }
        if (ring_n == 0) return nullptr;

        size_t base_pos = 0;
        for (size_t i = 0; i < ring_n; ++i) {
            if (ring[i] == primary_idx) {
                base_pos = i;
                break;
            }
        }

        if (stripe_ordinal == 0 || ring_n == 1) {
            return slots_[ring[base_pos]];
        }

        const uint8_t target_idx = ring[(base_pos + stripe_ordinal) % ring_n];
        if (!prefer_diverse_carrier || target_idx != ring[base_pos]) {
            const std::string primary_ep = slots_[ring[base_pos]]->endpoint_name;
            if (!prefer_diverse_carrier || primary_ep.empty() ||
                slots_[target_idx]->endpoint_name != primary_ep) {
                return slots_[target_idx];
            }
            // If `stripe_ordinal == 1` (`1+1` duplicate) landed on the same carrier endpoint
            // while another slot in `ring` rides a different endpoint, prefer carrier diversity!
            if (stripe_ordinal == 1) {
                for (size_t off = 1; off < ring_n; ++off) {
                    const uint8_t alt = ring[(base_pos + off) % ring_n];
                    if (!slots_[alt]->endpoint_name.empty() &&
                        slots_[alt]->endpoint_name != primary_ep) {
                        return slots_[alt];
                    }
                }
            }
        }
        return slots_[target_idx];
    }

    bool enqueue_reliable_record(uint8_t record_kind,
                                 std::span<const uint8_t> body,
                                 uint32_t flow_hash,
                                 uint8_t stripe_ordinal,
                                 bool prefer_diverse_carrier) {
        if (stopped_.load(std::memory_order_acquire)) return false;
        uint64_t disjoint_key = 0;
        if ((record_kind == kRecordRelData || record_kind == kRecordRelParity) &&
            body.size() >= 12) {
            const uint32_t fec_grp = read_be32(body.data() + 8);
            if (fec_grp != 0) {
                disjoint_key = (1ULL << 62) | uint64_t(fec_grp);
            } else if (record_kind == kRecordRelData) {
                const uint64_t seq = read_be64(body.data());
                disjoint_key = (2ULL << 62) | (seq & ((1ULL << 62) - 1ULL));
            }
        }
        const uint64_t sig = mix64(uint64_t(flow_hash == 0 ? 1u : flow_hash) ^ hash_k0_);
        auto target = select_target_slot(sig, stripe_ordinal, prefer_diverse_carrier, disjoint_key);
        if (!target) return false;
        if (target->enqueue_data_record(record_kind, body)) {
            return true;
        }
        // Selected slot's queue filled up or closed concurrently: try another live slot before dropping.
        std::shared_ptr<SlotStream> fallback;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (has_session_) {
                if (negotiated_count_ == 0) {
                    if (slots_[0] && slots_[0] != target &&
                        !slots_[0]->closed.load(std::memory_order_relaxed)) {
                        fallback = slots_[0];
                    }
                } else if (negotiated_count_ >= 2) {
                    for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                        if (slots_[s] && slots_[s] != target &&
                            !slots_[s]->closed.load(std::memory_order_relaxed) &&
                            !slots_[s]->draining.load(std::memory_order_relaxed)) {
                            fallback = slots_[s];
                            break;
                        }
                    }
                }
            }
        }
        if (fallback && fallback->enqueue_data_record(record_kind, body)) {
            return true;
        }
        if (stripe_ordinal == 0 && record_kind == kRecordRelData) {
            add_tx_queue_drops(1);
        }
        return false;
    }

    // Rescues unsent queued data records from a retiring/failed slot onto surviving live data
    // carriers when available; counts unrescuable records toward `tx_queue_drops_ptr_`.
    void rescue_or_drop_leftover_locked(const std::shared_ptr<SlotStream>& retiring_slot) noexcept {
        if (!retiring_slot) return;
        std::deque<QueuedDataRecord> leftover = retiring_slot->take_leftover_data_records();
        if (leftover.empty()) return;

        std::vector<std::shared_ptr<SlotStream>> survivors;
        if (has_session_) {
            if (negotiated_count_ == 0) {
                if (slots_[0] && slots_[0] != retiring_slot &&
                    !slots_[0]->closed.load(std::memory_order_relaxed)) {
                    survivors.push_back(slots_[0]);
                }
            } else {
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && slots_[s] != retiring_slot &&
                        !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        survivors.push_back(slots_[s]);
                    }
                }
            }
        }

        if (survivors.empty()) {
            add_tx_queue_drops(leftover.size());
            return;
        }

        size_t rr = 0;
        size_t rescued = 0;
        size_t dropped = 0;
        for (auto& rec : leftover) {
            bool placed = false;
            for (size_t tries = 0; tries < survivors.size(); ++tries) {
                auto& dst = survivors[(rr + tries) % survivors.size()];
                if (dst->enqueue_data_record(rec.kind, rec.body)) {
                    placed = true;
                    rr = (rr + tries + 1) % survivors.size();
                    break;
                }
            }
            if (placed) {
                ++rescued;
            } else {
                ++dropped;
            }
        }
        if (rescued > 0) {
            rescued_queue_packets_.fetch_add(rescued, std::memory_order_relaxed);
        }
        if (dropped > 0) {
            add_tx_queue_drops(dropped);
        }
    }

    LinkMetrics snapshot_metrics_locked() const noexcept {
        LinkMetrics m = metrics_;
        m.congested = compute_all_data_congested_locked(now_ns());
        m.tx_packets = tx_packets_.load(std::memory_order_relaxed);
        m.rx_packets = rx_packets_.load(std::memory_order_relaxed);
        m.tx_queue_drops =
            tx_queue_drops_ptr_ ? tx_queue_drops_ptr_->load(std::memory_order_relaxed) : 0;
        m.slot_stalls = slot_stalls_.load(std::memory_order_relaxed);
        m.slot_rebinds = slot_rebinds_.load(std::memory_order_relaxed);
        m.rescued_queue_packets = rescued_queue_packets_.load(std::memory_order_relaxed);
        if (rel_sender_) {
            const auto ts = rel_sender_->stats();
            m.fec_parity_tx_packets = ts.fec_parity_tx;
            m.duplicate_tx_packets = ts.duplicate_tx;
        }
        if (rel_receiver_) {
            const auto rs = rel_receiver_->stats();
            m.fec_recovered_packets = rs.fec_recovered;
            m.duplicate_packets_dropped = rs.duplicates_dropped;
            m.reorder_flushes = rs.reorder_flushes;
        }
        return m;
    }

    void recompute_sharing_and_rtt_locked() noexcept {
        bool any_stream = false;
        bool all_dedicated = true;
        bool any_shared = false;
        for (uint8_t s = 0; s <= negotiated_count_; ++s) {
            if (!slots_[s] || slots_[s]->closed.load(std::memory_order_relaxed)) continue;
            any_stream = true;
            if (slots_[s]->sharing == CarrierSharing::Shared) any_shared = true;
            if (slots_[s]->sharing != CarrierSharing::Dedicated) all_dedicated = false;
        }
        if (!any_stream) {
            metrics_.carrier_sharing = CarrierSharing::Unknown;
        } else if (any_shared) {
            metrics_.carrier_sharing = CarrierSharing::Shared;
        } else if (all_dedicated) {
            metrics_.carrier_sharing = CarrierSharing::Dedicated;
        } else {
            metrics_.carrier_sharing = CarrierSharing::Unknown;
        }

        if (slots_[0] && slots_[0]->srtt_us > 0) {
            metrics_.control_rtt_us = slots_[0]->srtt_us;
        }
        if (negotiated_count_ == 0) {
            if (slots_[0] && slots_[0]->srtt_us > 0) {
                metrics_.data_rtt_us = slots_[0]->srtt_us;
            }
        } else {
            // Compute data RTT strictly across usable data slots 1..count (never slot 0).
            uint64_t sum = 0;
            uint32_t cnt = 0;
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed) &&
                    slots_[s]->srtt_us > 0) {
                    sum += slots_[s]->srtt_us;
                    ++cnt;
                }
            }
            if (cnt > 0) {
                metrics_.data_rtt_us = static_cast<uint32_t>(sum / cnt);
            }
        }
    }

    // Recomputes `LinkHealthState`, `control_up`, `data_ready`, and `active_data_slots`.
    // Populates `changed_snap` if state/capacity flags changed.
    void update_health_state_locked(std::optional<LinkMetrics>& changed_snap) noexcept {
        const LinkHealthState prev_state = metrics_.state;
        const LinkActiveRole prev_role = metrics_.active_role;
        const bool prev_ctrl = metrics_.control_up;
        const bool prev_data = metrics_.data_ready;
        const uint16_t prev_slots = metrics_.active_data_slots;

        if (!has_session_) {
            metrics_.state = LinkHealthState::Down;
            metrics_.active_role = LinkActiveRole::None;
            metrics_.control_up = false;
            metrics_.data_ready = false;
            metrics_.active_data_slots = 0;
            metrics_.carrier_sharing = CarrierSharing::Unknown;
        } else {
            metrics_.active_role =
                session_is_dialer_ ? LinkActiveRole::Dialer : LinkActiveRole::Listener;
            const bool ctrl_alive =
                (slots_[0] != nullptr && !slots_[0]->closed.load(std::memory_order_relaxed));
            uint16_t data_cnt = 0;
            if (negotiated_count_ == 0) {
                data_cnt = ctrl_alive ? 1 : 0;
            } else {
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        ++data_cnt;
                    }
                }
            }

            metrics_.control_up = ctrl_alive;
            metrics_.active_data_slots = data_cnt;
            metrics_.data_ready = (data_cnt > 0);

            if (ctrl_alive) {
                if (negotiated_count_ == 0) {
                    metrics_.state = LinkHealthState::Ready;
                } else if (ever_had_data_slot_) {
                    metrics_.state =
                        (data_cnt > 0) ? LinkHealthState::Ready : LinkHealthState::NoData;
                } else {
                    metrics_.state =
                        (data_cnt > 0) ? LinkHealthState::Ready : LinkHealthState::Binding;
                    if (data_cnt > 0) {
                        ever_had_data_slot_ = true;
                        opening_deadline_ns_ = 0;
                    }
                }
            } else {
                // Control slot 0 is down while session is still within recovery grace.
                metrics_.state = LinkHealthState::Recovering;
            }
            recompute_sharing_and_rtt_locked();
        }

        publish_fast_table_locked();

        if (metrics_.state != prev_state || metrics_.active_role != prev_role ||
            metrics_.control_up != prev_ctrl || metrics_.data_ready != prev_data ||
            metrics_.active_data_slots != prev_slots) {
            changed_snap = snapshot_metrics_locked();
        }
    }

    void tear_down_session_locked(std::vector<std::shared_ptr<SlotStream>>& to_close,
                                  std::optional<LinkMetrics>& changed_snap) noexcept {
        for (size_t s = 0; s <= kMaxDataSlots; ++s) {
            if (slots_[s]) {
                slots_[s]->active_in_session.store(false, std::memory_order_release);
                const size_t dropped = slots_[s]->discard_leftover_ip();
                if (dropped > 0) {
                    add_tx_queue_drops(dropped);
                }
                to_close.push_back(std::move(slots_[s]));
            }
            slot_replace_requested_[s] = false;
            slot_highest_gen_[s] = 0;
            slot_had_bound_[s] = false;
        }
        has_session_ = false;
        session_is_dialer_ = false;
        negotiated_reliability_ = false;
        negotiated_count_ = 0;
        ever_had_data_slot_ = false;
        opening_deadline_ns_ = 0;
        recovering_deadline_ns_ = 0;
        active_sid_.fill(0);
        pinned_endpoint_.clear();
        endpoint_cooldown_until_ns_.clear();
        flow_cache_.clear();
        disjoint_slot_groups_.fill({});
        disjoint_slot_cursor_ = 0;

        session_open_.store(false, std::memory_order_release);
        if (!bgp_tx_ring_.empty()) {
            OPENSSL_cleanse(bgp_tx_ring_.data(), bgp_tx_ring_.size());
        }
        if (!bgp_rx_ring_.empty()) {
            OPENSSL_cleanse(bgp_rx_ring_.data(), bgp_rx_ring_.size());
        }
        tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
        rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
        metrics_.data_rtt_us = 0;
        metrics_.control_rtt_us = 0;

        update_health_state_locked(changed_snap);
    }

    // Multi-stream recovery requires at least one surviving data slot. An
    // unconfirmed multi-stream opening or a session with zero live data slots
    // tears down immediately when control slot 0 is lost.
    void enter_slot0_recovery_or_teardown_locked(
        std::vector<std::shared_ptr<SlotStream>>& to_close,
        std::optional<LinkMetrics>& state_snap,
        bool& bgp_closed_event) noexcept {
        if (!has_session_ || slots_[0]) return;
        uint16_t live_data = 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                ++live_data;
            }
        }
        const bool unconfirmed_opening = (negotiated_count_ > 0 && !ever_had_data_slot_);
        const bool multi_no_data = (negotiated_count_ > 0 && live_data == 0);
        if (unconfirmed_opening || multi_no_data || cfg_.fast_failover_ms == 0) {
            tear_down_session_locked(to_close, state_snap);
            bgp_closed_event = true;
        } else {
            if (recovering_deadline_ns_ == 0) {
                recovering_deadline_ns_ =
                    now_ns() + int64_t(cfg_.fast_failover_ms) * kMsToNs;
            }
            update_health_state_locked(state_snap);
        }
    }

    std::shared_ptr<SlotStream> make_bound_slot_stream(
        uint8_t slot,
        uint64_t generation,
        uint64_t rel_epoch,
        bool single_stream_lowat,
        CarrierSharing sharing,
        std::string endpoint_name,
        std::shared_ptr<InboundStream> io,
        std::unique_ptr<CarrierSession> carrier_sess) {
        auto st = std::make_shared<SlotStream>();
        st->slot = slot;
        st->generation = generation;
        st->rel_epoch = rel_epoch;
        st->single_stream_lowat = single_stream_lowat;
        st->is_data_slot = single_stream_lowat ? (slot == 0) : (slot >= 1);
        st->sharing = sharing;
        st->endpoint_name = std::move(endpoint_name);
        st->io = std::move(io);
        st->carrier = std::move(carrier_sess);

        const int64_t now = now_ns();
        st->activated_ns = now;
        st->hard_rekey_deadline_ns = now + int64_t(cfg_.rekey_seconds()) * kSecToNs;
        st->soft_rekey_deadline_ns = now + compute_soft_rekey_offset_ns(cfg_.rekey_seconds());
        st->last_probe_check_rx_ns = st->last_rx_authenticated_ns();
        st->last_probe_check_payload_tx = 0;
        if (cfg_.probe_interval_explicit) {
            st->idle_cadence_active = false;
            st->next_probe_due_ns = now + jitter_25pct_ns(int64_t(cfg_.probe_interval_ms) * kMsToNs);
        } else {
            st->idle_cadence_active = true;
            st->idle_entered_ns = now;
            st->next_probe_due_ns = now + compute_idle_probe_delay_ns(cfg_);
        }
        return st;
    }

    // Handshake & Binding I/O helpers

    bool send_raw_control_record(InboundStream& io,
                                 CarrierSession& carrier,
                                 uint8_t kind,
                                 std::span<const uint8_t> body,
                                 std::string& error) {
        bool consumed = false;
        for (;;) {
            size_t wire_bytes = 0;
            const CarrierWriteStatus st =
                consumed
                    ? carrier.flush_pending_tx(io, error, &wire_bytes)
                    : carrier.send_record(io, kind, body, &wire_bytes, error, &consumed);
            if (wire_bytes > 0) {
                uplink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
            }
            if (st == CarrierWriteStatus::Ok && consumed) {
                return true;
            }
            if (st == CarrierWriteStatus::Error || stopped_.load(std::memory_order_acquire)) {
                return false;
            }
            int wfd = io.splice_write_fd();
            if (wfd >= 0) {
                pollfd pfd{wfd, POLLOUT, 0};
                (void)::poll(&pfd, 1, 10);
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
    }

    bool receive_raw_logical_record(InboundStream& io,
                                    CarrierSession& carrier,
                                    uint8_t& kind_out,
                                    std::vector<uint8_t>& body_out,
                                    std::string& error) {
        size_t wire_bytes = 0;
        if (!carrier.receive_record(io, kind_out, body_out, &wire_bytes, error)) return false;
        if (wire_bytes > 0) {
            downlink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
        }
        return true;
    }

    // Steady-state I/O

    bool start_bound_worker(const std::shared_ptr<SlotStream>& st) {
        if (spawn_worker([this, st] { run_slot_stream(st); })) return true;
        // The dialer already published this slot. Use the same retirement
        // path as an I/O failure and let the dialer apply its retry delay.
        st->request_close();
        on_slot_stream_exited(st);
        return false;
    }

    void run_slot_stream(std::shared_ptr<SlotStream> st) {
        if (st->io) {
            if (st->single_stream_lowat) {
                apply_single_stream_lowat(st->io->splice_write_fd());
            } else if (st->is_data_slot) {
                apply_multi_stream_lowat(st->io->splice_write_fd());
            }
        }

        CompactThread tx_thread;
        if (launch_thread(tx_thread, [this, st] { run_slot_tx(st); })) {
            run_slot_rx(st);
        }
        st->request_close();
        if (tx_thread.joinable()) {
            tx_thread.join();
        }
        on_slot_stream_exited(st);
    }

    void run_slot_tx(const std::shared_ptr<SlotStream>& st) {
        struct ScopedWriteTracker {
            std::atomic<int64_t>& ts;
            explicit ScopedWriteTracker(std::atomic<int64_t>& t) noexcept : ts(t) {
                ts.store(now_ns(), std::memory_order_relaxed);
            }
            ~ScopedWriteTracker() { ts.store(0, std::memory_order_relaxed); }
        };

        std::string err;
        std::vector<uint8_t> bgp_chunk_buf;
        std::vector<QueuedDataRecord> data_batch;
        std::vector<LogicalRecordView> batch_views;
        std::array<FrameBatchSlice, kMaxTxSuperWriteFrames> frame_slices{};
        data_batch.reserve(kMaxTxCoalesceRecords * kMaxTxSuperWriteFrames);
        batch_views.reserve(kMaxTxCoalesceRecords * kMaxTxSuperWriteFrames);
        const int64_t probe_timeout_ns = int64_t(cfg_.probe_timeout_ms) * kMsToNs;
        uint64_t pending_ping_tok = 0;

        auto stamp_ping_sent = [&](uint64_t tok) {
            if (tok == 0) return;
            const int64_t sent_ts = now_ns();
            std::lock_guard<std::mutex> mlock(mu_);
            if (st->probe_in_flight && st->pending_probe_token == tok &&
                st->pending_probe_sent_ns == 0) {
                st->pending_probe_sent_ns = sent_ts;
                st->pending_probe_deadline_ns = sent_ts + probe_timeout_ns;
            }
        };

        auto credit_tx_wire_bytes = [&](size_t bytes) noexcept {
            if (bytes == 0) return;
            st->wire_tx_bytes.fetch_add(bytes, std::memory_order_relaxed);
            uplink_bytes_counter_->fetch_add(bytes, std::memory_order_relaxed);
        };

        auto check_tx_frame_budget = [&]() -> bool {
            if (!st->carrier || st->carrier->has_pending_tx()) return true;
            if (st->carrier->hard_frame_limit_reached()) {
                st->request_close();
                return false;
            }
            if (st->carrier->soft_frame_limit_reached()) {
                trigger_soft_rekey(st);
            }
            return true;
        };

        for (;;) {
            if (stopped_.load(std::memory_order_acquire) ||
                st->closed.load(std::memory_order_acquire)) {
                break;
            }

            if (st->carrier && st->carrier->has_pending_tx()) {
                CarrierWriteStatus ws = CarrierWriteStatus::Ok;
                size_t flushed_bytes = 0;
                {
                    ScopedWriteTracker wt(st->active_write_since_ns);
                    ws = st->carrier->flush_pending_tx(*st->io, err, &flushed_bytes);
                }
                credit_tx_wire_bytes(flushed_bytes);
                if (ws == CarrierWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                if (ws == CarrierWriteStatus::Again) {
                    ScopedWriteTracker wt(st->active_write_since_ns);
                    int wfd = st->io->splice_write_fd();
                    if (wfd >= 0) {
                        pollfd pfd{wfd, POLLOUT, 0};
                        (void)::poll(&pfd, 1, 10);
                    } else {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                    continue;
                }
                if (pending_ping_tok != 0) {
                    stamp_ping_sent(pending_ping_tok);
                    pending_ping_tok = 0;
                }
                if (!check_tx_frame_budget()) break;
            }

            const uint64_t cur_tx_frames = st->carrier ? st->carrier->tx_frames() : 0;
            if (cur_tx_frames >= kCarrierHardFrameLimit) {
                st->request_close();
                break;
            }
            const size_t max_frames = static_cast<size_t>(
                std::min<uint64_t>(kMaxTxSuperWriteFrames, kCarrierHardFrameLimit - cur_tx_frames));

            std::optional<QueuedControlFrame> ctrl;
            size_t frame_count = 0;
            const auto work = st->take_next_multi(stopped_, ctrl, data_batch, frame_slices,
                                                  frame_count, max_frames);
            if (work == SlotStream::Work::Closed) break;

            if (work == SlotStream::Work::Control) {
                uint64_t ping_tok = 0;
                if (ctrl->kind == kRecordPing && ctrl->body.size() == 8) {
                    ping_tok = read_be64(ctrl->body.data());
                    const int64_t wire_start = now_ns();
                    std::lock_guard<std::mutex> mlock(mu_);
                    if (st->probe_in_flight && st->pending_probe_token == ping_tok) {
                        st->pending_probe_wire_start_ns = wire_start;
                    }
                }

                size_t wire_bytes = 0;
                bool consumed = false;
                ScopedWriteTracker wt(st->active_write_since_ns);
                const CarrierWriteStatus ws = st->carrier->send_record(
                    *st->io, ctrl->kind, ctrl->body, &wire_bytes, err, &consumed);
                if (ws == CarrierWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                if (ws == CarrierWriteStatus::Ok && ping_tok != 0) {
                    stamp_ping_sent(ping_tok);
                } else if (ws == CarrierWriteStatus::Again && consumed && ping_tok != 0) {
                    pending_ping_tok = ping_tok;
                }
                if (ctrl->kind == kRecordBgpAck) {
                    st->payload_tx_records.fetch_add(1, std::memory_order_relaxed);
                }
                credit_tx_wire_bytes(wire_bytes);
                if (!check_tx_frame_budget()) break;
                continue;
            }

            if (work == SlotStream::Work::Bgp) {
                size_t chunk_len = 0;
                {
                    std::lock_guard<std::mutex> mlock(mu_);
                    chunk_len = st->take_bgp_chunk(slots_[0] == st, tx_sent_, tx_next_,
                                                   bgp_tx_ring_, bgp_chunk_buf);
                }
                if (chunk_len == 0) {
                    continue;
                }

                size_t wire_bytes = 0;
                bool consumed = false;
                ScopedWriteTracker wt(st->active_write_since_ns);
                const CarrierWriteStatus ws = st->carrier->send_record(
                    *st->io, kRecordBgpData, bgp_chunk_buf, &wire_bytes, err, &consumed);
                OPENSSL_cleanse(bgp_chunk_buf.data(), bgp_chunk_buf.size());
                if (ws == CarrierWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                st->payload_tx_records.fetch_add(1, std::memory_order_relaxed);
                credit_tx_wire_bytes(wire_bytes);
                if (!check_tx_frame_budget()) break;
                continue;
            }

            if (frame_count > 0 && !data_batch.empty()) {
                batch_views.clear();
                uint64_t logical_ip_pkts = 0;
                for (const auto& rec : data_batch) {
                    batch_views.push_back(LogicalRecordView{rec.kind, rec.body});
                    if (rec.kind == kRecordIpv4 || rec.kind == kRecordIpv6 ||
                        (rec.kind == kRecordRelData && rec.body.size() >= kRelHeaderBytes &&
                         (rec.body[15] & kRelFlagDuplicateCopy) == 0)) {
                        ++logical_ip_pkts;
                    }
                }

                bool seal_ok = true;
                for (size_t f = 0; f < frame_count; ++f) {
                    const FrameBatchSlice sl = frame_slices[f];
                    const std::span<const LogicalRecordView> slice_views(
                        batch_views.data() + sl.offset, sl.count);
                    if (!st->carrier->append_batch_for_tx(slice_views, err)) {
                        seal_ok = false;
                        break;
                    }
                }
                if (!seal_ok) {
                    st->request_close();
                    break;
                }

                size_t wire_bytes = 0;
                {
                    ScopedWriteTracker wt(st->active_write_since_ns);
                    const CarrierWriteStatus ws =
                        st->carrier->flush_pending_tx(*st->io, err, &wire_bytes);
                    if (ws == CarrierWriteStatus::Error) {
                        st->request_close();
                        break;
                    }
                }
                st->payload_tx_records.fetch_add(data_batch.size(), std::memory_order_relaxed);
                credit_tx_wire_bytes(wire_bytes);
                if (logical_ip_pkts > 0) {
                    tx_packets_.fetch_add(logical_ip_pkts, std::memory_order_relaxed);
                }
                if (!check_tx_frame_budget()) break;
            }
        }
    }

    void run_slot_rx(const std::shared_ptr<SlotStream>& st) {
        std::string err;
        uint8_t kind = 0;
        std::span<const uint8_t> body_view;
        std::shared_ptr<const PacketSinkFn> local_sink;
        uint64_t local_sink_gen = 0;

        while (!stopped_.load(std::memory_order_acquire) &&
               !st->closed.load(std::memory_order_acquire)) {
            size_t wire_bytes = 0;
            if (!st->carrier->receive_record_view(*st->io, kind, body_view, &wire_bytes, err)) {
                break;
            }
            if (wire_bytes > 0) {
                downlink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
            }

            bool dispatch_ok = true;
            {
                PeerLinkTxWave rx_wave;
                dispatch_ok =
                    dispatch_inbound_record(st, kind, body_view, local_sink, local_sink_gen);
                while (dispatch_ok && st->carrier && st->carrier->has_buffered_plain_records() &&
                       !stopped_.load(std::memory_order_acquire) &&
                       !st->closed.load(std::memory_order_acquire)) {
                    size_t inner_wire = 0;
                    if (!st->carrier->receive_record_view(*st->io, kind, body_view, &inner_wire,
                                                          err)) {
                        dispatch_ok = false;
                        break;
                    }
                    if (inner_wire > 0) {
                        downlink_bytes_counter_->fetch_add(inner_wire, std::memory_order_relaxed);
                    }
                    dispatch_ok =
                        dispatch_inbound_record(st, kind, body_view, local_sink, local_sink_gen);
                }
            }
            if (!dispatch_ok) {
                break;
            }

            if (st->carrier) {
                if (st->carrier->hard_frame_limit_reached()) {
                    break;
                }
                if (st->carrier->soft_frame_limit_reached()) {
                    trigger_soft_rekey(st);
                }
            }
        }
    }

    void trigger_soft_rekey(const std::shared_ptr<SlotStream>& st) {
        bool send_replace = false;
        bool wake_dialer = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (slots_[st->slot] != st) return;
            if (session_is_dialer_) {
                if (!slot_replace_requested_[st->slot]) {
                    slot_replace_requested_[st->slot] = true;
                    wake_dialer = true;
                }
            } else {
                if (!st->replace_sent) {
                    st->replace_sent = true;
                    send_replace = true;
                }
            }
        }
        if (send_replace) {
            (void)st->enqueue_control(kRecordReplace, {});
        }
        if (wake_dialer) {
            this->wake_dialer();
        }
    }

    bool dispatch_inbound_record(const std::shared_ptr<SlotStream>& st,
                                 uint8_t kind,
                                 std::span<const uint8_t> body,
                                 std::shared_ptr<const PacketSinkFn>& local_sink,
                                 uint64_t& local_sink_gen) {
        switch (kind) {
            case kRecordPing: {
                if (body.size() != 8) return false;
                // Echo PONG on the exact same stream and generation.
                (void)st->enqueue_control(kRecordPong, body);
                return true;
            }
            case kRecordPong: {
                if (body.size() != 8) return false;
                const uint64_t tok = read_be64(body.data());
                const int64_t now = now_ns();
                std::lock_guard<std::mutex> lock(mu_);
                if (slots_[st->slot] != st) return true;
                if (st->probe_in_flight && st->pending_probe_token == tok) {
                    const int64_t ref_sent =
                        (st->pending_probe_sent_ns > 0)
                            ? st->pending_probe_sent_ns
                            : ((st->pending_probe_wire_start_ns > 0)
                                   ? st->pending_probe_wire_start_ns
                                   : st->pending_probe_queued_ns);
                    const uint32_t sample_us = static_cast<uint32_t>(
                        std::max<int64_t>(1, (now - ref_sent) / 1000));
                    st->probe_in_flight = false;
                    // Account for our own probe's PONG so idle cadence does not mistake
                    // the PONG reply for fresh inbound user traffic.
                    st->last_probe_check_rx_ns = st->last_rx_authenticated_ns();
                    st->srtt_us =
                        (st->srtt_us == 0) ? sample_us : ((st->srtt_us * 7 + sample_us) / 8);
                    recompute_sharing_and_rtt_locked();
                }
                return true;
            }
            case kRecordReplace: {
                if (!body.empty()) return false;
                bool wake = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (session_is_dialer_ && slots_[st->slot] == st &&
                        !slot_replace_requested_[st->slot]) {
                        slot_replace_requested_[st->slot] = true;
                        wake = true;
                    }
                }
                if (wake) wake_dialer();
                return true;
            }
            case kRecordBgpData: {
                if (st->slot != 0) return false;
                if (body.size() < 9 || body.size() > 8 + kMaxBgpRecordPayload) return false;
                const uint64_t offset = read_be64(body.data());
                const size_t nbytes = body.size() - 8;

                bool accepted = false;
                bool retired = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (slots_[0] != st) {
                        retired = true;
                    } else {
                        const size_t queued = static_cast<size_t>(rx_next_ - rx_read_offset_);
                        if (offset != rx_next_ || queued + nbytes > kBgpRxQueueCapacity) {
                            accepted = false;
                        } else {
                            for (size_t i = 0; i < nbytes; ++i) {
                                bgp_rx_ring_[(rx_next_ + i) & (kBgpRxQueueCapacity - 1)] =
                                    body[8 + i];
                            }
                            rx_next_ += nbytes;
                            accepted = true;
                            maybe_enqueue_bgp_ack_locked(st, /*force_current=*/false);
                        }
                    }
                }
                if (retired) return false;
                if (!accepted) return false;

                fire_bgp_event();
                return true;
            }
            case kRecordBgpAck: {
                if (st->slot != 0 || body.size() != 8) return false;
                const uint64_t ack_off = read_be64(body.data());
                bool valid = false;
                bool freed_space = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (slots_[0] != st) return false;
                    // Reject acknowledgements outside `[tx_acked_, tx_sent_]`.
                    if (ack_off >= tx_acked_ && ack_off <= tx_sent_) {
                        valid = true;
                        if (ack_off > tx_base_) {
                            for (uint64_t p = tx_base_; p < ack_off; ++p) {
                                bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                            }
                            tx_base_ = ack_off;
                        }
                        if (ack_off > tx_acked_) {
                            tx_acked_ = ack_off;
                            freed_space = true;
                        }
                    }
                }
                if (!valid) return false;
                if (freed_space) fire_bgp_event();
                return true;
            }
            case kRecordIpv4:
            case kRecordIpv6: {
                if (!st->active_in_session.load(std::memory_order_acquire) || !st->is_data_slot) {
                    return false;
                }
                const uint16_t cur_mtu = fast_mtu_.load(std::memory_order_relaxed);
                if (validate_ip_packet(body, cur_mtu) != kind) return false;
                rx_packets_.fetch_add(1, std::memory_order_relaxed);
                if (stopped_.load(std::memory_order_acquire)) return true;
                const uint64_t cur_gen = packet_sink_gen_.load(std::memory_order_acquire);
                if (cur_gen != local_sink_gen) {
                    std::lock_guard<std::mutex> lock(cb_mu_);
                    local_sink = packet_sink_ptr_;
                    local_sink_gen = packet_sink_gen_.load(std::memory_order_relaxed);
                }
                if (local_sink && *local_sink) {
                    (*local_sink)(body);
                }
                return true;
            }
            case kRecordRelData:
            case kRecordRelParity: {
                uint16_t cur_mtu = 0;
                bool allowed_slot = false;
                bool rel_active = false;
                uint64_t slot_rel_epoch = 0;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (!has_session_) return false;
                    if (slots_[st->slot] != st || st->rel_epoch != active_rel_epoch_) return false;
                    rel_active = negotiated_reliability_;
                    cur_mtu = negotiated_mtu_;
                    slot_rel_epoch = st->rel_epoch;
                    allowed_slot = (negotiated_count_ == 0)
                                       ? (st->slot == 0)
                                       : (st->slot >= 1 && st->slot <= negotiated_count_);
                }
                if (!rel_active || !allowed_slot || !rel_receiver_) return false;
                return (kind == kRecordRelData)
                           ? rel_receiver_->on_rel_data(body, cur_mtu, slot_rel_epoch)
                           : rel_receiver_->on_rel_parity(body, cur_mtu, slot_rel_epoch);
            }
            default:
                // Repeated OPEN/ATTACH or unknown record kind after binding terminates stream.
                return false;
        }
    }

    void on_slot_stream_exited(const std::shared_ptr<SlotStream>& st) {
        if (stopped_.load(std::memory_order_acquire)) return;

        std::vector<std::shared_ptr<SlotStream>> extra_to_close;
        std::optional<LinkMetrics> state_snap;
        bool bgp_closed_event = false;
        bool wake_dialer = false;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (slots_[st->slot] != st) {
                // Already superseded by a newer generation; ignore retired callback.
                return;
            }

            st->active_in_session.store(false, std::memory_order_release);
            slots_[st->slot].reset();
            slot_replace_requested_[st->slot] = false;
            rescue_or_drop_leftover_locked(st);

            if (!has_session_) return;

            if (st->slot == 0) {
                enter_slot0_recovery_or_teardown_locked(extra_to_close, state_snap,
                                                        bgp_closed_event);
                wake_dialer = true;
            } else {
                // Dedicated data slot `1..count` closed.
                uint16_t live_data = 0;
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        ++live_data;
                    }
                }
                const bool ctrl_alive =
                    (slots_[0] != nullptr && !slots_[0]->closed.load(std::memory_order_relaxed));
                if (!ctrl_alive && live_data == 0) {
                    // `Recovering --> Down : grace expires or no data remains`.
                    tear_down_session_locked(extra_to_close, state_snap);
                    bgp_closed_event = true;
                } else {
                    update_health_state_locked(state_snap);
                }
                wake_dialer = true;
            }
        }

        for (auto& s : extra_to_close) {
            s->request_close();
        }
        if (wake_dialer) {
            this->wake_dialer();
        }
        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (bgp_closed_event) {
            fire_bgp_event();
        }
    }

    // Listener

    void acceptor_loop() {
        while (!stopped_.load(std::memory_order_acquire)) {
            if (spec_.accept) {
                std::string aerr;
                std::shared_ptr<InboundStream> io = spec_.accept(aerr);
                if (!io) {
                    if (stopped_.load(std::memory_order_acquire)) break;
                    continue;
                }
                const int pfd = io->splice_read_fd();
                if (!cfg_.allow_from_cidrs.empty() &&
                    (pfd < 0 || !peer_socket_matches_allow_from(pfd, cfg_.allow_from_cidrs))) {
                    if (pfd >= 0) {
                        linger lg{1, 0};
                        (void)::setsockopt(pfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                    }
                    io->abort();
                    continue;
                }
                start_listener_candidate(pfd, std::move(io));
                continue;
            }

            int client_fd = accept_client(listener_fd_, stop_pipe_);
            if (client_fd < 0) break;

            if (!cfg_.allow_from_cidrs.empty() &&
                !peer_socket_matches_allow_from(client_fd, cfg_.allow_from_cidrs)) {
                linger lg{1, 0};
                (void)::setsockopt(client_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                ::close(client_fd);
                continue;
            }

            start_listener_candidate(client_fd, {});
        }
    }

    // A callback supplies an owning stream and a borrowed fd. Direct accept
    // supplies a raw fd that belongs to us until adopt_tcp_stream succeeds.
    void start_listener_candidate(int fd, std::shared_ptr<InboundStream> io) {
        try {
            std::optional<PeerIpKey> peer;
            if (try_acquire_pending_handshake(fd, peer)) {
                CandidateGuard guard(candidates_, mu_, 0, peer);
                const bool lowat = cfg_.effective_streams == 0;
                if (!io) {
                    io = adopt_tcp_stream(fd, lowat);
                } else if (lowat) {
                    apply_single_stream_lowat(io->splice_write_fd());
                }
                const uint64_t id = register_candidate_watch(io, now_ns() + kHandshakeDeadlineNs);
                if (id == 0) return;  // Shutdown already aborted this stream.
                guard.set_watch(id);
                if (spawn_worker([this, io, guard = std::move(guard)]() mutable {
                        handle_listener_candidate(io, guard);
                    })) {
                    return;
                }
            }
        } catch (const std::bad_alloc&) {
            // Admission, stream adoption or watch insertion may allocate.
        }
        if (io) io->abort();
        else ::close(fd);
    }

    // Deterministic tie-breaker for simultaneous LinkMode::Both OPEN collision.
    // Returns true when the inbound peer's OPEN wins the dialer role over our
    // in-flight outbound dial attempt.
    bool inbound_open_wins_collision_locked(
        const std::array<uint8_t, kCarrierHandshakeNonceBytes>& in_nonce) const noexcept {
        if (cfg_.carrier.has_static_keys) {
            return std::memcmp(cfg_.carrier.peer_static_public.data(),
                               cfg_.carrier.local_static_public.data(),
                               kCarrierKeyBytes) > 0;
        }
        return std::memcmp(in_nonce.data(), dial_opening_nonce_.data(),
                           kCarrierHandshakeNonceBytes) > 0;
    }

    void handle_listener_candidate(const std::shared_ptr<InboundStream>& io,
                                   CandidateGuard& guard) {
        std::string err;
        auto carrier_sess = std::make_unique<CarrierSession>();
        std::array<uint8_t, kCarrierHandshakeNonceBytes> peer_nonce_i{};
        struct NonceScrub {
            std::array<uint8_t, kCarrierHandshakeNonceBytes>& buf;
            ~NonceScrub() { OPENSSL_cleanse(buf.data(), buf.size()); }
        } peer_nonce_scrub{peer_nonce_i};

        if (!carrier_server_handshake(cfg_.carrier, *io, *carrier_sess, err, &peer_nonce_i)) {
            io->abort();
            return;
        }

        // First authenticated record must be `01 OPEN` or `03 ATTACH`.
        uint8_t first_kind = 0;
        std::vector<uint8_t> first_body;
        if (!receive_raw_logical_record(*io, *carrier_sess, first_kind, first_body, err)) {
            io->abort();
            return;
        }

        std::shared_ptr<SlotStream> bound_stream;
        std::vector<std::shared_ptr<SlotStream>> to_retire;
        std::optional<LinkMetrics> state_snap;
        bool fire_bgp = false;
        bool notify_dialer = false;

        // Serialize admission/cutover across concurrent candidates.
        {
            std::unique_lock<std::mutex> adm_lock(admission_mu_);
            if (stopped_.load(std::memory_order_acquire)) {
                io->abort();
                return;
            }

            if (first_kind == kRecordOpen) {
                if (first_body.size() != 3 && first_body.size() != 4) {
                    io->abort();
                    return;
                }
                const uint8_t dialer_count = first_body[0];
                const uint16_t dialer_mtu = read_be16(first_body.data() + 1);
                const bool extended_open = (first_body.size() == 4);
                const uint8_t dialer_flags = extended_open ? first_body[3] : 0;
                const uint8_t ack_flags =
                    static_cast<uint8_t>(dialer_flags & kOpenFlagReliabilityV1);
                if (dialer_count > kMaxDataSlots || dialer_mtu < kMinLinkMtu ||
                    dialer_mtu > kMaxLinkMtu) {
                    io->abort();
                    return;
                }

                std::array<uint8_t, 16> new_sid{};
                (void)RAND_bytes(new_sid.data(), new_sid.size());
                const uint8_t neg_count = std::min(dialer_count, cfg_.effective_streams);
                const uint16_t neg_mtu = std::min(dialer_mtu, cfg_.mtu);

                struct SessionOpeningGuard {
                    NitrogenPeerLink* self;
                    bool armed{false};
                    ~SessionOpeningGuard() {
                        if (!armed) return;
                        {
                            std::lock_guard<std::mutex> lock(self->mu_);
                            self->session_opening_ = false;
                        }
                        self->wake_dialer();
                    }
                    void disarm() noexcept { armed = false; }
                } opening_guard{this, false};

                std::shared_ptr<InboundStream> superseded_dial;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) || session_opening_) {
                        io->abort();
                        return;
                    }
                    // A new OPEN cannot displace an active session whose control stream is live.
                    if (has_session_ && slots_[0] != nullptr &&
                        !slots_[0]->closed.load(std::memory_order_relaxed)) {
                        io->abort();
                        return;
                    }
                    if (!has_session_ && dial_opening_) {
                        if (!inbound_open_wins_collision_locked(peer_nonce_i)) {
                            io->abort();
                            return;
                        }
                        superseded_dial = std::move(dial_opening_stream_);
                        dial_opening_ = false;
                        OPENSSL_cleanse(dial_opening_nonce_.data(), dial_opening_nonce_.size());
                    }
                    session_opening_ = true;
                    opening_guard.armed = true;
                }
                if (superseded_dial) {
                    superseded_dial->abort();
                    superseded_dial.reset();
                }

                uint8_t ok_body[20];
                std::memcpy(ok_body, new_sid.data(), 16);
                ok_body[16] = neg_count;
                write_be16(ok_body + 17, neg_mtu);
                ok_body[19] = ack_flags;
                const size_t ok_len = extended_open ? 20 : 19;
                if (!send_raw_control_record(*io, *carrier_sess, kRecordOpenOk,
                                             std::span<const uint8_t>(ok_body, ok_len), err)) {
                    io->abort();
                    return;
                }

                const bool rel_negotiated = (ack_flags & kOpenFlagReliabilityV1) != 0;
                uint64_t new_rel_epoch = 0;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) ||
                        (has_session_ && slots_[0] != nullptr &&
                         !slots_[0]->closed.load(std::memory_order_relaxed))) {
                        io->abort();
                        return;
                    }
                    if (has_session_) {
                        // Peer restarted while we were in `Recovering`: tear down old session
                        // slots BEFORE resetting the reliability engine so old slot readers
                        // cannot inject high-`seq` packets into the freshly reset receiver.
                        tear_down_session_locked(to_retire, state_snap);
                    }
                    new_rel_epoch = ++active_rel_epoch_;
                }
                for (auto& old_s : to_retire) {
                    old_s->request_close();
                }
                to_retire.clear();

                if (rel_sender_) rel_sender_->reset_session(new_rel_epoch);
                if (rel_receiver_) {
                    rel_receiver_->reset_session(neg_mtu, new_rel_epoch);
                    if (rel_negotiated) {
                        try {
                            rel_receiver_->start();
                        } catch (const std::exception&) {
                            io->abort();
                            return;
                        }
                    }
                }

                bound_stream =
                    make_bound_slot_stream(0, 0, new_rel_epoch, /*single_stream_lowat=*/(neg_count == 0),
                                           CarrierSharing::Dedicated, std::string(), io,
                                           std::move(carrier_sess));
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed)) {
                        io->abort();
                        return;
                    }
                    session_opening_ = false;
                    opening_guard.disarm();
                    has_session_ = true;
                    session_is_dialer_ = false;
                    negotiated_reliability_ = rel_negotiated;
                    active_sid_ = new_sid;
                    negotiated_count_ = neg_count;
                    negotiated_mtu_ = neg_mtu;
                    ever_had_data_slot_ = (neg_count == 0);
                    opening_deadline_ns_ = (neg_count > 0) ? (now_ns() + kOpeningDeadlineNs) : 0;
                    recovering_deadline_ns_ = 0;

                    slot_highest_gen_.fill(0);
                    slot_had_bound_.fill(false);
                    slot_had_bound_[0] = true;
                    bound_stream->active_in_session.store(true, std::memory_order_release);
                    slots_[0] = bound_stream;

                    tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
                    rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
                    session_epoch_.fetch_add(1, std::memory_order_acq_rel);
                    session_open_.store(true, std::memory_order_release);
                    update_health_state_locked(state_snap);
                    fire_bgp = true;
                    notify_dialer = true;
                }
            } else if (first_kind == kRecordAttach) {
                if (first_body.size() != 33) {
                    io->abort();
                    return;
                }
                const uint8_t* req_sid = first_body.data();
                const uint8_t slot = first_body[16];
                const uint64_t gen = read_be64(first_body.data() + 17);
                const uint64_t peer_rx_next = read_be64(first_body.data() + 25);

                if (slot > 0 && peer_rx_next != 0) {
                    io->abort();
                    return;
                }

                uint64_t local_rx_snapshot = 0;
                uint64_t cur_rel_epoch = 0;
                bool single_lowat = false;
                bool impossible_offset = false;
                std::shared_ptr<SlotStream> fenced_slot0;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                        session_is_dialer_ ||
                        CRYPTO_memcmp(req_sid, active_sid_.data(), 16) != 0) {
                        io->abort();
                        return;
                    }
                    if (slot > 0 && (negotiated_count_ == 0 || slot > negotiated_count_)) {
                        io->abort();
                        return;
                    }
                    if (gen == 0 || gen <= slot_highest_gen_[slot]) {
                        io->abort();
                        return;
                    }
                    cur_rel_epoch = active_rel_epoch_;
                    single_lowat = (negotiated_count_ == 0);

                    if (slot == 0) {
                        // Fence old slot 0 before validating and snapshotting offsets.
                        fenced_slot0 = std::move(slots_[0]);
                        if (fenced_slot0) {
                            fenced_slot0->active_in_session.store(false, std::memory_order_release);
                            publish_fast_table_locked();
                        }
                        if (peer_rx_next < tx_base_ || peer_rx_next < tx_acked_ ||
                            peer_rx_next > tx_next_) {
                            impossible_offset = true;
                            if (fenced_slot0) {
                                rescue_or_drop_leftover_locked(fenced_slot0);
                            }
                            tear_down_session_locked(to_retire, state_snap);
                            fire_bgp = true;
                        } else {
                            for (uint64_t p = tx_base_; p < peer_rx_next; ++p) {
                                bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                            }
                            tx_base_ = peer_rx_next;
                            tx_sent_ = peer_rx_next;
                            local_rx_snapshot = rx_next_;
                        }
                    }
                }

                if (fenced_slot0) {
                    fenced_slot0->request_close();
                }
                for (auto& old_s : to_retire) {
                    old_s->request_close();
                }
                to_retire.clear();

                if (impossible_offset) {
                    io->abort();
                    adm_lock.unlock();
                    if (state_snap.has_value()) fire_state_callback(*state_snap);
                    if (fire_bgp) fire_bgp_event();
                    return;
                }

                uint8_t ok_body[33];
                std::memcpy(ok_body, req_sid, 16);
                ok_body[16] = slot;
                write_be64(ok_body + 17, gen);
                write_be64(ok_body + 25, (slot == 0) ? local_rx_snapshot : 0ULL);
                if (!send_raw_control_record(*io, *carrier_sess, kRecordAttachOk, ok_body, err)) {
                    io->abort();
                    // If we fenced slot 0 and ATTACH_OK write failed, start recovery grace.
                    if (slot == 0) {
                        std::lock_guard<std::mutex> lock(mu_);
                        if (fenced_slot0) {
                            rescue_or_drop_leftover_locked(fenced_slot0);
                        }
                        if (has_session_ && !slots_[0]) {
                            enter_slot0_recovery_or_teardown_locked(to_retire, state_snap,
                                                                    fire_bgp);
                        }
                    }
                    adm_lock.unlock();
                    for (auto& old_s : to_retire) old_s->request_close();
                    if (state_snap.has_value()) fire_state_callback(*state_snap);
                    if (fire_bgp) fire_bgp_event();
                    return;
                }

                bound_stream = make_bound_slot_stream(slot, gen, cur_rel_epoch, single_lowat,
                                                      CarrierSharing::Dedicated, std::string(), io,
                                                      std::move(carrier_sess));
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                        session_is_dialer_ ||
                        CRYPTO_memcmp(req_sid, active_sid_.data(), 16) != 0) {
                        if (fenced_slot0) {
                            rescue_or_drop_leftover_locked(fenced_slot0);
                        }
                        io->abort();
                        return;
                    }
                    std::shared_ptr<SlotStream> prev_slot = std::move(slots_[slot]);
                    if (prev_slot) {
                        prev_slot->active_in_session.store(false, std::memory_order_release);
                    }
                    if (slot_had_bound_[slot]) {
                        slot_rebinds_.fetch_add(1, std::memory_order_relaxed);
                    }
                    slot_had_bound_[slot] = true;
                    slot_highest_gen_[slot] = gen;
                    bound_stream->active_in_session.store(true, std::memory_order_release);
                    slots_[slot] = bound_stream;
                    if (fenced_slot0) {
                        rescue_or_drop_leftover_locked(fenced_slot0);
                    }
                    if (prev_slot) {
                        rescue_or_drop_leftover_locked(prev_slot);
                        to_retire.push_back(std::move(prev_slot));
                    }
                    if (slot == 0) {
                        recovering_deadline_ns_ = 0;
                        maybe_enqueue_bgp_ack_locked(bound_stream, /*force_current=*/true);
                        if (tx_sent_ < tx_next_) {
                            bound_stream->notify_bgp_tx();
                        }
                    }
                    update_health_state_locked(state_snap);
                }
            } else {
                io->abort();
                return;
            }
        }

        guard.release();

        for (auto& old_s : to_retire) {
            old_s->request_close();
        }
        if (notify_dialer) {
            wake_dialer();
        }
        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (fire_bgp) {
            fire_bgp_event();
        }

        if (bound_stream) {
            run_slot_stream(std::move(bound_stream));
        }
    }

    // Dialer

    DialedLinkStream dial_stream_once(const std::string& pinned_ep, std::string& error) {
        if (spec_.dial) {
            DialedLinkStream d = spec_.dial(pinned_ep, error);
            if (d.stream && cfg_.effective_streams == 0) {
                apply_single_stream_lowat(d.stream->splice_write_fd());
            }
            return d;
        }
        return dial_fallback_direct_tcp(spec_.address, spec_.port,
                                        /*single_stream_lowat=*/(cfg_.effective_streams == 0),
                                        stop_pipe_, error);
    }

    void sleep_dialer_ms(int64_t ms) {
        if (ms <= 0 || stopped_.load(std::memory_order_acquire)) return;
        std::unique_lock<std::mutex> lock(dialer_wait_mu_);
        dialer_cv_.wait_for(lock, std::chrono::milliseconds(ms), [this]() {
            if (stopped_.load(std::memory_order_relaxed)) return true;
            std::lock_guard<std::mutex> mlock(mu_);
            return has_session_;
        });
    }

    void dialer_loop() {
        int64_t backoff_ms = 50;

        while (!stopped_.load(std::memory_order_acquire)) {
            bool session_exists = false;
            bool active_dialer = false;
            bool opening_busy = false;
            bool need_slot0 = false;
            uint8_t target_data_slot = 0;
            std::string pinned_ep;

            {
                std::lock_guard<std::mutex> lock(mu_);
                session_exists = has_session_;
                active_dialer = session_is_dialer_;
                opening_busy = session_opening_;
                pinned_ep = pinned_endpoint_;
                if (session_exists && active_dialer) {
                    if (!slots_[0] || slots_[0]->closed.load(std::memory_order_relaxed) ||
                        slot_replace_requested_[0]) {
                        need_slot0 = true;
                    } else if (negotiated_count_ > 0) {
                        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                            if (!slots_[s] || slots_[s]->closed.load(std::memory_order_relaxed) ||
                                slot_replace_requested_[s]) {
                                target_data_slot = s;
                                break;
                            }
                        }
                    }
                }
            }

            if (!session_exists) {
                if (opening_busy) {
                    std::unique_lock<std::mutex> wlock(dialer_wait_mu_);
                    dialer_cv_.wait_for(wlock, std::chrono::milliseconds(20), [this]() {
                        if (stopped_.load(std::memory_order_relaxed)) return true;
                        std::lock_guard<std::mutex> lock(mu_);
                        return has_session_ || !session_opening_;
                    });
                    continue;
                }
                if (dial_and_open_new_session()) {
                    backoff_ms = 50;
                    continue;
                }
                bool peer_established = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    peer_established = has_session_;
                }
                if (peer_established) {
                    backoff_ms = 50;
                    continue;
                }
                const int64_t wait_ns = jitter_25pct_ns(backoff_ms * kMsToNs);
                sleep_dialer_ms(std::max<int64_t>(5, wait_ns / kMsToNs));
                backoff_ms = std::min<int64_t>(5000, backoff_ms * 2);
                continue;
            }

            if (active_dialer && need_slot0) {
                if (dial_and_attach_slot(0, pinned_ep)) {
                    backoff_ms = 50;
                    continue;
                }
                // Keep recovery retries brisk inside `fast_failover_ms`.
                int64_t cap_ms = backoff_ms;
                if (cfg_.fast_failover_ms > 0) {
                    cap_ms = std::min<int64_t>(
                        backoff_ms, std::max<int64_t>(20, cfg_.fast_failover_ms / 6));
                }
                sleep_dialer_ms(cap_ms);
                backoff_ms = std::min<int64_t>(5000, backoff_ms * 2);
                continue;
            }

            if (active_dialer && target_data_slot >= 1) {
                if (dial_and_attach_slot(target_data_slot, pinned_ep)) {
                    backoff_ms = 50;
                    continue;
                }
                sleep_dialer_ms(std::min<int64_t>(1000, backoff_ms));
                backoff_ms = std::min<int64_t>(5000, backoff_ms * 2);
                continue;
            }

            // Either all configured slots are healthy (when we are the dialer) or the
            // remote peer currently owns the active session; wait for state change.
            backoff_ms = 50;
            std::unique_lock<std::mutex> wlock(dialer_wait_mu_);
            dialer_cv_.wait_for(wlock, std::chrono::milliseconds(100), [this]() {
                if (stopped_.load(std::memory_order_relaxed)) return true;
                std::lock_guard<std::mutex> lock(mu_);
                if (!has_session_) return !session_opening_;
                if (!session_is_dialer_) return false;
                if (!slots_[0] || slots_[0]->closed.load(std::memory_order_relaxed) ||
                    slot_replace_requested_[0]) {
                    return true;
                }
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (!slots_[s] || slots_[s]->closed.load(std::memory_order_relaxed) ||
                        slot_replace_requested_[s]) {
                        return true;
                    }
                }
                return false;
            });
        }
    }

    DialedLinkStream dial_slot_with_policy(uint8_t slot,
                                           const std::string& session_pinned_ep,
                                           std::string& error) {
        const bool stripe_active =
            cfg_.reliability.enabled && cfg_.reliability.stripe_landings &&
            spec_.via_endpoints.size() >= 2;
        if (!stripe_active) {
            return dial_stream_once(session_pinned_ep, error);
        }

        const int64_t now = now_ns();
        std::vector<std::string> healthy_order;
        std::vector<std::string> cooled_order;
        const size_t n = spec_.via_endpoints.size();
        healthy_order.reserve(n);
        cooled_order.reserve(n);

        {
            std::lock_guard<std::mutex> lock(mu_);
            auto push_ep = [&](const std::string& ep) {
                if (ep.empty()) return;
                if (std::find(healthy_order.begin(), healthy_order.end(), ep) !=
                        healthy_order.end() ||
                    std::find(cooled_order.begin(), cooled_order.end(), ep) !=
                        cooled_order.end()) {
                    return;
                }
                const auto it = endpoint_cooldown_until_ns_.find(ep);
                if (it != endpoint_cooldown_until_ns_.end() && now < it->second) {
                    cooled_order.push_back(ep);
                } else {
                    healthy_order.push_back(ep);
                }
            };

            if (slot == 0 && !session_pinned_ep.empty()) {
                push_ep(session_pinned_ep);
            }
            const size_t start_idx = (slot >= 1) ? (size_t(slot - 1) % n) : 0;
            for (size_t i = 0; i < n; ++i) {
                push_ep(spec_.via_endpoints[(start_idx + i) % n]);
            }
        }

        auto try_list = [&](const std::vector<std::string>& list) -> DialedLinkStream {
            for (const auto& ep : list) {
                DialedLinkStream d = dial_stream_once(ep, error);
                if (d.stream) {
                    if (d.endpoint_name.empty()) d.endpoint_name = ep;
                    std::lock_guard<std::mutex> lock(mu_);
                    endpoint_cooldown_until_ns_.erase(ep);
                    return d;
                }
                std::lock_guard<std::mutex> lock(mu_);
                endpoint_cooldown_until_ns_[ep] = now_ns() + kEndpointCooldownNs;
            }
            return {};
        };

        if (DialedLinkStream ok = try_list(healthy_order); ok.stream) {
            return ok;
        }
        return try_list(cooled_order);
    }

    bool dial_and_open_new_session() {
        std::string err;
        DialedLinkStream dialed = dial_slot_with_policy(0, /*session_pinned_ep=*/"", err);
        if (!dialed.stream) return false;

        const uint64_t watch_id =
            register_candidate_watch(dialed.stream, now_ns() + kHandshakeDeadlineNs);
        CandidateGuard guard(candidates_, mu_, watch_id);

        std::array<uint8_t, kCarrierHandshakeNonceBytes> nonce_i{};
        (void)RAND_bytes(nonce_i.data(), nonce_i.size());
        struct NonceScrub {
            std::array<uint8_t, kCarrierHandshakeNonceBytes>& buf;
            ~NonceScrub() { OPENSSL_cleanse(buf.data(), buf.size()); }
        } nonce_scrub{nonce_i};

        struct DialOpenGuard {
            NitrogenPeerLink* self;
            std::shared_ptr<InboundStream> stream;
            bool armed{false};
            ~DialOpenGuard() {
                if (!armed) return;
                std::lock_guard<std::mutex> lock(self->mu_);
                if (self->dial_opening_ && self->dial_opening_stream_ == stream) {
                    self->dial_opening_ = false;
                    self->dial_opening_stream_.reset();
                    OPENSSL_cleanse(self->dial_opening_nonce_.data(),
                                    self->dial_opening_nonce_.size());
                }
            }
            void disarm() noexcept { armed = false; }
        } dial_guard{this, dialed.stream, false};

        // Pre-M1 registration invariant: publish `dial_opening_nonce_` before sending
        // `M1` so any concurrent inbound OPEN observes the exact same nonce pair.
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed) ||
                has_session_ || session_opening_) {
                dialed.stream->abort();
                return false;
            }
            dial_opening_ = true;
            dial_opening_nonce_ = nonce_i;
            dial_opening_stream_ = dialed.stream;
            dial_guard.armed = true;
        }

        auto carrier_sess = std::make_unique<CarrierSession>();
        if (!carrier_client_handshake(cfg_.carrier, *dialed.stream, *carrier_sess, err,
                                      &nonce_i)) {
            dialed.stream->abort();
            return false;
        }

        uint8_t open_body[4];
        open_body[0] = cfg_.effective_streams;
        write_be16(open_body + 1, cfg_.mtu);
        open_body[3] = kOpenFlagReliabilityV1;
        const size_t open_len = cfg_.reliability.enabled ? 4 : 3;
        if (!send_raw_control_record(*dialed.stream, *carrier_sess, kRecordOpen,
                                     std::span<const uint8_t>(open_body, open_len), err)) {
            dialed.stream->abort();
            return false;
        }

        uint8_t resp_kind = 0;
        std::vector<uint8_t> resp_body;
        if (!receive_raw_logical_record(*dialed.stream, *carrier_sess, resp_kind, resp_body, err) ||
            resp_kind != kRecordOpenOk ||
            (resp_body.size() != 19 && resp_body.size() != 20) ||
            (!cfg_.reliability.enabled && resp_body.size() != 19)) {
            dialed.stream->abort();
            return false;
        }

        std::array<uint8_t, 16> sid{};
        std::memcpy(sid.data(), resp_body.data(), 16);
        const uint8_t neg_count = resp_body[16];
        const uint16_t neg_mtu = read_be16(resp_body.data() + 17);
        const uint8_t ack_flags = (resp_body.size() == 20) ? resp_body[19] : 0;
        if (neg_count > cfg_.effective_streams ||
            (cfg_.effective_streams == 0 && neg_count != 0) || neg_mtu < kMinLinkMtu ||
            neg_mtu > cfg_.mtu) {
            dialed.stream->abort();
            return false;
        }

        struct SessionOpeningGuard {
            NitrogenPeerLink* self;
            bool armed{false};
            ~SessionOpeningGuard() {
                if (!armed) return;
                std::lock_guard<std::mutex> lock(self->mu_);
                self->session_opening_ = false;
            }
            void disarm() noexcept { armed = false; }
        } opening_guard{this, false};

        const bool rel_negotiated =
            cfg_.reliability.enabled && ((ack_flags & kOpenFlagReliabilityV1) != 0);
        uint64_t new_rel_epoch = 0;
        std::optional<LinkMetrics> state_snap;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed) ||
                has_session_ || session_opening_ ||
                !dial_opening_ || dial_opening_stream_ != dialed.stream) {
                dialed.stream->abort();
                return false;
            }
            dial_opening_ = false;
            dial_opening_stream_.reset();
            OPENSSL_cleanse(dial_opening_nonce_.data(), dial_opening_nonce_.size());
            dial_guard.disarm();
            session_opening_ = true;
            opening_guard.armed = true;
            new_rel_epoch = ++active_rel_epoch_;
        }

        if (rel_sender_) rel_sender_->reset_session(new_rel_epoch);
        if (rel_receiver_) {
            rel_receiver_->reset_session(neg_mtu, new_rel_epoch);
            if (rel_negotiated) {
                try {
                    rel_receiver_->start();
                } catch (const std::exception&) {
                    dialed.stream->abort();
                    return false;
                }
            }
        }

        auto bound_stream = make_bound_slot_stream(
            0, 0, new_rel_epoch, /*single_stream_lowat=*/(neg_count == 0), dialed.sharing,
            dialed.endpoint_name, dialed.stream, std::move(carrier_sess));
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed)) {
                dialed.stream->abort();
                return false;
            }
            session_opening_ = false;
            opening_guard.disarm();
            has_session_ = true;
            session_is_dialer_ = true;
            negotiated_reliability_ = rel_negotiated;
            active_sid_ = sid;
            pinned_endpoint_ = dialed.endpoint_name;
            negotiated_count_ = neg_count;
            negotiated_mtu_ = neg_mtu;
            ever_had_data_slot_ = (neg_count == 0);
            opening_deadline_ns_ = (neg_count > 0) ? (now_ns() + kOpeningDeadlineNs) : 0;
            recovering_deadline_ns_ = 0;

            slot_highest_gen_.fill(0);
            slot_next_dial_gen_.fill(0);
            slot_had_bound_.fill(false);
            slot_replace_requested_.fill(false);
            slot_had_bound_[0] = true;
            bound_stream->active_in_session.store(true, std::memory_order_release);
            slots_[0] = bound_stream;

            tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
            rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
            session_epoch_.fetch_add(1, std::memory_order_acq_rel);
            session_open_.store(true, std::memory_order_release);
            update_health_state_locked(state_snap);
        }

        guard.release();
        if (!start_bound_worker(bound_stream)) return false;

        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        fire_bgp_event();
        return true;
    }

    bool dial_and_attach_slot(uint8_t slot, const std::string& pinned_ep) {
        std::array<uint8_t, 16> sid{};
        uint64_t gen = 0;
        std::shared_ptr<SlotStream> draining_incumbent;
        std::vector<std::shared_ptr<SlotStream>> exhausted_to_close;
        std::optional<LinkMetrics> exhausted_snap;
        bool gen_exhausted = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || !session_is_dialer_) return false;
            if (slot > 0 && (negotiated_count_ == 0 || slot > negotiated_count_)) return false;
            if (slot_next_dial_gen_[slot] == UINT64_MAX) {
                // Generation counter exhaustion ends the session; never wrap.
                tear_down_session_locked(exhausted_to_close, exhausted_snap);
                gen_exhausted = true;
            } else {
                gen = ++slot_next_dial_gen_[slot];
                sid = active_sid_;

                // During planned data-slot replacement, stop assigning new flows to the old
                // writer while the candidate completes its handshake so queued packets drain.
                if (slot >= 1 && slots_[slot] &&
                    !slots_[slot]->closed.load(std::memory_order_relaxed)) {
                    draining_incumbent = slots_[slot];
                    draining_incumbent->draining.store(true, std::memory_order_relaxed);
                    publish_fast_table_locked();
                }
            }
        }
        if (gen_exhausted) {
            for (auto& s : exhausted_to_close) s->request_close();
            if (exhausted_snap.has_value()) fire_state_callback(*exhausted_snap);
            fire_bgp_event();
            return false;
        }

        auto restore_draining = [&]() noexcept {
            if (draining_incumbent) {
                std::lock_guard<std::mutex> lock(mu_);
                draining_incumbent->draining.store(false, std::memory_order_relaxed);
                publish_fast_table_locked();
            }
        };

        std::string err;
        DialedLinkStream dialed = dial_slot_with_policy(slot, pinned_ep, err);
        if (!dialed.stream) {
            restore_draining();
            return false;
        }

        const uint64_t watch_id =
            register_candidate_watch(dialed.stream, now_ns() + kHandshakeDeadlineNs);
        CandidateGuard guard(candidates_, mu_, watch_id);

        auto carrier_sess = std::make_unique<CarrierSession>();
        if (!carrier_client_handshake(cfg_.carrier, *dialed.stream, *carrier_sess, err)) {
            restore_draining();
            dialed.stream->abort();
            return false;
        }

        // For slot 0 replacement, fence the old slot-0 stream at a record boundary
        // before snapshotting `rx_next_`.
        uint64_t my_rx_snapshot = 0;
        std::shared_ptr<SlotStream> old_slot0;
        if (slot == 0) {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || !session_is_dialer_ ||
                CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) {
                dialed.stream->abort();
                return false;
            }
            if (slots_[0]) {
                old_slot0 = std::move(slots_[0]);
                old_slot0->active_in_session.store(false, std::memory_order_release);
                publish_fast_table_locked();
            }
            my_rx_snapshot = rx_next_;
        }
        if (old_slot0) {
            old_slot0->request_close();
        }

        uint8_t attach_body[33];
        std::memcpy(attach_body, sid.data(), 16);
        attach_body[16] = slot;
        write_be64(attach_body + 17, gen);
        write_be64(attach_body + 25, (slot == 0) ? my_rx_snapshot : 0ULL);

        if (!send_raw_control_record(*dialed.stream, *carrier_sess, kRecordAttach, attach_body,
                                     err)) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid, old_slot0);
            return false;
        }

        uint8_t resp_kind = 0;
        std::vector<uint8_t> resp_body;
        if (!receive_raw_logical_record(*dialed.stream, *carrier_sess, resp_kind, resp_body, err) ||
            resp_kind != kRecordAttachOk || resp_body.size() != 33) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid, old_slot0);
            return false;
        }

        const uint8_t r_slot = resp_body[16];
        const uint64_t r_gen = read_be64(resp_body.data() + 17);
        const uint64_t peer_rx_next = read_be64(resp_body.data() + 25);
        if (CRYPTO_memcmp(resp_body.data(), sid.data(), 16) != 0 || r_slot != slot ||
            r_gen != gen || (slot > 0 && peer_rx_next != 0)) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid, old_slot0);
            return false;
        }

        uint64_t cur_rel_epoch = 0;
        bool single_lowat = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cur_rel_epoch = active_rel_epoch_;
            single_lowat = (negotiated_count_ == 0);
        }
        auto bound_stream = make_bound_slot_stream(slot, gen, cur_rel_epoch, single_lowat,
                                                   dialed.sharing, dialed.endpoint_name,
                                                   dialed.stream, std::move(carrier_sess));

        std::vector<std::shared_ptr<SlotStream>> to_retire;
        std::optional<LinkMetrics> state_snap;
        bool fire_bgp = false;
        bool impossible_offset = false;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                !session_is_dialer_ ||
                CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) {
                if (old_slot0) {
                    rescue_or_drop_leftover_locked(old_slot0);
                }
                dialed.stream->abort();
                return false;
            }

            if (slot == 0) {
                if (peer_rx_next < tx_base_ || peer_rx_next < tx_acked_ ||
                    peer_rx_next > tx_next_) {
                    impossible_offset = true;
                    if (old_slot0) {
                        rescue_or_drop_leftover_locked(old_slot0);
                    }
                    tear_down_session_locked(to_retire, state_snap);
                    fire_bgp = true;
                } else {
                    for (uint64_t p = tx_base_; p < peer_rx_next; ++p) {
                        bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                    }
                    tx_base_ = peer_rx_next;
                    tx_sent_ = peer_rx_next;
                    recovering_deadline_ns_ = 0;
                    if (!dialed.endpoint_name.empty()) {
                        pinned_endpoint_ = dialed.endpoint_name;
                    }
                }
            }

            if (!impossible_offset) {
                bound_stream->rel_epoch = active_rel_epoch_;
                bound_stream->single_stream_lowat = (negotiated_count_ == 0);
                std::shared_ptr<SlotStream> prev_slot = std::move(slots_[slot]);
                if (prev_slot) {
                    prev_slot->active_in_session.store(false, std::memory_order_release);
                }
                if (slot_had_bound_[slot]) {
                    slot_rebinds_.fetch_add(1, std::memory_order_relaxed);
                }
                slot_had_bound_[slot] = true;
                slot_highest_gen_[slot] = gen;
                slot_replace_requested_[slot] = false;
                bound_stream->active_in_session.store(true, std::memory_order_release);
                slots_[slot] = bound_stream;
                if (old_slot0) {
                    rescue_or_drop_leftover_locked(old_slot0);
                }
                if (prev_slot) {
                    rescue_or_drop_leftover_locked(prev_slot);
                    to_retire.push_back(std::move(prev_slot));
                }
                if (slot == 0) {
                    maybe_enqueue_bgp_ack_locked(bound_stream, /*force_current=*/true);
                    if (tx_sent_ < tx_next_) {
                        bound_stream->notify_bgp_tx();
                    }
                }
                update_health_state_locked(state_snap);
            }
        }

        for (auto& old_s : to_retire) {
            old_s->request_close();
        }
        if (impossible_offset) {
            dialed.stream->abort();
            if (state_snap.has_value()) fire_state_callback(*state_snap);
            if (fire_bgp) fire_bgp_event();
            return false;
        }

        guard.release();
        if (!start_bound_worker(bound_stream)) return false;

        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (fire_bgp) {
            fire_bgp_event();
        }
        return true;
    }

    void handle_failed_slot0_cutover_if_needed(
        uint8_t slot,
        const std::array<uint8_t, 16>& sid,
        const std::shared_ptr<SlotStream>& fenced_slot0) {
        if (slot != 0) return;
        std::vector<std::shared_ptr<SlotStream>> to_close;
        std::optional<LinkMetrics> state_snap;
        bool bgp_closed = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (fenced_slot0) {
                rescue_or_drop_leftover_locked(fenced_slot0);
            }
            if (!has_session_ || CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) return;
            if (!slots_[0]) {
                enter_slot0_recovery_or_teardown_locked(to_close, state_snap, bgp_closed);
            }
        }
        for (auto& s : to_close) s->request_close();
        if (state_snap.has_value()) fire_state_callback(*state_snap);
        if (bgp_closed) fire_bgp_event();
    }

    // Liveness & Maintenance

    void maintenance_loop() {
        const int64_t probe_timeout_ns = int64_t(cfg_.probe_timeout_ms) * kMsToNs;
        const int64_t probe_interval_ns = int64_t(cfg_.probe_interval_ms) * kMsToNs;

        while (!stopped_.load(std::memory_order_acquire)) {
            {
                std::unique_lock<std::mutex> wlock(maint_wait_mu_);
                maint_cv_.wait_for(wlock, std::chrono::milliseconds(40),
                                   [this]() { return stopped_.load(std::memory_order_relaxed); });
            }
            if (stopped_.load(std::memory_order_acquire)) break;

            reap_finished_workers();
            const int64_t now = now_ns();
            const bool telemetry = telemetry_enabled_.load(std::memory_order_relaxed);

            std::vector<std::shared_ptr<InboundStream>> timed_out_candidates;
            std::vector<std::shared_ptr<SlotStream>> streams_to_close;
            std::vector<std::pair<std::shared_ptr<SlotStream>, uint64_t>> pings_to_send;
            std::vector<std::shared_ptr<SlotStream>> replaces_to_send;
            std::optional<LinkMetrics> state_snap;
            bool bgp_closed_event = false;
            bool wake_dialer = false;

            {
                std::lock_guard<std::mutex> lock(mu_);

                timed_out_candidates = candidates_.collect(now);

                // OPEN_OK allows 10 s for the first data slot. Recovery of
                // an established control stream uses fastFailoverMs instead.
                if (has_session_) {
                    if (opening_deadline_ns_ > 0 && !ever_had_data_slot_ &&
                        now >= opening_deadline_ns_) {
                        tear_down_session_locked(streams_to_close, state_snap);
                        bgp_closed_event = true;
                        wake_dialer = true;
                    } else if (recovering_deadline_ns_ > 0 && !slots_[0] &&
                               now >= recovering_deadline_ns_) {
                        tear_down_session_locked(streams_to_close, state_snap);
                        bgp_closed_event = true;
                        wake_dialer = true;
                    }
                }

                if (has_session_) {
                    for (uint8_t s = 0; s <= negotiated_count_; ++s) {
                        auto st = slots_[s];
                        if (!st || st->closed.load(std::memory_order_relaxed)) continue;

                        // Hard key time / frame bound.
                        if (now >= st->hard_rekey_deadline_ns ||
                            (st->carrier && st->carrier->hard_frame_limit_reached())) {
                            streams_to_close.push_back(st);
                            continue;
                        }
                        // Soft key time / frame bound.
                        if (now >= st->soft_rekey_deadline_ns ||
                            (st->carrier && st->carrier->soft_frame_limit_reached())) {
                            if (session_is_dialer_) {
                                if (!slot_replace_requested_[s]) {
                                    slot_replace_requested_[s] = true;
                                    wake_dialer = true;
                                }
                            } else if (!st->replace_sent) {
                                st->replace_sent = true;
                                replaces_to_send.push_back(st);
                            }
                        }

                        // Enforce response deadline on any pending Nitrogen PING:
                        // - Advancing authenticated RX on this slot proves liveness even under
                        //   upload bufferbloat, refreshing the probe deadline.
                        // - `pending_probe_deadline_ns` is stamped only once `run_slot_tx`
                        //   actually writes the `PING` frame out onto the socket.
                        if (st->probe_in_flight) {
                            const int64_t cur_rx = st->last_rx_authenticated_ns();
                            if (cur_rx > st->pending_probe_rx_baseline_ns) {
                                st->pending_probe_rx_baseline_ns = cur_rx;
                                if (st->pending_probe_sent_ns > 0) {
                                    st->pending_probe_deadline_ns = now + probe_timeout_ns;
                                } else {
                                    st->pending_probe_queued_ns = now;
                                }
                            } else if (st->pending_probe_sent_ns > 0) {
                                if (now >= st->pending_probe_deadline_ns) {
                                    slot_stalls_.fetch_add(1, std::memory_order_relaxed);
                                    streams_to_close.push_back(st);
                                    continue;
                                }
                            } else {
                                const uint64_t cur_tx_bytes =
                                    st->wire_tx_bytes.load(std::memory_order_relaxed);
                                if (cur_tx_bytes > st->pending_probe_tx_baseline) {
                                    st->pending_probe_tx_baseline = cur_tx_bytes;
                                    st->pending_probe_queued_ns = now;
                                } else {
                                    const int64_t wedged_limit_ns =
                                        std::max<int64_t>(4 * probe_timeout_ns, 250LL * kMsToNs);
                                    if (now - st->pending_probe_queued_ns >= wedged_limit_ns) {
                                        slot_stalls_.fetch_add(1, std::memory_order_relaxed);
                                        streams_to_close.push_back(st);
                                        continue;
                                    }
                                }
                            }
                        }

                        const bool is_data_carrier =
                            (negotiated_count_ == 0) ? (s == 0) : (s >= 1);
                        const bool need_bootstrap_rtt =
                            telemetry && is_data_carrier && (st->srtt_us == 0) &&
                            !st->probe_in_flight;

                        // Wake out of wide `10..30 s` idle cadence immediately when outbound
                        // payload traffic is queued or initial RTT telemetry is requested.
                        if (st->idle_cadence_active) {
                            const int64_t last_enq =
                                st->last_payload_enqueue_ns.load(std::memory_order_relaxed);
                            if (last_enq > st->idle_entered_ns || need_bootstrap_rtt) {
                                st->idle_cadence_active = false;
                                const int64_t active_due =
                                    need_bootstrap_rtt
                                        ? (now + random_range_i64(50 * kMsToNs, 250 * kMsToNs))
                                        : (now + jitter_25pct_ns(probe_interval_ns));
                                if (active_due < st->next_probe_due_ns) {
                                    st->next_probe_due_ns = active_due;
                                }
                            }
                        }

                        if (now >= st->next_probe_due_ns) {
                            const int64_t cur_rx = st->last_rx_authenticated_ns();
                            const bool rx_advanced = (cur_rx > st->last_probe_check_rx_ns);
                            st->last_probe_check_rx_ns = cur_rx;

                            const uint64_t cur_tx_payload =
                                st->payload_tx_records.load(std::memory_order_relaxed);
                            const bool tx_advanced =
                                (cur_tx_payload > st->last_probe_check_payload_tx) ||
                                (st->atomic_queued_bytes.load(std::memory_order_relaxed) > 0);
                            st->last_probe_check_payload_tx = cur_tx_payload;

                            bool want_ping = false;
                            if (rx_advanced) {
                                // Peer traffic is actively arriving: suppress redundant heartbeats,
                                // sampling RTT only occasionally when telemetryRouting is active.
                                st->idle_cadence_active = false;
                                st->next_probe_due_ns = now + jitter_25pct_ns(probe_interval_ns);
                                if (telemetry && is_data_carrier &&
                                    (st->srtt_us == 0 ||
                                     (tx_advanced && now >= st->next_telemetry_due_ns))) {
                                    want_ping = true;
                                    st->next_telemetry_due_ns = now + random_range_i64(
                                                                          kActiveTelemetryMinNs,
                                                                          kActiveTelemetryMaxNs);
                                }
                            } else if (tx_advanced || need_bootstrap_rtt ||
                                       cfg_.probe_interval_explicit) {
                                // Outbound traffic was sent without a peer reply (or explicit
                                // probeIntervalMs / initial RTT bootstrap): probe immediately.
                                st->idle_cadence_active = false;
                                st->next_probe_due_ns = now + jitter_25pct_ns(probe_interval_ns);
                                want_ping = true;
                            } else if (!st->idle_cadence_active) {
                                // Transitioning from active traffic into idle silence: enter
                                // wide `10..30 s` random-walk idle cadence without an extra ping.
                                st->idle_cadence_active = true;
                                st->idle_entered_ns = now;
                                st->next_probe_due_ns = now + compute_idle_probe_delay_ns(cfg_);
                            } else {
                                // Long-lived idle silence: emit one wide-jitter keepalive ping
                                // and arm the next `10..30 s` random-walk interval.
                                st->idle_entered_ns = now;
                                st->next_probe_due_ns = now + compute_idle_probe_delay_ns(cfg_);
                                want_ping = true;
                            }

                            if (want_ping && !st->probe_in_flight) {
                                const uint64_t tok = ++next_probe_token_;
                                st->probe_in_flight = true;
                                st->pending_probe_token = tok;
                                st->pending_probe_queued_ns = now;
                                st->pending_probe_wire_start_ns = 0;
                                st->pending_probe_sent_ns = 0;
                                st->pending_probe_deadline_ns = 0;
                                st->pending_probe_rx_baseline_ns = cur_rx;
                                st->pending_probe_tx_baseline =
                                    st->wire_tx_bytes.load(std::memory_order_relaxed);
                                pings_to_send.emplace_back(st, tok);
                            }
                        }
                    }
                }
            }

            for (auto& io : timed_out_candidates) {
                io->abort();
            }
            for (auto& st : streams_to_close) {
                st->request_close();
            }
            for (auto& [st, tok] : pings_to_send) {
                uint8_t body[8];
                write_be64(body, tok);
                (void)st->enqueue_control(kRecordPing, body);
            }
            for (auto& st : replaces_to_send) {
                (void)st->enqueue_control(kRecordReplace, {});
            }

            if (wake_dialer) {
                this->wake_dialer();
            }
            if (state_snap.has_value()) {
                fire_state_callback(*state_snap);
            }
            if (bgp_closed_event) {
                fire_bgp_event();
            }
        }
    }

    const uint64_t instance_id_;
    LinkSpec spec_;
    ValidatedNitrogenConfig cfg_;
    std::shared_ptr<std::atomic<uint64_t>> uplink_bytes_counter_;
    std::shared_ptr<std::atomic<uint64_t>> downlink_bytes_counter_;
    std::shared_ptr<std::atomic<uint64_t>> tx_queue_drops_ptr_;

    uint64_t hash_k0_{0};
    uint64_t hash_k1_{0};
    BoundedFlowCache flow_cache_;

    StopPipe stop_pipe_;
    int listener_fd_{-1};
    std::atomic<bool> stopped_{false};
    std::atomic<bool> telemetry_enabled_{false};

    std::mutex admission_mu_;
    mutable std::mutex mu_;
    bool stopping_{false};
    CandidateRegistry candidates_;
    bool has_session_{false};
    bool session_is_dialer_{false};
    bool session_opening_{false};
    bool dial_opening_{false};
    std::array<uint8_t, kCarrierHandshakeNonceBytes> dial_opening_nonce_{};
    std::shared_ptr<InboundStream> dial_opening_stream_;
    bool negotiated_reliability_{false};
    bool ever_had_data_slot_{false};
    uint64_t active_rel_epoch_{0};
    std::array<uint8_t, 16> active_sid_{};
    std::string pinned_endpoint_;
    std::map<std::string, int64_t> endpoint_cooldown_until_ns_;
    uint8_t negotiated_count_{0};
    uint16_t negotiated_mtu_{kDefaultLinkMtu};
    int64_t opening_deadline_ns_{0};
    int64_t recovering_deadline_ns_{0};
    uint64_t next_probe_token_{0};

    struct DisjointSlotGroup {
        uint64_t key{0};
        uint32_t used_mask{0};
        uint8_t primary_slot{0};
    };
    std::array<DisjointSlotGroup, 64> disjoint_slot_groups_{};
    size_t disjoint_slot_cursor_{0};

    std::array<std::shared_ptr<SlotStream>, kMaxDataSlots + 1> slots_{};
    std::array<uint64_t, kMaxDataSlots + 1> slot_highest_gen_{};
    std::array<uint64_t, kMaxDataSlots + 1> slot_next_dial_gen_{};
    std::array<bool, kMaxDataSlots + 1> slot_had_bound_{};
    std::array<bool, kMaxDataSlots + 1> slot_replace_requested_{};

    // Slot zero keeps a 64 KiB retransmit ring and a 256 KiB receive ring.
    // Resume offsets track received bytes separately from consumer credit.
    std::vector<uint8_t> bgp_tx_ring_;
    std::vector<uint8_t> bgp_rx_ring_;
    uint64_t tx_acked_{0};
    uint64_t tx_base_{0};
    uint64_t tx_next_{0};
    uint64_t tx_sent_{0};
    uint64_t rx_next_{0};
    uint64_t rx_read_offset_{0};
    uint64_t last_acked_rx_{0};
    std::atomic<bool> session_open_{false};
    std::atomic<uint64_t> session_epoch_{0};

    LinkMetrics metrics_{};
    mutable std::atomic_flag fast_table_latch_ = ATOMIC_FLAG_INIT;
    std::shared_ptr<const FastSlotTable> fast_table_;
    std::atomic<uint64_t> fast_table_gen_{0};
    std::atomic<bool> fast_data_ready_{false};
    std::atomic<uint16_t> fast_mtu_{kDefaultLinkMtu};
    std::atomic<uint64_t> tx_packets_{0};
    std::atomic<uint64_t> rx_packets_{0};
    std::atomic<uint64_t> slot_stalls_{0};
    std::atomic<uint64_t> slot_rebinds_{0};
    std::atomic<uint64_t> rescued_queue_packets_{0};

    std::unique_ptr<ReliabilitySender> rel_sender_;
    std::unique_ptr<ReliabilityReceiver> rel_receiver_;

    std::mutex cb_mu_;
    std::atomic<uint64_t> packet_sink_gen_{0};
    std::shared_ptr<const PacketSinkFn> packet_sink_ptr_;
    StateCallbackFn state_callback_;
    std::function<void()> bgp_event_callback_;

    std::mutex dialer_wait_mu_;
    std::condition_variable dialer_cv_;
    std::mutex maint_wait_mu_;
    std::condition_variable maint_cv_;

    CompactThread acceptor_thread_;
    CompactThread dialer_thread_;
    CompactThread maint_thread_;

    std::mutex workers_mu_;
    std::list<WorkerTask> workers_;
};

}  // namespace

std::unique_ptr<PeerLink> create_nitrogen_peer_link(const LinkSpec& spec,
                                                    Stats& stats,
                                                    std::string& error) {
    ValidatedNitrogenConfig cfg;
    if (!validate_nitrogen_link_spec(spec, nullptr, &cfg, error)) {
        return nullptr;
    }
    auto link = std::make_unique<NitrogenPeerLink>(spec, cfg, stats);
    if (!link->start(error)) {
        return nullptr;
    }
    return link;
}

}  // namespace kerlico::nitrogen
