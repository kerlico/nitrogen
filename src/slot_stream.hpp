#pragma once

#include "session.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace kerlico::nitrogen {

inline constexpr size_t kMaxSlotIpQueuePackets = 3072;
inline constexpr size_t kMaxSlotIpQueueBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxSlotRecPoolEntries = 512;
inline constexpr size_t kMaxSlotRecycledBufBytes = 9216;
inline constexpr size_t kSlotFairQueueBuckets = 64;
inline constexpr size_t kMaxControlQueueFrames = 512;
inline constexpr size_t kReservedBgpAckControlFrames = 64;
inline constexpr size_t kMaxTxCoalesceRecords = 32;
inline constexpr size_t kMaxTxSuperWriteFrames = 4;
inline constexpr int64_t kSlotWriteCongestedNs = 25'000'000LL;
inline constexpr int64_t kSlotSojournCongestedNs = 80'000'000LL;
inline constexpr size_t kSlotQueueCongestedBytes = 512 * 1024;
inline constexpr int64_t kSlotAqmTargetSojournNs = 250'000'000LL;
inline constexpr int64_t kSlotAqmIntervalNs = 300'000'000LL;
inline constexpr size_t kSlotAqmMinQueueBytes = 1536 * 1024;

struct QueuedControlFrame {
    uint8_t kind{0};
    std::vector<uint8_t> body;
};

struct QueuedDataRecord {
    uint8_t kind{0};
    int64_t enqueue_ns{0};
    std::vector<uint8_t> body;
};

struct PreparedSlotRecord {
    QueuedDataRecord rec;
    uint64_t flow_sig{0};
};

struct FrameBatchSlice {
    size_t offset{0};
    size_t count{0};
};

// Each bound stream owns its carrier. One reader and one writer use
// separate cipher directions. Session replacement can retire this stream
// while workers still hold references, so close callbacks check identity.
struct SlotStream {
    uint8_t slot{0};
    uint64_t generation{0};
    uint64_t rel_epoch{0};
    bool single_stream_lowat{false};
    bool is_data_slot{false};
    CarrierSharing sharing{CarrierSharing::Unknown};
    std::string endpoint_name;
    std::shared_ptr<InboundStream> io;
    std::unique_ptr<CarrierSession> carrier;

    int64_t activated_ns{0};
    int64_t soft_rekey_deadline_ns{0};
    int64_t hard_rekey_deadline_ns{0};

    // Liveness & RTT state (protected by link `mu_`).
    int64_t last_probe_check_rx_ns{0};
    uint64_t last_probe_check_payload_tx{0};
    int64_t next_probe_due_ns{0};
    int64_t idle_entered_ns{0};
    int64_t next_telemetry_due_ns{0};
    bool idle_cadence_active{false};
    bool probe_in_flight{false};
    uint64_t pending_probe_token{0};
    int64_t pending_probe_queued_ns{0};
    int64_t pending_probe_wire_start_ns{0};
    int64_t pending_probe_sent_ns{0};
    int64_t pending_probe_deadline_ns{0};
    int64_t pending_probe_rx_baseline_ns{0};
    uint64_t pending_probe_tx_baseline{0};
    uint32_t srtt_us{0};
    bool replace_sent{false};

    std::atomic<bool> active_in_session{false};
    std::atomic<bool> closed{false};
    std::atomic<bool> draining{false};
    std::atomic<int64_t> active_write_since_ns{0};
    std::atomic<int64_t> atomic_sojourn_ns{0};
    std::atomic<size_t> atomic_queued_bytes{0};
    std::atomic<size_t> atomic_queued_packets{0};
    std::atomic<uint64_t> payload_tx_records{0};
    std::atomic<uint64_t> wire_tx_bytes{0};
    std::atomic<int64_t> last_payload_enqueue_ns{0};

    static QueuedDataRecord prepare_data_record(uint8_t kind, std::span<const uint8_t> body) {
        QueuedDataRecord rec;
        rec.kind = kind;
        auto& bufs = tls_rec_cache().bufs;
        if (!bufs.empty()) {
            rec.body = std::move(bufs.back());
            bufs.pop_back();
        }
        rec.body.assign(body.begin(), body.end());
        return rec;
    }

    static void recycle_local_buffer(std::vector<uint8_t>&& buf) noexcept {
        if (buf.capacity() == 0 || buf.capacity() > kMaxSlotRecycledBufBytes) return;
        auto& bufs = tls_rec_cache().bufs;
        if (bufs.size() < ThreadRecCache::kMaxEntries) {
            buf.clear();
            bufs.push_back(std::move(buf));
        }
    }

    bool is_congested(int64_t now) const noexcept {
        if (closed.load(std::memory_order_relaxed) ||
            draining.load(std::memory_order_relaxed)) {
            return true;
        }
        if (atomic_queued_bytes.load(std::memory_order_relaxed) >= kSlotQueueCongestedBytes) {
            return true;
        }
        if (atomic_sojourn_ns.load(std::memory_order_relaxed) >= kSlotSojournCongestedNs) {
            return true;
        }
        const int64_t ws = active_write_since_ns.load(std::memory_order_relaxed);
        return ws > 0 && (now - ws) >= kSlotWriteCongestedNs;
    }

    int64_t last_rx_authenticated_ns() const noexcept {
        if (carrier) {
            return carrier->last_rx_authenticated_ns();
        }
        return activated_ns;
    }

    void request_close() noexcept {
        bool was_open = false;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            was_open = !closed.exchange(true, std::memory_order_acq_rel);
            rec_pool.clear();
            rec_pool.shrink_to_fit();
        }
        if (was_open) {
            if (io) io->abort();
            tx_cv.notify_all();
        }
    }

    bool enqueue_control(uint8_t kind, std::span<const uint8_t> body) {
        bool wake = false;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            if (closed.load(std::memory_order_relaxed)) return false;
            if (kind == kRecordBgpAck && body.size() == 8) {
                const uint64_t new_ack = read_be64(body.data());
                bool coalesced = false;
                for (auto& existing : ctrl_queue) {
                    if (existing.kind == kRecordBgpAck && existing.body.size() == 8) {
                        if (new_ack > read_be64(existing.body.data())) {
                            write_be64(existing.body.data(), new_ack);
                        }
                        coalesced = true;
                        break;
                    }
                }
                if (coalesced) {
                    wake = writer_waiting;
                    if (wake) tx_cv.notify_one();
                    return true;
                }
                if (ctrl_queue.size() >= kMaxControlQueueFrames + kReservedBgpAckControlFrames) {
                    return false;
                }
            } else if (ctrl_queue.size() >= kMaxControlQueueFrames) {
                return false;
            }
            QueuedControlFrame f;
            f.kind = kind;
            f.body.assign(body.begin(), body.end());
            ctrl_queue.push_back(std::move(f));
            wake = writer_waiting;
        }
        if (wake) tx_cv.notify_one();
        return true;
    }

    void notify_bgp_tx() noexcept {
        last_payload_enqueue_ns.store(enqueue_time_ns(), std::memory_order_relaxed);
        bool wake = false;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            if (closed.load(std::memory_order_relaxed)) return;
            bgp_data_ready = true;
            wake = writer_waiting;
        }
        if (wake) tx_cv.notify_one();
    }

    bool enqueue_prepared_single(QueuedDataRecord&& rec,
                                 uint64_t flow_sig = 0,
                                 size_t* evicted_out = nullptr) {
        if (evicted_out != nullptr) *evicted_out = 0;
        bool wake = false;
        size_t evicted = 0;
        bool refresh_ts = false;
        bool ok = false;
        const int64_t now = enqueue_time_ns();
        rec.enqueue_ns = now;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            if (closed.load(std::memory_order_relaxed)) {
                recycle_local_buffer(std::move(rec.body));
                return false;
            }
            replenish_tls_cache_locked();
            ok = enqueue_prepared_locked(std::move(rec), flow_sig, evicted, refresh_ts);
            atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
            atomic_queued_packets.store(ip_queue_packets, std::memory_order_relaxed);
            wake = ok && writer_waiting;
        }
        if (refresh_ts) {
            last_payload_enqueue_ns.store(now, std::memory_order_relaxed);
        }
        if (evicted_out != nullptr) *evicted_out = evicted;
        if (wake) tx_cv.notify_one();
        return ok;
    }

    // Enqueues a pre-copied wave of records under one lock acquisition and wakeup.
    // When `closed` is already set, leaves `items` untouched and sets `*closed_out = true`
    // so the caller can attempt closed-slot fallback onto a surviving carrier stream.
    size_t enqueue_prepared_batch(std::span<PreparedSlotRecord> items,
                                  size_t* dropped_out = nullptr,
                                  bool* closed_out = nullptr) {
        if (dropped_out != nullptr) *dropped_out = 0;
        if (closed_out != nullptr) *closed_out = false;
        if (items.empty()) return 0;
        bool wake = false;
        size_t accepted = 0;
        size_t dropped = 0;
        bool refresh_ts = false;
        const int64_t now = enqueue_time_ns();
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            if (closed.load(std::memory_order_relaxed)) {
                if (closed_out != nullptr) *closed_out = true;
                return 0;
            }
            replenish_tls_cache_locked();
            for (auto& it : items) {
                it.rec.enqueue_ns = now;
                size_t evicted = 0;
                const bool ok =
                    enqueue_prepared_locked(std::move(it.rec), it.flow_sig, evicted, refresh_ts);
                dropped += evicted;
                if (ok) {
                    ++accepted;
                } else {
                    ++dropped;
                }
            }
            atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
            atomic_queued_packets.store(ip_queue_packets, std::memory_order_relaxed);
            wake = (accepted > 0) && writer_waiting;
        }
        if (refresh_ts) {
            last_payload_enqueue_ns.store(now, std::memory_order_relaxed);
        }
        if (dropped_out != nullptr) *dropped_out = dropped;
        if (wake) tx_cv.notify_one();
        return accepted;
    }

    bool enqueue_data_record(uint8_t kind,
                             std::span<const uint8_t> body,
                             uint64_t flow_sig = 0,
                             size_t* evicted_out = nullptr) {
        if (evicted_out != nullptr) *evicted_out = 0;
        if (closed.load(std::memory_order_relaxed) || body.size() > kMaxSlotIpQueueBytes) {
            return false;
        }
        QueuedDataRecord rec = prepare_data_record(kind, body);
        return enqueue_prepared_single(std::move(rec), flow_sig, evicted_out);
    }

    bool enqueue_ip(std::span<const uint8_t> pkt,
                    uint64_t flow_sig = 0,
                    size_t* evicted_out = nullptr) {
        const uint8_t ip_kind =
            (!pkt.empty() && static_cast<uint8_t>(pkt[0] >> 4) == 4) ? kRecordIpv4 : kRecordIpv6;
        return enqueue_data_record(ip_kind, pkt, flow_sig, evicted_out);
    }

    std::deque<QueuedDataRecord> take_leftover_data_records() noexcept {
        std::lock_guard<std::mutex> lock(tx_mu);
        std::deque<QueuedDataRecord> out;
        while (!active_buckets.empty()) {
            const uint8_t bidx = active_buckets.front();
            active_buckets.pop_front();
            auto& b = buckets[bidx];
            while (!b.queue.empty()) {
                out.push_back(std::move(b.queue.front()));
                b.queue.pop_front();
            }
            b.bytes = 0;
            b.active = false;
        }
        ip_queue_packets = 0;
        ip_queue_bytes = 0;
        atomic_queued_bytes.store(0, std::memory_order_relaxed);
        atomic_queued_packets.store(0, std::memory_order_relaxed);
        return out;
    }

    size_t discard_leftover_ip() noexcept {
        return take_leftover_data_records().size();
    }

    enum class Work { Closed, Control, Bgp, Data };

    // The sole writer waits without the link mutex. Control has priority over
    // slot-zero BGP, then round-robin SFQ IP data across active buckets.
    Work take_next_multi(const std::atomic<bool>& stopped,
                         std::optional<QueuedControlFrame>& ctrl,
                         std::vector<QueuedDataRecord>& data_records,
                         std::array<FrameBatchSlice, kMaxTxSuperWriteFrames>& frames,
                         size_t& frame_count,
                         size_t max_frames = kMaxTxSuperWriteFrames,
                         size_t* aqm_drops_out = nullptr) {
        ctrl.reset();
        frame_count = 0;
        if (aqm_drops_out != nullptr) *aqm_drops_out = 0;
        max_frames = std::clamp<size_t>(max_frames, 1, kMaxTxSuperWriteFrames);
        std::unique_lock lock(tx_mu);
        if (!data_records.empty()) {
            for (auto& old_rec : data_records) {
                if (rec_pool.size() < kMaxSlotRecPoolEntries &&
                    old_rec.body.capacity() <= kMaxSlotRecycledBufBytes) {
                    old_rec.body.clear();
                    rec_pool.push_back(std::move(old_rec));
                }
            }
            data_records.clear();
        }
        auto shutting_down = [&] {
            return closed.load(std::memory_order_relaxed) ||
                   stopped.load(std::memory_order_relaxed);
        };
        auto has_work = [&] {
            return shutting_down() || !ctrl_queue.empty() ||
                   (slot == 0 && bgp_data_ready) || ip_queue_packets > 0;
        };
        if (!has_work()) {
            atomic_sojourn_ns.store(0, std::memory_order_relaxed);
            codel_above_since_ns = 0;
            codel_dropping = false;
            codel_count = 0;
            writer_waiting = true;
            tx_cv.wait(lock, has_work);
            writer_waiting = false;
        }
        if (shutting_down()) return Work::Closed;
        if (!ctrl_queue.empty()) {
            ctrl = std::move(ctrl_queue.front());
            ctrl_queue.pop_front();
            return Work::Control;
        }
        if (slot == 0 && bgp_data_ready) return Work::Bgp;

        const int64_t deq_now = enqueue_time_ns();
        int64_t max_sojourn = 0;
        size_t aqm_drops = 0;
        bool aqm_checked = false;

        for (size_t f = 0; f < max_frames; ++f) {
            if (!ctrl_queue.empty() || (slot == 0 && bgp_data_ready) || active_buckets.empty()) {
                break;
            }
            const size_t slice_offset = data_records.size();
            size_t slice_count = 0;
            size_t batch_bytes = 0;
            size_t spins = 0;
            const size_t max_spins = kMaxTxCoalesceRecords * 4;
            while (!active_buckets.empty() && slice_count < kMaxTxCoalesceRecords &&
                   spins < max_spins) {
                ++spins;
                const uint8_t bidx = active_buckets.front();
                active_buckets.pop_front();
                auto& b = buckets[bidx];
                if (b.queue.empty()) {
                    b.active = false;
                    continue;
                }

                const size_t next_need = 3 + b.queue.front().body.size();
                if (slice_count > 0 && batch_bytes + next_need > kCarrierMaxPlaintextBytes) {
                    active_buckets.push_front(bidx);
                    break;
                }

                QueuedDataRecord rec = std::move(b.queue.front());
                b.queue.pop_front();
                b.bytes -= rec.body.size();
                --ip_queue_packets;
                ip_queue_bytes -= rec.body.size();
                if (!b.queue.empty()) {
                    active_buckets.push_back(bidx);
                } else {
                    b.active = false;
                }
                if (rec.enqueue_ns > 0 && deq_now > rec.enqueue_ns) {
                    const int64_t soj = deq_now - rec.enqueue_ns;
                    if (soj > max_sojourn) max_sojourn = soj;
                    if (!aqm_checked) {
                        aqm_checked = true;
                        if (maybe_codel_drop_locked(deq_now, soj)) {
                            ++aqm_drops;
                        }
                    }
                }
                if (!rec.body.empty()) {
                    batch_bytes += next_need;
                    data_records.push_back(std::move(rec));
                    ++slice_count;
                }
            }
            if (slice_count > 0) {
                frames[frame_count++] = FrameBatchSlice{slice_offset, slice_count};
            } else {
                break;
            }
        }
        atomic_sojourn_ns.store(ip_queue_packets > 0 ? max_sojourn : 0, std::memory_order_relaxed);
        atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
        atomic_queued_packets.store(ip_queue_packets, std::memory_order_relaxed);
        if (aqm_drops_out != nullptr) *aqm_drops_out = aqm_drops;
        return Work::Data;
    }

    Work take_next(const std::atomic<bool>& stopped,
                   std::optional<QueuedControlFrame>& ctrl,
                   std::vector<QueuedDataRecord>& data_batch) {
        std::array<FrameBatchSlice, kMaxTxSuperWriteFrames> slices{};
        size_t slice_cnt = 0;
        return take_next_multi(stopped, ctrl, data_batch, slices, slice_cnt, /*max_frames=*/1);
    }

    // The caller holds the link mutex and supplies a kBgpTxRingCapacity-byte ring.
    // Only the current slot-zero generation may advance the shared cursor.
    size_t take_bgp_chunk(bool current, uint64_t& sent, uint64_t next,
                          std::span<const uint8_t> ring, std::vector<uint8_t>& chunk) {
        std::lock_guard lock(tx_mu);
        if (!current || sent >= next) {
            bgp_data_ready = false;
            return 0;
        }
        const size_t length = std::min<size_t>(static_cast<size_t>(next - sent),
                                               kMaxBgpRecordPayload);
        chunk.resize(8 + length);
        write_be64(chunk.data(), sent);
        for (size_t i = 0; i < length; ++i) {
            chunk[8 + i] = ring[(sent + i) & (kBgpTxRingCapacity - 1)];
        }
        sent += length;
        bgp_data_ready = sent < next;
        return length;
    }

private:
    struct ThreadRecCache {
        static constexpr size_t kMaxEntries = 64;
        static constexpr size_t kReplenishBatch = 16;
        std::vector<std::vector<uint8_t>> bufs;
        ThreadRecCache() { bufs.reserve(kMaxEntries); }
    };

    static ThreadRecCache& tls_rec_cache() noexcept {
        thread_local ThreadRecCache cache;
        return cache;
    }

    void replenish_tls_cache_locked() noexcept {
        auto& bufs = tls_rec_cache().bufs;
        if (bufs.size() >= ThreadRecCache::kReplenishBatch || rec_pool.empty()) return;
        const size_t target =
            std::min<size_t>(ThreadRecCache::kMaxEntries,
                             bufs.size() + ThreadRecCache::kReplenishBatch);
        while (bufs.size() < target && !rec_pool.empty()) {
            QueuedDataRecord recycled = std::move(rec_pool.back());
            rec_pool.pop_back();
            if (recycled.body.capacity() > 0 && recycled.body.capacity() <= kMaxSlotRecycledBufBytes) {
                recycled.body.clear();
                bufs.push_back(std::move(recycled.body));
            }
        }
    }

    bool enqueue_prepared_locked(QueuedDataRecord&& rec,
                                 uint64_t flow_sig,
                                 size_t& evicted_out,
                                 bool& refresh_ts_out) {
        evicted_out = 0;
        const size_t body_len = rec.body.size();
        if (body_len > kMaxSlotIpQueueBytes) {
            recycle_recorded_locked(std::move(rec));
            return false;
        }
        const uint8_t bidx = static_cast<uint8_t>(flow_sig & (kSlotFairQueueBuckets - 1));
        // Enforce total slot cap via longest-bucket tail-drop:
        // - If the arriving flow's own bucket is already the longest (or sole)
        //   bucket, cleanly tail-drop the arriving packet (zero eviction, preserves
        //   contiguous in-order delivery for BBRv1 and CUBIC alike).
        // - If another bully bucket is strictly longer, tail-drop from that bully
        //   bucket so gentle/new flows are never locked out.
        while (ip_queue_packets >= kMaxSlotIpQueuePackets ||
               ip_queue_bytes + body_len > kMaxSlotIpQueueBytes) {
            const int victim = find_longest_bucket_locked();
            if (victim < 0 || static_cast<uint8_t>(victim) == bidx ||
                buckets[static_cast<uint8_t>(victim)].bytes <= buckets[bidx].bytes) {
                recycle_recorded_locked(std::move(rec));
                return false;
            }
            pop_bucket_tail_drop_locked(static_cast<uint8_t>(victim));
            ++evicted_out;
        }

        auto& b = buckets[bidx];
        if (!b.active) {
            b.active = true;
            active_buckets.push_back(bidx);
        }
        b.queue.push_back(std::move(rec));
        b.bytes += body_len;
        ++ip_queue_packets;
        ip_queue_bytes += body_len;
        ++enqueue_seq;
        if ((ip_queue_packets == 1) || ((enqueue_seq & 63u) == 0)) {
            refresh_ts_out = true;
        }
        return true;
    }

    void recycle_recorded_locked(QueuedDataRecord&& rec) noexcept {
        if (rec_pool.size() < kMaxSlotRecPoolEntries && rec.body.capacity() > 0 &&
            rec.body.capacity() <= kMaxSlotRecycledBufBytes) {
            rec.body.clear();
            rec_pool.push_back(std::move(rec));
        }
    }

    struct FairBucket {
        std::deque<QueuedDataRecord> queue;
        size_t bytes{0};
        bool active{false};
    };

    int find_longest_bucket_locked() const noexcept {
        int best = -1;
        size_t best_bytes = 0;
        for (uint8_t bidx : active_buckets) {
            const auto& b = buckets[bidx];
            if (!b.queue.empty() && (best < 0 || b.bytes > best_bytes)) {
                best = static_cast<int>(bidx);
                best_bytes = b.bytes;
            }
        }
        return best;
    }

    void pop_bucket_tail_drop_locked(uint8_t bidx) noexcept {
        auto& b = buckets[bidx];
        if (b.queue.empty()) return;
        QueuedDataRecord victim = std::move(b.queue.back());
        b.queue.pop_back();
        b.bytes -= victim.body.size();
        --ip_queue_packets;
        ip_queue_bytes -= victim.body.size();
        if (rec_pool.size() < kMaxSlotRecPoolEntries &&
            victim.body.capacity() <= kMaxSlotRecycledBufBytes) {
            victim.body.clear();
            rec_pool.push_back(std::move(victim));
        }
    }

    static uint32_t integer_sqrt(uint32_t n) noexcept {
        if (n <= 1) return 1;
        uint32_t x = n;
        uint32_t y = (x + 1) >> 1;
        while (y < x) {
            x = y;
            y = (x + n / x) >> 1;
        }
        return x > 0 ? x : 1;
    }

    // CoDel-style standing-queue guard: when slot queue stays >= 512 KiB with sojourn
    // >= 60 ms continuously for >= 100 ms, tail-drop 1 packet from the longest SFQ bucket
    // to cap standing bufferbloat without disrupting short-RTT bursts.
    bool maybe_codel_drop_locked(int64_t now, int64_t sojourn_ns) noexcept {
        if (ip_queue_bytes < kSlotAqmMinQueueBytes || sojourn_ns < kSlotAqmTargetSojournNs) {
            codel_above_since_ns = 0;
            codel_dropping = false;
            codel_count = 0;
            return false;
        }
        if (codel_above_since_ns == 0) {
            codel_above_since_ns = now;
            return false;
        }
        if (!codel_dropping) {
            if (now - codel_above_since_ns < kSlotAqmIntervalNs) {
                return false;
            }
            codel_dropping = true;
            codel_count = 1;
        } else if (now < codel_next_drop_ns) {
            return false;
        } else {
            ++codel_count;
        }

        const int victim = find_longest_bucket_locked();
        if (victim < 0) return false;
        pop_bucket_tail_drop_locked(static_cast<uint8_t>(victim));
        codel_next_drop_ns = now + (kSlotAqmIntervalNs / static_cast<int64_t>(integer_sqrt(codel_count)));
        return true;
    }

    static int64_t enqueue_time_ns() noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    // Link state may acquire tx_mu. Never call back into the link or the
    // stream transport while holding tx_mu.
    std::mutex tx_mu;
    std::condition_variable tx_cv;
    std::deque<QueuedControlFrame> ctrl_queue;
    std::array<FairBucket, kSlotFairQueueBuckets> buckets{};
    std::deque<uint8_t> active_buckets;
    std::vector<QueuedDataRecord> rec_pool;
    size_t ip_queue_packets{0};
    size_t ip_queue_bytes{0};
    uint32_t enqueue_seq{0};
    int64_t codel_above_since_ns{0};
    int64_t codel_next_drop_ns{0};
    uint32_t codel_count{0};
    bool codel_dropping{false};
    bool bgp_data_ready{false};
    bool writer_waiting{false};
};

}  // namespace kerlico::nitrogen
