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

inline constexpr size_t kMaxSlotIpQueuePackets = 2048;
inline constexpr size_t kMaxSlotIpQueueBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxSlotRecPoolEntries = 512;
inline constexpr size_t kSlotFairQueueBuckets = 64;
inline constexpr size_t kMaxControlQueueFrames = 512;
inline constexpr size_t kReservedBgpAckControlFrames = 64;
inline constexpr size_t kMaxTxCoalesceRecords = 32;
inline constexpr int64_t kSlotWriteCongestedNs = 25'000'000LL;
inline constexpr size_t kSlotQueueCongestedBytes = 512 * 1024;

struct QueuedControlFrame {
    uint8_t kind{0};
    std::vector<uint8_t> body;
};

struct QueuedDataRecord {
    uint8_t kind{0};
    std::vector<uint8_t> body;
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
    std::atomic<size_t> atomic_queued_bytes{0};
    std::atomic<uint64_t> payload_tx_records{0};
    std::atomic<uint64_t> wire_tx_bytes{0};
    std::atomic<int64_t> last_payload_enqueue_ns{0};

    bool is_congested(int64_t now) const noexcept {
        if (closed.load(std::memory_order_relaxed) ||
            draining.load(std::memory_order_relaxed)) {
            return true;
        }
        if (atomic_queued_bytes.load(std::memory_order_relaxed) >= kSlotQueueCongestedBytes) {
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

    bool enqueue_data_record(uint8_t kind,
                             std::span<const uint8_t> body,
                             uint64_t flow_sig = 0,
                             size_t* evicted_out = nullptr) {
        if (evicted_out != nullptr) *evicted_out = 0;
        const uint8_t bidx = static_cast<uint8_t>(flow_sig & (kSlotFairQueueBuckets - 1));
        bool wake = false;
        size_t evicted = 0;
        bool refresh_ts = false;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            if (closed.load(std::memory_order_relaxed)) {
                return false;
            }
            if (body.size() > kMaxSlotIpQueueBytes) {
                return false;
            }
            // Enforce total slot cap via longest-bucket tail-drop:
            // - If the arriving flow's own bucket is already the longest (or sole)
            //   bucket, cleanly tail-drop the arriving packet (zero eviction, preserves
            //   contiguous in-order delivery for BBRv1 and CUBIC alike).
            // - If another bully bucket is strictly longer, tail-drop from that bully
            //   bucket so gentle/new flows are never locked out.
            while (ip_queue_packets >= kMaxSlotIpQueuePackets ||
                   ip_queue_bytes + body.size() > kMaxSlotIpQueueBytes) {
                const int victim = find_longest_bucket_locked();
                if (victim < 0 || static_cast<uint8_t>(victim) == bidx ||
                    buckets[static_cast<uint8_t>(victim)].bytes <= buckets[bidx].bytes) {
                    atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
                    if (evicted_out != nullptr) *evicted_out = evicted;
                    return false;
                }
                pop_bucket_tail_drop_locked(static_cast<uint8_t>(victim));
                ++evicted;
            }

            QueuedDataRecord rec;
            if (!rec_pool.empty()) {
                rec = std::move(rec_pool.back());
                rec_pool.pop_back();
            }
            rec.kind = kind;
            rec.body.assign(body.begin(), body.end());
            auto& b = buckets[bidx];
            if (!b.active) {
                b.active = true;
                active_buckets.push_back(bidx);
            }
            b.queue.push_back(std::move(rec));
            b.bytes += body.size();
            ++ip_queue_packets;
            ip_queue_bytes += body.size();
            ++enqueue_seq;
            refresh_ts = (ip_queue_packets == 1) || ((enqueue_seq & 63u) == 0);
            atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
            wake = writer_waiting;
        }
        if (refresh_ts) {
            last_payload_enqueue_ns.store(enqueue_time_ns(), std::memory_order_relaxed);
        }
        if (evicted_out != nullptr) *evicted_out = evicted;
        if (wake) tx_cv.notify_one();
        return true;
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
        return out;
    }

    size_t discard_leftover_ip() noexcept {
        return take_leftover_data_records().size();
    }

    enum class Work { Closed, Control, Bgp, Data };

    // The sole writer waits without the link mutex. Control has priority over
    // slot-zero BGP, then round-robin SFQ IP data across active buckets.
    Work take_next(const std::atomic<bool>& stopped,
                   std::optional<QueuedControlFrame>& ctrl,
                   std::vector<QueuedDataRecord>& data_batch) {
        ctrl.reset();
        std::unique_lock lock(tx_mu);
        // Recycle previous batch buffers back into the bounded free pool to avoid per-packet malloc.
        if (!data_batch.empty()) {
            for (auto& old_rec : data_batch) {
                if (rec_pool.size() < kMaxSlotRecPoolEntries && old_rec.body.capacity() <= 4096) {
                    old_rec.body.clear();
                    rec_pool.push_back(std::move(old_rec));
                }
            }
            data_batch.clear();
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

        size_t batch_bytes = 0;
        size_t spins = 0;
        const size_t max_spins = kMaxTxCoalesceRecords * 4;
        while (!active_buckets.empty() && data_batch.size() < kMaxTxCoalesceRecords &&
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
            if (!data_batch.empty() && batch_bytes + next_need > kCarrierMaxPlaintextBytes) {
                // Re-insert at front so this bucket keeps its turn next batch.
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
            if (!rec.body.empty()) {
                batch_bytes += next_need;
                data_batch.push_back(std::move(rec));
            }
        }
        atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
        return Work::Data;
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
        if (rec_pool.size() < kMaxSlotRecPoolEntries && victim.body.capacity() <= 4096) {
            victim.body.clear();
            rec_pool.push_back(std::move(victim));
        }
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
    bool bgp_data_ready{false};
    bool writer_waiting{false};
};

}  // namespace kerlico::nitrogen
