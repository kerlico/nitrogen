#pragma once

#include "session.hpp"

#include <algorithm>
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
inline constexpr size_t kMaxSlotRecPoolEntries = 256;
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

    bool enqueue_data_record(uint8_t kind, std::span<const uint8_t> body) {
        bool wake = false;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            if (closed.load(std::memory_order_relaxed)) {
                return false;
            }
            if (ip_queue.size() >= kMaxSlotIpQueuePackets ||
                ip_queue_bytes + body.size() > kMaxSlotIpQueueBytes) {
                return false;
            }
            QueuedDataRecord rec;
            if (!rec_pool.empty()) {
                rec = std::move(rec_pool.back());
                rec_pool.pop_back();
            }
            rec.kind = kind;
            rec.body.assign(body.begin(), body.end());
            ip_queue.push_back(std::move(rec));
            ip_queue_bytes += body.size();
            atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
            last_payload_enqueue_ns.store(enqueue_time_ns(), std::memory_order_relaxed);
            wake = writer_waiting;
        }
        if (wake) tx_cv.notify_one();
        return true;
    }

    bool enqueue_ip(std::span<const uint8_t> pkt) {
        const uint8_t ip_kind =
            (!pkt.empty() && static_cast<uint8_t>(pkt[0] >> 4) == 4) ? kRecordIpv4 : kRecordIpv6;
        return enqueue_data_record(ip_kind, pkt);
    }

    std::deque<QueuedDataRecord> take_leftover_data_records() noexcept {
        std::lock_guard<std::mutex> lock(tx_mu);
        std::deque<QueuedDataRecord> out;
        out.swap(ip_queue);
        ip_queue_bytes = 0;
        atomic_queued_bytes.store(0, std::memory_order_relaxed);
        return out;
    }

    size_t discard_leftover_ip() noexcept {
        return take_leftover_data_records().size();
    }

    enum class Work { Closed, Control, Bgp, Data };

    // The sole writer waits without the link mutex. Control has priority over
    // slot-zero BGP, then IP. All returned records own their payloads and can
    // be sent after releasing tx_mu. Closed slots keep unsent data for rescue.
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
                   (slot == 0 && bgp_data_ready) || !ip_queue.empty();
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
        while (!ip_queue.empty() && data_batch.size() < kMaxTxCoalesceRecords) {
            const size_t next_need = 3 + ip_queue.front().body.size();
            if (!data_batch.empty() && batch_bytes + next_need > kCarrierMaxPlaintextBytes) break;
            QueuedDataRecord rec = std::move(ip_queue.front());
            ip_queue.pop_front();
            ip_queue_bytes -= rec.body.size();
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
    std::deque<QueuedDataRecord> ip_queue;
    std::vector<QueuedDataRecord> rec_pool;
    size_t ip_queue_bytes{0};
    bool bgp_data_ready{false};
    bool writer_waiting{false};
};

}  // namespace kerlico::nitrogen
