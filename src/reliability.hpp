#pragma once

/// Hitless 5ms peer-link reliability engine:
///   - Systematic `GF(2^8)` Cauchy Reed-Solomon erasure coding (`K` data + `M` parity shards)
///     with split-nibble SIMD multiply-accumulate (ARM64 NEON `vqtbl1q_u8` / x86 SSSE3 `pshufb`)
///   - Zero-hold systematic data transmission + `flushMs` partial-burst parity micro-timer
///   - `1+1` active-active parallel duplication (`PRP`) for small/interactive flows
///   - `65,536`-packet sliding deduplication bitmap + `2,048`-slot bounded `windowMs` (`5 ms`)
///     in-order playout and gap-recovery ring.

#include "kerlico/core/socket_tune.hpp"
#include "kerlico/module/module.hpp"

#include <nlohmann/json.hpp>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace kerlico::nitrogen {

// Wire record kinds and capability flags negotiated in `OPEN` / `OPEN_OK`.
inline constexpr uint8_t kRecordRelData = 0x43;
inline constexpr uint8_t kRecordRelParity = 0x44;
inline constexpr uint8_t kOpenFlagReliabilityV1 = 0x01;
inline constexpr uint8_t kRelFlagDuplicateCopy = 0x01;

inline constexpr size_t kRelHeaderBytes = 16;
inline constexpr size_t kRelVirtualPrefixBytes = 10;  // be64(seq) + be16(ip_len)
inline constexpr uint8_t kMaxFecDataShards = 16;
inline constexpr uint8_t kMaxFecParityShards = 4;
inline constexpr uint64_t kMaxValidRelSeq = (1ULL << 62);
inline constexpr uint64_t kMaxFutureSeqJump = 65536;

// ------------------------------------------------ GF(2^8) Cauchy Primitives ---

/// Multiplies `a` and `b` in `GF(2^8)` modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
uint8_t gf256_mul(uint8_t a, uint8_t b) noexcept;

/// Multiplicative inverse in `GF(2^8)` (`gf256_inv(0) == 0`).
uint8_t gf256_inv(uint8_t a) noexcept;

/// Cauchy encoding coefficient `C[parity_idx, data_idx] = inv(parity_idx ^ (parity_count + data_idx))`.
uint8_t cauchy_coeff(uint8_t parity_idx, uint8_t data_idx, uint8_t parity_count) noexcept;

/// SIMD-accelerated region multiply-accumulate: `dst[i] ^= gf256_mul(coeff, src[i])` for `i` in `0..len-1`.
void gf256_mul_acc(uint8_t* __restrict dst,
                   const uint8_t* __restrict src,
                   uint8_t coeff,
                   size_t len) noexcept;

struct ReconstructedPacket {
    uint64_t seq{0};
    std::vector<uint8_t> ip_packet;
};

struct KnownDataShardView {
    bool present{false};
    uint64_t seq{0};
    std::span<const uint8_t> ip_packet;
};

/// Reconstructs all missing data shards (`1 <= missing <= parity_count <= 4`) of a Cauchy RS block
/// when at least `missing` parity shards are present (`each parity shard has length 10 + max_ip_len`).
/// Returns `true` when zero shards are missing or all missing shards were reconstructed and validated.
bool cauchy_reconstruct_missing(
    uint8_t actual_data_count,
    uint8_t parity_count,
    uint16_t max_mtu,
    const std::array<KnownDataShardView, kMaxFecDataShards>& data_shards,
    const std::array<std::span<const uint8_t>, kMaxFecParityShards>& parity_shards,
    std::vector<ReconstructedPacket>& out_recovered);

// --------------------------------------------------- Configuration Helper ---

/// Parses an optional JSON `reliability` object (used when `LinkSpec::reliability` was not
/// already populated by `ServerConfig` and `settings.reliability` is supplied directly).
bool parse_reliability_json_object(const std::string& link_name,
                                   const nlohmann::json& jr,
                                   LinkReliabilityConfig& out,
                                   std::string& error);

// ------------------------------------------------------ ReliabilitySender ---

struct ReliabilityTxStats {
    uint64_t fec_parity_tx{0};
    uint64_t duplicate_tx{0};
};

/// Encodes outbound IPv4/IPv6 packets into `0x43 REL_DATA` and `0x44 REL_PARITY` records.
/// - Systematic FEC data packets transmit immediately (`0 us` sender hold) while updating
///   `M` SIMD parity accumulators; trailing partial bursts flush after `flush_ms`.
/// - Interactive / small packets (`<= small_packet_bytes` in `Adaptive` mode, or all packets
///   in `Duplicate` mode) emit `1+1` copies immediately with `prefer_diverse_carrier = true`
///   on the secondary copy.
class ReliabilitySender {
public:
    /// Callback invoked to enqueue one encoded `REL_DATA` or `REL_PARITY` record body:
    ///   - `stripe_ordinal`: `0..19` shard/copy index within the current group/pair so the
    ///     link scheduler assigns distinct slots / carriers to every shard of one group.
    ///   - `prefer_diverse_carrier`: true for `1+1` secondary copies and parity shards.
    using EmitRecordFn = std::function<bool(uint8_t record_kind,
                                            std::span<const uint8_t> body,
                                            uint32_t flow_hash,
                                            uint8_t stripe_ordinal,
                                            bool prefer_diverse_carrier)>;

    ReliabilitySender(LinkReliabilityConfig config, EmitRecordFn emit_fn);
    ~ReliabilitySender();

    ReliabilitySender(const ReliabilitySender&) = delete;
    ReliabilitySender& operator=(const ReliabilitySender&) = delete;

    void start();
    void stop();

    /// Resets sequence numbers and discards any in-progress partial FEC block (e.g. on fresh `OPEN`).
    void reset_session(uint64_t epoch = 0);

    /// Sends `ip_packet` according to `config_.mode`. Returns true if the primary packet
    /// (or its `1+1` duplicate fallback) was accepted by `emit_fn_`.
    bool send_packet(std::span<const uint8_t> ip_packet,
                     uint32_t flow_hash,
                     uint64_t expected_epoch = 0);

    /// Flushes any open partial FEC block immediately (useful on graceful drain or tests).
    void flush_open_block();

    ReliabilityTxStats stats() const noexcept;

private:
    struct PendingParityBatch {
        uint64_t reset_gen{0};
        uint64_t base_seq{0};
        uint32_t group_id{0};
        uint8_t actual_k{0};
        uint8_t parity_m{0};
        uint32_t flow_hash{0};
        std::array<std::vector<uint8_t>, kMaxFecParityShards> parity_payloads;
    };

    PendingParityBatch seal_current_block_locked();
    bool emit_fenced(uint64_t expected_gen,
                     uint8_t record_kind,
                     std::span<const uint8_t> body,
                     uint32_t flow_hash,
                     uint8_t stripe_ordinal,
                     bool prefer_diverse_carrier);
    void emit_parity_batch(const PendingParityBatch& batch);
    void timer_loop();

    LinkReliabilityConfig cfg_;
    EmitRecordFn emit_fn_;

    std::atomic<bool> started_{false};
    std::atomic<bool> stopped_{false};
    std::atomic<uint64_t> reset_gen_{1};
    std::atomic<uint32_t> inflight_emits_{0};

    std::mutex mu_;
    std::condition_variable cv_;
    uint32_t reset_waiters_{0};
    uint64_t epoch_{0};
    uint64_t next_seq_{0};
    uint32_t next_group_id_{1};

    // Open systematic FEC block state.
    bool block_open_{false};
    uint64_t block_base_seq_{0};
    uint32_t block_group_id_{0};
    uint8_t block_count_{0};
    uint32_t block_flow_hash_{0};
    int64_t block_flush_deadline_ns_{0};
    size_t block_max_coded_len_{0};
    std::array<std::vector<uint8_t>, kMaxFecParityShards> parity_acc_;

    std::atomic<uint64_t> fec_parity_tx_{0};
    std::atomic<uint64_t> duplicate_tx_{0};

    CompactThread timer_thread_;
};

// ---------------------------------------------------- ReliabilityReceiver ---

struct ReliabilityRxStats {
    uint64_t delivered_packets{0};
    uint64_t fec_recovered{0};
    uint64_t duplicates_dropped{0};
    uint64_t reorder_flushes{0};
};

/// Decodes inbound `0x43 REL_DATA` and `0x44 REL_PARITY` records, deduplicating across a
/// `65,536`-packet sliding bitmap, solving Cauchy RS erasures as soon as `k` shards arrive,
/// and enforcing strict in-order playout within `window_ms` (default `5 ms`).
class ReliabilityReceiver {
public:
    using DeliverPacketFn = std::function<void(std::span<const uint8_t> ip_packet)>;

    ReliabilityReceiver(LinkReliabilityConfig config, DeliverPacketFn deliver_fn);
    ~ReliabilityReceiver();

    ReliabilityReceiver(const ReliabilityReceiver&) = delete;
    ReliabilityReceiver& operator=(const ReliabilityReceiver&) = delete;

    void start();
    void stop();

    /// Clears deduplication state, reorder ring, and FEC groups on fresh session `OPEN`.
    void reset_session(uint16_t negotiated_mtu, uint64_t epoch = 0);

    /// Processes an authenticated `0x43 REL_DATA` body. Returns false on wire-format violation.
    bool on_rel_data(std::span<const uint8_t> body,
                     uint16_t negotiated_mtu,
                     uint64_t expected_epoch = 0);

    /// Processes an authenticated `0x44 REL_PARITY` body. Returns false on wire-format violation.
    bool on_rel_parity(std::span<const uint8_t> body,
                       uint16_t negotiated_mtu,
                       uint64_t expected_epoch = 0);

    ReliabilityRxStats stats() const noexcept;

private:
    static constexpr size_t kDedupWindowBits = 65536;
    static constexpr size_t kDedupWords = kDedupWindowBits / 64;  // 1024 words = 8 KiB
    static constexpr size_t kReorderRingSlots = 8192;
    static constexpr size_t kFecGroupRingSize = 1024;
    static constexpr uint64_t kMaxStaleFecGroupCreateDelta = kFecGroupRingSize;

    struct ReorderSlot {
        bool occupied{false};
        uint64_t seq{0};
        int64_t arrival_ns{0};
        std::vector<uint8_t> packet;
    };

    struct RxFecGroup {
        uint32_t group_id{0};
        bool completed{false};
        bool has_base_seq{false};
        uint8_t max_k{0};
        uint8_t known_actual_k{0};  // 0 until a parity frame or full max_k arrival confirms k
        uint8_t parity_m{0};
        uint16_t present_data_mask{0};
        uint8_t present_parity_mask{0};
        uint64_t base_seq{0};
        size_t max_data_coded_len{0};
        size_t parity_coded_len{0};
        std::array<uint64_t, kMaxFecDataShards> data_seqs{};
        std::array<std::vector<uint8_t>, kMaxFecDataShards> data_pkts;
        std::array<std::vector<uint8_t>, kMaxFecParityShards> parity_payloads;

        void reset(uint32_t gid, uint8_t mk, uint8_t pm);
        void mark_completed() noexcept;
    };

    bool is_duplicate_or_old_locked(uint64_t seq) const noexcept;
    void mark_seen_locked(uint64_t seq) noexcept;
    void advance_base_seq_to_locked(uint64_t new_base, int64_t now) noexcept;
    bool stage_verified_packet_locked(uint64_t seq,
                                      std::span<const uint8_t> pkt,
                                      int64_t now,
                                      bool from_fec);
    void drain_ready_locked(int64_t now, bool force_expired);
    int64_t next_wakeup_deadline_locked() const noexcept;
    RxFecGroup* find_fec_group_locked(uint32_t group_id) noexcept;
    RxFecGroup* create_fec_group_locked(uint32_t group_id, uint8_t max_k, uint8_t parity_m);
    void try_recover_fec_group_locked(RxFecGroup& grp, uint16_t mtu, int64_t now);
    void flush_delivery_queue_outside_lock(std::unique_lock<std::mutex>& lock);
    void timer_loop();

    LinkReliabilityConfig cfg_;
    DeliverPacketFn deliver_fn_;

    std::atomic<bool> started_{false};
    std::atomic<bool> stopped_{false};
    std::atomic<uint64_t> reset_gen_{1};

    mutable std::mutex mu_;
    std::condition_variable cv_;
    uint64_t epoch_{0};
    uint16_t negotiated_mtu_{1360};

    uint64_t rx_base_seq_{0};
    uint64_t max_buffered_seq_{0};
    size_t buffered_count_{0};
    int64_t gap_opened_ns_{0};
    std::array<uint64_t, kDedupWords> seen_bitmap_{};
    std::vector<ReorderSlot> reorder_ring_;
    std::vector<RxFecGroup> fec_groups_;
    size_t fec_group_cursor_{0};

    // Single-drainer FIFO queue ensuring strict `seq` callback order without holding `mu_`.
    bool delivering_{false};
    std::deque<std::vector<uint8_t>> ready_deliveries_;

    std::atomic<uint64_t> delivered_packets_{0};
    std::atomic<uint64_t> fec_recovered_{0};
    std::atomic<uint64_t> duplicates_dropped_{0};
    std::atomic<uint64_t> reorder_flushes_{0};

    CompactThread timer_thread_;
};

}  // namespace kerlico::nitrogen
