#pragma once

#include <array>
#include <cstdint>
#include <cstddef>
#include <mutex>
#include <span>
#include <vector>

namespace kerlico::nitrogen {

// Extracts a keyed 5-tuple or fragment signature from an IPv4 or IPv6 packet.
// Truncated or non-IP inputs fall back to available fields and caller_hint without OOB reads.
uint64_t compute_flow_signature(uint64_t k0, uint64_t k1,
                                std::span<const uint8_t> pkt, uint32_t caller_hint) noexcept;

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

/// Bounded 4-way set-associative flow-to-slot cache (`1024 * 4 = 4096` entries,
/// fixed allocation, zero dynamic growth). Existing flows stay pinned to their
/// assigned usable slot (zero mid-flow reordering); newly admitted flows prefer
/// the least-loaded usable slot so concurrent streams spread evenly across all
/// carrier slots without hash-collision starvation.
class BoundedFlowCache {
public:
    static constexpr size_t kNumSets = 1024;
    static constexpr size_t kWays = 4;
    static constexpr size_t kRecentRingSize = 64;
    static constexpr int64_t kRecentActiveWindowNs = 10'000'000'000LL;  // 10 s
    static constexpr int64_t kFlowletIdleRebalanceNs = 250'000'000LL;   // 250 ms
    static constexpr size_t kCongestedQueueBytes = 512 * 1024;

    struct Entry {
        uint64_t sig{0};
        int64_t last_ns{0};
        uint32_t tick{0};
        uint8_t slot{0};
    };

    struct RecentFlow {
        uint64_t sig{0};
        int64_t last_ns{0};
        uint8_t slot{0};
    };

    BoundedFlowCache() : sets_(kNumSets) {}

    // Callback queried only on cache miss / slot failover to inspect a slot's
    // current TX queue depth without reading cross-core atomics on cache hits.
    using SlotQueueFn = size_t (*)(const void* ctx, uint8_t slot) noexcept;

    void clear() noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& s : sets_) {
            s = {};
        }
        recent_.fill({});
        slot_last_assign_seq_.fill(0);
        recent_cursor_ = 0;
        assign_seq_ = 0;
        tick_ = 0;
    }

    // The caller supplies the current slot mask. The cache holds no slot
    // references and takes only its own mutex, never the session lock.
    uint8_t pick_slot(uint64_t sig, uint32_t usable_mask) noexcept;

    // Load-aware admission for new flows (cache misses): chooses the usable slot
    // with the fewest recently active flows (tie-broken by queued bytes, then
    // least-recently-assigned slot, then rendezvous hash), while strictly
    // preserving cache hits for active flows. Pass `now_ns < 0` to lazily read
    // steady_clock only when needed (cache miss or periodic recency refresh).
    uint8_t pick_slot_balanced(uint64_t sig,
                               uint32_t usable_mask,
                               SlotQueueFn queued_bytes_fn = nullptr,
                               const void* queued_bytes_ctx = nullptr,
                               int64_t now_ns = -1) noexcept;

private:
    static uint8_t rendezvous_select(uint64_t sig, uint32_t usable_mask) noexcept;
    static int64_t steady_now_ns() noexcept;
    uint8_t balanced_select_locked(uint64_t sig,
                                   uint32_t usable_mask,
                                   SlotQueueFn queued_bytes_fn,
                                   const void* queued_bytes_ctx,
                                   int64_t now_ns) noexcept;
    void record_recent_locked(uint64_t sig, uint8_t slot, int64_t now_ns) noexcept;

    std::mutex mu_;
    std::vector<std::array<Entry, kWays>> sets_;
    std::array<RecentFlow, kRecentRingSize> recent_{};
    std::array<uint64_t, 17> slot_last_assign_seq_{};
    size_t recent_cursor_{0};
    uint64_t assign_seq_{0};
    uint32_t tick_{0};
};

}  // namespace kerlico::nitrogen
