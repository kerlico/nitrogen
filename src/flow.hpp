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
/// fixed allocation, zero dynamic growth).
class BoundedFlowCache {
public:
    static constexpr size_t kNumSets = 1024;
    static constexpr size_t kWays = 4;

    struct Entry {
        uint64_t sig{0};
        uint32_t tick{0};
        uint8_t slot{0};
    };

    BoundedFlowCache() : sets_(kNumSets) {}

    void clear() noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& s : sets_) {
            s = {};
        }
        tick_ = 0;
    }

    // The caller supplies the current slot mask. The cache holds no slot
    // references and takes only its own mutex, never the session lock.
    uint8_t pick_slot(uint64_t sig, uint32_t usable_mask) noexcept;

private:
    static uint8_t rendezvous_select(uint64_t sig, uint32_t usable_mask) noexcept;

    std::mutex mu_;
    std::vector<std::array<Entry, kWays>> sets_;
    uint32_t tick_{0};
};

}  // namespace kerlico::nitrogen
