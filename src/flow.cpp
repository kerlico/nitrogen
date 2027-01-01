#include "flow.hpp"

#include "packet.hpp"
#include "session.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <netinet/in.h>

namespace kerlico::nitrogen {

namespace {

// Compact SipHash-2-4 for per-link keyed 5-tuple / fragment-ID hashing.
inline uint64_t rotl64(uint64_t x, int b) noexcept {
    return (x << b) | (x >> (64 - b));
}

#define NITROGEN_SIPROUND()      \
    do {                         \
        v0 += v1;                \
        v1 = rotl64(v1, 13);     \
        v1 ^= v0;                \
        v0 = rotl64(v0, 32);     \
        v2 += v3;                \
        v3 = rotl64(v3, 16);     \
        v3 ^= v2;                \
        v0 += v3;                \
        v3 = rotl64(v3, 21);     \
        v3 ^= v0;                \
        v2 += v1;                \
        v1 = rotl64(v1, 17);     \
        v1 ^= v2;                \
        v2 = rotl64(v2, 32);     \
    } while (0)

uint64_t siphash24(uint64_t k0, uint64_t k1, std::span<const uint8_t> in) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const size_t full = in.size() & ~size_t(7);
    for (size_t off = 0; off < full; off += 8) {
        uint64_t m = 0;
#if !defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
        std::memcpy(&m, in.data() + off, 8);
#else
        for (size_t i = 0; i < 8; ++i) {
            m |= uint64_t(in[off + i]) << (8 * i);
        }
#endif
        v3 ^= m;
        NITROGEN_SIPROUND();
        NITROGEN_SIPROUND();
        v0 ^= m;
    }

    uint64_t b = uint64_t(in.size() & 0xFFu) << 56;
    const size_t rem = in.size() - full;
    for (size_t i = 0; i < rem; ++i) {
        b |= uint64_t(in[full + i]) << (8 * i);
    }
    v3 ^= b;
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    v0 ^= b;
    v2 ^= 0xFFULL;
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

#undef NITROGEN_SIPROUND

}  // namespace

// Extracts 5-tuple or `(src, dst, proto, frag_id)` across IPv4 and bounded IPv6
// extension headers and hashes with the link's private SipHash-2-4 key.
uint64_t compute_flow_signature(uint64_t k0,
                                uint64_t k1,
                                std::span<const uint8_t> pkt,
                                uint32_t caller_hint) noexcept {
    uint8_t key_buf[48]{};
    size_t pos = 0;
    const uint8_t ver = pkt.empty() ? 0u : static_cast<uint8_t>(pkt[0] >> 4);
    if (ver == 4 && pkt.size() >= 20) {
        const size_t ihl = size_t(pkt[0] & 0x0Fu) * 4;
        const uint16_t total_len = read_be16(pkt.data() + 2);
        const size_t eff_len =
            (total_len >= 20 && size_t(total_len) <= pkt.size()) ? size_t(total_len) : pkt.size();
        const uint8_t proto = pkt[9];
        const uint16_t frag_field = read_be16(pkt.data() + 6);
        const bool is_frag = (frag_field & 0x3FFFu) != 0;

        key_buf[pos++] = 4;
        key_buf[pos++] = proto;
        key_buf[pos++] = is_frag ? 1 : 0;
        std::memcpy(key_buf + pos, pkt.data() + 12, 8);  // src(4) + dst(4)
        pos += 8;

        if (is_frag) {
            // All fragments of one IPv4 datagram share `(src, dst, proto, frag_id)`.
            std::memcpy(key_buf + pos, pkt.data() + 4, 2);
            pos += 2;
        } else if (ihl >= 20 && ihl <= eff_len &&
                   (proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == 132) &&
                   eff_len - ihl >= 4) {
            std::memcpy(key_buf + pos, pkt.data() + ihl, 4);  // sport(2) + dport(2)
            pos += 4;
        } else if (ihl >= 20 && ihl <= eff_len && proto == IPPROTO_ICMP &&
                   eff_len - ihl >= 8 && (pkt[ihl] == 8 || pkt[ihl] == 0)) {
            std::memcpy(key_buf + pos, pkt.data() + ihl + 4, 2);  // echo ID
            pos += 2;
        } else if (caller_hint != 0) {
            write_be32(key_buf + pos, caller_hint);
            pos += 4;
        }
    } else if (ver == 6 && pkt.size() >= 40) {
        const uint16_t payload_len = read_be16(pkt.data() + 4);
        const size_t eff_len =
            (payload_len > 0 || pkt[6] != 0)
                ? std::min(pkt.size(), size_t(40) + size_t(payload_len))
                : pkt.size();
        uint8_t next_hdr = pkt[6];
        size_t off = 40;
        bool is_frag = false;
        uint32_t frag_id = 0;

        // Bounded IPv6 extension-header walk (at most 8 headers).
        for (size_t depth = 0; depth < 8; ++depth) {
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                if (eff_len - off < 2) break;
                const size_t hlen = (size_t(pkt[off + 1]) + 1) * 8;
                if (hlen == 0 || hlen > eff_len - off) break;
                next_hdr = pkt[off];
                off += hlen;
            } else if (next_hdr == 51) {  // AH
                if (eff_len - off < 2) break;
                const size_t hlen = (size_t(pkt[off + 1]) + 2) * 4;
                if (hlen == 0 || hlen > eff_len - off) break;
                next_hdr = pkt[off];
                off += hlen;
            } else if (next_hdr == 44) {  // IPv6 Fragment Header (8 bytes)
                if (eff_len - off < 8) break;
                const uint8_t inner_nh = pkt[off];
                const uint16_t frag_off_m = read_be16(pkt.data() + off + 2);
                frag_id = read_be32(pkt.data() + off + 4);
                next_hdr = inner_nh;
                off += 8;
                if ((frag_off_m & 0xFFF9u) != 0) {
                    is_frag = true;
                    break;
                }
            } else {
                break;
            }
        }

        key_buf[pos++] = 6;
        key_buf[pos++] = next_hdr;
        key_buf[pos++] = is_frag ? 1 : 0;
        std::memcpy(key_buf + pos, pkt.data() + 8, 32);  // src(16) + dst(16)
        pos += 32;

        if (is_frag) {
            write_be32(key_buf + pos, frag_id);
            pos += 4;
        } else if ((next_hdr == IPPROTO_TCP || next_hdr == IPPROTO_UDP || next_hdr == 132) &&
                   eff_len - off >= 4) {
            std::memcpy(key_buf + pos, pkt.data() + off, 4);
            pos += 4;
        } else if (next_hdr == IPPROTO_ICMPV6 && eff_len - off >= 8 &&
                   (pkt[off] == 128 || pkt[off] == 129)) {
            std::memcpy(key_buf + pos, pkt.data() + off + 4, 2);  // echo ID
            pos += 2;
        } else {
            // Fall back to 20-bit IPv6 Flow Label, or caller_hint when zero.
            const uint8_t fl0 = static_cast<uint8_t>(pkt[1] & 0x0Fu);
            if ((fl0 | pkt[2] | pkt[3]) != 0 || caller_hint == 0) {
                key_buf[pos++] = fl0;
                key_buf[pos++] = pkt[2];
                key_buf[pos++] = pkt[3];
            } else {
                write_be32(key_buf + pos, caller_hint);
                pos += 4;
            }
        }
    } else if (caller_hint != 0) {
        write_be32(key_buf, caller_hint);
        pos = 4;
    }

    uint64_t sig = siphash24(k0, k1, std::span<const uint8_t>(key_buf, pos));
    if (sig == 0) sig = 1;  // reserve 0 for empty cache entry
    return sig;
}

uint8_t BoundedFlowCache::pick_slot(uint64_t sig, uint32_t usable_mask) noexcept {
    constexpr uint32_t kValidDataSlotsMask = ((1u << (kMaxDataSlots + 1)) - 1u) & ~1u;
    usable_mask &= kValidDataSlotsMask;
    if (usable_mask == 0) return 0;
    if (sig == 0) sig = 1;

    std::lock_guard<std::mutex> lock(mu_);
    if (tick_ == UINT32_MAX) {
        for (auto& s : sets_) {
            for (auto& e : s) {
                e.tick >>= 1;
            }
        }
        tick_ >>= 1;
    }
    const uint32_t now_tick = ++tick_;
    auto& set = sets_[sig & (kNumSets - 1)];

    for (auto& e : set) {
        if (e.sig == sig) {
            if (e.slot >= 1 && e.slot <= kMaxDataSlots &&
                ((usable_mask & (1u << e.slot)) != 0)) {
                e.tick = now_tick;
                return e.slot;
            }
            // Assigned slot failed: reassign via rendezvous hashing.
            const uint8_t reassigned = rendezvous_select(sig, usable_mask);
            e.slot = reassigned;
            e.tick = now_tick;
            return reassigned;
        }
    }

    const uint8_t chosen = rendezvous_select(sig, usable_mask);
    size_t victim = 0;
    for (size_t i = 0; i < kWays; ++i) {
        if (set[i].sig == 0) {
            victim = i;
            break;
        }
        if (set[i].tick < set[victim].tick) {
            victim = i;
        }
    }
        set[victim] = Entry{sig, 0, now_tick, chosen};
    return chosen;
}

int64_t BoundedFlowCache::steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void BoundedFlowCache::record_recent_locked(uint64_t sig, uint8_t slot, int64_t now_ns) noexcept {
    for (auto& r : recent_) {
        if (r.sig == sig) {
            r.slot = slot;
            r.last_ns = now_ns;
            return;
        }
    }
    size_t idx = recent_cursor_;
    // Prefer reclaiming an expired or empty slot before overwriting a live one.
    for (size_t i = 0; i < kRecentRingSize; ++i) {
        const size_t cand = (recent_cursor_ + i) & (kRecentRingSize - 1);
        if (recent_[cand].sig == 0 ||
            (now_ns - recent_[cand].last_ns) > kRecentActiveWindowNs) {
            idx = cand;
            break;
        }
    }
    recent_[idx] = RecentFlow{sig, now_ns, slot};
    recent_cursor_ = (idx + 1) & (kRecentRingSize - 1);
}

uint8_t BoundedFlowCache::balanced_select_locked(
    uint64_t sig,
    uint32_t usable_mask,
    SlotQueueFn queued_bytes_fn,
    const void* queued_bytes_ctx,
    int64_t now_ns) noexcept {
    std::array<uint32_t, 17> active_counts{};
    for (const auto& r : recent_) {
        if (r.sig != 0 && r.sig != sig && r.slot >= 1 && r.slot <= kMaxDataSlots &&
            (usable_mask & (1u << r.slot)) != 0 &&
            (now_ns - r.last_ns) <= kRecentActiveWindowNs) {
            ++active_counts[r.slot];
        }
    }

    uint8_t best_slot = 0;
    bool best_congested = true;
    uint32_t best_flows = UINT32_MAX;
    size_t best_q_bucket = SIZE_MAX;
    uint64_t best_assign_seq = UINT64_MAX;
    uint64_t best_score = 0;
    for (uint8_t s = 1; s <= kMaxDataSlots; ++s) {
        if ((usable_mask & (1u << s)) == 0) continue;
        const uint32_t flows = active_counts[s];
        const size_t q_bytes =
            (queued_bytes_fn != nullptr) ? queued_bytes_fn(queued_bytes_ctx, s) : 0;
        const bool congested = (q_bytes >= kCongestedQueueBytes);
        const size_t q_bucket = q_bytes >> 16;  // 64 KiB granularity
        const uint64_t last_seq = slot_last_assign_seq_[s];
        const uint64_t score = mix64(sig ^ (uint64_t(s) * 0x9e3779b97f4a7c15ULL));
        const bool better =
            best_slot == 0 ||
            (static_cast<int>(congested) < static_cast<int>(best_congested)) ||
            (congested == best_congested && flows < best_flows) ||
            (congested == best_congested && flows == best_flows && q_bucket < best_q_bucket) ||
            (congested == best_congested && flows == best_flows && q_bucket == best_q_bucket &&
             last_seq < best_assign_seq) ||
            (congested == best_congested && flows == best_flows && q_bucket == best_q_bucket &&
             last_seq == best_assign_seq && score > best_score);
        if (better) {
            best_slot = s;
            best_congested = congested;
            best_flows = flows;
            best_q_bucket = q_bucket;
            best_assign_seq = last_seq;
            best_score = score;
        }
    }
    if (best_slot >= 1 && best_slot <= kMaxDataSlots) {
        slot_last_assign_seq_[best_slot] = ++assign_seq_;
    }
    return best_slot;
}

uint8_t BoundedFlowCache::pick_slot_balanced(
    uint64_t sig,
    uint32_t usable_mask,
    SlotQueueFn queued_bytes_fn,
    const void* queued_bytes_ctx,
    int64_t now_ns) noexcept {
    constexpr uint32_t kValidDataSlotsMask = ((1u << (kMaxDataSlots + 1)) - 1u) & ~1u;
    usable_mask &= kValidDataSlotsMask;
    if (usable_mask == 0) return 0;
    if (sig == 0) sig = 1;

    std::lock_guard<std::mutex> lock(mu_);
    if (tick_ == UINT32_MAX) {
        for (auto& s : sets_) {
            for (auto& e : s) {
                e.tick >>= 1;
            }
        }
        tick_ >>= 1;
    }
    const uint32_t now_tick = ++tick_;
    auto& set = sets_[sig & (kNumSets - 1)];

    for (auto& e : set) {
        if (e.sig == sig) {
            if (e.slot >= 1 && e.slot <= kMaxDataSlots &&
                ((usable_mask & (1u << e.slot)) != 0)) {
                e.tick = now_tick;
                if (queued_bytes_fn != nullptr && std::popcount(usable_mask) >= 2 &&
                    queued_bytes_fn(queued_bytes_ctx, e.slot) >= kCongestedQueueBytes) {
                    const int64_t ts = (now_ns >= 0) ? now_ns : steady_now_ns();
                    if (e.last_ns > 0 && (ts - e.last_ns) >= kFlowletIdleRebalanceNs) {
                        const uint8_t reassigned = balanced_select_locked(
                            sig, usable_mask, queued_bytes_fn, queued_bytes_ctx, ts);
                        e.slot = reassigned;
                        e.last_ns = ts;
                        record_recent_locked(sig, reassigned, ts);
                        return reassigned;
                    }
                    e.last_ns = ts;
                    return e.slot;
                }
                // Refresh recency periodically (every 64 packets) to keep active flows tracked.
                if ((now_tick & 63u) == 0 || e.last_ns == 0) {
                    const int64_t ts = (now_ns >= 0) ? now_ns : steady_now_ns();
                    e.last_ns = ts;
                    record_recent_locked(sig, e.slot, ts);
                }
                return e.slot;
            }
            const int64_t ts = (now_ns >= 0) ? now_ns : steady_now_ns();
            const uint8_t reassigned = balanced_select_locked(
                sig, usable_mask, queued_bytes_fn, queued_bytes_ctx, ts);
            e.slot = reassigned;
            e.last_ns = ts;
            e.tick = now_tick;
            record_recent_locked(sig, reassigned, ts);
            return reassigned;
        }
    }

    const int64_t ts = (now_ns >= 0) ? now_ns : steady_now_ns();
    const uint8_t chosen =
        balanced_select_locked(sig, usable_mask, queued_bytes_fn, queued_bytes_ctx, ts);
    size_t victim = 0;
    for (size_t i = 0; i < kWays; ++i) {
        if (set[i].sig == 0) {
            victim = i;
            break;
        }
        if (set[i].tick < set[victim].tick) {
            victim = i;
        }
    }
    set[victim] = Entry{sig, ts, now_tick, chosen};
    record_recent_locked(sig, chosen, ts);
    return chosen;
}

uint8_t BoundedFlowCache::rendezvous_select(uint64_t sig, uint32_t usable_mask) noexcept {
    uint8_t best_slot = 0;
    uint64_t best_score = 0;
    for (uint8_t s = 1; s <= kMaxDataSlots; ++s) {
        if ((usable_mask & (1u << s)) == 0) continue;
        const uint64_t score = mix64(sig ^ (uint64_t(s) * 0x9e3779b97f4a7c15ULL));
        if (best_slot == 0 || score > best_score) {
            best_slot = s;
            best_score = score;
        }
    }
    return best_slot;
}

}  // namespace kerlico::nitrogen
