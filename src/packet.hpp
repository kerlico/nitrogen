#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace kerlico::nitrogen {

inline constexpr uint8_t kRecordIpv4 = 0x40;
inline constexpr uint8_t kRecordIpv6 = 0x60;

// Callers check record lengths before reading fixed-width fields.
inline uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

inline uint32_t read_be32(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

inline uint64_t read_be64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        v = (v << 8) | uint64_t(p[i]);
    }
    return v;
}

inline void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void write_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline void write_be64(uint8_t* p, uint64_t v) noexcept {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
    }
}

// Validates exact IPv4 or IPv6 packet framing and returns `0x40`, `0x60`, or `0` if invalid.
inline uint8_t validate_ip_packet(std::span<const uint8_t> pkt, uint16_t max_mtu) noexcept {
    if (pkt.size() < 20 || pkt.size() > max_mtu) return 0;
    const uint8_t ver = static_cast<uint8_t>(pkt[0] >> 4);
    if (ver == 4) {
        const size_t ihl = size_t(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > pkt.size()) return 0;
        const uint16_t total_len = read_be16(pkt.data() + 2);
        if (total_len != pkt.size()) return 0;
        return kRecordIpv4;
    }
    if (ver == 6) {
        if (pkt.size() < 40) return 0;
        const uint16_t payload_len = read_be16(pkt.data() + 4);
        if (size_t(40) + size_t(payload_len) != pkt.size()) return 0;
        return kRecordIpv6;
    }
    return 0;
}

}  // namespace kerlico::nitrogen
