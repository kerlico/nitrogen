#pragma once

/// Nitrogen authenticated peer-link session layer (`PeerLink` and
/// `BgpByteChannel`), multiplexing the `64 KiB` continuous BGP byte stream and
/// IPv4/IPv6 packets over the unified low-entropy polymorphic TCP carrier.

#include "carrier.hpp"
#include "kerlico/module/module.hpp"
#include "reliability.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace kerlico::nitrogen {

// Logical Nitrogen session record kinds (0x00 is reserved for kRecordPadEnd).
inline constexpr uint8_t kRecordOpen = 0x01;
inline constexpr uint8_t kRecordOpenOk = 0x02;
inline constexpr uint8_t kRecordAttach = 0x03;
inline constexpr uint8_t kRecordAttachOk = 0x04;
inline constexpr uint8_t kRecordBgpData = 0x10;
inline constexpr uint8_t kRecordBgpAck = 0x11;
inline constexpr uint8_t kRecordPing = 0x20;
inline constexpr uint8_t kRecordPong = 0x21;
inline constexpr uint8_t kRecordReplace = 0x22;
inline constexpr uint8_t kRecordIpv4 = 0x40;
inline constexpr uint8_t kRecordIpv6 = 0x60;

inline constexpr uint8_t kMaxDataSlots = 16;
inline constexpr uint16_t kMinLinkMtu = 1280;
inline constexpr uint16_t kDefaultLinkMtu = 1360;
inline constexpr uint16_t kMaxLinkMtu = 9000;
inline constexpr size_t kBgpTxRingCapacity = 65536;        // 64 KiB unacknowledged BGP ring
inline constexpr size_t kBgpRxQueueCapacity = 262144;      // 256 KiB bounded RX queue
inline constexpr size_t kMaxBgpRecordPayload = 16375;      // 8B offset + 16375B = 16383B
inline constexpr size_t kMaxPendingHandshakes = 32;        // per listener
inline constexpr size_t kMaxPendingHandshakesPerIp = 8;    // per source IP

struct AllowCidrRule {
    uint8_t family{0};  // 4 or 6
    uint8_t prefix{0};
    std::array<uint8_t, 16> net{};
    std::array<uint8_t, 16> mask{};

    bool matches(uint8_t peer_family, const uint8_t* peer_bytes) const noexcept {
        if (family == peer_family) {
            const size_t n = (family == 4) ? 4 : 16;
            for (size_t i = 0; i < n; ++i) {
                if ((peer_bytes[i] & mask[i]) != net[i]) return false;
            }
            return true;
        }
        if (family == 6 && peer_family == 4) {
            const uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF,
                                        peer_bytes[0], peer_bytes[1], peer_bytes[2], peer_bytes[3]};
            for (size_t i = 0; i < 16; ++i) {
                if ((mapped[i] & mask[i]) != net[i]) return false;
            }
            return true;
        }
        return false;
    }
};

/// Parses an IPv4, IPv6, or IPv4-mapped IPv6 (`::ffff:a.b.c.d`) literal or CIDR into `out`.
bool parse_allow_from_cidr(std::string_view text, AllowCidrRule& out) noexcept;

struct ValidatedNitrogenConfig {
    LinkDefaults defaults{};
    uint8_t effective_streams{4};
    uint16_t mtu{kDefaultLinkMtu};
    uint32_t probe_interval_ms{1000};
    bool probe_interval_explicit{false};
    uint32_t probe_timeout_ms{3000};
    uint32_t fast_failover_ms{1500};
    std::vector<AllowCidrRule> allow_from_cidrs;
    LinkReliabilityConfig reliability{};
    CarrierLinkConfig carrier{};

    std::array<uint8_t, 16> link_id() const noexcept { return carrier.link_id; }
    uint32_t rekey_seconds() const noexcept { return carrier.rekey_seconds; }
};

/// Pure validator for `ProtocolModule::validate_link`. Populates `defaults_out`
/// when non-null and `parsed_out` when non-null.
bool validate_nitrogen_link_spec(const LinkSpec& spec,
                                 LinkDefaults* defaults_out,
                                 ValidatedNitrogenConfig* parsed_out,
                                 std::string& error);

/// Creates and starts a running `NitrogenPeerLink` (`Dial` or `Listen`).
std::unique_ptr<PeerLink> create_nitrogen_peer_link(const LinkSpec& spec,
                                                    Stats& stats,
                                                    std::string& error);

}  // namespace kerlico::nitrogen
