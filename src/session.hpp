#pragma once

/// Nitrogen authenticated peer-link session layer (`PeerLink` and
/// `BgpByteChannel`), multiplexing the `64 KiB` continuous BGP byte stream and
/// IPv4/IPv6 packets over `noise`, `ipsec-tcp`, or `gm-ipsec-tcp`.

#include "ipsec.hpp"
#include "kerlico/module/module.hpp"
#include "noise.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace kerlico::nitrogen {

// Logical Nitrogen session record kinds (hexadecimal wire codes).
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
inline constexpr size_t kMaxBgpRecordPayload = 16375;      // 1B kind + 8B offset + 16375B = 16384B
inline constexpr size_t kMaxPendingHandshakes = 32;        // per listener

enum class FramingKind : uint8_t {
    Noise = 0,
    IpsecTcp = 1,
    GmIpsecTcp = 2,
};

struct ValidatedNitrogenConfig {
    FramingKind framing{FramingKind::Noise};
    LinkDefaults defaults{};
    uint8_t effective_streams{4};
    uint16_t mtu{kDefaultLinkMtu};
    uint32_t probe_interval_ms{1000};
    uint32_t probe_timeout_ms{3000};
    uint32_t fast_failover_ms{1500};
    NoiseLinkConfig noise{};
    IpsecLinkConfig ipsec{};

    std::array<uint8_t, 16> link_id() const noexcept {
        return framing == FramingKind::Noise ? noise.link_id : ipsec.link_id;
    }
    uint32_t rekey_seconds() const noexcept {
        return framing == FramingKind::Noise ? noise.rekey_seconds : ipsec.rekey_seconds;
    }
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
