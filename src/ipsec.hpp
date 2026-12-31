#pragma once

/// User-space RFC 9329 (`IKETCP`) + RFC 7296 IKEv2 + RFC 7383 encrypted
/// fragmentation + RFC 4303 direct tunnel-mode ESP engine for both `ipsec-tcp`
/// and `gm-ipsec-tcp` (`GM/T 0022-2023`).

#include "kerlico/outbound/outbound.hpp"

#include <nlohmann/json.hpp>

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace kerlico::nitrogen {

enum class IpsecProfile : uint8_t {
    StandardRfc9329 = 0,  // ipsec-tcp
    ShangMiGmt0022 = 1,   // gm-ipsec-tcp
};

enum class IpsecCipher : uint8_t {
    Aes256Gcm = 0,
    ChaCha20Poly1305 = 1,
    Sm4Gcm = 2,
    Sm4Cbc = 3,
};

enum class IpsecDhGroup : uint8_t {
    P256 = 19,       // secp256r1 (Group 19, default for ipsec-tcp)
    X25519 = 31,     // curve25519 (Group 31)
    Sm2P256v1 = 99,  // sm2p256v1 (mapped to GmTransformIds::dh on the wire)
};

enum class IpsecAuthMode : uint8_t {
    Psk = 0,
    Ed25519Pin = 1,
    X509Ca = 2,
    GmDualCertCa = 3,
    GmDualKeyPin = 4,
};

struct GmTransformIds {
    uint16_t encr_sm4_gcm{130};
    uint16_t encr_sm4_cbc{129};
    uint16_t prf_hmac_sm3{129};
    uint16_t integ_hmac_sm3{129};
    uint16_t dh_sm2p256v1{1029};
};

struct IpsecLinkConfig {
    IpsecProfile profile{IpsecProfile::StandardRfc9329};
    IpsecCipher cipher{IpsecCipher::Aes256Gcm};
    IpsecDhGroup dh_group{IpsecDhGroup::P256};
    IpsecAuthMode auth_mode{IpsecAuthMode::Psk};
    std::array<uint8_t, 16> link_id{};
    uint32_t rekey_seconds{3600};
    std::string local_id;
    std::string peer_id;

    // Populated according to `auth_mode`; zeroized on destruction where secret.
    std::array<uint8_t, 32> psk{};
    std::array<uint8_t, 32> ed25519_private_seed{};
    std::array<uint8_t, 32> ed25519_peer_public{};

    // Standard X.509 PEM (`X509Ca`) or `GM/T 0015` DER/PEM (`GmDualCertCa` / synthesized `GmDualKeyPin`).
    std::string sign_cert_pem;
    std::string sign_key_pem;
    std::string enc_cert_pem;
    std::string enc_key_pem;
    std::string ca_cert_pem;

    // Raw 32-byte SM2 private scalars and 65-byte uncompressed `0x04 || X || Y` peer pins.
    std::array<uint8_t, 32> sm2_sign_private{};
    std::array<uint8_t, 32> sm2_enc_private{};
    bool has_peer_sm2_sign_pin{false};
    bool has_peer_sm2_enc_pin{false};
    std::array<uint8_t, 65> peer_sm2_sign_public{};
    std::array<uint8_t, 65> peer_sm2_enc_public{};

    // Synthesized or loaded DER certificates transmitted inside encrypted `IKE_AUTH`.
    std::vector<uint8_t> local_sign_cert_der;
    std::vector<uint8_t> local_enc_cert_der;

    GmTransformIds gm_transforms{};

    ~IpsecLinkConfig();
};

/// Validates `settings` for `framing == "ipsec-tcp"` or `"gm-ipsec-tcp"` and
/// populates `out` (including file permission checks and deterministic in-memory
/// `GM/T 0015` dual-certificate synthesis for direct-key ShangMi configs).
/// Never includes secret values or file paths in `error`.
bool parse_and_validate_ipsec_settings(const std::string& link_name,
                                       const nlohmann::json& settings,
                                       IpsecLinkConfig& out,
                                       std::string& error,
                                       bool load_files = true);

enum class IpsecRxKind : uint8_t {
    ControlRecord = 0,  // ESP Next Header = 253 (Nitrogen control record)
    Ipv4Packet = 1,     // ESP Next Header = 4   (raw IPv4 packet)
    Ipv6Packet = 2,     // ESP Next Header = 41  (raw IPv6 packet)
    IkeControl = 3,     // Handled internally (IKEv2 DPD, CREATE_CHILD_SA, DELETE, ESP dummy 59)
};

struct IpsecDecodedFrame {
    IpsecRxKind kind{IpsecRxKind::IkeControl};
    std::vector<uint8_t> payload;
};

class IpsecTcpSession {
public:
    virtual ~IpsecTcpSession() = default;

    static std::unique_ptr<IpsecTcpSession> create_dialer(const IpsecLinkConfig& cfg);
    static std::unique_ptr<IpsecTcpSession> create_listener(const IpsecLinkConfig& cfg);

    /// Runs `IKETCP` + `IKE_SA_INIT` + encrypted `IKE_AUTH` (`SK` / `SKF`) to completion.
    virtual bool handshake(InboundStream& io, std::string& error) = 0;

    /// Seals a Nitrogen control record (`01..21`) under ESP `Next Header = 253` with
    /// RFC 4303 padding (short control frames padded to match inner TCP/IP control sizes).
    /// Thread-safe on TX relative to `send_ip_packet`, `send_dpd_probe`, and `poll_maintenance`.
    virtual bool send_control_record(InboundStream& io,
                                     std::span<const uint8_t> record,
                                     std::string& error) = 0;

    /// Seals a raw IPv4 (`Next Header = 4`) or IPv6 (`Next Header = 41`) packet directly
    /// inside tunnel-mode ESP with zero Nitrogen header bytes.
    virtual bool send_ip_packet(InboundStream& io,
                                std::span<const uint8_t> ip_packet,
                                std::string& error) = 0;

    /// Emits an encrypted empty IKEv2 `INFORMATIONAL` DPD request (`00 00 00 00` marker).
    virtual bool send_dpd_probe(InboundStream& io, std::string& error) = 0;

    /// Runs periodic in-band `CREATE_CHILD_SA` (Child SA and IKE SA) rekey checks and enforces
    /// hard packet/time bounds. Returns false if a hard bound expired without rekey completion.
    virtual bool poll_maintenance(InboundStream& io, std::string& error) = 0;

    /// Reads and authenticates one RFC 9329 frame (`IKEv2` or `ESP`), automatically answering
    /// inbound IKEv2 `INFORMATIONAL` DPD / `CREATE_CHILD_SA` / `DELETE` messages.
    virtual bool receive_frame(InboundStream& io,
                               IpsecDecodedFrame& out,
                               std::string& error) = 0;

    /// Monotonic `steady_clock` nanosecond timestamp of the last authenticated inbound frame.
    virtual int64_t last_rx_authenticated_ns() const noexcept = 0;

    /// True while an outgoing `INFORMATIONAL` DPD request is awaiting its response.
    virtual bool has_pending_dpd() const noexcept = 0;
    virtual int64_t pending_dpd_sent_ns() const noexcept = 0;
    /// Latest measured DPD round-trip time in microseconds (0 before first DPD completes).
    virtual uint32_t last_dpd_rtt_us() const noexcept = 0;
};

}  // namespace kerlico::nitrogen
