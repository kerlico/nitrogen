#pragma once

/// Native Nitrogen v1 encryption (`framing: "noise"`), implementing Noise
/// Protocol Framework revision 34 (`Noise_IK` and `Noise_IKpsk2` over X25519,
/// ChaCha20-Poly1305 or AES-256-GCM, and SHA-256) with explicit 2-byte length
/// associated data on post-handshake transport records.

#include "kerlico/outbound/outbound.hpp"

#include <nlohmann/json.hpp>
#include <openssl/aead.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::nitrogen {

inline constexpr size_t kNoiseKeyBytes = 32;
inline constexpr size_t kNoiseTagBytes = 16;
inline constexpr size_t kNoiseLinkIdBytes = 16;
inline constexpr size_t kNoiseM1PayloadBytes = 96;
inline constexpr size_t kNoiseM1WireBytes = 2 + kNoiseM1PayloadBytes;  // 98 (`00 60` + 96B)
inline constexpr size_t kNoiseM2PayloadBytes = 48;
inline constexpr size_t kNoiseM2WireBytes = 2 + kNoiseM2PayloadBytes;  // 50 (`00 30` + 48B)
inline constexpr uint16_t kNoiseMinRecordLen = 17;                     // 1B kind + 16B tag
inline constexpr uint16_t kNoiseMaxRecordLen = 16400;                  // 16384B plaintext + 16B tag
inline constexpr size_t kNoiseMaxPlaintextBytes = 16384;               // 1B kind + 16383B body
inline constexpr size_t kNoiseMaxBodyBytes = kNoiseMaxPlaintextBytes - 1;
inline constexpr uint64_t kNoiseSoftRecordLimit = (1ULL << 23);
inline constexpr uint64_t kNoiseHardRecordLimit = (1ULL << 24);

enum class NoiseCipher : uint8_t {
    ChaCha20Poly1305 = 0,
    Aes256Gcm = 1,
};

const char* noise_protocol_name(NoiseCipher cipher, bool has_psk) noexcept;

/// Parses a 32-digit hexadecimal `linkId` into 16 raw bytes.
bool parse_link_id_hex(std::string_view hex,
                       std::array<uint8_t, kNoiseLinkIdBytes>& out) noexcept;

/// Decodes a canonical padded RFC 4648 Base64 32-byte value (exact 44 chars,
/// zero unused bits in the 43rd sextet, trailing `=`).
bool decode_canonical_base64_32(std::string_view text,
                                std::array<uint8_t, kNoiseKeyBytes>& out) noexcept;

/// Encodes 32 raw bytes as canonical 44-character padded RFC 4648 Base64.
std::string encode_base64_32(const std::array<uint8_t, kNoiseKeyBytes>& bytes);

/// Loads a 32-byte secret from an opened, permission-checked regular file
/// (`S_ISREG`, `(st_mode & 0077) == 0`, canonical 44-char RFC 4648 Base64 with
/// optional single trailing `\n`, rejecting all-zero secrets). Never exposes
/// secret contents or file paths in `error`.
bool load_secret_key_file_32(const std::string& link_name,
                             const char* field_name,
                             const std::string& path,
                             std::array<uint8_t, kNoiseKeyBytes>& out,
                             std::string& error);

/// Derives an X25519 public key from a 32-byte private key input.
void derive_x25519_public(const std::array<uint8_t, kNoiseKeyBytes>& private_key,
                          std::array<uint8_t, kNoiseKeyBytes>& public_out) noexcept;

struct NoiseLinkConfig {
    NoiseCipher cipher{NoiseCipher::ChaCha20Poly1305};
    std::array<uint8_t, kNoiseLinkIdBytes> link_id{};
    std::array<uint8_t, kNoiseKeyBytes> local_static_private{};
    std::array<uint8_t, kNoiseKeyBytes> local_static_public{};
    std::array<uint8_t, kNoiseKeyBytes> peer_static_public{};
    bool has_psk{false};
    std::array<uint8_t, kNoiseKeyBytes> psk{};
    uint32_t rekey_seconds{3600};

    NoiseLinkConfig() = default;
    ~NoiseLinkConfig();
    NoiseLinkConfig(const NoiseLinkConfig&) = default;
    NoiseLinkConfig& operator=(const NoiseLinkConfig&) = default;
    NoiseLinkConfig(NoiseLinkConfig&&) noexcept = default;
    NoiseLinkConfig& operator=(NoiseLinkConfig&&) noexcept = default;
};

/// Validates `settings` for `framing == "noise"` (or omitted `framing`) and
/// populates `out`. Never leaks secret values or file paths in `error`.
bool parse_and_validate_noise_settings(const std::string& link_name,
                                       const nlohmann::json& settings,
                                       NoiseLinkConfig& out,
                                       std::string& error,
                                       bool load_files = true);

/// Post-handshake or in-handshake Noise `CipherState` (single-owner, non-copyable).
class NoiseCipherState {
public:
    NoiseCipherState() noexcept;
    ~NoiseCipherState();

    NoiseCipherState(const NoiseCipherState&) = delete;
    NoiseCipherState& operator=(const NoiseCipherState&) = delete;
    NoiseCipherState(NoiseCipherState&& other) noexcept;
    NoiseCipherState& operator=(NoiseCipherState&& other) noexcept;

    bool init(NoiseCipher cipher, const std::array<uint8_t, kNoiseKeyBytes>& key) noexcept;
    void reset() noexcept;

    bool has_key() const noexcept { return initialized_; }
    uint64_t counter() const noexcept { return counter_.load(std::memory_order_relaxed); }
    NoiseCipher cipher() const noexcept { return cipher_; }

    /// Seals `plaintext` (`out` must have length `plaintext.size() + 16`) and
    /// advances `counter_` by 1 on success.
    bool encrypt_with_ad(std::span<const uint8_t> ad,
                         std::span<const uint8_t> plaintext,
                         std::span<uint8_t> out_ciphertext_and_tag) noexcept;

    /// Authenticates and decrypts `ciphertext_and_tag` (`out` must have length
    /// `ciphertext_and_tag.size() - 16`) and advances `counter_` by 1 on success.
    bool decrypt_with_ad(std::span<const uint8_t> ad,
                         std::span<const uint8_t> ciphertext_and_tag,
                         std::span<uint8_t> out_plaintext) noexcept;

private:
    EVP_AEAD_CTX ctx_{};
    std::array<uint8_t, kNoiseKeyBytes> key_{};
    NoiseCipher cipher_{NoiseCipher::ChaCha20Poly1305};
    std::atomic<uint64_t> counter_{0};
    bool initialized_{false};
};

struct NoiseHandshakeOutput {
    NoiseCipherState tx;
    NoiseCipherState rx;
    std::array<uint8_t, 32> handshake_hash{};
};

/// Initiator (dialer) `IK` / `IKpsk2` state machine. Cleanses ephemeral and
/// chaining material immediately upon `finish()` or destruction.
class NoiseInitiatorHandshake {
public:
    NoiseInitiatorHandshake() = default;
    ~NoiseInitiatorHandshake();

    NoiseInitiatorHandshake(const NoiseInitiatorHandshake&) = delete;
    NoiseInitiatorHandshake& operator=(const NoiseInitiatorHandshake&) = delete;

    /// Generates M1 (`00 60` + 96 bytes). Pass `explicit_ephemeral_private == nullptr`
    /// in live operation; non-null is strictly for deterministic vector verification.
    bool start(const NoiseLinkConfig& cfg,
               const std::array<uint8_t, kNoiseKeyBytes>* explicit_ephemeral_private,
               std::array<uint8_t, kNoiseM1WireBytes>& m1_wire_out,
               std::string& error);

    /// Authenticates M2 (`00 30` + 48 bytes), runs `Split()`, and cleanses secrets.
    bool finish(std::span<const uint8_t> m2_wire,
                NoiseHandshakeOutput& out,
                std::string& error);

    void cleanse() noexcept;

private:
    NoiseCipher cipher_{NoiseCipher::ChaCha20Poly1305};
    bool has_psk_{false};
    bool started_{false};
    std::array<uint8_t, kNoiseKeyBytes> ck_{};
    std::array<uint8_t, kNoiseKeyBytes> h_{};
    std::array<uint8_t, kNoiseKeyBytes> local_static_priv_{};
    std::array<uint8_t, kNoiseKeyBytes> ephemeral_priv_{};
    std::array<uint8_t, kNoiseKeyBytes> psk_{};
    NoiseCipherState sym_cipher_;
};

/// Responder (listener) one-step M1 -> M2 + `Split()` handler. Verifies the
/// initiator static public key with `CRYPTO_memcmp` before producing M2.
bool noise_respond_handshake(
    const NoiseLinkConfig& cfg,
    std::span<const uint8_t> m1_wire,
    const std::array<uint8_t, kNoiseKeyBytes>* explicit_ephemeral_private,
    std::array<uint8_t, kNoiseM2WireBytes>& m2_wire_out,
    NoiseHandshakeOutput& out,
    std::string& error);

enum class NoiseWriteStatus : uint8_t {
    Ok = 0,
    Again = 1,
    Error = 2,
};

/// Post-handshake Noise transport stream with single TX owner (retaining
/// sealed ciphertext across short writes) and single RX owner.
class NoiseTransportSession {
public:
    NoiseTransportSession() noexcept;
    explicit NoiseTransportSession(NoiseHandshakeOutput&& hs) noexcept;
    ~NoiseTransportSession();

    NoiseTransportSession(const NoiseTransportSession&) = delete;
    NoiseTransportSession& operator=(const NoiseTransportSession&) = delete;
    NoiseTransportSession(NoiseTransportSession&& other) noexcept;
    NoiseTransportSession& operator=(NoiseTransportSession&& other) noexcept;

    void adopt(NoiseHandshakeOutput&& hs) noexcept;

    const std::array<uint8_t, 32>& handshake_hash() const noexcept { return handshake_hash_; }
    uint64_t tx_records() const noexcept { return tx_.counter(); }
    uint64_t rx_records() const noexcept { return rx_.counter(); }
    int64_t activated_ns() const noexcept { return activated_ns_; }
    int64_t last_rx_authenticated_ns() const noexcept {
        return last_rx_authenticated_ns_.load(std::memory_order_relaxed);
    }

    bool hard_record_limit_reached() const noexcept {
        return tx_.counter() >= kNoiseHardRecordLimit || rx_.counter() >= kNoiseHardRecordLimit;
    }
    bool soft_record_limit_reached() const noexcept {
        return tx_.counter() >= kNoiseSoftRecordLimit || rx_.counter() >= kNoiseSoftRecordLimit;
    }

    /// Pure framing seal: `be16(L) || tx.EncryptWithAd(be16(L), kind || body)`.
    bool seal_record(uint8_t kind,
                     std::span<const uint8_t> body,
                     std::vector<uint8_t>& wire_out,
                     std::string& error);

    /// Pure framing open for `header_be16` (`2` bytes) and `cipher_and_tag` (`L` bytes).
    bool open_record_payload(std::span<const uint8_t, 2> header_be16,
                             std::span<const uint8_t> cipher_and_tag,
                             uint8_t& kind_out,
                             std::vector<uint8_t>& body_out,
                             std::string& error);

    bool has_pending_tx() const noexcept {
        return pending_tx_offset_ < pending_tx_wire_.size();
    }

    /// Flushes any retained sealed record across short writes.
    NoiseWriteStatus flush_pending_tx(InboundStream& io, std::string& error);

    /// Flushes any pending record, then seals `(kind, body)` once and writes it
    /// to `io`, retaining the ciphertext and write cursor across short writes.
    NoiseWriteStatus send_record(InboundStream& io,
                                 uint8_t kind,
                                 std::span<const uint8_t> body,
                                 std::string& error);

    /// Reads one complete wire record (`17 <= L <= 16400`), authenticates it,
    /// updates `last_rx_authenticated_ns`, and outputs `(kind_out, body_out)`.
    bool receive_record(InboundStream& io,
                        uint8_t& kind_out,
                        std::vector<uint8_t>& body_out,
                        std::string& error);

private:
    NoiseCipherState tx_;
    NoiseCipherState rx_;
    std::array<uint8_t, 32> handshake_hash_{};
    int64_t activated_ns_{0};
    std::atomic<int64_t> last_rx_authenticated_ns_{0};

    std::vector<uint8_t> pending_tx_wire_;
    size_t pending_tx_offset_{0};
    std::vector<uint8_t> rx_cipher_scratch_;
    std::vector<uint8_t> rx_plain_scratch_;
};

/// Executes full dialer `M1 -> M2 -> Split()` handshake over `io`.
bool noise_client_handshake(const NoiseLinkConfig& cfg,
                            InboundStream& io,
                            NoiseTransportSession& out,
                            std::string& error);

/// Executes full listener `M1 -> pin check -> M2 -> Split()` handshake over `io`.
bool noise_server_handshake(const NoiseLinkConfig& cfg,
                            InboundStream& io,
                            NoiseTransportSession& out,
                            std::string& error);

}  // namespace kerlico::nitrogen
