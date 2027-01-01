#pragma once

// Each TCP stream has independent handshake and directional frame state.
// Link configuration and the replay cache are shared across streams. See
// docs/design.md for the 1-RTT handshake and authenticated batch layout.

#include "kerlico/core/fast_containers.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "low_entropy.hpp"

#include <nlohmann/json.hpp>
#include <openssl/aead.h>
#include <openssl/crypto.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kerlico::nitrogen {

inline constexpr size_t kCarrierKeyBytes = 32;
inline constexpr size_t kCarrierTagBytes = 16;
inline constexpr size_t kCarrierHeaderBytes = 3;
inline constexpr size_t kCarrierPreambleBytes = 12;
inline constexpr size_t kCarrierLinkIdBytes = 16;
inline constexpr size_t kCarrierHandshakeNonceBytes = 16;
inline constexpr uint8_t kRecordPadEnd = 0x00;

// `16,436 + 3 (hdr) + 16 (tag) = 16,455 = 15 * 1,097` (`18,649` body + `0..33` suffix wire B).
inline constexpr size_t kCarrierMinPlaintextBytes = 3;
inline constexpr size_t kCarrierMaxPlaintextBytes = 16436;
inline constexpr size_t kCarrierMaxSubRecordBodyBytes = 16383;
inline constexpr size_t kCarrierMaxOuterSuffixBytes = 33;
inline constexpr uint64_t kCarrierSoftFrameLimit = (1ULL << 23);
inline constexpr uint64_t kCarrierHardFrameLimit = (1ULL << 24);
inline constexpr int64_t kCarrierReplayWindowSec = 300;

enum class CarrierCipher : uint8_t {
    Aes256Gcm = 0,
    ChaCha20Poly1305 = 1,
};

struct LogicalRecordView {
    uint8_t kind{0};
    std::span<const uint8_t> body{};
};

struct DecodedLogicalRecord {
    uint8_t kind{0};
    std::vector<uint8_t> body;
};

/// Parses a 32-digit hexadecimal `linkId` into 16 raw bytes.
bool parse_link_id_hex(std::string_view hex,
                       std::array<uint8_t, kCarrierLinkIdBytes>& out) noexcept;

/// Decodes a canonical padded RFC 4648 Base64 32-byte value (44 chars).
bool decode_canonical_base64_32(std::string_view text,
                                std::array<uint8_t, kCarrierKeyBytes>& out) noexcept;

/// Encodes 32 raw bytes as canonical 44-character padded RFC 4648 Base64.
std::string encode_base64_32(const std::array<uint8_t, kCarrierKeyBytes>& bytes);

/// Loads a 32-byte secret from a permission-checked `0600` regular file without
/// exposing secret contents or file paths in `error`.
bool load_secret_key_file_32(const std::string& link_name,
                             const char* field_name,
                             const std::string& path,
                             std::array<uint8_t, kCarrierKeyBytes>& out,
                             std::string& error);

/// Derives an X25519 public key from a 32-byte private key scalar.
void derive_x25519_public(const std::array<uint8_t, kCarrierKeyBytes>& private_key,
                          std::array<uint8_t, kCarrierKeyBytes>& public_out) noexcept;

/// Bounded three-epoch (`3 x 4096` x 16 B) initiator-nonce anti-replay cache shared
/// across listener handshakes on one link, covering the full `600 s` (`±300 s`)
/// validity window with monotonic wall-clock clamping inside `mu_`.
class CarrierReplayCache {
public:
    static constexpr size_t kBucketCapacity = 4096;

    /// Samples wall-clock time under `mu_` and checks/records `(nonce, ts_sec)`.
    bool check_and_insert(const std::array<uint8_t, kCarrierHandshakeNonceBytes>& nonce,
                          uint64_t ts_sec);

    /// Returns `true` and records `nonce` if `ts_sec` is a valid non-overflowing
    /// Unix timestamp within `±kCarrierReplayWindowSec` of monotonically clamped
    /// `now_sec` and `nonce` has not been seen; returns `false` otherwise.
    bool check_and_insert(const std::array<uint8_t, kCarrierHandshakeNonceBytes>& nonce,
                          uint64_t ts_sec,
                          int64_t now_sec);

private:
    bool check_and_insert_locked(const std::array<uint8_t, kCarrierHandshakeNonceBytes>& nonce,
                                 uint64_t ts_sec,
                                 int64_t now_sec);

    std::mutex mu_;
    bool initialized_{false};
    int64_t max_seen_now_sec_{0};
    int64_t current_bucket_id_{0};
    std::vector<std::array<uint8_t, kCarrierHandshakeNonceBytes>> curr_bucket_;
    std::vector<std::array<uint8_t, kCarrierHandshakeNonceBytes>> prev_bucket_;
    std::vector<std::array<uint8_t, kCarrierHandshakeNonceBytes>> older_bucket_;
};

struct CarrierLinkConfig {
    CarrierCipher cipher{CarrierCipher::Aes256Gcm};
    std::array<uint8_t, kCarrierLinkIdBytes> link_id{};

    bool has_static_keys{false};
    std::array<uint8_t, kCarrierKeyBytes> local_static_private{};
    std::array<uint8_t, kCarrierKeyBytes> local_static_public{};
    std::array<uint8_t, kCarrierKeyBytes> peer_static_public{};

    bool has_psk{false};
    std::array<uint8_t, kCarrierKeyBytes> psk{};

    // Validation does not derive keys. Construction initializes the alphabet
    // from the PSK when present, otherwise from the derived root key.
    bool root_ready{false};
    std::array<uint8_t, kCarrierKeyBytes> root_key{};
    LowEntropyTable link_codec{};

    bool low_entropy{true};
    uint8_t padding_max{64};
    uint32_t rekey_seconds{3600};
    uint32_t probe_tarpit_ms{3000};
    std::shared_ptr<CarrierReplayCache> replay_cache;

    CarrierLinkConfig() = default;
    ~CarrierLinkConfig();
    CarrierLinkConfig(const CarrierLinkConfig&) = default;
    CarrierLinkConfig& operator=(const CarrierLinkConfig&) = default;
    CarrierLinkConfig(CarrierLinkConfig&&) noexcept = default;
    CarrierLinkConfig& operator=(CarrierLinkConfig&&) noexcept = default;
};

/// Validates `links.<name>.settings` for Nitrogen and populates `out`.
/// Never leaks secret values or secret file paths in `error`.
bool parse_and_validate_carrier_settings(const std::string& link_name,
                                         bool has_via,
                                         const nlohmann::json& settings,
                                         CarrierLinkConfig& out,
                                         std::string& error,
                                         bool load_files = true);

/// Single-direction AEAD cipher state + ChaCha20 24-bit frame-header mask stream
/// + link-keyed, session-permuted `15-to-17` low-entropy lookup table.
class CarrierDirectionState {
public:
    CarrierDirectionState() noexcept;
    ~CarrierDirectionState();

    CarrierDirectionState(const CarrierDirectionState&) = delete;
    CarrierDirectionState& operator=(const CarrierDirectionState&) = delete;
    CarrierDirectionState(CarrierDirectionState&& other) noexcept;
    CarrierDirectionState& operator=(CarrierDirectionState&& other) noexcept;

    bool init(CarrierCipher cipher,
              const std::array<uint8_t, kCarrierKeyBytes>& aead_key,
              const std::array<uint8_t, kCarrierKeyBytes>& hdr_mask_key,
              const std::array<uint8_t, kCarrierKeyBytes>& codec_key,
              bool low_entropy) noexcept;

    bool init(CarrierCipher cipher,
              const std::array<uint8_t, kCarrierKeyBytes>& aead_key,
              const std::array<uint8_t, kCarrierKeyBytes>& hdr_mask_key,
              const std::array<uint8_t, kCarrierKeyBytes>& codec_key,
              const std::array<uint8_t, 128>& base_alphabet,
              bool low_entropy) noexcept;

    void reset() noexcept;

    bool initialized() const noexcept { return initialized_; }
    bool low_entropy() const noexcept { return low_entropy_; }
    uint64_t counter() const noexcept { return counter_.load(std::memory_order_relaxed); }
    const LowEntropyTable& codec() const noexcept { return codec_; }

    /// Peeks the 24-bit header mask for the current frame without advancing.
    uint32_t peek_header_mask24() noexcept;

    /// Consumes the current 24-bit header mask after a frame header is committed.
    uint32_t consume_header_mask24() noexcept;

    bool seal(std::span<const uint8_t, kCarrierHeaderBytes> masked_hdr_ad,
              std::span<const uint8_t> plaintext,
              std::span<uint8_t> out_ciphertext_and_tag) noexcept;

    bool open(std::span<const uint8_t, kCarrierHeaderBytes> masked_hdr_ad,
              std::span<const uint8_t> ciphertext_and_tag,
              std::span<uint8_t> out_plaintext) noexcept;

private:
    void refill_mask_block() noexcept;

    EVP_AEAD_CTX ctx_{};
    std::array<uint8_t, kCarrierKeyBytes> aead_key_{};
    std::array<uint8_t, kCarrierKeyBytes> mask_key_{};
    std::array<uint8_t, 576> mask_buf_{};  // exact multiple of 3 (192 x 24-bit masks) and 64
    uint64_t mask_block_counter_{0};
    size_t mask_pos_{576};
    LowEntropyTable codec_{};
    CarrierCipher cipher_{CarrierCipher::Aes256Gcm};
    std::atomic<uint64_t> counter_{0};
    bool low_entropy_{true};
    bool initialized_{false};
};

struct CarrierHandshakeOutput {
    CarrierDirectionState tx;
    CarrierDirectionState rx;
    std::array<uint8_t, 32> transcript_id{};
    uint8_t padding_max{64};

    ~CarrierHandshakeOutput() {
        OPENSSL_cleanse(transcript_id.data(), transcript_id.size());
    }
    CarrierHandshakeOutput() = default;
    CarrierHandshakeOutput(const CarrierHandshakeOutput&) = delete;
    CarrierHandshakeOutput& operator=(const CarrierHandshakeOutput&) = delete;
    CarrierHandshakeOutput(CarrierHandshakeOutput&&) noexcept = default;
    CarrierHandshakeOutput& operator=(CarrierHandshakeOutput&&) noexcept = default;
};

enum class CarrierWriteStatus : uint8_t {
    Ok = 0,
    Again = 1,
    Error = 2,
};

/// Post-handshake Nitrogen TCP carrier stream supporting multi-record `16 KiB`
/// batch packing, ChaCha20-masked 24-bit headers, inner random jitter padding,
/// link-keyed `15-to-17` low-entropy wire encoding, 1-byte-granularity outer
/// printable-ASCII suffixes, short-write retention, and sticky fail-closed RX.
class CarrierSession {
public:
    CarrierSession() noexcept;
    explicit CarrierSession(CarrierHandshakeOutput&& hs) noexcept;
    ~CarrierSession();

    CarrierSession(const CarrierSession&) = delete;
    CarrierSession& operator=(const CarrierSession&) = delete;
    CarrierSession(CarrierSession&& other) noexcept;
    CarrierSession& operator=(CarrierSession&& other) noexcept;

    void adopt(CarrierHandshakeOutput&& hs) noexcept;

    const std::array<uint8_t, 32>& transcript_id() const noexcept { return transcript_id_; }
    uint64_t tx_frames() const noexcept { return tx_.counter(); }
    uint64_t rx_frames() const noexcept { return rx_.counter(); }
    int64_t activated_ns() const noexcept { return activated_ns_; }
    bool rx_failed() const noexcept { return rx_failed_; }
    int64_t last_rx_authenticated_ns() const noexcept {
        return last_rx_authenticated_ns_.load(std::memory_order_relaxed);
    }

    bool hard_frame_limit_reached() const noexcept {
        return tx_.counter() >= kCarrierHardFrameLimit || rx_.counter() >= kCarrierHardFrameLimit;
    }
    bool soft_frame_limit_reached() const noexcept {
        return tx_.counter() >= kCarrierSoftFrameLimit || rx_.counter() >= kCarrierSoftFrameLimit;
    }

    /// Seals a batch of 1 or more logical records into a single wire frame.
    bool seal_batch(std::span<const LogicalRecordView> records,
                    std::vector<uint8_t>& wire_out,
                    std::string& error);

    /// Appends one sealed wire frame for `records` onto `pending_tx_wire_` so
    /// callers with multiple queued batches can coalesce frames into one write.
    bool append_batch_for_tx(std::span<const LogicalRecordView> records,
                             std::string& error);

    bool has_pending_tx() const noexcept {
        return pending_tx_offset_ < pending_tx_size_;
    }

    /// True while additional unpacked sub-records remain in the current decrypted RX frame.
    bool has_buffered_plain_records() const noexcept {
        return !rx_failed_ && rx_plain_pos_ < rx_plain_len_ &&
               rx_plain_scratch_.data() != nullptr &&
               rx_plain_scratch_[rx_plain_pos_] != kRecordPadEnd;
    }

    CarrierWriteStatus flush_pending_tx(InboundStream& io,
                                        std::string& error,
                                        size_t* wire_bytes_out = nullptr);

    /// Encodes `records` into `pending_tx_wire_` ONLY once `pending_tx_wire_` is
    /// empty and flushes to `io`. Sets `*records_consumed_out` (if non-null) to
    /// `records.size()` when `records` were committed into `pending_tx_wire_`, or
    /// `0` if a prior pending frame blocked on `Again`/`Error` before encoding.
    CarrierWriteStatus send_batch(InboundStream& io,
                                  std::span<const LogicalRecordView> records,
                                  size_t* wire_bytes_out,
                                  std::string& error,
                                  size_t* records_consumed_out = nullptr);

    CarrierWriteStatus send_record(InboundStream& io,
                                   uint8_t kind,
                                   std::span<const uint8_t> body,
                                   size_t* wire_bytes_out,
                                   std::string& error,
                                   bool* record_consumed_out = nullptr);

    /// Zero-copy receive returning a `std::span` into the session's decrypted frame
    /// buffer, valid until the next `receive_record*` / `adopt` / destruction call.
    bool receive_record_view(InboundStream& io,
                             uint8_t& kind_out,
                             std::span<const uint8_t>& body_out,
                             size_t* wire_bytes_out,
                             std::string& error);

    /// Receives and authenticates the next logical record (transparently unpacking
    /// multi-record batch frames and discarding inner/outer padding). Permanently
    /// latches `rx_failed_` on any authentication or framing failure.
    bool receive_record(InboundStream& io,
                        uint8_t& kind_out,
                        std::vector<uint8_t>& body_out,
                        size_t* wire_bytes_out,
                        std::string& error);

private:
    bool seal_batch_append(std::span<const LogicalRecordView> records,
                           AlignedRawBuf& dst,
                           size_t& dst_len,
                           std::string& error);
    bool fill_rx_bytes(InboundStream& io, size_t needed, std::string& error);
    bool pop_next_plain_record(uint8_t& kind_out,
                               std::span<const uint8_t>& body_out,
                               std::string& error) noexcept;
    bool fail_rx_permanently(std::string& error, const char* reason) noexcept;

    CarrierDirectionState tx_;
    CarrierDirectionState rx_;
    std::array<uint8_t, 32> transcript_id_{};
    uint8_t padding_max_{64};
    int64_t activated_ns_{0};
    std::atomic<int64_t> last_rx_authenticated_ns_{0};
    bool rx_failed_{false};
    bool pending_unacked_retry_{false};

    AlignedRawBuf tx_raw_scratch_;
    AlignedRawBuf pending_tx_wire_;
    size_t pending_tx_size_{0};
    size_t pending_tx_offset_{0};

    static constexpr size_t kRxStreamBufCapacity = 262144;
    AlignedRawBuf rx_stream_buf_;
    size_t rx_stream_head_{0};
    size_t rx_stream_tail_{0};
    AlignedRawBuf rx_raw_scratch_;
    AlignedRawBuf rx_plain_scratch_;
    size_t rx_plain_pos_{0};
    size_t rx_plain_len_{0};
};

/// Executes Initiator `M1 -> M2` 1-RTT PFS handshake over `io`.
/// When `preset_nonce_i` is non-null, uses it as the 16-byte initiator nonce.
bool carrier_client_handshake(
    const CarrierLinkConfig& cfg,
    InboundStream& io,
    CarrierSession& out,
    std::string& error,
    const std::array<uint8_t, kCarrierHandshakeNonceBytes>* preset_nonce_i = nullptr);

/// Executes Responder `M1 -> anti-replay -> M2` handshake over `io`.
/// Enters unified randomized zero-response probe drain on any short, invalid,
/// unauthenticated, or replayed input so probes observe zero response or timing cliff.
/// When `initiator_nonce_out` is non-null and the handshake succeeds, writes the
/// authenticated 16-byte peer initiator nonce from `M1`.
bool carrier_server_handshake(
    const CarrierLinkConfig& cfg,
    InboundStream& io,
    CarrierSession& out,
    std::string& error,
    std::array<uint8_t, kCarrierHandshakeNonceBytes>* initiator_nonce_out = nullptr);

}  // namespace kerlico::nitrogen
