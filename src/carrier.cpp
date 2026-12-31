#include "carrier.hpp"

#include <openssl/chacha.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <limits>
#include <poll.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace kerlico::nitrogen {

namespace {

constexpr size_t kMaxHandshakeInnerPadBytes = 90;
// M1 plaintext: `nonce_i[16] || E_i[32] || ts_sec[8] || inner_pad_len[1]` = 57 B + inner_pad
constexpr size_t kM1FixedPlainBytes = 16 + 32 + 8 + 1;
// M2 plaintext: `nonce_r[16] || E_r[32] || confirm[16] || inner_pad_len[1]` = 65 B + inner_pad
constexpr size_t kM2FixedPlainBytes = 16 + 32 + 16 + 1;
constexpr size_t kHsBodyOverhead = kCarrierHeaderBytes + kCarrierTagBytes;  // 3 + 16 = 19 B
constexpr uint32_t kDataHdrCheckNibble = 0x5u;
constexpr uint32_t kHsHdrCheckBits = 0x1u;  // 2-bit check in bits 22..23

int64_t steady_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

uint32_t read_be24(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 16) | (uint32_t(p[1]) << 8) | uint32_t(p[2]);
}

void write_be24(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>(v & 0xFFu);
}

uint64_t read_be64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        v = (v << 8) | uint64_t(p[i]);
    }
    return v;
}

void write_be64(uint8_t* p, uint64_t v) noexcept {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
    }
}

void write_le64(uint8_t* p, uint64_t v) noexcept {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
    }
}

// Thread-private 16 KiB SIMD ChaCha20 CSPRNG pool (docs/optimization.md §1.6).
void fast_random_bytes(uint8_t* dst, size_t len) noexcept {
    if (len == 0) return;
    struct ThreadRngPool {
        alignas(64) uint8_t buf[16384]{};
        uint8_t key[32]{};
        size_t pos{16384};
        size_t since_reseed{262144};
        uint32_t counter{0};

        void generate(uint8_t* out, size_t n) noexcept {
            while (n > 0) {
                if (pos >= sizeof(buf)) {
                    if (since_reseed >= 262144) {
                        (void)RAND_bytes(key, sizeof(key));
                        since_reseed = 0;
                        counter = 0;
                    }
                    const uint8_t zeros[sizeof(buf)]{};
                    uint8_t nonce[12]{};
                    write_le64(nonce, counter++);
                    CRYPTO_chacha_20(buf, zeros, sizeof(buf), key, nonce, 0);
                    pos = 0;
                    since_reseed += sizeof(buf);
                }
                const size_t take = std::min(n, sizeof(buf) - pos);
                std::memcpy(out, buf + pos, take);
                pos += take;
                out += take;
                n -= take;
            }
        }
    };
    thread_local ThreadRngPool pool;
    pool.generate(dst, len);
}

uint32_t fast_random_bounded(uint32_t max_inclusive) noexcept {
    if (max_inclusive == 0) return 0;
    uint16_t r = 0;
    fast_random_bytes(reinterpret_cast<uint8_t*>(&r), sizeof(r));
    return (static_cast<uint32_t>(r) * (max_inclusive + 1u)) >> 16;
}

// Fills `out[0..len)` with low-popcount printable ASCII characters (`[0x20..0x7E]`,
// `mean popcount = 3.17`) for 1-byte-granularity outer frame suffixes.
void fill_printable_suffix(uint8_t* out, size_t len) noexcept {
    if (len == 0) return;
    fast_random_bytes(out, len);
    for (size_t i = 0; i < len; ++i) {
        out[i] = kPrintableSuffixAlphabet[out[i] & 0x3Fu];
    }
}

// Generates a 12-byte handshake preamble salt:
// - In `low_entropy` mode, draws uniformly from non-space printable ASCII `[0x21..0x7E]`
//   and sanitizes the leading 4-byte token so it never collides with HTTP, SSH, or SIP
//   application-layer parser prefixes.
// - In direct/nested mode, draws 12 raw CSPRNG bytes.
void generate_handshake_preamble(bool low_entropy, uint8_t out[kCarrierPreambleBytes]) noexcept {
    if (!low_entropy) {
        fast_random_bytes(out, kCarrierPreambleBytes);
        return;
    }
    uint8_t rnd[kCarrierPreambleBytes * 2];
    fast_random_bytes(rnd, sizeof(rnd));
    for (size_t i = 0; i < kCarrierPreambleBytes; ++i) {
        const uint16_t r16 =
            static_cast<uint16_t>(rnd[2 * i]) | (static_cast<uint16_t>(rnd[2 * i + 1]) << 8);
        out[i] = static_cast<uint8_t>(0x21u + ((static_cast<uint32_t>(r16) * 94u) >> 16));
    }
    static constexpr const char* kForbidden4[] = {
        "GET ", "POST", "PUT ", "HEAD", "HTTP", "PRI ",
        "DELE", "OPTI", "CONN", "TRAC", "PATC", "SSH-", "SIP/",
    };
    for (const char* tok : kForbidden4) {
        if (std::memcmp(out, tok, 4) == 0) {
            out[0] = 'X';
            break;
        }
    }
}

bool is_valid_printable_preamble(const uint8_t p[kCarrierPreambleBytes]) noexcept {
    for (size_t i = 0; i < kCarrierPreambleBytes; ++i) {
        if (p[i] < 0x21u || p[i] > 0x7Eu) return false;
    }
    return true;
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int b64_sextet(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool is_all_zero_32(const std::array<uint8_t, 32>& key) noexcept {
    uint8_t acc = 0;
    for (uint8_t b : key) acc |= b;
    return acc == 0;
}

const EVP_AEAD* select_evp_aead(CarrierCipher cipher) noexcept {
    return (cipher == CarrierCipher::Aes256Gcm) ? EVP_aead_aes_256_gcm()
                                                : EVP_aead_chacha20_poly1305();
}

void build_aead_nonce(CarrierCipher cipher, uint64_t counter, uint8_t nonce[12]) noexcept {
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = 0;
    nonce[3] = 0;
    if (cipher == CarrierCipher::ChaCha20Poly1305) {
        write_le64(nonce + 4, counter);
    } else {
        write_be64(nonce + 4, counter);
    }
}

bool one_shot_aead_seal(CarrierCipher cipher,
                        const uint8_t key[32],
                        std::span<const uint8_t> ad,
                        std::span<const uint8_t> plain,
                        std::span<uint8_t> out_ct_and_tag) noexcept {
    if (out_ct_and_tag.size() != plain.size() + kCarrierTagBytes) return false;
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (EVP_AEAD_CTX_init(&ctx, select_evp_aead(cipher), key, 32, kCarrierTagBytes, nullptr) != 1) {
        return false;
    }
    const uint8_t zero_nonce[12]{};
    size_t out_len = 0;
    const int ok = EVP_AEAD_CTX_seal(&ctx, out_ct_and_tag.data(), &out_len, out_ct_and_tag.size(),
                                     zero_nonce, sizeof(zero_nonce), plain.data(), plain.size(),
                                     ad.data(), ad.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    return ok == 1 && out_len == out_ct_and_tag.size();
}

bool one_shot_aead_open(CarrierCipher cipher,
                        const uint8_t key[32],
                        std::span<const uint8_t> ad,
                        std::span<const uint8_t> ct_and_tag,
                        std::span<uint8_t> out_plain) noexcept {
    if (ct_and_tag.size() < kCarrierTagBytes ||
        out_plain.size() != ct_and_tag.size() - kCarrierTagBytes) {
        return false;
    }
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (EVP_AEAD_CTX_init(&ctx, select_evp_aead(cipher), key, 32, kCarrierTagBytes, nullptr) != 1) {
        return false;
    }
    const uint8_t zero_nonce[12]{};
    size_t out_len = 0;
    const int ok = EVP_AEAD_CTX_open(&ctx, out_plain.data(), &out_len, out_plain.size(),
                                     zero_nonce, sizeof(zero_nonce), ct_and_tag.data(),
                                     ct_and_tag.size(), ad.data(), ad.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    return ok == 1 && out_len == out_plain.size();
}

bool derive_pre_handshake_root(CarrierLinkConfig& cfg, std::string& error) {
    uint8_t ikm[64]{};
    size_t ikm_len = 0;
    if (cfg.has_static_keys) {
        uint8_t ss[32]{};
        if (X25519(ss, cfg.local_static_private.data(), cfg.peer_static_public.data()) != 1) {
            OPENSSL_cleanse(ss, sizeof(ss));
            error = "static X25519 peer public key rejected";
            return false;
        }
        std::memcpy(ikm, ss, 32);
        ikm_len += 32;
        OPENSSL_cleanse(ss, sizeof(ss));
    }
    if (cfg.has_psk) {
        std::memcpy(ikm + ikm_len, cfg.psk.data(), 32);
        ikm_len += 32;
    }
    if (ikm_len == 0) {
        OPENSSL_cleanse(ikm, sizeof(ikm));
        error = "missing authentication secret";
        return false;
    }

    static constexpr char kSaltPrefix[] = "kerlico/nitrogen/v3/root";
    uint8_t salt[sizeof(kSaltPrefix) - 1 + kCarrierLinkIdBytes]{};
    std::memcpy(salt, kSaltPrefix, sizeof(kSaltPrefix) - 1);
    std::memcpy(salt + sizeof(kSaltPrefix) - 1, cfg.link_id.data(), kCarrierLinkIdBytes);

    uint8_t prk[32]{};
    size_t prk_len = 0;
    bool ok = HKDF_extract(prk, &prk_len, EVP_sha256(), ikm, ikm_len, salt, sizeof(salt)) == 1 &&
              prk_len == 32;
    OPENSSL_cleanse(ikm, sizeof(ikm));
    if (!ok) {
        OPENSSL_cleanse(prk, sizeof(prk));
        error = "root key derivation failed";
        return false;
    }

    ok = HKDF_expand(cfg.root_key.data(), cfg.root_key.size(), EVP_sha256(), prk, 32,
                     reinterpret_cast<const uint8_t*>("root-key"), 8) == 1;
    OPENSSL_cleanse(prk, sizeof(prk));
    if (!ok) {
        error = "root key expansion failed";
        return false;
    }
    cfg.root_ready = true;
    return true;
}

// Derives per-connection handshake AEAD key, 24-bit header mask, outer-suffix key,
// and fresh one-time `LowEntropyTable` from `(root_key, preamble12, info)`.
bool derive_handshake_packet_keys(const std::array<uint8_t, 32>& root_key,
                                  const uint8_t preamble[kCarrierPreambleBytes],
                                  std::span<const uint8_t> info,
                                  bool low_entropy,
                                  uint8_t out_aead_key[32],
                                  uint32_t& out_hdr_mask24,
                                  uint8_t out_suffix_key[32],
                                  LowEntropyTable& out_codec) noexcept {
    uint8_t prk[32]{};
    size_t prk_len = 0;
    if (HKDF_extract(prk, &prk_len, EVP_sha256(), root_key.data(), root_key.size(), preamble,
                     kCarrierPreambleBytes) != 1 ||
        prk_len != 32) {
        OPENSSL_cleanse(prk, sizeof(prk));
        return false;
    }
    uint8_t mat[32 + 3 + 32 + 32]{};
    const bool ok =
        HKDF_expand(mat, sizeof(mat), EVP_sha256(), prk, 32, info.data(), info.size()) == 1;
    OPENSSL_cleanse(prk, sizeof(prk));
    if (!ok) {
        OPENSSL_cleanse(mat, sizeof(mat));
        return false;
    }
    std::memcpy(out_aead_key, mat, 32);
    out_hdr_mask24 = read_be24(mat + 32);
    if (low_entropy) {
        std::array<uint8_t, 32> ck{};
        std::memcpy(ck.data(), mat + 35, 32);
        out_codec.init_keyed(ck);
        OPENSSL_cleanse(ck.data(), ck.size());
    }
    std::memcpy(out_suffix_key, mat + 67, 32);
    OPENSSL_cleanse(mat, sizeof(mat));
    return true;
}

void derive_authenticated_handshake_suffix(const uint8_t suffix_key[32],
                                           bool low_entropy,
                                           size_t len,
                                           uint8_t* out) noexcept {
    if (len == 0) return;
    const uint8_t zeros[128]{};
    const uint8_t nonce[12]{};
    CRYPTO_chacha_20(out, zeros, len, suffix_key, nonce, 0);
    if (low_entropy) {
        for (size_t i = 0; i < len; ++i) {
            out[i] = kPrintableSuffixAlphabet[out[i] & 0x3Fu];
        }
    }
}

bool read_exact_blocking(InboundStream& io, uint8_t* dst, size_t n, std::string& error) {
    size_t got = 0;
    while (got < n) {
        try {
            const size_t r = io.read(dst + got, n - got);
            if (r == 0) {
                error = "unexpected EOF";
                return false;
            }
            got += r;
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            error = "handshake read error";
            return false;
        }
    }
    return true;
}

bool write_all_blocking(InboundStream& io, std::span<const uint8_t> data, std::string& error) {
    size_t sent = 0;
    while (sent < data.size()) {
        try {
            const size_t w = io.write(data.data() + sent, data.size() - sent);
            if (w == 0) {
                int wfd = io.splice_write_fd();
                if (wfd >= 0) {
                    pollfd pfd{wfd, POLLOUT, 0};
                    (void)::poll(&pfd, 1, 10);
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                continue;
            }
            sent += w;
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) {
                int wfd = io.splice_write_fd();
                if (wfd >= 0) {
                    pollfd pfd{wfd, POLLOUT, 0};
                    (void)::poll(&pfd, 1, 10);
                } else {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
                continue;
            }
            error = "handshake write error";
            return false;
        }
    }
    return true;
}

// Splits initial handshake message into 2 or 3 non-8-byte-aligned back-to-back TCP writes
// (zero artificial sleep stall) when `fragment == true` so stateless single-segment filters
// never observe a fixed first-write size template.
bool write_handshake_segmented(InboundStream& io,
                               std::span<const uint8_t> data,
                               bool fragment,
                               std::string& error) {
    if (!fragment || data.size() < 96) {
        return write_all_blocking(io, data, error);
    }
    const bool three_parts = (fast_random_bounded(1) == 1) && (data.size() >= 140);
    size_t c1 = 19 + fast_random_bounded(34);  // 19..53 B
    if ((c1 & 7u) == 0) ++c1;
    if (!three_parts) {
        if (!write_all_blocking(io, data.subspan(0, c1), error)) return false;
        return write_all_blocking(io, data.subspan(c1), error);
    }
    size_t c2 = 25 + fast_random_bounded(42);  // 25..67 B
    if ((c2 & 7u) == 0) ++c2;
    if (c1 + c2 + 17 >= data.size()) {
        if (!write_all_blocking(io, data.subspan(0, c1), error)) return false;
        return write_all_blocking(io, data.subspan(c1), error);
    }
    if (!write_all_blocking(io, data.subspan(0, c1), error)) return false;
    if (!write_all_blocking(io, data.subspan(c1, c2), error)) return false;
    return write_all_blocking(io, data.subspan(c1 + c2), error);
}

// Silently drains an unauthenticated / replayed / malformed connection without sending
// a single byte back, returning immediately if the peer closes (`EOF`) or on deadline.
void silent_drain_probe(InboundStream& io, uint32_t max_tarpit_ms) noexcept {
    if (max_tarpit_ms == 0) return;
    const int rfd = io.splice_read_fd();
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(max_tarpit_ms);
    uint8_t discard[512];
    while (std::chrono::steady_clock::now() < deadline) {
        if (rfd >= 0) {
            const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    deadline - std::chrono::steady_clock::now())
                                    .count();
            if (rem_ms <= 0) break;
            pollfd pfd{rfd, POLLIN, 0};
            const int rc = ::poll(&pfd, 1, static_cast<int>(std::min<int64_t>(rem_ms, 50)));
            if (rc == 0) continue;
            if (rc < 0) break;
        }
        try {
            const size_t n = io.read(discard, sizeof(discard));
            if (n == 0) break;
        } catch (...) {
            break;
        }
    }
}

uint8_t choose_aligned_handshake_inner_pad(size_t fixed_body_before_pad,
                                           bool low_entropy) noexcept {
    const uint8_t target = static_cast<uint8_t>(fast_random_bounded(60));
    if (!low_entropy) return target;
    const size_t aligned = round_up_multiple_of_15(fixed_body_before_pad + target);
    const size_t pad = aligned - fixed_body_before_pad;
    return static_cast<uint8_t>(std::min<size_t>(pad, kMaxHandshakeInnerPadBytes));
}

// Draws an exact multiple-of-8 span of outer handshake suffix lengths (`[36, 99]` = 64 values
// in `low_entropy` mode; `[0, 15]` = 16 values in direct mode) so `wire_len % 8` is uniform.
uint8_t choose_handshake_outer_suffix_len(bool low_entropy) noexcept {
    if (low_entropy) {
        return static_cast<uint8_t>(36u + fast_random_bounded(63u));  // 36..99 (64 consecutive ints)
    }
    return static_cast<uint8_t>(fast_random_bounded(15u));  // 0..15 (16 consecutive ints)
}

// Draws an outer suffix length for post-handshake data frames across a power-of-8-aligned
// span (`0 .. ((cap + 1) & ~7) - 1`, or `0..cap` if `cap < 7`) so `wire_len % 8` is uniform.
uint8_t choose_data_outer_suffix_len(bool low_entropy,
                                     uint8_t padding_max,
                                     size_t logical_bytes) noexcept {
    if (padding_max == 0) return 0;
    if (!low_entropy) {
        if (logical_bytes >= 512) return 0;
        const uint32_t cap = std::min<uint32_t>(padding_max, 15u);
        return static_cast<uint8_t>(fast_random_bounded(cap));
    }
    const uint32_t clamped = std::min<uint32_t>(padding_max, kCarrierMaxOuterSuffixBytes);
    const uint32_t aligned_count = (clamped + 1u) & ~7u;  // e.g. 31 -> 32 (`0..31`), 16 -> 16 (`0..15`)
    const uint32_t span_max = (aligned_count >= 8u) ? (aligned_count - 1u) : clamped;
    return static_cast<uint8_t>(fast_random_bounded(span_max));
}

bool derive_session_directions(const std::array<uint8_t, 32>& root_key,
                               const uint8_t ee[32],
                               const uint8_t nonce_i[16],
                               const uint8_t nonce_r[16],
                               CarrierCipher cipher,
                               bool low_entropy,
                               bool is_initiator,
                               uint8_t out_confirm[16],
                               CarrierHandshakeOutput& hs_out) noexcept {
    uint8_t ikm[64]{};
    std::memcpy(ikm, ee, 32);
    std::memcpy(ikm + 32, nonce_i, 16);
    std::memcpy(ikm + 48, nonce_r, 16);

    uint8_t prk[32]{};
    size_t prk_len = 0;
    bool ok = HKDF_extract(prk, &prk_len, EVP_sha256(), ikm, sizeof(ikm), root_key.data(),
                           root_key.size()) == 1 &&
              prk_len == 32;
    OPENSSL_cleanse(ikm, sizeof(ikm));
    if (!ok) {
        OPENSSL_cleanse(prk, sizeof(prk));
        return false;
    }

    uint8_t i2r_mat[96]{};
    uint8_t r2i_mat[96]{};
    ok = HKDF_expand(out_confirm, 16, EVP_sha256(), prk, 32,
                     reinterpret_cast<const uint8_t*>("m2-confirm"), 10) == 1 &&
         HKDF_expand(i2r_mat, sizeof(i2r_mat), EVP_sha256(), prk, 32,
                     reinterpret_cast<const uint8_t*>("i2r-transport"), 13) == 1 &&
         HKDF_expand(r2i_mat, sizeof(r2i_mat), EVP_sha256(), prk, 32,
                     reinterpret_cast<const uint8_t*>("r2i-transport"), 13) == 1 &&
         HKDF_expand(hs_out.transcript_id.data(), hs_out.transcript_id.size(), EVP_sha256(), prk,
                     32, reinterpret_cast<const uint8_t*>("transcript-id"), 13) == 1;
    OPENSSL_cleanse(prk, sizeof(prk));
    if (!ok) {
        OPENSSL_cleanse(i2r_mat, sizeof(i2r_mat));
        OPENSSL_cleanse(r2i_mat, sizeof(r2i_mat));
        return false;
    }

    auto slice32 = [](const uint8_t* p) {
        std::array<uint8_t, 32> a{};
        std::memcpy(a.data(), p, 32);
        return a;
    };

    const uint8_t* tx_m = is_initiator ? i2r_mat : r2i_mat;
    const uint8_t* rx_m = is_initiator ? r2i_mat : i2r_mat;
    auto tx_aead = slice32(tx_m);
    auto tx_mask = slice32(tx_m + 32);
    auto tx_codec = slice32(tx_m + 64);
    auto rx_aead = slice32(rx_m);
    auto rx_mask = slice32(rx_m + 32);
    auto rx_codec = slice32(rx_m + 64);

    ok = hs_out.tx.init(cipher, tx_aead, tx_mask, tx_codec, low_entropy) &&
         hs_out.rx.init(cipher, rx_aead, rx_mask, rx_codec, low_entropy);

    OPENSSL_cleanse(tx_aead.data(), 32);
    OPENSSL_cleanse(tx_mask.data(), 32);
    OPENSSL_cleanse(tx_codec.data(), 32);
    OPENSSL_cleanse(rx_aead.data(), 32);
    OPENSSL_cleanse(rx_mask.data(), 32);
    OPENSSL_cleanse(rx_codec.data(), 32);
    OPENSSL_cleanse(i2r_mat, sizeof(i2r_mat));
    OPENSSL_cleanse(r2i_mat, sizeof(r2i_mat));
    return ok;
}

}  // namespace

// ---------------------------------------------------------------- Helpers ---

bool parse_link_id_hex(std::string_view hex,
                       std::array<uint8_t, kCarrierLinkIdBytes>& out) noexcept {
    if (hex.size() != 2 * kCarrierLinkIdBytes) return false;
    for (size_t i = 0; i < kCarrierLinkIdBytes; ++i) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool decode_canonical_base64_32(std::string_view text,
                                std::array<uint8_t, kCarrierKeyBytes>& out) noexcept {
    if (text.size() != 44 || text[43] != '=') return false;
    int vals[43];
    for (size_t i = 0; i < 43; ++i) {
        vals[i] = b64_sextet(text[i]);
        if (vals[i] < 0) return false;
    }
    if ((vals[42] & 0x03) != 0) return false;

    size_t out_pos = 0;
    for (size_t g = 0; g < 10; ++g) {
        const uint32_t acc = (uint32_t(vals[4 * g]) << 18) | (uint32_t(vals[4 * g + 1]) << 12) |
                             (uint32_t(vals[4 * g + 2]) << 6) | uint32_t(vals[4 * g + 3]);
        out[out_pos++] = static_cast<uint8_t>((acc >> 16) & 0xFFu);
        out[out_pos++] = static_cast<uint8_t>((acc >> 8) & 0xFFu);
        out[out_pos++] = static_cast<uint8_t>(acc & 0xFFu);
    }
    const uint32_t tail =
        (uint32_t(vals[40]) << 12) | (uint32_t(vals[41]) << 6) | uint32_t(vals[42]);
    out[out_pos++] = static_cast<uint8_t>((tail >> 10) & 0xFFu);
    out[out_pos++] = static_cast<uint8_t>((tail >> 2) & 0xFFu);
    return out_pos == kCarrierKeyBytes;
}

std::string encode_base64_32(const std::array<uint8_t, kCarrierKeyBytes>& bytes) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out(44, '=');
    size_t in_pos = 0;
    size_t out_pos = 0;
    for (size_t g = 0; g < 10; ++g) {
        const uint32_t acc = (uint32_t(bytes[in_pos]) << 16) | (uint32_t(bytes[in_pos + 1]) << 8) |
                             uint32_t(bytes[in_pos + 2]);
        in_pos += 3;
        out[out_pos++] = kTable[(acc >> 18) & 0x3Fu];
        out[out_pos++] = kTable[(acc >> 12) & 0x3Fu];
        out[out_pos++] = kTable[(acc >> 6) & 0x3Fu];
        out[out_pos++] = kTable[acc & 0x3Fu];
    }
    const uint32_t tail = (uint32_t(bytes[30]) << 10) | (uint32_t(bytes[31]) << 2);
    out[out_pos++] = kTable[(tail >> 12) & 0x3Fu];
    out[out_pos++] = kTable[(tail >> 6) & 0x3Fu];
    out[out_pos++] = kTable[tail & 0x3Fu];
    return out;
}

bool load_secret_key_file_32(const std::string& link_name,
                             const char* field_name,
                             const std::string& path,
                             std::array<uint8_t, kCarrierKeyBytes>& out,
                             std::string& error) {
    const std::string prefix = "link " + link_name + ": " + field_name + " ";
    if (path.empty()) {
        error = prefix + "path is empty";
        return false;
    }

    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        error = prefix + "cannot be opened";
        return false;
    }

    struct FdGuard {
        int fd;
        ~FdGuard() {
            if (fd >= 0) ::close(fd);
        }
    } guard{fd};

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        error = prefix + "must be a regular file";
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        error = prefix + "has insecure file permissions (group/other access must be 0)";
        return false;
    }

    char buf[64]{};
    ssize_t total = 0;
    while (total < static_cast<ssize_t>(sizeof(buf))) {
        const ssize_t n = ::read(fd, buf + total, sizeof(buf) - static_cast<size_t>(total));
        if (n < 0) {
            if (errno == EINTR) continue;
            OPENSSL_cleanse(buf, sizeof(buf));
            error = prefix + "read failed";
            return false;
        }
        if (n == 0) break;
        total += n;
    }

    std::string_view sv(buf, static_cast<size_t>(total));
    if (!sv.empty() && sv.back() == '\n') {
        sv.remove_suffix(1);
    }

    bool ok = decode_canonical_base64_32(sv, out);
    OPENSSL_cleanse(buf, sizeof(buf));
    if (!ok) {
        OPENSSL_cleanse(out.data(), out.size());
        error = prefix + "does not contain a canonical 44-character Base64 32-byte key";
        return false;
    }
    if (is_all_zero_32(out)) {
        OPENSSL_cleanse(out.data(), out.size());
        error = prefix + "must not be an all-zero key";
        return false;
    }
    return true;
}

void derive_x25519_public(const std::array<uint8_t, kCarrierKeyBytes>& private_key,
                          std::array<uint8_t, kCarrierKeyBytes>& public_out) noexcept {
    X25519_public_from_private(public_out.data(), private_key.data());
}

// ------------------------------------------------------ CarrierReplayCache ---

bool CarrierReplayCache::check_and_insert(
    const std::array<uint8_t, kCarrierHandshakeNonceBytes>& nonce,
    int64_t ts_sec,
    int64_t now_sec) {
    const int64_t diff = (now_sec >= ts_sec) ? (now_sec - ts_sec) : (ts_sec - now_sec);
    if (diff > kCarrierReplayWindowSec) return false;

    const int64_t bucket_id = now_sec / kCarrierReplayWindowSec;
    std::lock_guard<std::mutex> lock(mu_);
    if (bucket_id != current_bucket_id_) {
        if (bucket_id == current_bucket_id_ + 1) {
            prev_bucket_ = std::move(curr_bucket_);
        } else {
            prev_bucket_.clear();
        }
        curr_bucket_.clear();
        current_bucket_id_ = bucket_id;
    }

    for (const auto& seen : curr_bucket_) {
        if (CRYPTO_memcmp(seen.data(), nonce.data(), nonce.size()) == 0) return false;
    }
    for (const auto& seen : prev_bucket_) {
        if (CRYPTO_memcmp(seen.data(), nonce.data(), nonce.size()) == 0) return false;
    }
    if (curr_bucket_.size() >= kBucketCapacity) {
        prev_bucket_ = std::move(curr_bucket_);
        curr_bucket_.clear();
    }
    curr_bucket_.push_back(nonce);
    return true;
}

// ------------------------------------------------------- CarrierLinkConfig ---

CarrierLinkConfig::~CarrierLinkConfig() {
    OPENSSL_cleanse(local_static_private.data(), local_static_private.size());
    OPENSSL_cleanse(psk.data(), psk.size());
    OPENSSL_cleanse(root_key.data(), root_key.size());
}

bool parse_and_validate_carrier_settings(const std::string& link_name,
                                         bool has_via,
                                         const nlohmann::json& settings,
                                         CarrierLinkConfig& out,
                                         std::string& error,
                                         bool load_files) {
    const std::string prefix = "link " + link_name + ": ";
    if (!settings.is_object()) {
        error = prefix + "settings must be a JSON object";
        return false;
    }

    for (auto it = settings.begin(); it != settings.end(); ++it) {
        const std::string& k = it.key();
        if (k != "linkId" && k != "privateKeyFile" && k != "peerPublicKey" && k != "pskFile" &&
            k != "cipher" && k != "rekeySeconds" && k != "lowEntropy" && k != "paddingMax" &&
            k != "reliability" && k != "allowFrom") {
            error = prefix + "unknown or forbidden setting '" + k + "'";
            return false;
        }
    }

    out = CarrierLinkConfig{};
    out.padding_max = has_via ? 16 : 64;

    if (!settings.contains("linkId") || !settings["linkId"].is_string() ||
        !parse_link_id_hex(settings["linkId"].get<std::string>(), out.link_id)) {
        error = prefix + "linkId must be a 32-digit hexadecimal string";
        return false;
    }

    const bool has_priv = settings.contains("privateKeyFile");
    const bool has_pub = settings.contains("peerPublicKey");
    if (has_priv != has_pub) {
        error = prefix + "privateKeyFile and peerPublicKey must be specified together";
        return false;
    }
    out.has_static_keys = has_priv && has_pub;

    std::string priv_path;
    if (out.has_static_keys) {
        if (!settings["privateKeyFile"].is_string() ||
            settings["privateKeyFile"].get<std::string>().empty()) {
            error = prefix + "privateKeyFile must be a non-empty file path";
            return false;
        }
        priv_path = settings["privateKeyFile"].get<std::string>();

        if (!settings["peerPublicKey"].is_string() ||
            !decode_canonical_base64_32(settings["peerPublicKey"].get<std::string>(),
                                        out.peer_static_public) ||
            is_all_zero_32(out.peer_static_public)) {
            error =
                prefix + "peerPublicKey must be a canonical non-zero 44-character Base64 32-byte key";
            return false;
        }
    }

    std::string psk_path;
    if (settings.contains("pskFile")) {
        if (!settings["pskFile"].is_string() || settings["pskFile"].get<std::string>().empty()) {
            error = prefix + "pskFile must be a non-empty file path";
            return false;
        }
        psk_path = settings["pskFile"].get<std::string>();
        out.has_psk = true;
    }

    if (!out.has_static_keys && !out.has_psk) {
        error = prefix + "requires pskFile and/or privateKeyFile + peerPublicKey";
        return false;
    }

    if (settings.contains("cipher")) {
        if (!settings["cipher"].is_string()) {
            error = prefix + "cipher must be a string";
            return false;
        }
        const std::string c = settings["cipher"].get<std::string>();
        if (c == "aes-256-gcm") {
            out.cipher = CarrierCipher::Aes256Gcm;
        } else if (c == "chacha20-poly1305") {
            out.cipher = CarrierCipher::ChaCha20Poly1305;
        } else {
            error = prefix + "cipher must be 'aes-256-gcm' or 'chacha20-poly1305'";
            return false;
        }
    }

    if (settings.contains("lowEntropy")) {
        if (!settings["lowEntropy"].is_boolean()) {
            error = prefix + "lowEntropy must be a boolean";
            return false;
        }
        out.low_entropy = settings["lowEntropy"].get<bool>();
    }

    if (settings.contains("paddingMax")) {
        const auto& pm = settings["paddingMax"];
        uint64_t val = 0;
        bool valid_int = false;
        if (pm.is_number_unsigned()) {
            val = pm.get<uint64_t>();
            valid_int = true;
        } else if (pm.is_number_integer()) {
            const int64_t s = pm.get<int64_t>();
            if (s >= 0) {
                val = static_cast<uint64_t>(s);
                valid_int = true;
            }
        }
        if (!valid_int || val > 255) {
            error = prefix + "paddingMax must be an integer in 0..255";
            return false;
        }
        out.padding_max = static_cast<uint8_t>(val);
    }

    if (settings.contains("rekeySeconds")) {
        const auto& rs = settings["rekeySeconds"];
        uint64_t val = 0;
        bool valid_int = false;
        if (rs.is_number_unsigned()) {
            val = rs.get<uint64_t>();
            valid_int = true;
        } else if (rs.is_number_integer()) {
            const int64_t s = rs.get<int64_t>();
            if (s > 0) {
                val = static_cast<uint64_t>(s);
                valid_int = true;
            }
        } else if (rs.is_number_float()) {
            const double d = rs.get<double>();
            if (std::isfinite(d) && d >= 1.0 && d <= 604800.0 && std::floor(d) == d) {
                val = static_cast<uint64_t>(d);
                valid_int = true;
            }
        }
        if (!valid_int || val < 1 || val > 604800) {
            error = prefix + "rekeySeconds must be an integer in 1..604800";
            return false;
        }
        out.rekey_seconds = static_cast<uint32_t>(val);
    }

    if (load_files) {
        if (out.has_static_keys) {
            if (!load_secret_key_file_32(link_name, "privateKeyFile", priv_path,
                                         out.local_static_private, error)) {
                return false;
            }
            derive_x25519_public(out.local_static_private, out.local_static_public);
            if (CRYPTO_memcmp(out.local_static_public.data(), out.peer_static_public.data(),
                              kCarrierKeyBytes) == 0) {
                out = CarrierLinkConfig{};
                error = prefix + "peerPublicKey matches local privateKeyFile (self-pin rejected)";
                return false;
            }
        }
        if (out.has_psk) {
            if (!load_secret_key_file_32(link_name, "pskFile", psk_path, out.psk, error)) {
                out = CarrierLinkConfig{};
                return false;
            }
        }
        std::string rerr;
        if (!derive_pre_handshake_root(out, rerr)) {
            out = CarrierLinkConfig{};
            error = prefix + rerr;
            return false;
        }
        out.replay_cache = std::make_shared<CarrierReplayCache>();
    }

    return true;
}

// --------------------------------------------------- CarrierDirectionState ---

CarrierDirectionState::CarrierDirectionState() noexcept {
    EVP_AEAD_CTX_zero(&ctx_);
}

CarrierDirectionState::~CarrierDirectionState() {
    reset();
}

CarrierDirectionState::CarrierDirectionState(CarrierDirectionState&& other) noexcept {
    EVP_AEAD_CTX_zero(&ctx_);
    *this = std::move(other);
}

CarrierDirectionState& CarrierDirectionState::operator=(CarrierDirectionState&& other) noexcept {
    if (this == &other) return *this;
    reset();
    if (other.initialized_) {
        (void)init(other.cipher_, other.aead_key_, other.mask_key_,
                   std::array<uint8_t, 32>{}, other.low_entropy_);
        codec_ = other.codec_;
        mask_buf_ = other.mask_buf_;
        mask_block_counter_ = other.mask_block_counter_;
        mask_pos_ = other.mask_pos_;
        counter_.store(other.counter_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        other.reset();
    }
    return *this;
}

bool CarrierDirectionState::init(CarrierCipher cipher,
                                 const std::array<uint8_t, kCarrierKeyBytes>& aead_key,
                                 const std::array<uint8_t, kCarrierKeyBytes>& hdr_mask_key,
                                 const std::array<uint8_t, kCarrierKeyBytes>& codec_key,
                                 bool low_entropy) noexcept {
    reset();
    if (EVP_AEAD_CTX_init(&ctx_, select_evp_aead(cipher), aead_key.data(), aead_key.size(),
                          kCarrierTagBytes, nullptr) != 1) {
        EVP_AEAD_CTX_zero(&ctx_);
        return false;
    }
    aead_key_ = aead_key;
    mask_key_ = hdr_mask_key;
    cipher_ = cipher;
    low_entropy_ = low_entropy;
    mask_block_counter_ = 0;
    mask_pos_ = mask_buf_.size();
    counter_.store(0, std::memory_order_relaxed);
    if (low_entropy_) {
        codec_.init_keyed(codec_key);
    }
    initialized_ = true;
    return true;
}

void CarrierDirectionState::reset() noexcept {
    if (initialized_) {
        EVP_AEAD_CTX_cleanup(&ctx_);
        initialized_ = false;
    }
    EVP_AEAD_CTX_zero(&ctx_);
    OPENSSL_cleanse(aead_key_.data(), aead_key_.size());
    OPENSSL_cleanse(mask_key_.data(), mask_key_.size());
    OPENSSL_cleanse(mask_buf_.data(), mask_buf_.size());
    codec_.cleanse();
    mask_block_counter_ = 0;
    mask_pos_ = mask_buf_.size();
    counter_.store(0, std::memory_order_relaxed);
}

void CarrierDirectionState::refill_mask_block() noexcept {
    const uint8_t zeros[576]{};
    uint8_t nonce[12]{};
    write_le64(nonce, mask_block_counter_++);
    CRYPTO_chacha_20(mask_buf_.data(), zeros, sizeof(zeros), mask_key_.data(), nonce, 0);
    mask_pos_ = 0;
}

uint32_t CarrierDirectionState::peek_header_mask24() noexcept {
    if (mask_pos_ + kCarrierHeaderBytes > mask_buf_.size()) {
        refill_mask_block();
    }
    return read_be24(mask_buf_.data() + mask_pos_);
}

uint32_t CarrierDirectionState::consume_header_mask24() noexcept {
    const uint32_t m = peek_header_mask24();
    mask_pos_ += kCarrierHeaderBytes;
    return m;
}

bool CarrierDirectionState::seal(std::span<const uint8_t, kCarrierHeaderBytes> masked_hdr_ad,
                                 std::span<const uint8_t> plaintext,
                                 std::span<uint8_t> out_ciphertext_and_tag) noexcept {
    if (!initialized_) return false;
    const uint64_t n = counter_.load(std::memory_order_relaxed);
    if (n >= kCarrierHardFrameLimit) return false;
    if (out_ciphertext_and_tag.size() != plaintext.size() + kCarrierTagBytes) return false;

    uint8_t nonce[12];
    build_aead_nonce(cipher_, n, nonce);
    size_t out_len = 0;
    if (EVP_AEAD_CTX_seal(&ctx_, out_ciphertext_and_tag.data(), &out_len,
                          out_ciphertext_and_tag.size(), nonce, sizeof(nonce), plaintext.data(),
                          plaintext.size(), masked_hdr_ad.data(), masked_hdr_ad.size()) != 1 ||
        out_len != out_ciphertext_and_tag.size()) {
        return false;
    }
    counter_.store(n + 1, std::memory_order_relaxed);
    return true;
}

bool CarrierDirectionState::open(std::span<const uint8_t, kCarrierHeaderBytes> masked_hdr_ad,
                                 std::span<const uint8_t> ciphertext_and_tag,
                                 std::span<uint8_t> out_plaintext) noexcept {
    if (!initialized_) return false;
    const uint64_t n = counter_.load(std::memory_order_relaxed);
    if (n >= kCarrierHardFrameLimit) return false;
    if (ciphertext_and_tag.size() < kCarrierTagBytes ||
        out_plaintext.size() != ciphertext_and_tag.size() - kCarrierTagBytes) {
        return false;
    }

    uint8_t nonce[12];
    build_aead_nonce(cipher_, n, nonce);
    size_t out_len = 0;
    if (EVP_AEAD_CTX_open(&ctx_, out_plaintext.data(), &out_len, out_plaintext.size(), nonce,
                          sizeof(nonce), ciphertext_and_tag.data(), ciphertext_and_tag.size(),
                          masked_hdr_ad.data(), masked_hdr_ad.size()) != 1 ||
        out_len != out_plaintext.size()) {
        return false;
    }
    counter_.store(n + 1, std::memory_order_relaxed);
    return true;
}

// ---------------------------------------------------------- CarrierSession ---

CarrierSession::CarrierSession() noexcept = default;

CarrierSession::CarrierSession(CarrierHandshakeOutput&& hs) noexcept {
    adopt(std::move(hs));
}

CarrierSession::~CarrierSession() {
    if (!tx_plain_scratch_.empty()) {
        OPENSSL_cleanse(tx_plain_scratch_.data(), tx_plain_scratch_.size());
    }
    if (!rx_plain_scratch_.empty()) {
        OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
    }
    for (auto& rec : rx_unpacked_queue_) {
        if (!rec.body.empty()) OPENSSL_cleanse(rec.body.data(), rec.body.size());
    }
}

CarrierSession::CarrierSession(CarrierSession&& other) noexcept {
    *this = std::move(other);
}

CarrierSession& CarrierSession::operator=(CarrierSession&& other) noexcept {
    if (this == &other) return *this;
    tx_ = std::move(other.tx_);
    rx_ = std::move(other.rx_);
    transcript_id_ = other.transcript_id_;
    padding_max_ = other.padding_max_;
    activated_ns_ = other.activated_ns_;
    last_rx_authenticated_ns_.store(
        other.last_rx_authenticated_ns_.load(std::memory_order_relaxed),
        std::memory_order_relaxed);
    tx_plain_scratch_ = std::move(other.tx_plain_scratch_);
    tx_raw_scratch_ = std::move(other.tx_raw_scratch_);
    pending_tx_wire_ = std::move(other.pending_tx_wire_);
    pending_tx_offset_ = other.pending_tx_offset_;
    rx_stream_buf_ = std::move(other.rx_stream_buf_);
    rx_stream_head_ = other.rx_stream_head_;
    rx_raw_scratch_ = std::move(other.rx_raw_scratch_);
    rx_plain_scratch_ = std::move(other.rx_plain_scratch_);
    rx_unpacked_queue_ = std::move(other.rx_unpacked_queue_);
    other.pending_tx_offset_ = 0;
    other.rx_stream_head_ = 0;
    return *this;
}

void CarrierSession::adopt(CarrierHandshakeOutput&& hs) noexcept {
    tx_ = std::move(hs.tx);
    rx_ = std::move(hs.rx);
    transcript_id_ = hs.transcript_id;
    padding_max_ = hs.padding_max;
    const int64_t now = steady_now_ns();
    activated_ns_ = now;
    last_rx_authenticated_ns_.store(now, std::memory_order_relaxed);
    pending_tx_wire_.clear();
    pending_tx_offset_ = 0;
    rx_stream_buf_.clear();
    rx_stream_head_ = 0;
    rx_unpacked_queue_.clear();
}

bool CarrierSession::seal_batch(std::span<const LogicalRecordView> records,
                                std::vector<uint8_t>& wire_out,
                                std::string& error) {
    if (records.empty()) {
        error = "cannot seal empty batch";
        return false;
    }

    size_t logical_bytes = 0;
    for (const auto& r : records) {
        if (r.kind == kRecordPadEnd || r.body.size() > kCarrierMaxSubRecordBodyBytes) {
            error = "invalid logical record kind or size";
            return false;
        }
        logical_bytes += 3 + r.body.size();
    }
    if (logical_bytes > kCarrierMaxPlaintextBytes) {
        error = "batch exceeds maximum frame size";
        return false;
    }

    // Apply random inner jitter on small frames (< 512 B) and an outer 1-byte-granularity
    // printable-ASCII suffix across a multiple-of-8 length span so neither small packets
    // nor full 16 KiB batches exhibit mod-8 or mod-17 wire alignment.
    size_t extra_inner_pad = 0;
    if (padding_max_ > 0 && logical_bytes < 512) {
        const uint32_t cap = static_cast<uint32_t>(
            std::min<size_t>(padding_max_, kCarrierMaxPlaintextBytes - logical_bytes));
        if (cap > 0) {
            extra_inner_pad = fast_random_bounded(cap);
        }
    }

    constexpr size_t kFrameOverhead = kCarrierHeaderBytes + kCarrierTagBytes;  // 19 B
    size_t plain_len = logical_bytes + extra_inner_pad;
    if (tx_.low_entropy()) {
        const size_t aligned_raw = round_up_multiple_of_15(plain_len + kFrameOverhead);
        plain_len = aligned_raw - kFrameOverhead;
        if (plain_len > kCarrierMaxPlaintextBytes) {
            const size_t min_aligned_raw = round_up_multiple_of_15(logical_bytes + kFrameOverhead);
            plain_len = min_aligned_raw - kFrameOverhead;
            if (plain_len > kCarrierMaxPlaintextBytes) {
                error = "aligned batch exceeds maximum frame size";
                return false;
            }
        }
    }

    const uint8_t outer_suffix_len =
        choose_data_outer_suffix_len(tx_.low_entropy(), padding_max_, logical_bytes);

    tx_plain_scratch_.resize(plain_len);
    size_t pos = 0;
    for (const auto& r : records) {
        tx_plain_scratch_[pos++] = r.kind;
        write_be16(tx_plain_scratch_.data() + pos, static_cast<uint16_t>(r.body.size()));
        pos += 2;
        if (!r.body.empty()) {
            std::memcpy(tx_plain_scratch_.data() + pos, r.body.data(), r.body.size());
            pos += r.body.size();
        }
    }
    if (pos < plain_len) {
        tx_plain_scratch_[pos++] = kRecordPadEnd;
        if (pos < plain_len) {
            fast_random_bytes(tx_plain_scratch_.data() + pos, plain_len - pos);
        }
    }

    const size_t raw_frame_len = kFrameOverhead + plain_len;
    tx_raw_scratch_.resize(raw_frame_len);
    const uint64_t frame_seq = tx_.counter();
    const uint32_t hdr24 = (static_cast<uint32_t>(plain_len) & 0x7FFFu) |
                           ((static_cast<uint32_t>(outer_suffix_len) & 0x1Fu) << 15) |
                           (kDataHdrCheckNibble << 20);
    const uint32_t masked_hdr24 = hdr24 ^ tx_.consume_header_mask24();
    write_be24(tx_raw_scratch_.data(), masked_hdr24);

    const std::span<const uint8_t, kCarrierHeaderBytes> ad(tx_raw_scratch_.data(),
                                                           kCarrierHeaderBytes);
    const bool sealed = tx_.seal(ad, tx_plain_scratch_,
                                 std::span<uint8_t>(tx_raw_scratch_.data() + kCarrierHeaderBytes,
                                                    plain_len + kCarrierTagBytes));
    OPENSSL_cleanse(tx_plain_scratch_.data(), tx_plain_scratch_.size());
    if (!sealed) {
        error = "carrier AEAD seal failed or frame budget exhausted";
        return false;
    }

    if (tx_.low_entropy()) {
        const size_t groups = raw_frame_len / kLowEntropyRawGroupBytes;
        const size_t body_wire_len = groups * kLowEntropyWireGroupBytes;
        wire_out.resize(body_wire_len + outer_suffix_len);
        tx_.codec().encode_groups(frame_seq, 0, tx_raw_scratch_.data(), groups, wire_out.data());
        if (outer_suffix_len > 0) {
            fill_printable_suffix(wire_out.data() + body_wire_len, outer_suffix_len);
        }
    } else {
        wire_out.resize(raw_frame_len + outer_suffix_len);
        std::memcpy(wire_out.data(), tx_raw_scratch_.data(), raw_frame_len);
        if (outer_suffix_len > 0) {
            fast_random_bytes(wire_out.data() + raw_frame_len, outer_suffix_len);
        }
    }
    return true;
}

CarrierWriteStatus CarrierSession::flush_pending_tx(InboundStream& io, std::string& error) {
    while (pending_tx_offset_ < pending_tx_wire_.size()) {
        const uint8_t* ptr = pending_tx_wire_.data() + pending_tx_offset_;
        const size_t rem = pending_tx_wire_.size() - pending_tx_offset_;
        try {
            const size_t n = io.write(ptr, rem);
            if (n == 0) {
                return CarrierWriteStatus::Again;
            }
            pending_tx_offset_ += n;
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) {
                return CarrierWriteStatus::Again;
            }
            error = "carrier stream write failed";
            return CarrierWriteStatus::Error;
        }
    }
    pending_tx_wire_.clear();
    pending_tx_offset_ = 0;
    return CarrierWriteStatus::Ok;
}

CarrierWriteStatus CarrierSession::send_batch(InboundStream& io,
                                              std::span<const LogicalRecordView> records,
                                              size_t* wire_bytes_out,
                                              std::string& error) {
    if (has_pending_tx()) {
        const CarrierWriteStatus st = flush_pending_tx(io, error);
        if (st != CarrierWriteStatus::Ok) return st;
    }
    if (!seal_batch(records, pending_tx_wire_, error)) {
        pending_tx_wire_.clear();
        pending_tx_offset_ = 0;
        return CarrierWriteStatus::Error;
    }
    if (wire_bytes_out != nullptr) {
        *wire_bytes_out = pending_tx_wire_.size();
    }
    pending_tx_offset_ = 0;
    return flush_pending_tx(io, error);
}

CarrierWriteStatus CarrierSession::send_record(InboundStream& io,
                                               uint8_t kind,
                                               std::span<const uint8_t> body,
                                               size_t* wire_bytes_out,
                                               std::string& error) {
    const LogicalRecordView view{kind, body};
    return send_batch(io, std::span<const LogicalRecordView>(&view, 1), wire_bytes_out, error);
}

bool CarrierSession::fill_rx_bytes(InboundStream& io, size_t needed, std::string& error) {
    if (rx_stream_buf_.size() - rx_stream_head_ >= needed) return true;
    if (rx_stream_head_ > 0) {
        const size_t avail = rx_stream_buf_.size() - rx_stream_head_;
        if (avail > 0) {
            std::memmove(rx_stream_buf_.data(), rx_stream_buf_.data() + rx_stream_head_, avail);
        }
        rx_stream_buf_.resize(avail);
        rx_stream_head_ = 0;
    }

    uint8_t tmp[16384];
    while (rx_stream_buf_.size() < needed) {
        try {
            const size_t r = io.read(tmp, sizeof(tmp));
            if (r == 0) {
                error = "carrier stream EOF";
                return false;
            }
            rx_stream_buf_.insert(rx_stream_buf_.end(), tmp, tmp + r);
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            error = "carrier stream read failed";
            return false;
        }
    }
    return true;
}

bool CarrierSession::receive_record(InboundStream& io,
                                    uint8_t& kind_out,
                                    std::vector<uint8_t>& body_out,
                                    size_t* wire_bytes_out,
                                    std::string& error) {
    if (wire_bytes_out != nullptr) *wire_bytes_out = 0;

    if (!rx_unpacked_queue_.empty()) {
        DecodedLogicalRecord front = std::move(rx_unpacked_queue_.front());
        rx_unpacked_queue_.pop_front();
        kind_out = front.kind;
        body_out = std::move(front.body);
        return true;
    }

    const uint64_t frame_seq = rx_.counter();
    if (frame_seq >= kCarrierHardFrameLimit) {
        error = "carrier hard receive frame limit reached";
        return false;
    }

    constexpr size_t kFrameOverhead = kCarrierHeaderBytes + kCarrierTagBytes;  // 19 B
    size_t plain_len = 0;
    size_t outer_suffix_len = 0;
    size_t wire_frame_len = 0;
    size_t raw_frame_len = 0;

    if (rx_.low_entropy()) {
        if (!fill_rx_bytes(io, kLowEntropyWireGroupBytes, error)) return false;
        uint8_t first_raw[kLowEntropyRawGroupBytes];
        if (!rx_.codec().decode_groups(frame_seq, 0, rx_stream_buf_.data() + rx_stream_head_, 1,
                                       first_raw)) {
            error = "invalid low-entropy wire symbol";
            return false;
        }
        const uint32_t hdr24 = read_be24(first_raw) ^ rx_.peek_header_mask24();
        if (((hdr24 >> 20) & 0x0Fu) != kDataHdrCheckNibble) {
            error = "invalid carrier frame header check";
            return false;
        }
        plain_len = static_cast<size_t>(hdr24 & 0x7FFFu);
        outer_suffix_len = static_cast<size_t>((hdr24 >> 15) & 0x1Fu);
        raw_frame_len = plain_len + kFrameOverhead;
        if (plain_len < kCarrierMinPlaintextBytes || plain_len > kCarrierMaxPlaintextBytes ||
            (raw_frame_len % kLowEntropyRawGroupBytes) != 0) {
            error = "invalid decoded frame length";
            return false;
        }
        const size_t groups = raw_frame_len / kLowEntropyRawGroupBytes;
        const size_t body_wire_len = groups * kLowEntropyWireGroupBytes;
        wire_frame_len = body_wire_len + outer_suffix_len;
        if (!fill_rx_bytes(io, wire_frame_len, error)) return false;

        rx_raw_scratch_.resize(raw_frame_len);
        std::memcpy(rx_raw_scratch_.data(), first_raw, kLowEntropyRawGroupBytes);
        if (groups > 1 &&
            !rx_.codec().decode_groups(
                frame_seq, 1,
                rx_stream_buf_.data() + rx_stream_head_ + kLowEntropyWireGroupBytes, groups - 1,
                rx_raw_scratch_.data() + kLowEntropyRawGroupBytes)) {
            error = "invalid low-entropy payload symbol";
            return false;
        }
    } else {
        if (!fill_rx_bytes(io, kCarrierHeaderBytes, error)) return false;
        const uint32_t hdr24 =
            read_be24(rx_stream_buf_.data() + rx_stream_head_) ^ rx_.peek_header_mask24();
        if (((hdr24 >> 20) & 0x0Fu) != kDataHdrCheckNibble) {
            error = "invalid carrier frame header check";
            return false;
        }
        plain_len = static_cast<size_t>(hdr24 & 0x7FFFu);
        outer_suffix_len = static_cast<size_t>((hdr24 >> 15) & 0x1Fu);
        if (plain_len < kCarrierMinPlaintextBytes || plain_len > kCarrierMaxPlaintextBytes) {
            error = "invalid frame length";
            return false;
        }
        raw_frame_len = plain_len + kFrameOverhead;
        wire_frame_len = raw_frame_len + outer_suffix_len;
        if (!fill_rx_bytes(io, wire_frame_len, error)) return false;
        rx_raw_scratch_.assign(rx_stream_buf_.data() + rx_stream_head_,
                               rx_stream_buf_.data() + rx_stream_head_ + raw_frame_len);
    }

    rx_stream_head_ += wire_frame_len;
    if (rx_stream_head_ == rx_stream_buf_.size()) {
        rx_stream_buf_.clear();
        rx_stream_head_ = 0;
    }
    (void)rx_.consume_header_mask24();

    rx_plain_scratch_.resize(plain_len);
    const std::span<const uint8_t, kCarrierHeaderBytes> ad(rx_raw_scratch_.data(),
                                                           kCarrierHeaderBytes);
    if (!rx_.open(ad,
                  std::span<const uint8_t>(rx_raw_scratch_.data() + kCarrierHeaderBytes,
                                           plain_len + kCarrierTagBytes),
                  rx_plain_scratch_)) {
        OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
        error = "carrier AEAD authentication failed";
        return false;
    }

    last_rx_authenticated_ns_.store(steady_now_ns(), std::memory_order_relaxed);
    if (wire_bytes_out != nullptr) *wire_bytes_out = wire_frame_len;

    size_t pos = 0;
    while (pos < plain_len) {
        const uint8_t k = rx_plain_scratch_[pos];
        if (k == kRecordPadEnd) {
            break;
        }
        if (pos + 3 > plain_len) {
            OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
            rx_unpacked_queue_.clear();
            error = "truncated logical sub-record header";
            return false;
        }
        const size_t blen = read_be16(rx_plain_scratch_.data() + pos + 1);
        pos += 3;
        if (pos + blen > plain_len) {
            OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
            rx_unpacked_queue_.clear();
            error = "truncated logical sub-record body";
            return false;
        }
        DecodedLogicalRecord rec;
        rec.kind = k;
        rec.body.assign(rx_plain_scratch_.data() + pos, rx_plain_scratch_.data() + pos + blen);
        rx_unpacked_queue_.push_back(std::move(rec));
        pos += blen;
    }
    OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());

    if (rx_unpacked_queue_.empty()) {
        error = "batch frame contained zero logical records";
        return false;
    }

    DecodedLogicalRecord first = std::move(rx_unpacked_queue_.front());
    rx_unpacked_queue_.pop_front();
    kind_out = first.kind;
    body_out = std::move(first.body);
    return true;
}

// ------------------------------------------------------------ Handshakes ---

namespace {

bool seal_handshake_packet(const std::array<uint8_t, 32>& root_key,
                           CarrierCipher cipher,
                           bool low_entropy,
                           std::span<const uint8_t> kdf_info,
                           std::span<const uint8_t> plain_in,
                           uint8_t outer_suffix_len,
                           std::vector<uint8_t>& wire_out,
                           std::string& error) {
    uint8_t preamble[kCarrierPreambleBytes]{};
    generate_handshake_preamble(low_entropy, preamble);

    uint8_t aead_key[32]{};
    uint8_t suffix_key[32]{};
    uint32_t hdr_mask24 = 0;
    LowEntropyTable hs_codec;
    if (!derive_handshake_packet_keys(root_key, preamble, kdf_info, low_entropy, aead_key,
                                      hdr_mask24, suffix_key, hs_codec)) {
        OPENSSL_cleanse(aead_key, sizeof(aead_key));
        OPENSSL_cleanse(suffix_key, sizeof(suffix_key));
        hs_codec.cleanse();
        error = "handshake key derivation failed";
        return false;
    }

    const uint32_t hdr24 = (static_cast<uint32_t>(plain_in.size()) & 0x7FFFu) |
                           ((static_cast<uint32_t>(outer_suffix_len) & 0x7Fu) << 15) |
                           (kHsHdrCheckBits << 22);
    const size_t raw_body_len = kHsBodyOverhead + plain_in.size();
    std::vector<uint8_t> raw_body(raw_body_len);
    write_be24(raw_body.data(), hdr24 ^ hdr_mask24);

    uint8_t ad[kCarrierPreambleBytes + kCarrierHeaderBytes]{};
    std::memcpy(ad, preamble, kCarrierPreambleBytes);
    std::memcpy(ad + kCarrierPreambleBytes, raw_body.data(), kCarrierHeaderBytes);

    const bool ok = one_shot_aead_seal(
        cipher, aead_key, ad, plain_in,
        std::span<uint8_t>(raw_body.data() + kCarrierHeaderBytes,
                           plain_in.size() + kCarrierTagBytes));
    OPENSSL_cleanse(aead_key, sizeof(aead_key));
    if (!ok) {
        OPENSSL_cleanse(suffix_key, sizeof(suffix_key));
        hs_codec.cleanse();
        error = "handshake AEAD seal failed";
        return false;
    }

    if (low_entropy) {
        const size_t groups = raw_body_len / kLowEntropyRawGroupBytes;
        const size_t enc_len = groups * kLowEntropyWireGroupBytes;
        wire_out.resize(kCarrierPreambleBytes + enc_len + outer_suffix_len);
        std::memcpy(wire_out.data(), preamble, kCarrierPreambleBytes);
        hs_codec.encode_groups(0, 0, raw_body.data(), groups,
                               wire_out.data() + kCarrierPreambleBytes);
        if (outer_suffix_len > 0) {
            derive_authenticated_handshake_suffix(
                suffix_key, true, outer_suffix_len,
                wire_out.data() + kCarrierPreambleBytes + enc_len);
        }
    } else {
        wire_out.resize(kCarrierPreambleBytes + raw_body_len + outer_suffix_len);
        std::memcpy(wire_out.data(), preamble, kCarrierPreambleBytes);
        std::memcpy(wire_out.data() + kCarrierPreambleBytes, raw_body.data(), raw_body_len);
        if (outer_suffix_len > 0) {
            derive_authenticated_handshake_suffix(
                suffix_key, false, outer_suffix_len,
                wire_out.data() + kCarrierPreambleBytes + raw_body_len);
        }
    }
    OPENSSL_cleanse(suffix_key, sizeof(suffix_key));
    hs_codec.cleanse();
    return true;
}

enum class HsOpenResult : uint8_t {
    Ok = 0,
    IoError = 1,
    Reject = 2,
};

HsOpenResult read_and_open_handshake_packet(InboundStream& io,
                                            const std::array<uint8_t, 32>& root_key,
                                            CarrierCipher cipher,
                                            bool low_entropy,
                                            std::span<const uint8_t> kdf_info,
                                            size_t min_plain_len,
                                            size_t max_plain_len,
                                            std::vector<uint8_t>& plain_out,
                                            std::string& error) {
    uint8_t preamble[kCarrierPreambleBytes]{};
    if (!read_exact_blocking(io, preamble, sizeof(preamble), error)) {
        return HsOpenResult::IoError;
    }
    if (low_entropy && !is_valid_printable_preamble(preamble)) {
        error = "invalid handshake preamble";
        return HsOpenResult::Reject;
    }

    uint8_t aead_key[32]{};
    uint8_t suffix_key[32]{};
    uint32_t hdr_mask24 = 0;
    LowEntropyTable hs_codec;
    if (!derive_handshake_packet_keys(root_key, preamble, kdf_info, low_entropy, aead_key,
                                      hdr_mask24, suffix_key, hs_codec)) {
        OPENSSL_cleanse(aead_key, sizeof(aead_key));
        OPENSSL_cleanse(suffix_key, sizeof(suffix_key));
        hs_codec.cleanse();
        error = "handshake key derivation failed";
        return HsOpenResult::IoError;
    }

    auto cleanup = [&]() noexcept {
        OPENSSL_cleanse(aead_key, sizeof(aead_key));
        OPENSSL_cleanse(suffix_key, sizeof(suffix_key));
        hs_codec.cleanse();
    };

    size_t plain_len = 0;
    size_t outer_suffix_len = 0;
    std::vector<uint8_t> raw_body;

    if (low_entropy) {
        uint8_t first_wire[kLowEntropyWireGroupBytes]{};
        if (!read_exact_blocking(io, first_wire, sizeof(first_wire), error)) {
            cleanup();
            return HsOpenResult::IoError;
        }
        uint8_t first_raw[kLowEntropyRawGroupBytes]{};
        if (!hs_codec.decode_groups(0, 0, first_wire, 1, first_raw)) {
            cleanup();
            error = "invalid low-entropy symbol in handshake header";
            return HsOpenResult::Reject;
        }
        const uint32_t hdr24 = read_be24(first_raw) ^ hdr_mask24;
        if (((hdr24 >> 22) & 0x03u) != kHsHdrCheckBits) {
            cleanup();
            error = "invalid handshake header check";
            return HsOpenResult::Reject;
        }
        plain_len = static_cast<size_t>(hdr24 & 0x7FFFu);
        outer_suffix_len = static_cast<size_t>((hdr24 >> 15) & 0x7Fu);
        const size_t raw_body_len = kHsBodyOverhead + plain_len;
        if (plain_len < min_plain_len || plain_len > max_plain_len || outer_suffix_len > 112 ||
            (raw_body_len % kLowEntropyRawGroupBytes) != 0) {
            cleanup();
            error = "invalid handshake length";
            return HsOpenResult::Reject;
        }
        const size_t groups = raw_body_len / kLowEntropyRawGroupBytes;
        std::vector<uint8_t> rem_wire((groups - 1) * kLowEntropyWireGroupBytes);
        if (!rem_wire.empty() &&
            !read_exact_blocking(io, rem_wire.data(), rem_wire.size(), error)) {
            cleanup();
            return HsOpenResult::IoError;
        }
        raw_body.resize(raw_body_len);
        std::memcpy(raw_body.data(), first_raw, kLowEntropyRawGroupBytes);
        if (!rem_wire.empty() &&
            !hs_codec.decode_groups(0, 1, rem_wire.data(), groups - 1,
                                    raw_body.data() + kLowEntropyRawGroupBytes)) {
            cleanup();
            error = "invalid low-entropy symbol in handshake body";
            return HsOpenResult::Reject;
        }
    } else {
        uint8_t hdr_raw[kCarrierHeaderBytes]{};
        if (!read_exact_blocking(io, hdr_raw, sizeof(hdr_raw), error)) {
            cleanup();
            return HsOpenResult::IoError;
        }
        const uint32_t hdr24 = read_be24(hdr_raw) ^ hdr_mask24;
        if (((hdr24 >> 22) & 0x03u) != kHsHdrCheckBits) {
            cleanup();
            error = "invalid handshake header check";
            return HsOpenResult::Reject;
        }
        plain_len = static_cast<size_t>(hdr24 & 0x7FFFu);
        outer_suffix_len = static_cast<size_t>((hdr24 >> 15) & 0x7Fu);
        if (plain_len < min_plain_len || plain_len > max_plain_len || outer_suffix_len > 32) {
            cleanup();
            error = "invalid handshake length";
            return HsOpenResult::Reject;
        }
        raw_body.resize(kHsBodyOverhead + plain_len);
        std::memcpy(raw_body.data(), hdr_raw, kCarrierHeaderBytes);
        if (!read_exact_blocking(io, raw_body.data() + kCarrierHeaderBytes,
                                 plain_len + kCarrierTagBytes, error)) {
            cleanup();
            return HsOpenResult::IoError;
        }
    }

    uint8_t ad[kCarrierPreambleBytes + kCarrierHeaderBytes]{};
    std::memcpy(ad, preamble, kCarrierPreambleBytes);
    std::memcpy(ad + kCarrierPreambleBytes, raw_body.data(), kCarrierHeaderBytes);

    plain_out.resize(plain_len);
    const bool open_ok = one_shot_aead_open(
        cipher, aead_key, ad,
        std::span<const uint8_t>(raw_body.data() + kCarrierHeaderBytes,
                                 plain_len + kCarrierTagBytes),
        plain_out);
    if (!open_ok) {
        cleanup();
        OPENSSL_cleanse(plain_out.data(), plain_out.size());
        plain_out.clear();
        error = "handshake AEAD authentication failed";
        return HsOpenResult::Reject;
    }

    // Drain and cryptographically verify the outer suffix against `suffix_key`!
    if (outer_suffix_len > 0) {
        uint8_t suffix_wire[128]{};
        if (!read_exact_blocking(io, suffix_wire, outer_suffix_len, error)) {
            cleanup();
            OPENSSL_cleanse(plain_out.data(), plain_out.size());
            plain_out.clear();
            return HsOpenResult::IoError;
        }
        uint8_t expected_suffix[128]{};
        derive_authenticated_handshake_suffix(suffix_key, low_entropy, outer_suffix_len,
                                              expected_suffix);
        const bool suffix_ok = CRYPTO_memcmp(suffix_wire, expected_suffix, outer_suffix_len) == 0;
        OPENSSL_cleanse(expected_suffix, sizeof(expected_suffix));
        if (!suffix_ok) {
            cleanup();
            OPENSSL_cleanse(plain_out.data(), plain_out.size());
            plain_out.clear();
            error = "handshake outer suffix authentication failed";
            return HsOpenResult::Reject;
        }
    }
    cleanup();
    return HsOpenResult::Ok;
}

}  // namespace

bool carrier_client_handshake(const CarrierLinkConfig& cfg,
                              InboundStream& io,
                              CarrierSession& out,
                              std::string& error) {
    if (!cfg.root_ready) {
        error = "carrier root key not initialized";
        return false;
    }

    uint8_t e_i[32]{};
    uint8_t E_i[32]{};
    X25519_keypair(E_i, e_i);

    uint8_t nonce_i[16]{};
    (void)RAND_bytes(nonce_i, sizeof(nonce_i));

    const uint8_t inner_pad_i =
        choose_aligned_handshake_inner_pad(kHsBodyOverhead + kM1FixedPlainBytes, cfg.low_entropy);
    const uint8_t outer_suffix_i = choose_handshake_outer_suffix_len(cfg.low_entropy);
    const size_t m1_plain_len = kM1FixedPlainBytes + inner_pad_i;

    std::vector<uint8_t> m1_plain(m1_plain_len);
    std::memcpy(m1_plain.data(), nonce_i, 16);
    std::memcpy(m1_plain.data() + 16, E_i, 32);
    write_be64(m1_plain.data() + 48, static_cast<uint64_t>(std::time(nullptr)));
    m1_plain[56] = inner_pad_i;
    if (inner_pad_i > 0) {
        fast_random_bytes(m1_plain.data() + 57, inner_pad_i);
    }

    static constexpr uint8_t kInfoM1[] = {'k', 'e', 'r', 'l', 'i', 'c', 'o',
                                          '/', 'n', '2', '/', 'm', '1'};
    std::vector<uint8_t> m1_wire;
    const bool m1_sealed =
        seal_handshake_packet(cfg.root_key, cfg.cipher, cfg.low_entropy, kInfoM1, m1_plain,
                              outer_suffix_i, m1_wire, error);
    OPENSSL_cleanse(m1_plain.data(), m1_plain.size());
    if (!m1_sealed) {
        OPENSSL_cleanse(e_i, sizeof(e_i));
        return false;
    }

    if (!write_handshake_segmented(io, m1_wire, cfg.low_entropy, error)) {
        OPENSSL_cleanse(e_i, sizeof(e_i));
        return false;
    }

    uint8_t info_m2[13 + 16] = {'k', 'e', 'r', 'l', 'i', 'c', 'o', '/', 'n', '2', '/', 'm', '2'};
    std::memcpy(info_m2 + 13, nonce_i, 16);

    std::vector<uint8_t> m2_plain;
    const HsOpenResult m2_res = read_and_open_handshake_packet(
        io, cfg.root_key, cfg.cipher, cfg.low_entropy, info_m2, kM2FixedPlainBytes,
        kM2FixedPlainBytes + kMaxHandshakeInnerPadBytes, m2_plain, error);
    if (m2_res != HsOpenResult::Ok) {
        OPENSSL_cleanse(e_i, sizeof(e_i));
        return false;
    }

    const uint8_t* nonce_r = m2_plain.data();
    const uint8_t* E_r = m2_plain.data() + 16;
    const uint8_t* peer_confirm = m2_plain.data() + 48;
    const uint8_t inner_pad_r = m2_plain[64];
    if (kM2FixedPlainBytes + inner_pad_r != m2_plain.size()) {
        OPENSSL_cleanse(e_i, sizeof(e_i));
        OPENSSL_cleanse(m2_plain.data(), m2_plain.size());
        error = "M2 padding mismatch";
        return false;
    }

    uint8_t ee[32]{};
    const int dh_ok = X25519(ee, e_i, E_r);
    OPENSSL_cleanse(e_i, sizeof(e_i));
    if (dh_ok != 1) {
        OPENSSL_cleanse(ee, sizeof(ee));
        OPENSSL_cleanse(m2_plain.data(), m2_plain.size());
        error = "ephemeral X25519 rejected";
        return false;
    }

    uint8_t expected_confirm[16]{};
    CarrierHandshakeOutput hs_out;
    hs_out.padding_max = cfg.padding_max;
    const bool sess_ok = derive_session_directions(cfg.root_key, ee, nonce_i, nonce_r, cfg.cipher,
                                                   cfg.low_entropy, /*is_initiator=*/true,
                                                   expected_confirm, hs_out) &&
                         CRYPTO_memcmp(peer_confirm, expected_confirm, 16) == 0;
    OPENSSL_cleanse(ee, sizeof(ee));
    OPENSSL_cleanse(expected_confirm, sizeof(expected_confirm));
    OPENSSL_cleanse(m2_plain.data(), m2_plain.size());
    if (!sess_ok) {
        error = "M2 ephemeral key confirmation mismatch";
        return false;
    }

    out.adopt(std::move(hs_out));
    return true;
}

bool carrier_server_handshake(const CarrierLinkConfig& cfg,
                              InboundStream& io,
                              CarrierSession& out,
                              std::string& error) {
    if (!cfg.root_ready) {
        error = "carrier root key not initialized";
        return false;
    }

    auto fail_probe = [&](const char* why) -> bool {
        error = why;
        silent_drain_probe(io, cfg.probe_tarpit_ms);
        return false;
    };

    static constexpr uint8_t kInfoM1[] = {'k', 'e', 'r', 'l', 'i', 'c', 'o',
                                          '/', 'n', '2', '/', 'm', '1'};
    std::vector<uint8_t> m1_plain;
    const HsOpenResult m1_res = read_and_open_handshake_packet(
        io, cfg.root_key, cfg.cipher, cfg.low_entropy, kInfoM1, kM1FixedPlainBytes,
        kM1FixedPlainBytes + kMaxHandshakeInnerPadBytes, m1_plain, error);
    if (m1_res == HsOpenResult::IoError) {
        return false;
    }
    if (m1_res != HsOpenResult::Ok) {
        return fail_probe(error.c_str());
    }

    std::array<uint8_t, 16> nonce_i{};
    std::memcpy(nonce_i.data(), m1_plain.data(), 16);
    uint8_t E_i[32]{};
    std::memcpy(E_i, m1_plain.data() + 16, 32);
    const int64_t ts_sec = static_cast<int64_t>(read_be64(m1_plain.data() + 48));
    const uint8_t inner_pad_i = m1_plain[56];
    const size_t got_m1_plain_len = m1_plain.size();
    OPENSSL_cleanse(m1_plain.data(), m1_plain.size());

    if (kM1FixedPlainBytes + inner_pad_i != got_m1_plain_len) {
        OPENSSL_cleanse(E_i, sizeof(E_i));
        return fail_probe("M1 padding mismatch");
    }
    if (cfg.replay_cache &&
        !cfg.replay_cache->check_and_insert(nonce_i, ts_sec,
                                            static_cast<int64_t>(std::time(nullptr)))) {
        OPENSSL_cleanse(E_i, sizeof(E_i));
        return fail_probe("M1 timestamp or nonce replay rejected");
    }

    uint8_t e_r[32]{};
    uint8_t E_r[32]{};
    X25519_keypair(E_r, e_r);

    uint8_t ee[32]{};
    const int dh_ok = X25519(ee, e_r, E_i);
    OPENSSL_cleanse(e_r, sizeof(e_r));
    OPENSSL_cleanse(E_i, sizeof(E_i));
    if (dh_ok != 1) {
        OPENSSL_cleanse(ee, sizeof(ee));
        return fail_probe("ephemeral X25519 rejected");
    }

    uint8_t nonce_r[16]{};
    (void)RAND_bytes(nonce_r, sizeof(nonce_r));

    uint8_t confirm[16]{};
    CarrierHandshakeOutput hs_out;
    hs_out.padding_max = cfg.padding_max;
    const bool sess_ok = derive_session_directions(cfg.root_key, ee, nonce_i.data(), nonce_r,
                                                   cfg.cipher, cfg.low_entropy,
                                                   /*is_initiator=*/false, confirm, hs_out);
    OPENSSL_cleanse(ee, sizeof(ee));
    if (!sess_ok) {
        OPENSSL_cleanse(confirm, sizeof(confirm));
        error = "session direction derivation failed";
        return false;
    }

    const uint8_t inner_pad_r =
        choose_aligned_handshake_inner_pad(kHsBodyOverhead + kM2FixedPlainBytes, cfg.low_entropy);
    const uint8_t outer_suffix_r = choose_handshake_outer_suffix_len(cfg.low_entropy);
    const size_t m2_plain_len = kM2FixedPlainBytes + inner_pad_r;

    std::vector<uint8_t> m2_plain(m2_plain_len);
    std::memcpy(m2_plain.data(), nonce_r, 16);
    std::memcpy(m2_plain.data() + 16, E_r, 32);
    std::memcpy(m2_plain.data() + 48, confirm, 16);
    OPENSSL_cleanse(confirm, sizeof(confirm));
    m2_plain[64] = inner_pad_r;
    if (inner_pad_r > 0) {
        fast_random_bytes(m2_plain.data() + 65, inner_pad_r);
    }

    uint8_t info_m2[13 + 16] = {'k', 'e', 'r', 'l', 'i', 'c', 'o', '/', 'n', '2', '/', 'm', '2'};
    std::memcpy(info_m2 + 13, nonce_i.data(), 16);

    std::vector<uint8_t> m2_wire;
    const bool m2_sealed =
        seal_handshake_packet(cfg.root_key, cfg.cipher, cfg.low_entropy, info_m2, m2_plain,
                              outer_suffix_r, m2_wire, error);
    OPENSSL_cleanse(m2_plain.data(), m2_plain.size());
    if (!m2_sealed) {
        return false;
    }

    if (!write_handshake_segmented(io, m2_wire, cfg.low_entropy, error)) {
        return false;
    }

    out.adopt(std::move(hs_out));
    return true;
}

}  // namespace kerlico::nitrogen
