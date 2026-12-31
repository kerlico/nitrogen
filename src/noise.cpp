#include "noise.hpp"

#include "kerlico/core/domain.hpp"

#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace kerlico::nitrogen {

namespace {

constexpr char kProloguePrefix[] = "kerlico/nitrogen/v1";  // 19 ASCII bytes, no NUL
constexpr size_t kProloguePrefixLen = sizeof(kProloguePrefix) - 1;
static_assert(kProloguePrefixLen == 19, "prologue prefix must be 19 bytes");

int64_t monotonic_now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int rfc4648_b64_sextet(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool is_all_zero_32(const std::array<uint8_t, kNoiseKeyBytes>& buf) noexcept {
    static constexpr std::array<uint8_t, kNoiseKeyBytes> kZeros{};
    return CRYPTO_memcmp(buf.data(), kZeros.data(), kNoiseKeyBytes) == 0;
}

const EVP_AEAD* select_evp_aead(NoiseCipher cipher) noexcept {
    switch (cipher) {
        case NoiseCipher::ChaCha20Poly1305:
            return EVP_aead_chacha20_poly1305();
        case NoiseCipher::Aes256Gcm:
            return EVP_aead_aes_256_gcm();
    }
    return EVP_aead_chacha20_poly1305();
}

void encode_noise_nonce(NoiseCipher cipher, uint64_t counter, uint8_t nonce[12]) noexcept {
    nonce[0] = 0;
    nonce[1] = 0;
    nonce[2] = 0;
    nonce[3] = 0;
    if (cipher == NoiseCipher::ChaCha20Poly1305) {
        // 4 zero bytes followed by 64-bit little-endian counter.
        for (size_t i = 0; i < 8; ++i) {
            nonce[4 + i] = static_cast<uint8_t>((counter >> (8 * i)) & 0xFFu);
        }
    } else {
        // 4 zero bytes followed by 64-bit big-endian counter.
        for (size_t i = 0; i < 8; ++i) {
            nonce[4 + i] = static_cast<uint8_t>((counter >> (8 * (7 - i))) & 0xFFu);
        }
    }
}

void sha256_concat(std::span<const uint8_t> a,
                   std::span<const uint8_t> b,
                   std::array<uint8_t, 32>& out) noexcept {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    if (!a.empty()) SHA256_Update(&ctx, a.data(), a.size());
    if (!b.empty()) SHA256_Update(&ctx, b.data(), b.size());
    SHA256_Final(out.data(), &ctx);
    OPENSSL_cleanse(&ctx, sizeof(ctx));
}

void hmac_sha256_2(const std::array<uint8_t, 32>& key,
                   std::span<const uint8_t> in0,
                   std::span<const uint8_t> in1,
                   std::array<uint8_t, 32>& out) noexcept {
    HMAC_CTX ctx;
    HMAC_CTX_init(&ctx);
    (void)HMAC_Init_ex(&ctx, key.data(), key.size(), EVP_sha256(), nullptr);
    if (!in0.empty()) (void)HMAC_Update(&ctx, in0.data(), in0.size());
    if (!in1.empty()) (void)HMAC_Update(&ctx, in1.data(), in1.size());
    unsigned int out_len = 0;
    (void)HMAC_Final(&ctx, out.data(), &out_len);
    HMAC_CTX_cleanup(&ctx);
}

void noise_hkdf2(const std::array<uint8_t, 32>& chaining_key,
                 std::span<const uint8_t> ikm,
                 std::array<uint8_t, 32>& out1,
                 std::array<uint8_t, 32>& out2) noexcept {
    std::array<uint8_t, 32> temp_key{};
    hmac_sha256_2(chaining_key, ikm, {}, temp_key);
    const uint8_t c1 = 0x01;
    const uint8_t c2 = 0x02;
    hmac_sha256_2(temp_key, std::span<const uint8_t>(&c1, 1), {}, out1);
    hmac_sha256_2(temp_key, out1, std::span<const uint8_t>(&c2, 1), out2);
    OPENSSL_cleanse(temp_key.data(), temp_key.size());
}

void noise_hkdf3(const std::array<uint8_t, 32>& chaining_key,
                 std::span<const uint8_t> ikm,
                 std::array<uint8_t, 32>& out1,
                 std::array<uint8_t, 32>& out2,
                 std::array<uint8_t, 32>& out3) noexcept {
    std::array<uint8_t, 32> temp_key{};
    hmac_sha256_2(chaining_key, ikm, {}, temp_key);
    const uint8_t c1 = 0x01;
    const uint8_t c2 = 0x02;
    const uint8_t c3 = 0x03;
    hmac_sha256_2(temp_key, std::span<const uint8_t>(&c1, 1), {}, out1);
    hmac_sha256_2(temp_key, out1, std::span<const uint8_t>(&c2, 1), out2);
    hmac_sha256_2(temp_key, out2, std::span<const uint8_t>(&c3, 1), out3);
    OPENSSL_cleanse(temp_key.data(), temp_key.size());
}

void initialize_symmetric(NoiseCipher cipher,
                          bool has_psk,
                          const std::array<uint8_t, kNoiseLinkIdBytes>& link_id,
                          const std::array<uint8_t, kNoiseKeyBytes>& responder_static_pub,
                          std::array<uint8_t, 32>& ck_out,
                          std::array<uint8_t, 32>& h_out) noexcept {
    const char* proto = noise_protocol_name(cipher, has_psk);
    const size_t proto_len = std::strlen(proto);
    h_out.fill(0);
    if (proto_len <= 32) {
        std::memcpy(h_out.data(), proto, proto_len);
    } else {
        SHA256(reinterpret_cast<const uint8_t*>(proto), proto_len, h_out.data());
    }
    ck_out = h_out;

    // MixHash(prologue = "kerlico/nitrogen/v1" || linkId[16]).
    std::array<uint8_t, kProloguePrefixLen + kNoiseLinkIdBytes> prologue{};
    std::memcpy(prologue.data(), kProloguePrefix, kProloguePrefixLen);
    std::memcpy(prologue.data() + kProloguePrefixLen, link_id.data(), kNoiseLinkIdBytes);
    sha256_concat(h_out, prologue, h_out);

    // Pre-message `<- s`: MixHash(responder_static_pub).
    sha256_concat(h_out, responder_static_pub, h_out);
}

bool x25519_dh(const std::array<uint8_t, kNoiseKeyBytes>& priv,
               const std::array<uint8_t, kNoiseKeyBytes>& pub,
               std::array<uint8_t, kNoiseKeyBytes>& shared_out) noexcept {
    return X25519(shared_out.data(), priv.data(), pub.data()) == 1;
}

bool mix_key(NoiseCipher cipher,
             std::array<uint8_t, 32>& ck,
             NoiseCipherState& sym_cipher,
             std::span<const uint8_t> ikm) noexcept {
    std::array<uint8_t, 32> next_ck{};
    std::array<uint8_t, 32> temp_k{};
    noise_hkdf2(ck, ikm, next_ck, temp_k);
    ck = next_ck;
    bool ok = sym_cipher.init(cipher, temp_k);
    OPENSSL_cleanse(next_ck.data(), next_ck.size());
    OPENSSL_cleanse(temp_k.data(), temp_k.size());
    return ok;
}

bool mix_key_and_hash(NoiseCipher cipher,
                      std::array<uint8_t, 32>& ck,
                      std::array<uint8_t, 32>& h,
                      NoiseCipherState& sym_cipher,
                      std::span<const uint8_t> ikm) noexcept {
    std::array<uint8_t, 32> next_ck{};
    std::array<uint8_t, 32> temp_h{};
    std::array<uint8_t, 32> temp_k{};
    noise_hkdf3(ck, ikm, next_ck, temp_h, temp_k);
    ck = next_ck;
    sha256_concat(h, temp_h, h);
    bool ok = sym_cipher.init(cipher, temp_k);
    OPENSSL_cleanse(next_ck.data(), next_ck.size());
    OPENSSL_cleanse(temp_h.data(), temp_h.size());
    OPENSSL_cleanse(temp_k.data(), temp_k.size());
    return ok;
}

bool encrypt_and_hash(NoiseCipherState& sym_cipher,
                      std::array<uint8_t, 32>& h,
                      std::span<const uint8_t> plaintext,
                      std::span<uint8_t> out_ciphertext) noexcept {
    if (!sym_cipher.has_key()) return false;
    if (!sym_cipher.encrypt_with_ad(h, plaintext, out_ciphertext)) return false;
    sha256_concat(h, out_ciphertext, h);
    return true;
}

bool decrypt_and_hash(NoiseCipherState& sym_cipher,
                      std::array<uint8_t, 32>& h,
                      std::span<const uint8_t> ciphertext,
                      std::span<uint8_t> out_plaintext) noexcept {
    if (!sym_cipher.has_key()) return false;
    if (!sym_cipher.decrypt_with_ad(h, ciphertext, out_plaintext)) return false;
    sha256_concat(h, ciphertext, h);
    return true;
}

bool split_symmetric(NoiseCipher cipher,
                     const std::array<uint8_t, 32>& ck,
                     bool is_initiator,
                     NoiseCipherState& tx_out,
                     NoiseCipherState& rx_out) noexcept {
    std::array<uint8_t, 32> k1{};
    std::array<uint8_t, 32> k2{};
    noise_hkdf2(ck, {}, k1, k2);
    bool ok = false;
    if (is_initiator) {
        ok = tx_out.init(cipher, k1) && rx_out.init(cipher, k2);
    } else {
        ok = rx_out.init(cipher, k1) && tx_out.init(cipher, k2);
    }
    OPENSSL_cleanse(k1.data(), k1.size());
    OPENSSL_cleanse(k2.data(), k2.size());
    return ok;
}

bool read_exact(InboundStream& io, uint8_t* dst, size_t len, std::string& error) {
    size_t got = 0;
    while (got < len) {
        size_t n = 0;
        try {
            n = io.read(dst + got, len - got);
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) continue;
            error = "transport read failed";
            return false;
        } catch (...) {
            error = "transport read failed";
            return false;
        }
        if (n == 0) {
            error = (got == 0) ? "stream closed" : "truncated frame";
            return false;
        }
        got += n;
    }
    return true;
}

bool write_exact_blocking(InboundStream& io, const uint8_t* src, size_t len, std::string& error) {
    size_t sent = 0;
    while (sent < len) {
        size_t w = 0;
        try {
            w = io.write(src + sent, len - sent);
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) continue;
            error = "transport write failed";
            return false;
        } catch (...) {
            error = "transport write failed";
            return false;
        }
        if (w == 0) {
            error = "transport write returned zero";
            return false;
        }
        sent += w;
    }
    return true;
}

}  // namespace

const char* noise_protocol_name(NoiseCipher cipher, bool has_psk) noexcept {
    if (cipher == NoiseCipher::Aes256Gcm) {
        return has_psk ? "Noise_IKpsk2_25519_AESGCM_SHA256"
                       : "Noise_IK_25519_AESGCM_SHA256";
    }
    return has_psk ? "Noise_IKpsk2_25519_ChaChaPoly_SHA256"
                   : "Noise_IK_25519_ChaChaPoly_SHA256";
}

bool parse_link_id_hex(std::string_view hex,
                       std::array<uint8_t, kNoiseLinkIdBytes>& out) noexcept {
    if (hex.size() != 32) return false;
    for (size_t i = 0; i < kNoiseLinkIdBytes; ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool decode_canonical_base64_32(std::string_view text,
                                std::array<uint8_t, kNoiseKeyBytes>& out) noexcept {
    // 32 bytes in padded RFC 4648 Base64 is strictly 44 chars: 43 sextets + '='.
    if (text.size() != 44 || text[43] != '=') return false;
    uint8_t sextets[43];
    for (size_t i = 0; i < 43; ++i) {
        int v = rfc4648_b64_sextet(text[i]);
        if (v < 0) {
            OPENSSL_cleanse(sextets, sizeof(sextets));
            return false;
        }
        sextets[i] = static_cast<uint8_t>(v);
    }
    // Canonical RFC 4648 requires the two trailing pad bits of sextet 42 to be zero.
    if ((sextets[42] & 0x03u) != 0) {
        OPENSSL_cleanse(sextets, sizeof(sextets));
        return false;
    }

    size_t out_idx = 0;
    for (size_t g = 0; g < 10; ++g) {
        const uint8_t* s = sextets + 4 * g;
        out[out_idx++] = static_cast<uint8_t>((s[0] << 2) | (s[1] >> 4));
        out[out_idx++] = static_cast<uint8_t>((s[1] << 4) | (s[2] >> 2));
        out[out_idx++] = static_cast<uint8_t>((s[2] << 6) | s[3]);
    }
    out[out_idx++] = static_cast<uint8_t>((sextets[40] << 2) | (sextets[41] >> 4));
    out[out_idx++] = static_cast<uint8_t>((sextets[41] << 4) | (sextets[42] >> 2));
    OPENSSL_cleanse(sextets, sizeof(sextets));
    return out_idx == kNoiseKeyBytes;
}

std::string encode_base64_32(const std::array<uint8_t, kNoiseKeyBytes>& bytes) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.resize(44);
    size_t w = 0;
    for (size_t i = 0; i < 30; i += 3) {
        uint32_t v = (uint32_t(bytes[i]) << 16) | (uint32_t(bytes[i + 1]) << 8) | bytes[i + 2];
        out[w++] = kAlphabet[(v >> 18) & 0x3F];
        out[w++] = kAlphabet[(v >> 12) & 0x3F];
        out[w++] = kAlphabet[(v >> 6) & 0x3F];
        out[w++] = kAlphabet[v & 0x3F];
    }
    uint32_t tail = (uint32_t(bytes[30]) << 8) | uint32_t(bytes[31]);
    out[w++] = kAlphabet[(tail >> 10) & 0x3F];
    out[w++] = kAlphabet[(tail >> 4) & 0x3F];
    out[w++] = kAlphabet[(tail << 2) & 0x3F];
    out[w++] = '=';
    return out;
}

bool load_secret_key_file_32(const std::string& link_name,
                             const char* field_name,
                             const std::string& path,
                             std::array<uint8_t, kNoiseKeyBytes>& out,
                             std::string& error) {
    const std::string prefix = "link " + link_name + ": " + field_name;
    if (path.empty()) {
        error = prefix + " is empty";
        return false;
    }

    int open_flags = O_RDONLY;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    int fd = ::open(path.c_str(), open_flags);
    if (fd < 0) {
        error = prefix + " cannot be opened";
        return false;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        error = prefix + " is not a regular file";
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        ::close(fd);
        error = prefix + " has unsafe permissions (group/other access must be 0)";
        return false;
    }
    if (st.st_size < 44 || st.st_size > 64) {
        ::close(fd);
        error = prefix + " does not contain a canonical 32-byte Base64 value";
        return false;
    }

    char buf[64];
    size_t total = 0;
    while (total < sizeof(buf)) {
        ssize_t r = ::read(fd, buf + total, sizeof(buf) - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            OPENSSL_cleanse(buf, sizeof(buf));
            ::close(fd);
            error = prefix + " read failed";
            return false;
        }
        if (r == 0) break;
        total += static_cast<size_t>(r);
    }
    ::close(fd);

    size_t effective_len = total;
    if (effective_len == 45 && buf[44] == '\n') {
        effective_len = 44;
    }
    if (effective_len != 44 ||
        !decode_canonical_base64_32(std::string_view(buf, effective_len), out)) {
        OPENSSL_cleanse(buf, sizeof(buf));
        OPENSSL_cleanse(out.data(), out.size());
        error = prefix + " is not valid canonical padded RFC 4648 Base64";
        return false;
    }
    OPENSSL_cleanse(buf, sizeof(buf));

    if (is_all_zero_32(out)) {
        OPENSSL_cleanse(out.data(), out.size());
        error = prefix + " must not be all-zero";
        return false;
    }
    return true;
}

void derive_x25519_public(const std::array<uint8_t, kNoiseKeyBytes>& private_key,
                          std::array<uint8_t, kNoiseKeyBytes>& public_out) noexcept {
    X25519_public_from_private(public_out.data(), private_key.data());
}

NoiseLinkConfig::~NoiseLinkConfig() {
    OPENSSL_cleanse(local_static_private.data(), local_static_private.size());
    OPENSSL_cleanse(psk.data(), psk.size());
}

bool parse_and_validate_noise_settings(const std::string& link_name,
                                       const nlohmann::json& settings,
                                       NoiseLinkConfig& out,
                                       std::string& error,
                                       bool load_files) {
    const std::string prefix = "link " + link_name + ": ";
    if (!settings.is_object()) {
        error = prefix + "settings must be a JSON object";
        return false;
    }

    for (auto it = settings.begin(); it != settings.end(); ++it) {
        const std::string& k = it.key();
        if (k == "privateKey" || k == "secretKey" || k == "psk" || k == "presharedKey" ||
            k == "signKey" || k == "encKey") {
            error = prefix + "inline private material '" + k + "' is forbidden";
            return false;
        }
        if (k != "framing" && k != "linkId" && k != "privateKeyFile" && k != "peerPublicKey" &&
            k != "pskFile" && k != "cipher" && k != "rekeySeconds") {
            error = prefix + "unknown or unsupported noise option '" + k + "'";
            return false;
        }
    }

    if (settings.contains("framing")) {
        if (!settings["framing"].is_string() || settings["framing"].get<std::string>() != "noise") {
            error = prefix + "framing must be 'noise'";
            return false;
        }
    }

    if (!settings.contains("linkId") || !settings["linkId"].is_string() ||
        !parse_link_id_hex(settings["linkId"].get<std::string>(), out.link_id)) {
        error = prefix + "linkId must be 32 hexadecimal digits";
        return false;
    }

    out.cipher = NoiseCipher::ChaCha20Poly1305;
    if (settings.contains("cipher")) {
        if (!settings["cipher"].is_string()) {
            error = prefix + "cipher must be a string";
            return false;
        }
        const std::string c = settings["cipher"].get<std::string>();
        if (c == "chacha20-poly1305") {
            out.cipher = NoiseCipher::ChaCha20Poly1305;
        } else if (c == "aes-256-gcm") {
            out.cipher = NoiseCipher::Aes256Gcm;
        } else {
            error = prefix + "unsupported noise cipher";
            return false;
        }
    }

    out.rekey_seconds = 3600;
    if (settings.contains("rekeySeconds")) {
        const auto& rs = settings["rekeySeconds"];
        if (!rs.is_number_integer() && !rs.is_number_unsigned()) {
            error = prefix + "rekeySeconds must be a positive integer";
            return false;
        }
        const int64_t val = rs.get<int64_t>();
        if (val < 1 || val > 604800) {
            error = prefix + "rekeySeconds out of range (1..604800)";
            return false;
        }
        out.rekey_seconds = static_cast<uint32_t>(val);
    }

    if (!settings.contains("privateKeyFile") || !settings["privateKeyFile"].is_string() ||
        settings["privateKeyFile"].get<std::string>().empty()) {
        error = prefix + "privateKeyFile is required";
        return false;
    }

    if (!settings.contains("peerPublicKey") || !settings["peerPublicKey"].is_string() ||
        !decode_canonical_base64_32(settings["peerPublicKey"].get<std::string>(),
                                    out.peer_static_public)) {
        error = prefix + "peerPublicKey must be canonical 32-byte RFC 4648 Base64";
        return false;
    }
    if (is_all_zero_32(out.peer_static_public)) {
        error = prefix + "peerPublicKey must not be all-zero";
        return false;
    }

    out.has_psk = false;
    out.psk.fill(0);
    if (settings.contains("pskFile")) {
        if (!settings["pskFile"].is_string() || settings["pskFile"].get<std::string>().empty()) {
            error = prefix + "pskFile must be a non-empty string";
            return false;
        }
        out.has_psk = true;
    }

    if (!load_files) {
        std::array<uint8_t, kNoiseKeyBytes> probe_priv{};
        probe_priv[0] = 9;
        std::array<uint8_t, kNoiseKeyBytes> dh_probe{};
        if (!x25519_dh(probe_priv, out.peer_static_public, dh_probe)) {
            error = prefix + "peerPublicKey is a low-order X25519 point";
            return false;
        }
        return true;
    }

    if (!load_secret_key_file_32(link_name, "privateKeyFile",
                                 settings["privateKeyFile"].get<std::string>(),
                                 out.local_static_private, error)) {
        return false;
    }
    derive_x25519_public(out.local_static_private, out.local_static_public);
    if (is_all_zero_32(out.local_static_public)) {
        OPENSSL_cleanse(out.local_static_private.data(), out.local_static_private.size());
        error = prefix + "privateKeyFile derived an invalid public key";
        return false;
    }
    if (CRYPTO_memcmp(out.local_static_public.data(), out.peer_static_public.data(),
                      kNoiseKeyBytes) == 0) {
        OPENSSL_cleanse(out.local_static_private.data(), out.local_static_private.size());
        error = prefix + "peerPublicKey must not equal local static public key";
        return false;
    }
    std::array<uint8_t, kNoiseKeyBytes> dh_probe{};
    const bool dh_ok = x25519_dh(out.local_static_private, out.peer_static_public, dh_probe);
    OPENSSL_cleanse(dh_probe.data(), dh_probe.size());
    if (!dh_ok) {
        OPENSSL_cleanse(out.local_static_private.data(), out.local_static_private.size());
        error = prefix + "peerPublicKey is a low-order X25519 point";
        return false;
    }

    if (out.has_psk) {
        if (!load_secret_key_file_32(link_name, "pskFile",
                                     settings["pskFile"].get<std::string>(), out.psk, error)) {
            OPENSSL_cleanse(out.local_static_private.data(), out.local_static_private.size());
            return false;
        }
        out.has_psk = true;
    }

    return true;
}

// ------------------------------------------------------- NoiseCipherState ---

NoiseCipherState::NoiseCipherState() noexcept {
    EVP_AEAD_CTX_zero(&ctx_);
}

NoiseCipherState::~NoiseCipherState() {
    reset();
}

NoiseCipherState::NoiseCipherState(NoiseCipherState&& other) noexcept {
    EVP_AEAD_CTX_zero(&ctx_);
    *this = std::move(other);
}

NoiseCipherState& NoiseCipherState::operator=(NoiseCipherState&& other) noexcept {
    if (this != &other) {
        reset();
        if (other.initialized_) {
            const uint64_t saved_counter = other.counter_.load(std::memory_order_relaxed);
            if (init(other.cipher_, other.key_)) {
                counter_.store(saved_counter, std::memory_order_relaxed);
            }
            other.reset();
        }
    }
    return *this;
}

bool NoiseCipherState::init(NoiseCipher cipher,
                            const std::array<uint8_t, kNoiseKeyBytes>& key) noexcept {
    reset();
    const EVP_AEAD* aead = select_evp_aead(cipher);
    if (EVP_AEAD_CTX_init(&ctx_, aead, key.data(), key.size(), kNoiseTagBytes, nullptr) != 1) {
        EVP_AEAD_CTX_zero(&ctx_);
        return false;
    }
    key_ = key;
    cipher_ = cipher;
    counter_.store(0, std::memory_order_relaxed);
    initialized_ = true;
    return true;
}

void NoiseCipherState::reset() noexcept {
    if (initialized_) {
        EVP_AEAD_CTX_cleanup(&ctx_);
    }
    EVP_AEAD_CTX_zero(&ctx_);
    OPENSSL_cleanse(key_.data(), key_.size());
    counter_.store(0, std::memory_order_relaxed);
    initialized_ = false;
}

bool NoiseCipherState::encrypt_with_ad(std::span<const uint8_t> ad,
                                       std::span<const uint8_t> plaintext,
                                       std::span<uint8_t> out_ciphertext_and_tag) noexcept {
    const uint64_t cur = counter_.load(std::memory_order_relaxed);
    if (!initialized_ || cur == UINT64_MAX) return false;
    if (out_ciphertext_and_tag.size() != plaintext.size() + kNoiseTagBytes) return false;

    uint8_t nonce[12];
    encode_noise_nonce(cipher_, cur, nonce);
    size_t out_len = 0;
    const int ok = EVP_AEAD_CTX_seal(&ctx_, out_ciphertext_and_tag.data(), &out_len,
                                     out_ciphertext_and_tag.size(), nonce, sizeof(nonce),
                                     plaintext.empty() ? nullptr : plaintext.data(),
                                     plaintext.size(),
                                     ad.empty() ? nullptr : ad.data(), ad.size());
    OPENSSL_cleanse(nonce, sizeof(nonce));
    if (ok != 1 || out_len != out_ciphertext_and_tag.size()) return false;
    counter_.store(cur + 1, std::memory_order_relaxed);
    return true;
}

bool NoiseCipherState::decrypt_with_ad(std::span<const uint8_t> ad,
                                       std::span<const uint8_t> ciphertext_and_tag,
                                       std::span<uint8_t> out_plaintext) noexcept {
    const uint64_t cur = counter_.load(std::memory_order_relaxed);
    if (!initialized_ || cur == UINT64_MAX) return false;
    if (ciphertext_and_tag.size() < kNoiseTagBytes) return false;
    if (out_plaintext.size() != ciphertext_and_tag.size() - kNoiseTagBytes) return false;

    uint8_t nonce[12];
    encode_noise_nonce(cipher_, cur, nonce);
    size_t out_len = 0;
    const int ok = EVP_AEAD_CTX_open(
        &ctx_, out_plaintext.empty() ? nonce : out_plaintext.data(), &out_len,
        out_plaintext.size(), nonce, sizeof(nonce), ciphertext_and_tag.data(),
        ciphertext_and_tag.size(), ad.empty() ? nullptr : ad.data(), ad.size());
    OPENSSL_cleanse(nonce, sizeof(nonce));
    if (ok != 1 || out_len != out_plaintext.size()) return false;
    counter_.store(cur + 1, std::memory_order_relaxed);
    return true;
}

// ------------------------------------------------ NoiseInitiatorHandshake ---

NoiseInitiatorHandshake::~NoiseInitiatorHandshake() {
    cleanse();
}

void NoiseInitiatorHandshake::cleanse() noexcept {
    OPENSSL_cleanse(ck_.data(), ck_.size());
    OPENSSL_cleanse(h_.data(), h_.size());
    OPENSSL_cleanse(local_static_priv_.data(), local_static_priv_.size());
    OPENSSL_cleanse(ephemeral_priv_.data(), ephemeral_priv_.size());
    OPENSSL_cleanse(psk_.data(), psk_.size());
    sym_cipher_.reset();
    started_ = false;
}

bool NoiseInitiatorHandshake::start(
    const NoiseLinkConfig& cfg,
    const std::array<uint8_t, kNoiseKeyBytes>* explicit_ephemeral_private,
    std::array<uint8_t, kNoiseM1WireBytes>& m1_wire_out,
    std::string& error) {
    cleanse();
    cipher_ = cfg.cipher;
    has_psk_ = cfg.has_psk;
    local_static_priv_ = cfg.local_static_private;
    psk_ = cfg.psk;

    initialize_symmetric(cipher_, has_psk_, cfg.link_id, cfg.peer_static_public, ck_, h_);

    std::array<uint8_t, kNoiseKeyBytes> e_pub{};
    if (explicit_ephemeral_private != nullptr) {
        ephemeral_priv_ = *explicit_ephemeral_private;
        derive_x25519_public(ephemeral_priv_, e_pub);
    } else {
        X25519_keypair(e_pub.data(), ephemeral_priv_.data());
    }

    // Prefix: big-endian 96 (`00 60`).
    m1_wire_out[0] = 0x00;
    m1_wire_out[1] = 0x60;
    uint8_t* p = m1_wire_out.data() + 2;

    // Token `e`: write e_pub (32B), MixHash(e_pub), and if PSK pattern also MixKey(e_pub).
    std::memcpy(p, e_pub.data(), kNoiseKeyBytes);
    sha256_concat(h_, e_pub, h_);
    if (has_psk_ && !mix_key(cipher_, ck_, sym_cipher_, e_pub)) {
        cleanse();
        error = "noise MixKey(e) failed";
        return false;
    }

    // Token `es`: DH(e_i, rs).
    std::array<uint8_t, kNoiseKeyBytes> dh{};
    if (!x25519_dh(ephemeral_priv_, cfg.peer_static_public, dh) ||
        !mix_key(cipher_, ck_, sym_cipher_, dh)) {
        OPENSSL_cleanse(dh.data(), dh.size());
        cleanse();
        error = "noise DH(es) failed";
        return false;
    }
    OPENSSL_cleanse(dh.data(), dh.size());

    // Token `s`: EncryptAndHash(s_i.pub) -> 48B.
    if (!encrypt_and_hash(sym_cipher_, h_, cfg.local_static_public,
                          std::span<uint8_t>(p + 32, 48))) {
        cleanse();
        error = "noise EncryptAndHash(s) failed";
        return false;
    }

    // Token `ss`: DH(s_i, rs).
    if (!x25519_dh(local_static_priv_, cfg.peer_static_public, dh) ||
        !mix_key(cipher_, ck_, sym_cipher_, dh)) {
        OPENSSL_cleanse(dh.data(), dh.size());
        cleanse();
        error = "noise DH(ss) failed";
        return false;
    }
    OPENSSL_cleanse(dh.data(), dh.size());

    // Empty handshake payload -> 16B tag.
    if (!encrypt_and_hash(sym_cipher_, h_, {}, std::span<uint8_t>(p + 80, 16))) {
        cleanse();
        error = "noise EncryptAndHash(payload) failed";
        return false;
    }

    started_ = true;
    return true;
}

bool NoiseInitiatorHandshake::finish(std::span<const uint8_t> m2_wire,
                                     NoiseHandshakeOutput& out,
                                     std::string& error) {
    if (!started_) {
        error = "noise initiator handshake not started";
        return false;
    }
    if (m2_wire.size() != kNoiseM2WireBytes || m2_wire[0] != 0x00 || m2_wire[1] != 0x30) {
        cleanse();
        error = "invalid noise M2 length prefix";
        return false;
    }

    const uint8_t* p = m2_wire.data() + 2;
    std::array<uint8_t, kNoiseKeyBytes> re_pub{};
    std::memcpy(re_pub.data(), p, kNoiseKeyBytes);

    // Token `e`: MixHash(re_pub), and if PSK pattern also MixKey(re_pub).
    sha256_concat(h_, re_pub, h_);
    if (has_psk_ && !mix_key(cipher_, ck_, sym_cipher_, re_pub)) {
        cleanse();
        error = "noise MixKey(re) failed";
        return false;
    }

    // Token `ee`: DH(e_i, re_r).
    std::array<uint8_t, kNoiseKeyBytes> dh{};
    if (!x25519_dh(ephemeral_priv_, re_pub, dh) || !mix_key(cipher_, ck_, sym_cipher_, dh)) {
        OPENSSL_cleanse(dh.data(), dh.size());
        cleanse();
        error = "noise DH(ee) failed";
        return false;
    }
    OPENSSL_cleanse(dh.data(), dh.size());

    // Token `se`: DH(s_i, re_r).
    if (!x25519_dh(local_static_priv_, re_pub, dh) || !mix_key(cipher_, ck_, sym_cipher_, dh)) {
        OPENSSL_cleanse(dh.data(), dh.size());
        cleanse();
        error = "noise DH(se) failed";
        return false;
    }
    OPENSSL_cleanse(dh.data(), dh.size());

    // Optional token `psk` (`IKpsk2`): MixKeyAndHash(psk).
    if (has_psk_ && !mix_key_and_hash(cipher_, ck_, h_, sym_cipher_, psk_)) {
        cleanse();
        error = "noise MixKeyAndHash(psk) failed";
        return false;
    }

    // Empty authenticated handshake payload (16B tag).
    if (!decrypt_and_hash(sym_cipher_, h_, std::span<const uint8_t>(p + 32, 16), {})) {
        cleanse();
        error = "noise M2 authentication failed";
        return false;
    }

    out.handshake_hash = h_;
    const bool split_ok = split_symmetric(cipher_, ck_, /*is_initiator=*/true, out.tx, out.rx);
    cleanse();
    if (!split_ok) {
        error = "noise Split() failed";
        return false;
    }
    return true;
}

// -------------------------------------------------- noise_respond_handshake ---

bool noise_respond_handshake(
    const NoiseLinkConfig& cfg,
    std::span<const uint8_t> m1_wire,
    const std::array<uint8_t, kNoiseKeyBytes>* explicit_ephemeral_private,
    std::array<uint8_t, kNoiseM2WireBytes>& m2_wire_out,
    NoiseHandshakeOutput& out,
    std::string& error) {
    if (m1_wire.size() != kNoiseM1WireBytes || m1_wire[0] != 0x00 || m1_wire[1] != 0x60) {
        error = "invalid noise M1 length prefix";
        return false;
    }

    std::array<uint8_t, 32> ck{};
    std::array<uint8_t, 32> h{};
    std::array<uint8_t, kNoiseKeyBytes> dh{};
    std::array<uint8_t, kNoiseKeyBytes> rs_pub{};
    std::array<uint8_t, kNoiseKeyBytes> e_priv{};
    std::array<uint8_t, kNoiseKeyBytes> e_pub{};
    NoiseCipherState sym_cipher;

    auto cleanup = [&]() noexcept {
        OPENSSL_cleanse(ck.data(), ck.size());
        OPENSSL_cleanse(h.data(), h.size());
        OPENSSL_cleanse(dh.data(), dh.size());
        OPENSSL_cleanse(rs_pub.data(), rs_pub.size());
        OPENSSL_cleanse(e_priv.data(), e_priv.size());
        OPENSSL_cleanse(e_pub.data(), e_pub.size());
        sym_cipher.reset();
    };

    initialize_symmetric(cfg.cipher, cfg.has_psk, cfg.link_id, cfg.local_static_public, ck, h);

    const uint8_t* p = m1_wire.data() + 2;
    std::array<uint8_t, kNoiseKeyBytes> re_pub{};
    std::memcpy(re_pub.data(), p, kNoiseKeyBytes);

    // M1 token `e`: MixHash(re_pub), and if PSK pattern also MixKey(re_pub).
    sha256_concat(h, re_pub, h);
    if (cfg.has_psk && !mix_key(cfg.cipher, ck, sym_cipher, re_pub)) {
        cleanup();
        error = "noise MixKey(re) failed";
        return false;
    }

    // M1 token `es`: DH(s_r, re_i).
    if (!x25519_dh(cfg.local_static_private, re_pub, dh) ||
        !mix_key(cfg.cipher, ck, sym_cipher, dh)) {
        cleanup();
        error = "noise DH(es) failed";
        return false;
    }

    // M1 token `s`: DecryptAndHash(48B) -> initiator static public key `rs_pub`.
    if (!decrypt_and_hash(sym_cipher, h, std::span<const uint8_t>(p + 32, 48), rs_pub)) {
        cleanup();
        error = "noise M1 static key authentication failed";
        return false;
    }

    // Constant-time pin check against configured `peerPublicKey`.
    const int pin_diff =
        CRYPTO_memcmp(rs_pub.data(), cfg.peer_static_public.data(), kNoiseKeyBytes);

    // M1 token `ss`: DH(s_r, rs_i).
    if (!x25519_dh(cfg.local_static_private, rs_pub, dh) ||
        !mix_key(cfg.cipher, ck, sym_cipher, dh)) {
        cleanup();
        error = "noise DH(ss) failed";
        return false;
    }

    // M1 empty handshake payload (16B tag).
    if (!decrypt_and_hash(sym_cipher, h, std::span<const uint8_t>(p + 80, 16), {})) {
        cleanup();
        error = "noise M1 payload authentication failed";
        return false;
    }

    if (pin_diff != 0) {
        cleanup();
        error = "noise peer public key mismatch";
        return false;
    }

    // Build M2 (`00 30` + 48B: `e, ee, se[, psk]` + empty payload).
    if (explicit_ephemeral_private != nullptr) {
        e_priv = *explicit_ephemeral_private;
        derive_x25519_public(e_priv, e_pub);
    } else {
        X25519_keypair(e_pub.data(), e_priv.data());
    }

    m2_wire_out[0] = 0x00;
    m2_wire_out[1] = 0x30;
    uint8_t* out_p = m2_wire_out.data() + 2;

    // M2 token `e`.
    std::memcpy(out_p, e_pub.data(), kNoiseKeyBytes);
    sha256_concat(h, e_pub, h);
    if (cfg.has_psk && !mix_key(cfg.cipher, ck, sym_cipher, e_pub)) {
        cleanup();
        error = "noise MixKey(e) failed";
        return false;
    }

    // M2 token `ee`: DH(e_r, re_i).
    if (!x25519_dh(e_priv, re_pub, dh) || !mix_key(cfg.cipher, ck, sym_cipher, dh)) {
        cleanup();
        error = "noise DH(ee) failed";
        return false;
    }

    // M2 token `se`: DH(e_r, rs_i).
    if (!x25519_dh(e_priv, rs_pub, dh) || !mix_key(cfg.cipher, ck, sym_cipher, dh)) {
        cleanup();
        error = "noise DH(se) failed";
        return false;
    }

    // Optional M2 token `psk` (`IKpsk2`).
    if (cfg.has_psk && !mix_key_and_hash(cfg.cipher, ck, h, sym_cipher, cfg.psk)) {
        cleanup();
        error = "noise MixKeyAndHash(psk) failed";
        return false;
    }

    // M2 empty handshake payload (16B tag).
    if (!encrypt_and_hash(sym_cipher, h, {}, std::span<uint8_t>(out_p + 32, 16))) {
        cleanup();
        error = "noise M2 payload seal failed";
        return false;
    }

    out.handshake_hash = h;
    const bool split_ok = split_symmetric(cfg.cipher, ck, /*is_initiator=*/false, out.tx, out.rx);
    cleanup();
    if (!split_ok) {
        error = "noise Split() failed";
        return false;
    }
    return true;
}

// ------------------------------------------------ NoiseTransportSession ---

NoiseTransportSession::NoiseTransportSession() noexcept = default;

NoiseTransportSession::NoiseTransportSession(NoiseHandshakeOutput&& hs) noexcept {
    adopt(std::move(hs));
}

NoiseTransportSession::~NoiseTransportSession() {
    if (!pending_tx_wire_.empty()) {
        OPENSSL_cleanse(pending_tx_wire_.data(), pending_tx_wire_.size());
    }
    if (!rx_plain_scratch_.empty()) {
        OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
    }
    OPENSSL_cleanse(handshake_hash_.data(), handshake_hash_.size());
}

NoiseTransportSession::NoiseTransportSession(NoiseTransportSession&& other) noexcept {
    *this = std::move(other);
}

NoiseTransportSession& NoiseTransportSession::operator=(NoiseTransportSession&& other) noexcept {
    if (this != &other) {
        tx_ = std::move(other.tx_);
        rx_ = std::move(other.rx_);
        handshake_hash_ = other.handshake_hash_;
        activated_ns_ = other.activated_ns_;
        last_rx_authenticated_ns_.store(
            other.last_rx_authenticated_ns_.load(std::memory_order_relaxed),
            std::memory_order_relaxed);
        pending_tx_wire_ = std::move(other.pending_tx_wire_);
        pending_tx_offset_ = other.pending_tx_offset_;
        rx_cipher_scratch_ = std::move(other.rx_cipher_scratch_);
        rx_plain_scratch_ = std::move(other.rx_plain_scratch_);
        other.pending_tx_offset_ = 0;
        OPENSSL_cleanse(other.handshake_hash_.data(), other.handshake_hash_.size());
    }
    return *this;
}

void NoiseTransportSession::adopt(NoiseHandshakeOutput&& hs) noexcept {
    tx_ = std::move(hs.tx);
    rx_ = std::move(hs.rx);
    handshake_hash_ = hs.handshake_hash;
    OPENSSL_cleanse(hs.handshake_hash.data(), hs.handshake_hash.size());
    const int64_t now = monotonic_now_ns();
    activated_ns_ = now;
    last_rx_authenticated_ns_.store(now, std::memory_order_relaxed);
    if (!pending_tx_wire_.empty()) {
        OPENSSL_cleanse(pending_tx_wire_.data(), pending_tx_wire_.size());
        pending_tx_wire_.clear();
    }
    pending_tx_offset_ = 0;
}

bool NoiseTransportSession::seal_record(uint8_t kind,
                                        std::span<const uint8_t> body,
                                        std::vector<uint8_t>& wire_out,
                                        std::string& error) {
    if (!tx_.has_key()) {
        error = "noise tx cipher not initialized";
        return false;
    }
    if (tx_.counter() >= kNoiseHardRecordLimit) {
        error = "noise tx record budget exhausted";
        return false;
    }
    if (body.size() > kNoiseMaxBodyBytes) {
        error = "noise record exceeds 16384-byte plaintext limit";
        return false;
    }

    const size_t plain_len = 1 + body.size();
    const uint16_t wire_len = static_cast<uint16_t>(plain_len + kNoiseTagBytes);

    std::vector<uint8_t> plain(plain_len);
    plain[0] = kind;
    if (!body.empty()) {
        std::memcpy(plain.data() + 1, body.data(), body.size());
    }

    wire_out.resize(2 + size_t(wire_len));
    wire_out[0] = static_cast<uint8_t>((wire_len >> 8) & 0xFFu);
    wire_out[1] = static_cast<uint8_t>(wire_len & 0xFFu);

    const bool ok = tx_.encrypt_with_ad(std::span<const uint8_t>(wire_out.data(), 2), plain,
                                        std::span<uint8_t>(wire_out.data() + 2, wire_len));
    OPENSSL_cleanse(plain.data(), plain.size());
    if (!ok) {
        wire_out.clear();
        error = "noise record seal failed";
        return false;
    }
    return true;
}

bool NoiseTransportSession::open_record_payload(std::span<const uint8_t, 2> header_be16,
                                                std::span<const uint8_t> cipher_and_tag,
                                                uint8_t& kind_out,
                                                std::vector<uint8_t>& body_out,
                                                std::string& error) {
    if (!rx_.has_key()) {
        error = "noise rx cipher not initialized";
        return false;
    }
    if (rx_.counter() >= kNoiseHardRecordLimit) {
        error = "noise rx record budget exhausted";
        return false;
    }

    const uint16_t declared =
        static_cast<uint16_t>((uint16_t(header_be16[0]) << 8) | uint16_t(header_be16[1]));
    if (declared < kNoiseMinRecordLen || declared > kNoiseMaxRecordLen ||
        cipher_and_tag.size() != declared) {
        error = "invalid noise record length";
        return false;
    }

    const size_t plain_len = size_t(declared) - kNoiseTagBytes;
    rx_plain_scratch_.resize(plain_len);
    if (!rx_.decrypt_with_ad(header_be16, cipher_and_tag, rx_plain_scratch_)) {
        OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
        error = "noise record authentication failed";
        return false;
    }

    kind_out = rx_plain_scratch_[0];
    body_out.assign(rx_plain_scratch_.begin() + 1, rx_plain_scratch_.end());
    OPENSSL_cleanse(rx_plain_scratch_.data(), rx_plain_scratch_.size());
    last_rx_authenticated_ns_.store(monotonic_now_ns(), std::memory_order_relaxed);
    return true;
}

NoiseWriteStatus NoiseTransportSession::flush_pending_tx(InboundStream& io, std::string& error) {
    while (pending_tx_offset_ < pending_tx_wire_.size()) {
        size_t w = 0;
        try {
            w = io.write(pending_tx_wire_.data() + pending_tx_offset_,
                         pending_tx_wire_.size() - pending_tx_offset_);
        } catch (const OpenError& e) {
            if (e.kind == OpenError::Kind::Again) {
                return NoiseWriteStatus::Again;
            }
            error = "noise stream write failed";
            return NoiseWriteStatus::Error;
        } catch (...) {
            error = "noise stream write failed";
            return NoiseWriteStatus::Error;
        }
        if (w == 0) {
            error = "noise stream write closed";
            return NoiseWriteStatus::Error;
        }
        pending_tx_offset_ += w;
    }
    pending_tx_wire_.clear();
    pending_tx_offset_ = 0;
    return NoiseWriteStatus::Ok;
}

NoiseWriteStatus NoiseTransportSession::send_record(InboundStream& io,
                                                    uint8_t kind,
                                                    std::span<const uint8_t> body,
                                                    std::string& error) {
    if (has_pending_tx()) {
        const NoiseWriteStatus st = flush_pending_tx(io, error);
        if (st != NoiseWriteStatus::Ok) return st;
    }
    if (!seal_record(kind, body, pending_tx_wire_, error)) {
        return NoiseWriteStatus::Error;
    }
    pending_tx_offset_ = 0;
    return flush_pending_tx(io, error);
}

bool NoiseTransportSession::receive_record(InboundStream& io,
                                           uint8_t& kind_out,
                                           std::vector<uint8_t>& body_out,
                                           std::string& error) {
    uint8_t hdr[2]{};
    if (!read_exact(io, hdr, 2, error)) return false;

    const uint16_t len = static_cast<uint16_t>((uint16_t(hdr[0]) << 8) | uint16_t(hdr[1]));
    if (len < kNoiseMinRecordLen || len > kNoiseMaxRecordLen) {
        error = "noise record length out of range";
        return false;
    }

    rx_cipher_scratch_.resize(len);
    if (!read_exact(io, rx_cipher_scratch_.data(), len, error)) return false;

    return open_record_payload(std::span<const uint8_t, 2>(hdr, 2), rx_cipher_scratch_, kind_out,
                               body_out, error);
}

bool noise_client_handshake(const NoiseLinkConfig& cfg,
                            InboundStream& io,
                            NoiseTransportSession& out,
                            std::string& error) {
    NoiseInitiatorHandshake hs;
    std::array<uint8_t, kNoiseM1WireBytes> m1{};
    if (!hs.start(cfg, nullptr, m1, error)) return false;
    if (!write_exact_blocking(io, m1.data(), m1.size(), error)) return false;

    std::array<uint8_t, kNoiseM2WireBytes> m2{};
    if (!read_exact(io, m2.data(), m2.size(), error)) return false;

    NoiseHandshakeOutput split;
    if (!hs.finish(m2, split, error)) return false;
    out.adopt(std::move(split));
    return true;
}

bool noise_server_handshake(const NoiseLinkConfig& cfg,
                            InboundStream& io,
                            NoiseTransportSession& out,
                            std::string& error) {
    std::array<uint8_t, kNoiseM1WireBytes> m1{};
    if (!read_exact(io, m1.data(), m1.size(), error)) return false;

    std::array<uint8_t, kNoiseM2WireBytes> m2{};
    NoiseHandshakeOutput split;
    if (!noise_respond_handshake(cfg, m1, nullptr, m2, split, error)) return false;
    if (!write_exact_blocking(io, m2.data(), m2.size(), error)) return false;

    out.adopt(std::move(split));
    return true;
}

}  // namespace kerlico::nitrogen
