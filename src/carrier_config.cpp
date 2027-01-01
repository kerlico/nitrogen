#include "carrier_config.hpp"

#include <openssl/curve25519.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace kerlico::nitrogen {

namespace {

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
    const std::span<const uint8_t, 32> codec_secret =
        cfg.has_psk ? std::span<const uint8_t, 32>(cfg.psk)
                    : std::span<const uint8_t, 32>(cfg.root_key);
    cfg.link_codec = LowEntropyTable::from_psk(codec_secret);
    cfg.root_ready = true;
    return true;
}

}  // namespace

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

    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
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
    if (!sv.empty() && sv.back() == '\r') {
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

CarrierLinkConfig::~CarrierLinkConfig() {
    OPENSSL_cleanse(local_static_private.data(), local_static_private.size());
    OPENSSL_cleanse(psk.data(), psk.size());
    OPENSSL_cleanse(root_key.data(), root_key.size());
    link_codec.cleanse();
}

bool load_carrier_secrets(const std::string& link_name, const std::string& priv_path,
                          const std::string& psk_path, CarrierLinkConfig& out,
                          std::string& error) {
    const std::string prefix = "link " + link_name + ": ";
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
    return true;
}

}  // namespace kerlico::nitrogen
