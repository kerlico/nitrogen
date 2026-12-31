#include "ipsec.hpp"

#include "gm_crypto.hpp"

#include <openssl/aead.h>
#include <openssl/base64.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

namespace kerlico::nitrogen {

IpsecLinkConfig::~IpsecLinkConfig() {
    OPENSSL_cleanse(psk.data(), psk.size());
    OPENSSL_cleanse(ed25519_private_seed.data(), ed25519_private_seed.size());
    OPENSSL_cleanse(sm2_sign_private.data(), sm2_sign_private.size());
    OPENSSL_cleanse(sm2_enc_private.data(), sm2_enc_private.size());
    if (!sign_key_pem.empty()) {
        OPENSSL_cleanse(sign_key_pem.data(), sign_key_pem.size());
        sign_key_pem.clear();
    }
    if (!enc_key_pem.empty()) {
        OPENSSL_cleanse(enc_key_pem.data(), enc_key_pem.size());
        enc_key_pem.clear();
    }
}

namespace {

constexpr uint8_t kIkeTcpMagic[6] = {'I', 'K', 'E', 'T', 'C', 'P'};

// IKEv2 Exchange Types (RFC 7296 §3.1)
constexpr uint8_t kExchIkeSaInit     = 34;
constexpr uint8_t kExchIkeAuth       = 35;
constexpr uint8_t kExchCreateChildSa = 36;
constexpr uint8_t kExchInformational = 37;

// IKEv2 Header Flags (RFC 7296 §3.1)
constexpr uint8_t kFlagInitiator = 0x08;
constexpr uint8_t kFlagResponse  = 0x20;

// IKEv2 Payload Types (RFC 7296 §3.2 + RFC 7383 §2.5)
constexpr uint8_t kPayNone   = 0;
constexpr uint8_t kPaySa     = 33;
constexpr uint8_t kPayKe     = 34;
constexpr uint8_t kPayIdi    = 35;
constexpr uint8_t kPayIdr    = 36;
constexpr uint8_t kPayCert   = 37;
constexpr uint8_t kPayAuth   = 39;
constexpr uint8_t kPayNonce  = 40;
constexpr uint8_t kPayNotify = 41;
constexpr uint8_t kPayDelete = 42;
constexpr uint8_t kPayTsi    = 44;
constexpr uint8_t kPayTsr    = 45;
constexpr uint8_t kPaySk     = 46;
constexpr uint8_t kPaySkf    = 53;

// IKEv2 Protocol IDs
constexpr uint8_t kProtoIke = 1;
constexpr uint8_t kProtoEsp = 3;

// IKEv2 Transform Types
constexpr uint8_t kTransEncr  = 1;
constexpr uint8_t kTransPrf   = 2;
constexpr uint8_t kTransInteg = 3;
constexpr uint8_t kTransDh    = 4;
constexpr uint8_t kTransEsn   = 5;

// Standard IANA Transform IDs (ipsec-tcp)
constexpr uint16_t kEncrAesGcm16         = 20;
constexpr uint16_t kEncrChaCha20Poly1305 = 28;
constexpr uint16_t kPrfHmacSha256        = 5;
constexpr uint16_t kDhEcp256             = 19;
constexpr uint16_t kDhX25519             = 31;
constexpr uint16_t kEsnNo                = 0;

// Notify Message Types
constexpr uint16_t kNotifyNatDetectionSrcIp       = 16388;
constexpr uint16_t kNotifyNatDetectionDstIp       = 16389;
constexpr uint16_t kNotifyRekeySa                 = 16393;
constexpr uint16_t kNotifyFragmentationSupported  = 16430;
constexpr uint16_t kNotifySignatureHashAlgorithms = 16431;

// ID Types (RFC 7296 §3.5)
constexpr uint8_t kIdIpv4Addr = 1;
constexpr uint8_t kIdFqdn     = 2;
constexpr uint8_t kIdIpv6Addr = 5;
constexpr uint8_t kIdKeyId    = 11;

// AUTH Methods (RFC 7296 §3.8 + RFC 7427)
constexpr uint8_t kAuthMethodPsk        = 2;
constexpr uint8_t kAuthMethodDigitalSig = 14;

// CERT Encoding (RFC 7296 §3.6)
constexpr uint8_t kCertEncodingX509Sig = 4;

// ESP Next Header numbers (RFC 4303 + RFC 3692)
constexpr uint8_t kEspNextIpv4    = 4;
constexpr uint8_t kEspNextIpv6    = 41;
constexpr uint8_t kEspNextDummy   = 59;
constexpr uint8_t kEspNextControl = 253;

// Key lifetimes & limits
constexpr uint64_t kSoftPacketLimit = (1ULL << 23);
constexpr uint64_t kHardPacketLimit = (1ULL << 24);
constexpr size_t kIkeFragmentThreshold = 900;
constexpr size_t kIkeFragmentChunkSize = 512;
constexpr size_t kMaxRfc9329FrameLen   = 32768;

// RFC 7427 / RFC 8420 ASN.1 DER AlgorithmIdentifier prefixes (1-byte length + DER SEQUENCE)
// Ed25519 (1.3.101.112): 07 30 05 06 03 2b 65 70
constexpr uint8_t kAlgIdEd25519[] = {0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};
// ecdsa-with-SHA256 (1.2.840.10045.4.3.2): 0c 30 0a 06 08 2a 86 48 ce 3d 04 03 02
constexpr uint8_t kAlgIdEcdsaSha256[] = {
    0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
// sha256WithRSAEncryption (1.2.840.113549.1.1.11 + NULL):
// 0f 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b 05 00
constexpr uint8_t kAlgIdRsaSha256[] = {
    0x0f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00};
// sm2sign-with-sm3 (1.2.156.10197.1.501): 0c 30 0a 06 08 2a 81 1c cf 55 01 83 75
constexpr uint8_t kAlgIdSm2Sm3[] = {
    0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x83, 0x75};

int64_t steady_now_ns() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
}

void put_be16(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 8) & 0xff);
    dst[1] = static_cast<uint8_t>(v & 0xff);
}

void put_be32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xff);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xff);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xff);
    dst[3] = static_cast<uint8_t>(v & 0xff);
}

void put_be64(uint8_t* dst, uint64_t v) noexcept {
    put_be32(dst, static_cast<uint32_t>(v >> 32));
    put_be32(dst + 4, static_cast<uint32_t>(v & 0xffffffffULL));
}

uint16_t get_be16(const uint8_t* src) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8) | src[1]);
}

uint32_t get_be32(const uint8_t* src) noexcept {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

void append_be16(std::vector<uint8_t>& buf, uint16_t v) {
    uint8_t tmp[2];
    put_be16(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 2);
}

void append_be32(std::vector<uint8_t>& buf, uint32_t v) {
    uint8_t tmp[4];
    put_be32(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 4);
}

bool is_all_zero(std::span<const uint8_t> bytes) noexcept {
    uint8_t acc = 0;
    for (uint8_t b : bytes) {
        acc |= b;
    }
    return acc == 0;
}

bool ct_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    return a.size() == b.size() &&
           (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}

struct BioDeleter {
    void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct X509Deleter {
    void operator()(X509* x) const noexcept { X509_free(x); }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct X509StoreDeleter {
    void operator()(X509_STORE* s) const noexcept { X509_STORE_free(s); }
};
struct X509StoreCtxDeleter {
    void operator()(X509_STORE_CTX* c) const noexcept { X509_STORE_CTX_free(c); }
};
struct EcKeyDeleter {
    void operator()(EC_KEY* k) const noexcept { EC_KEY_free(k); }
};
struct EcPointDeleter {
    void operator()(EC_POINT* p) const noexcept { EC_POINT_free(p); }
};
struct BnDeleter {
    void operator()(BIGNUM* b) const noexcept { BN_free(b); }
};

using UniqueBio          = std::unique_ptr<BIO, BioDeleter>;
using UniqueX509         = std::unique_ptr<X509, X509Deleter>;
using UniqueEvpPkey      = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueX509Store    = std::unique_ptr<X509_STORE, X509StoreDeleter>;
using UniqueX509StoreCtx = std::unique_ptr<X509_STORE_CTX, X509StoreCtxDeleter>;
using UniqueEcKey        = std::unique_ptr<EC_KEY, EcKeyDeleter>;
using UniqueEcPoint      = std::unique_ptr<EC_POINT, EcPointDeleter>;
using UniqueBn           = std::unique_ptr<BIGNUM, BnDeleter>;

std::string format_link_err(const std::string& link_name, std::string_view msg) {
    std::string out = "link '";
    out.append(link_name);
    out.append("': ");
    out.append(msg);
    return out;
}

bool parse_hex_16(std::string_view hex, std::array<uint8_t, 16>& out) {
    if (hex.size() != 32) {
        return false;
    }
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 16; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

/// Decodes strict canonical padded RFC 4648 Base64 (with at most one optional trailing `\n` or `\r\n`)
/// and verifies canonical round-trip encoding.
bool decode_canonical_base64(std::string_view raw,
                             size_t expected_len,
                             std::vector<uint8_t>& out) {
    if (!raw.empty() && raw.back() == '\n') {
        raw.remove_suffix(1);
        if (!raw.empty() && raw.back() == '\r') {
            raw.remove_suffix(1);
        }
    }
    const size_t expected_b64_len = ((expected_len + 2) / 3) * 4;
    if (raw.empty() || raw.size() != expected_b64_len) {
        return false;
    }
    for (char c : raw) {
        const auto uc = static_cast<unsigned char>(c);
        const bool ok = (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z') ||
                        (uc >= '0' && uc <= '9') || uc == '+' || uc == '/' || uc == '=';
        if (!ok) {
            return false;
        }
    }
    out.assign(expected_len + 4, 0);
    size_t decoded_len = 0;
    if (EVP_DecodeBase64(out.data(), &decoded_len, out.size(),
                         reinterpret_cast<const uint8_t*>(raw.data()), raw.size()) != 1 ||
        decoded_len != expected_len) {
        OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        return false;
    }
    out.resize(expected_len);

    std::string reencoded(expected_b64_len + 1, '\0');
    const size_t enc_n =
        EVP_EncodeBlock(reinterpret_cast<uint8_t*>(reencoded.data()), out.data(), out.size());
    reencoded.resize(enc_n);
    const bool canonical = (reencoded == raw);
    OPENSSL_cleanse(reencoded.data(), reencoded.size());
    if (!canonical) {
        OPENSSL_cleanse(out.data(), out.size());
        out.clear();
        return false;
    }
    return true;
}

/// Reads an opened regular file (`fstat` checked on descriptor, never exposing paths in `reason`).
bool read_regular_file_checked(const std::string& path,
                               bool require_owner_only_perms,
                               std::string& out_contents,
                               std::string& reason) {
    out_contents.clear();
    if (path.empty()) {
        reason = "empty file path";
        return false;
    }
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        reason = "cannot open configured credential file";
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        reason = "credential file must be a regular file";
        return false;
    }
    if (require_owner_only_perms && (st.st_mode & 0077) != 0) {
        ::close(fd);
        reason = "secret key file permits group or world access";
        return false;
    }
    if (st.st_size <= 0 || st.st_size > 262144) {
        ::close(fd);
        reason = "credential file size is out of bounds";
        return false;
    }

    out_contents.resize(static_cast<size_t>(st.st_size));
    size_t done = 0;
    while (done < out_contents.size()) {
        const ssize_t r = ::read(fd, out_contents.data() + done, out_contents.size() - done);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            OPENSSL_cleanse(out_contents.data(), out_contents.size());
            out_contents.clear();
            ::close(fd);
            reason = "failed reading credential file";
            return false;
        }
        if (r == 0) {
            break;
        }
        done += static_cast<size_t>(r);
    }
    uint8_t extra = 0;
    const ssize_t extra_r = ::read(fd, &extra, 1);
    ::close(fd);
    if (done != static_cast<size_t>(st.st_size) || extra_r > 0) {
        OPENSSL_cleanse(out_contents.data(), out_contents.size());
        out_contents.clear();
        reason = "credential file changed size while reading";
        return false;
    }
    return true;
}

bool load_raw_secret_32_file(const std::string& path,
                             std::string_view field_name,
                             std::array<uint8_t, 32>& out_secret,
                             std::string& reason) {
    std::string raw;
    if (!read_regular_file_checked(path, /*require_owner_only_perms=*/true, raw, reason)) {
        reason = std::string(field_name) + ": " + reason;
        return false;
    }
    std::vector<uint8_t> decoded;
    const bool ok = decode_canonical_base64(raw, 32, decoded);
    OPENSSL_cleanse(raw.data(), raw.size());
    if (!ok) {
        reason = std::string(field_name) + ": expected canonical 32-byte Base64 secret";
        return false;
    }
    if (is_all_zero(decoded)) {
        OPENSSL_cleanse(decoded.data(), decoded.size());
        reason = std::string(field_name) + ": all-zero secret is rejected";
        return false;
    }
    std::memcpy(out_secret.data(), decoded.data(), 32);
    OPENSSL_cleanse(decoded.data(), decoded.size());
    return true;
}

bool parse_sm2_public_pin_base64(std::string_view b64,
                                 std::string_view field_name,
                                 std::array<uint8_t, 65>& out_pub,
                                 std::string& reason) {
    std::vector<uint8_t> raw;
    if (!decode_canonical_base64(b64, 33, raw) && !decode_canonical_base64(b64, 65, raw)) {
        reason = std::string(field_name) +
                 ": expected canonical 33-byte compressed or 65-byte uncompressed Base64 SM2 key";
        return false;
    }
    if (!gm::sm2_decompress_public(raw, out_pub)) {
        reason = std::string(field_name) + ": invalid sm2p256v1 public key point";
        return false;
    }
    return true;
}

bool is_private_use_transform_id(int64_t val) noexcept {
    return (val >= 128 && val <= 255) || (val >= 1024 && val <= 65535);
}

bool load_x509_ca_store(std::string_view ca_pem,
                        UniqueX509Store& out_store,
                        std::string& reason) {
    UniqueBio bio(BIO_new_mem_buf(ca_pem.data(), static_cast<int>(ca_pem.size())));
    if (!bio) {
        reason = "caFile: failed to allocate BIO";
        return false;
    }
    UniqueX509Store store(X509_STORE_new());
    if (!store) {
        reason = "caFile: failed to allocate X509_STORE";
        return false;
    }
    size_t count = 0;
    for (;;) {
        UniqueX509 ca(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
        if (!ca) {
            break;
        }
        const uint32_t flags = X509_get_extension_flags(ca.get());
        if ((flags & (EXFLAG_INVALID | EXFLAG_CRITICAL)) != 0) {
            reason = "caFile: CA certificate has invalid or unsupported critical extension";
            return false;
        }
        if (X509_STORE_add_cert(store.get(), ca.get()) != 1) {
            ERR_clear_error();
            reason = "caFile: failed adding CA certificate";
            return false;
        }
        ++count;
    }
    ERR_clear_error();
    if (count == 0) {
        reason = "caFile: no valid PEM X.509 CA certificate found";
        return false;
    }
    out_store = std::move(store);
    return true;
}

bool verify_x509_leaf_against_ca(X509* leaf,
                                 std::string_view ca_pem,
                                 std::string& reason) {
    const uint32_t flags = X509_get_extension_flags(leaf);
    if ((flags & (EXFLAG_INVALID | EXFLAG_CRITICAL)) != 0) {
        reason = "X.509 certificate has invalid or unsupported critical extension";
        return false;
    }
    if ((flags & EXFLAG_CA) != 0) {
        reason = "leaf X.509 certificate must not be a CA certificate";
        return false;
    }
    const uint32_t ku = X509_get_key_usage(leaf);
    if ((ku & X509v3_KU_DIGITAL_SIGNATURE) == 0) {
        reason = "leaf X.509 certificate does not permit digitalSignature";
        return false;
    }

    UniqueX509Store store;
    if (!load_x509_ca_store(ca_pem, store, reason)) {
        return false;
    }
    UniqueX509StoreCtx ctx(X509_STORE_CTX_new());
    if (!ctx || X509_STORE_CTX_init(ctx.get(), store.get(), leaf, nullptr) != 1) {
        ERR_clear_error();
        reason = "failed to initialize X.509 verification context";
        return false;
    }
    const int ok = X509_verify_cert(ctx.get());
    ERR_clear_error();
    if (ok != 1) {
        reason = "X.509 certificate failed CA chain or validity verification";
        return false;
    }
    return true;
}

bool validate_standard_x509_credentials(IpsecLinkConfig& out, std::string& reason) {
    UniqueBio cert_bio(
        BIO_new_mem_buf(out.sign_cert_pem.data(), static_cast<int>(out.sign_cert_pem.size())));
    UniqueX509 leaf(cert_bio ? PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr)
                             : nullptr);
    ERR_clear_error();
    if (!leaf) {
        reason = "signCertFile: invalid PEM X.509 certificate";
        return false;
    }

    UniqueBio key_bio(
        BIO_new_mem_buf(out.sign_key_pem.data(), static_cast<int>(out.sign_key_pem.size())));
    UniqueEvpPkey pkey(key_bio
                           ? PEM_read_bio_PrivateKey(
                                 key_bio.get(), nullptr,
                                 [](char*, int, int, void*) -> int { return 0; }, nullptr)
                           : nullptr);
    ERR_clear_error();
    if (!pkey) {
        reason = "signKeyFile: invalid or encrypted PEM private key";
        return false;
    }

    const int key_id = EVP_PKEY_id(pkey.get());
    if (key_id != EVP_PKEY_EC && key_id != EVP_PKEY_ED25519 && key_id != EVP_PKEY_RSA) {
        reason = "signKeyFile: unsupported X.509 signing key type";
        return false;
    }
    if (key_id == EVP_PKEY_RSA && EVP_PKEY_bits(pkey.get()) < 2048) {
        reason = "signKeyFile: RSA key must be at least 2048 bits";
        return false;
    }
    if (X509_check_private_key(leaf.get(), pkey.get()) != 1) {
        ERR_clear_error();
        reason = "signCertFile public key does not match signKeyFile";
        return false;
    }
    if (!verify_x509_leaf_against_ca(leaf.get(), out.ca_cert_pem, reason)) {
        return false;
    }

    uint8_t* der_buf = nullptr;
    const int der_len = i2d_X509(leaf.get(), &der_buf);
    if (der_len <= 0 || !der_buf) {
        OPENSSL_free(der_buf);
        reason = "signCertFile: failed encoding X.509 DER";
        return false;
    }
    out.local_sign_cert_der.assign(der_buf, der_buf + der_len);
    OPENSSL_free(der_buf);
    return true;
}

}  // namespace

bool parse_and_validate_ipsec_settings(const std::string& link_name,
                                       const nlohmann::json& settings,
                                       IpsecLinkConfig& out,
                                       std::string& error,
                                       bool load_files) {
    out = IpsecLinkConfig{};
    error.clear();

    if (!settings.is_object()) {
        error = format_link_err(link_name, "settings must be a JSON object");
        return false;
    }

    static const std::set<std::string_view> kAllowedKeys = {
        "framing",
        "linkId",
        "localId",
        "peerId",
        "cipher",
        "rekeySeconds",
        "ikeDhGroup",
        "gmTransforms",
        "pskFile",
        "privateKeyFile",
        "peerPublicKey",
        "signCertFile",
        "signKeyFile",
        "encCertFile",
        "encKeyFile",
        "caFile",
        "peerSignPublicKey",
        "peerEncPublicKey",
    };

    for (auto it = settings.begin(); it != settings.end(); ++it) {
        if (!kAllowedKeys.contains(it.key())) {
            error = format_link_err(link_name, "unknown or inline-secret setting '" + it.key() + "'");
            out = IpsecLinkConfig{};
            return false;
        }
    }

    if (!settings.contains("framing") || !settings["framing"].is_string()) {
        error = format_link_err(link_name, "framing must be 'ipsec-tcp' or 'gm-ipsec-tcp'");
        return false;
    }
    const std::string framing = settings["framing"].get<std::string>();
    if (framing == "ipsec-tcp") {
        out.profile = IpsecProfile::StandardRfc9329;
        out.cipher = IpsecCipher::Aes256Gcm;
        out.dh_group = IpsecDhGroup::P256;
    } else if (framing == "gm-ipsec-tcp") {
        out.profile = IpsecProfile::ShangMiGmt0022;
        out.cipher = IpsecCipher::Sm4Gcm;
        out.dh_group = IpsecDhGroup::Sm2P256v1;
    } else {
        error = format_link_err(link_name, "unsupported IPsec framing profile");
        return false;
    }

    if (!settings.contains("linkId") || !settings["linkId"].is_string() ||
        !parse_hex_16(settings["linkId"].get<std::string>(), out.link_id)) {
        error = format_link_err(link_name, "linkId must be a 32-digit hexadecimal string");
        out = IpsecLinkConfig{};
        return false;
    }

    auto read_required_id = [&](const char* key, std::string& target) -> bool {
        if (!settings.contains(key) || !settings[key].is_string()) {
            error = format_link_err(link_name, std::string(key) + " is required");
            return false;
        }
        const std::string val = settings[key].get<std::string>();
        if (val.empty() || val.size() > 255 || val.find('\0') != std::string::npos) {
            error = format_link_err(link_name, std::string(key) + " must be 1..255 non-null bytes");
            return false;
        }
        target = val;
        return true;
    };
    if (!read_required_id("localId", out.local_id) || !read_required_id("peerId", out.peer_id)) {
        out = IpsecLinkConfig{};
        return false;
    }

    if (settings.contains("rekeySeconds")) {
        const auto& rs = settings["rekeySeconds"];
        if (!rs.is_number_integer() || rs.is_boolean()) {
            error = format_link_err(link_name, "rekeySeconds must be a positive integer");
            out = IpsecLinkConfig{};
            return false;
        }
        const int64_t v = rs.get<int64_t>();
        if (v < 1 || v > 86400 * 7) {
            error = format_link_err(link_name, "rekeySeconds must be in 1..604800");
            out = IpsecLinkConfig{};
            return false;
        }
        out.rekey_seconds = static_cast<uint32_t>(v);
    }

    if (settings.contains("cipher")) {
        if (!settings["cipher"].is_string()) {
            error = format_link_err(link_name, "cipher must be a string");
            out = IpsecLinkConfig{};
            return false;
        }
        const std::string c = settings["cipher"].get<std::string>();
        if (out.profile == IpsecProfile::StandardRfc9329) {
            if (c == "aes-256-gcm") {
                out.cipher = IpsecCipher::Aes256Gcm;
            } else if (c == "chacha20-poly1305") {
                out.cipher = IpsecCipher::ChaCha20Poly1305;
            } else {
                error = format_link_err(link_name, "invalid cipher for ipsec-tcp");
                out = IpsecLinkConfig{};
                return false;
            }
        } else {
            if (c == "sm4-gcm") {
                out.cipher = IpsecCipher::Sm4Gcm;
            } else if (c == "sm4-cbc") {
                out.cipher = IpsecCipher::Sm4Cbc;
            } else {
                error = format_link_err(link_name, "invalid cipher for gm-ipsec-tcp");
                out = IpsecLinkConfig{};
                return false;
            }
        }
    }

    if (settings.contains("ikeDhGroup")) {
        if (out.profile != IpsecProfile::StandardRfc9329) {
            error = format_link_err(link_name, "ikeDhGroup is only supported on ipsec-tcp");
            out = IpsecLinkConfig{};
            return false;
        }
        if (!settings["ikeDhGroup"].is_string()) {
            error = format_link_err(link_name, "ikeDhGroup must be 'p256' or 'x25519'");
            out = IpsecLinkConfig{};
            return false;
        }
        const std::string g = settings["ikeDhGroup"].get<std::string>();
        if (g == "p256") {
            out.dh_group = IpsecDhGroup::P256;
        } else if (g == "x25519") {
            out.dh_group = IpsecDhGroup::X25519;
        } else {
            error = format_link_err(link_name, "ikeDhGroup must be 'p256' or 'x25519'");
            out = IpsecLinkConfig{};
            return false;
        }
    }

    if (settings.contains("gmTransforms")) {
        if (out.profile != IpsecProfile::ShangMiGmt0022) {
            error = format_link_err(link_name, "gmTransforms is only supported on gm-ipsec-tcp");
            out = IpsecLinkConfig{};
            return false;
        }
        const auto& gt = settings["gmTransforms"];
        if (!gt.is_object()) {
            error = format_link_err(link_name, "gmTransforms must be an object");
            out = IpsecLinkConfig{};
            return false;
        }
        for (auto it = gt.begin(); it != gt.end(); ++it) {
            const std::string& k = it.key();
            if (k != "encr" && k != "prf" && k != "integ" && k != "dh") {
                error = format_link_err(link_name, "unknown gmTransforms key '" + k + "'");
                out = IpsecLinkConfig{};
                return false;
            }
            if (!it.value().is_number_integer() || it.value().is_boolean()) {
                error = format_link_err(link_name, "gmTransforms '" + k + "' must be an integer");
                out = IpsecLinkConfig{};
                return false;
            }
            const int64_t v = it.value().get<int64_t>();
            if (!is_private_use_transform_id(v)) {
                error = format_link_err(
                    link_name,
                    "gmTransforms '" + k + "' must use private-use IDs in 128..255 or 1024..65535");
                out = IpsecLinkConfig{};
                return false;
            }
            const auto u16 = static_cast<uint16_t>(v);
            if (k == "encr") {
                if (out.cipher == IpsecCipher::Sm4Gcm) {
                    out.gm_transforms.encr_sm4_gcm = u16;
                } else {
                    out.gm_transforms.encr_sm4_cbc = u16;
                }
            } else if (k == "prf") {
                out.gm_transforms.prf_hmac_sm3 = u16;
            } else if (k == "integ") {
                out.gm_transforms.integ_hmac_sm3 = u16;
            } else if (k == "dh") {
                out.gm_transforms.dh_sm2p256v1 = u16;
            }
        }
    }

    auto get_opt_str = [&](const char* key, std::optional<std::string>& dst) -> bool {
        if (!settings.contains(key)) {
            dst = std::nullopt;
            return true;
        }
        if (!settings[key].is_string() || settings[key].get<std::string>().empty()) {
            error = format_link_err(link_name, std::string(key) + " must be a non-empty string");
            return false;
        }
        dst = settings[key].get<std::string>();
        return true;
    };

    std::optional<std::string> psk_file;
    std::optional<std::string> priv_key_file;
    std::optional<std::string> peer_pub_key;
    std::optional<std::string> sign_cert_file;
    std::optional<std::string> sign_key_file;
    std::optional<std::string> enc_cert_file;
    std::optional<std::string> enc_key_file;
    std::optional<std::string> ca_file;
    std::optional<std::string> peer_sign_pub;
    std::optional<std::string> peer_enc_pub;

    if (!get_opt_str("pskFile", psk_file) ||
        !get_opt_str("privateKeyFile", priv_key_file) ||
        !get_opt_str("peerPublicKey", peer_pub_key) ||
        !get_opt_str("signCertFile", sign_cert_file) ||
        !get_opt_str("signKeyFile", sign_key_file) ||
        !get_opt_str("encCertFile", enc_cert_file) ||
        !get_opt_str("encKeyFile", enc_key_file) ||
        !get_opt_str("caFile", ca_file) ||
        !get_opt_str("peerSignPublicKey", peer_sign_pub) ||
        !get_opt_str("peerEncPublicKey", peer_enc_pub)) {
        out = IpsecLinkConfig{};
        return false;
    }

    std::string reason;
    if (out.profile == IpsecProfile::StandardRfc9329) {
        if (enc_cert_file || enc_key_file || peer_sign_pub || peer_enc_pub) {
            error = format_link_err(link_name, "ShangMi dual-key/cert settings are invalid on ipsec-tcp");
            out = IpsecLinkConfig{};
            return false;
        }

        const bool has_psk = psk_file.has_value();
        const bool has_ed  = priv_key_file.has_value() || peer_pub_key.has_value();
        const bool has_x509 =
            sign_cert_file.has_value() || sign_key_file.has_value() || ca_file.has_value();
        const int modes = (has_psk ? 1 : 0) + (has_ed ? 1 : 0) + (has_x509 ? 1 : 0);
        if (modes != 1) {
            error = format_link_err(
                link_name,
                "ipsec-tcp requires exactly one credential mode (pskFile, Ed25519 pin, or X.509 CA)");
            out = IpsecLinkConfig{};
            return false;
        }

        if (has_psk) {
            out.auth_mode = IpsecAuthMode::Psk;
            if (!load_files) return true;
            if (!load_raw_secret_32_file(*psk_file, "pskFile", out.psk, reason)) {
                error = format_link_err(link_name, reason);
                out = IpsecLinkConfig{};
                return false;
            }
        } else if (has_ed) {
            if (!priv_key_file || !peer_pub_key) {
                error = format_link_err(
                    link_name, "ipsec-tcp Ed25519 mode requires both privateKeyFile and peerPublicKey");
                out = IpsecLinkConfig{};
                return false;
            }
            out.auth_mode = IpsecAuthMode::Ed25519Pin;
            std::vector<uint8_t> peer_raw;
            if (!decode_canonical_base64(*peer_pub_key, 32, peer_raw) || is_all_zero(peer_raw)) {
                error = format_link_err(
                    link_name, "peerPublicKey: expected non-zero canonical 32-byte Base64 public key");
                out = IpsecLinkConfig{};
                return false;
            }
            std::memcpy(out.ed25519_peer_public.data(), peer_raw.data(), 32);
            UniqueEvpPkey test_pub(EVP_PKEY_new_raw_public_key(
                EVP_PKEY_ED25519, nullptr, out.ed25519_peer_public.data(), 32));
            ERR_clear_error();
            if (!test_pub) {
                error = format_link_err(link_name, "peerPublicKey: invalid Ed25519 public key");
                out = IpsecLinkConfig{};
                return false;
            }
            if (!load_files) return true;
            if (!load_raw_secret_32_file(*priv_key_file, "privateKeyFile", out.ed25519_private_seed,
                                         reason)) {
                error = format_link_err(link_name, reason);
                out = IpsecLinkConfig{};
                return false;
            }
            uint8_t local_pub[32];
            uint8_t local_priv[64];
            ED25519_keypair_from_seed(local_pub, local_priv, out.ed25519_private_seed.data());
            OPENSSL_cleanse(local_priv, sizeof(local_priv));
            if (CRYPTO_memcmp(local_pub, out.ed25519_peer_public.data(), 32) == 0) {
                error = format_link_err(link_name, "peerPublicKey must not match local Ed25519 key");
                out = IpsecLinkConfig{};
                return false;
            }
        } else {
            if (!sign_cert_file || !sign_key_file || !ca_file) {
                error = format_link_err(
                    link_name, "ipsec-tcp X.509 mode requires signCertFile, signKeyFile, and caFile");
                out = IpsecLinkConfig{};
                return false;
            }
            out.auth_mode = IpsecAuthMode::X509Ca;
            if (!load_files) return true;
            if (!read_regular_file_checked(*sign_key_file, /*require_owner_only_perms=*/true,
                                           out.sign_key_pem, reason)) {
                error = format_link_err(link_name, "signKeyFile: " + reason);
                out = IpsecLinkConfig{};
                return false;
            }
            if (!read_regular_file_checked(*sign_cert_file, /*require_owner_only_perms=*/false,
                                           out.sign_cert_pem, reason)) {
                error = format_link_err(link_name, "signCertFile: " + reason);
                out = IpsecLinkConfig{};
                return false;
            }
            if (!read_regular_file_checked(*ca_file, /*require_owner_only_perms=*/false,
                                           out.ca_cert_pem, reason)) {
                error = format_link_err(link_name, "caFile: " + reason);
                out = IpsecLinkConfig{};
                return false;
            }
            if (!validate_standard_x509_credentials(out, reason)) {
                error = format_link_err(link_name, reason);
                out = IpsecLinkConfig{};
                return false;
            }
        }
        return true;
    }

    // ShangMi `gm-ipsec-tcp` validation
    if (priv_key_file || peer_pub_key) {
        error = format_link_err(
            link_name, "privateKeyFile and peerPublicKey are not used on gm-ipsec-tcp");
        out = IpsecLinkConfig{};
        return false;
    }

    const bool has_psk = psk_file.has_value();
    const bool any_cert_field =
        sign_cert_file.has_value() || enc_cert_file.has_value() || ca_file.has_value();
    const bool any_sm2_field =
        any_cert_field || sign_key_file.has_value() || enc_key_file.has_value() ||
        peer_sign_pub.has_value() || peer_enc_pub.has_value();

    if (has_psk && any_sm2_field) {
        error = format_link_err(link_name, "pskFile cannot be combined with SM2 key or certificate fields");
        out = IpsecLinkConfig{};
        return false;
    }
    if (!has_psk && !any_sm2_field) {
        error = format_link_err(link_name, "gm-ipsec-tcp requires dual-SM2 credentials or pskFile");
        out = IpsecLinkConfig{};
        return false;
    }

    if (has_psk) {
        out.auth_mode = IpsecAuthMode::Psk;
        if (!load_files) return true;
        if (!load_raw_secret_32_file(*psk_file, "pskFile", out.psk, reason)) {
            error = format_link_err(link_name, reason);
            out = IpsecLinkConfig{};
            return false;
        }
        return true;
    }

    if (any_cert_field) {
        // External PKI dual-certificate mode (`GM/T 0015`)
        if (!sign_cert_file || !sign_key_file || !enc_cert_file || !enc_key_file || !ca_file) {
            error = format_link_err(
                link_name,
                "gm-ipsec-tcp certificate mode requires signCertFile, signKeyFile, encCertFile, encKeyFile, and caFile");
            out = IpsecLinkConfig{};
            return false;
        }
        out.auth_mode = IpsecAuthMode::GmDualCertCa;
        if (!load_files) {
            if (peer_sign_pub) {
                if (!parse_sm2_public_pin_base64(*peer_sign_pub, "peerSignPublicKey",
                                                 out.peer_sm2_sign_public, reason)) {
                    error = format_link_err(link_name, reason);
                    out = IpsecLinkConfig{};
                    return false;
                }
                out.has_peer_sm2_sign_pin = true;
            }
            if (peer_enc_pub) {
                if (!parse_sm2_public_pin_base64(*peer_enc_pub, "peerEncPublicKey",
                                                 out.peer_sm2_enc_public, reason)) {
                    error = format_link_err(link_name, reason);
                    out = IpsecLinkConfig{};
                    return false;
                }
                out.has_peer_sm2_enc_pin = true;
            }
            if (out.has_peer_sm2_sign_pin && out.has_peer_sm2_enc_pin &&
                ct_equal(out.peer_sm2_sign_public, out.peer_sm2_enc_public)) {
                error = format_link_err(
                    link_name, "peerSignPublicKey and peerEncPublicKey must be distinct");
                out = IpsecLinkConfig{};
                return false;
            }
            return true;
        }
        if (!read_regular_file_checked(*sign_key_file, /*require_owner_only_perms=*/true,
                                       out.sign_key_pem, reason)) {
            error = format_link_err(link_name, "signKeyFile: " + reason);
            out = IpsecLinkConfig{};
            return false;
        }
        if (!read_regular_file_checked(*enc_key_file, /*require_owner_only_perms=*/true,
                                       out.enc_key_pem, reason)) {
            error = format_link_err(link_name, "encKeyFile: " + reason);
            out = IpsecLinkConfig{};
            return false;
        }
        if (!read_regular_file_checked(*sign_cert_file, /*require_owner_only_perms=*/false,
                                       out.sign_cert_pem, reason)) {
            error = format_link_err(link_name, "signCertFile: " + reason);
            out = IpsecLinkConfig{};
            return false;
        }
        if (!read_regular_file_checked(*enc_cert_file, /*require_owner_only_perms=*/false,
                                       out.enc_cert_pem, reason)) {
            error = format_link_err(link_name, "encCertFile: " + reason);
            out = IpsecLinkConfig{};
            return false;
        }
        if (!read_regular_file_checked(*ca_file, /*require_owner_only_perms=*/false,
                                       out.ca_cert_pem, reason)) {
            error = format_link_err(link_name, "caFile: " + reason);
            out = IpsecLinkConfig{};
            return false;
        }

        std::array<uint8_t, 65> local_sign_pub{};
        std::array<uint8_t, 65> local_enc_pub{};
        if (!gm::validate_and_load_gmt0015_dual_pki(
                out.sign_cert_pem, out.sign_key_pem, out.enc_cert_pem, out.enc_key_pem,
                out.ca_cert_pem, out.sm2_sign_private, local_sign_pub,
                out.sm2_enc_private, local_enc_pub,
                out.local_sign_cert_der, out.local_enc_cert_der, reason)) {
            error = format_link_err(link_name, reason);
            out = IpsecLinkConfig{};
            return false;
        }

        if (peer_sign_pub) {
            if (!parse_sm2_public_pin_base64(*peer_sign_pub, "peerSignPublicKey",
                                             out.peer_sm2_sign_public, reason)) {
                error = format_link_err(link_name, reason);
                out = IpsecLinkConfig{};
                return false;
            }
            if (ct_equal(out.peer_sm2_sign_public, local_sign_pub) ||
                ct_equal(out.peer_sm2_sign_public, local_enc_pub)) {
                error = format_link_err(link_name, "peerSignPublicKey must not match local SM2 keys");
                out = IpsecLinkConfig{};
                return false;
            }
            out.has_peer_sm2_sign_pin = true;
        }
        if (peer_enc_pub) {
            if (!parse_sm2_public_pin_base64(*peer_enc_pub, "peerEncPublicKey",
                                             out.peer_sm2_enc_public, reason)) {
                error = format_link_err(link_name, reason);
                out = IpsecLinkConfig{};
                return false;
            }
            if (ct_equal(out.peer_sm2_enc_public, local_sign_pub) ||
                ct_equal(out.peer_sm2_enc_public, local_enc_pub)) {
                error = format_link_err(link_name, "peerEncPublicKey must not match local SM2 keys");
                out = IpsecLinkConfig{};
                return false;
            }
            out.has_peer_sm2_enc_pin = true;
        }
        if (out.has_peer_sm2_sign_pin && out.has_peer_sm2_enc_pin &&
            ct_equal(out.peer_sm2_sign_public, out.peer_sm2_enc_public)) {
            error = format_link_err(
                link_name, "peerSignPublicKey and peerEncPublicKey must be distinct");
            out = IpsecLinkConfig{};
            return false;
        }
        return true;
    }

    // Direct SM2 key mode (`signKeyFile`, `encKeyFile`, `peerSignPublicKey`, `peerEncPublicKey`)
    if (!sign_key_file || !enc_key_file || !peer_sign_pub || !peer_enc_pub) {
        error = format_link_err(
            link_name,
            "gm-ipsec-tcp direct-key mode requires signKeyFile, encKeyFile, peerSignPublicKey, and peerEncPublicKey");
        out = IpsecLinkConfig{};
        return false;
    }
    out.auth_mode = IpsecAuthMode::GmDualKeyPin;
    if (!parse_sm2_public_pin_base64(*peer_sign_pub, "peerSignPublicKey",
                                     out.peer_sm2_sign_public, reason) ||
        !parse_sm2_public_pin_base64(*peer_enc_pub, "peerEncPublicKey",
                                     out.peer_sm2_enc_public, reason)) {
        error = format_link_err(link_name, reason);
        out = IpsecLinkConfig{};
        return false;
    }
    out.has_peer_sm2_sign_pin = true;
    out.has_peer_sm2_enc_pin = true;
    if (ct_equal(out.peer_sm2_sign_public, out.peer_sm2_enc_public)) {
        error = format_link_err(link_name, "peerSignPublicKey and peerEncPublicKey must be distinct");
        out = IpsecLinkConfig{};
        return false;
    }
    if (!load_files) return true;

    if (!load_raw_secret_32_file(*sign_key_file, "signKeyFile", out.sm2_sign_private, reason) ||
        !load_raw_secret_32_file(*enc_key_file, "encKeyFile", out.sm2_enc_private, reason)) {
        error = format_link_err(link_name, reason);
        out = IpsecLinkConfig{};
        return false;
    }
    if (ct_equal(out.sm2_sign_private, out.sm2_enc_private)) {
        error = format_link_err(link_name, "signKeyFile and encKeyFile must contain distinct SM2 keys");
        out = IpsecLinkConfig{};
        return false;
    }

    std::array<uint8_t, 65> local_sign_pub{};
    std::array<uint8_t, 65> local_enc_pub{};
    if (!gm::sm2_derive_public_uncompressed(out.sm2_sign_private, local_sign_pub)) {
        error = format_link_err(link_name, "signKeyFile: scalar out of sm2p256v1 range");
        out = IpsecLinkConfig{};
        return false;
    }
    if (!gm::sm2_derive_public_uncompressed(out.sm2_enc_private, local_enc_pub)) {
        error = format_link_err(link_name, "encKeyFile: scalar out of sm2p256v1 range");
        out = IpsecLinkConfig{};
        return false;
    }
    if (ct_equal(out.peer_sm2_sign_public, local_sign_pub) ||
        ct_equal(out.peer_sm2_sign_public, local_enc_pub) ||
        ct_equal(out.peer_sm2_enc_public, local_sign_pub) ||
        ct_equal(out.peer_sm2_enc_public, local_enc_pub)) {
        error = format_link_err(link_name, "peer SM2 pins must not match local SM2 keys");
        out = IpsecLinkConfig{};
        return false;
    }

    if (!gm::synthesize_gmt0015_dual_certs(out.sm2_sign_private, out.sm2_enc_private, out.local_id,
                                           out.local_sign_cert_der, out.local_enc_cert_der,
                                           reason)) {
        error = format_link_err(link_name, reason);
        out = IpsecLinkConfig{};
        return false;
    }
    return true;
}

namespace {

std::array<uint8_t, 32> prf_eval(IpsecProfile profile,
                                 std::span<const uint8_t> key,
                                 std::span<const uint8_t> data) {
    if (profile == IpsecProfile::ShangMiGmt0022) {
        return gm::hmac_sm3(key, data);
    }
    std::array<uint8_t, 32> out{};
    unsigned int out_len = 0;
    const uint8_t dummy = 0;
    HMAC(EVP_sha256(),
         key.empty() ? &dummy : key.data(),
         key.size(),
         data.empty() ? &dummy : data.data(),
         data.size(),
         out.data(),
         &out_len);
    return out;
}

std::vector<uint8_t> prf_plus_eval(IpsecProfile profile,
                                   std::span<const uint8_t> key,
                                   std::span<const uint8_t> seed,
                                   size_t out_len) {
    if (profile == IpsecProfile::ShangMiGmt0022) {
        return gm::prf_plus_hmac_sm3(key, seed, out_len);
    }
    if (out_len == 0 || out_len > 255 * 32) {
        return {};
    }
    std::vector<uint8_t> out;
    out.reserve(((out_len + 31) / 32) * 32);
    std::array<uint8_t, 32> prev_t{};
    uint8_t counter = 1;
    while (out.size() < out_len) {
        std::vector<uint8_t> in;
        in.reserve((counter > 1 ? 32 : 0) + seed.size() + 1);
        if (counter > 1) {
            in.insert(in.end(), prev_t.begin(), prev_t.end());
        }
        in.insert(in.end(), seed.begin(), seed.end());
        in.push_back(counter);
        prev_t = prf_eval(profile, key, in);
        OPENSSL_cleanse(in.data(), in.size());
        const size_t take = std::min<size_t>(32, out_len - out.size());
        out.insert(out.end(), prev_t.begin(), prev_t.begin() + static_cast<std::ptrdiff_t>(take));
        if (counter == 255 && out.size() < out_len) {
            OPENSSL_cleanse(prev_t.data(), prev_t.size());
            OPENSSL_cleanse(out.data(), out.size());
            return {};
        }
        ++counter;
    }
    OPENSSL_cleanse(prev_t.data(), prev_t.size());
    return out;
}

bool is_aead_cipher(IpsecCipher c) noexcept {
    return c != IpsecCipher::Sm4Cbc;
}

size_t cipher_key_len(IpsecCipher c) noexcept {
    switch (c) {
        case IpsecCipher::Aes256Gcm:
        case IpsecCipher::ChaCha20Poly1305:
            return 32;
        case IpsecCipher::Sm4Gcm:
        case IpsecCipher::Sm4Cbc:
            return 16;
    }
    return 32;
}

size_t cipher_salt_len(IpsecCipher c) noexcept {
    return is_aead_cipher(c) ? 4 : 0;
}

size_t cipher_integ_key_len(IpsecCipher c) noexcept {
    return c == IpsecCipher::Sm4Cbc ? 32 : 0;
}

size_t cipher_explicit_iv_len(IpsecCipher c) noexcept {
    return c == IpsecCipher::Sm4Cbc ? 16 : 8;
}

struct EphemeralDhPair {
    IpsecDhGroup group{IpsecDhGroup::P256};
    std::vector<uint8_t> pub_wire;
    std::array<uint8_t, 32> priv_scalar{};
    UniqueEcKey p256_key;

    void reset() noexcept {
        group = IpsecDhGroup::P256;
        pub_wire.clear();
        OPENSSL_cleanse(priv_scalar.data(), priv_scalar.size());
        p256_key.reset();
    }

    ~EphemeralDhPair() {
        OPENSSL_cleanse(priv_scalar.data(), priv_scalar.size());
    }
};

bool generate_dh_keypair(IpsecDhGroup group, EphemeralDhPair& out) {
    out.reset();
    out.group = group;
    if (group == IpsecDhGroup::X25519) {
        out.pub_wire.resize(32);
        X25519_keypair(out.pub_wire.data(), out.priv_scalar.data());
        return true;
    }
    if (group == IpsecDhGroup::Sm2P256v1) {
        std::array<uint8_t, 64> xy{};
        if (!gm::sm2_ephemeral_keypair(out.priv_scalar, xy)) {
            return false;
        }
        out.pub_wire.assign(xy.begin(), xy.end());
        return true;
    }
    // P-256 (`secp256r1`, Group 19): 64-byte `X || Y`
    UniqueEcKey ec(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    if (!ec || EC_KEY_generate_key(ec.get()) != 1) {
        ERR_clear_error();
        return false;
    }
    const EC_GROUP* grp = EC_KEY_get0_group(ec.get());
    const EC_POINT* pt = EC_KEY_get0_public_key(ec.get());
    UniqueBn x(BN_new());
    UniqueBn y(BN_new());
    if (!grp || !pt || !x || !y ||
        EC_POINT_get_affine_coordinates_GFp(grp, pt, x.get(), y.get(), nullptr) != 1) {
        ERR_clear_error();
        return false;
    }
    out.pub_wire.resize(64);
    if (BN_bn2bin_padded(out.pub_wire.data(), 32, x.get()) != 1 ||
        BN_bn2bin_padded(out.pub_wire.data() + 32, 32, y.get()) != 1) {
        ERR_clear_error();
        return false;
    }
    out.p256_key = std::move(ec);
    return true;
}

bool compute_dh_shared_secret(const EphemeralDhPair& local,
                              std::span<const uint8_t> peer_ke_data,
                              std::array<uint8_t, 32>& out_shared) {
    if (local.group == IpsecDhGroup::X25519) {
        if (peer_ke_data.size() != 32) {
            return false;
        }
        if (X25519(out_shared.data(), local.priv_scalar.data(), peer_ke_data.data()) != 1 ||
            is_all_zero(out_shared)) {
            OPENSSL_cleanse(out_shared.data(), out_shared.size());
            return false;
        }
        return true;
    }
    if (local.group == IpsecDhGroup::Sm2P256v1) {
        if (peer_ke_data.size() != 64) {
            return false;
        }
        return gm::sm2_ecdh_shared_secret(
            local.priv_scalar,
            std::span<const uint8_t, 64>(peer_ke_data.data(), 64),
            out_shared);
    }
    if (peer_ke_data.size() != 64 || !local.p256_key) {
        return false;
    }
    const EC_GROUP* grp = EC_KEY_get0_group(local.p256_key.get());
    UniqueBn x(BN_bin2bn(peer_ke_data.data(), 32, nullptr));
    UniqueBn y(BN_bin2bn(peer_ke_data.data() + 32, 32, nullptr));
    UniqueEcPoint peer_pt(grp ? EC_POINT_new(grp) : nullptr);
    if (!grp || !x || !y || !peer_pt ||
        EC_POINT_set_affine_coordinates_GFp(grp, peer_pt.get(), x.get(), y.get(), nullptr) != 1 ||
        EC_POINT_is_on_curve(grp, peer_pt.get(), nullptr) != 1 ||
        EC_POINT_is_at_infinity(grp, peer_pt.get()) == 1) {
        ERR_clear_error();
        return false;
    }
    const int n = ECDH_compute_key(
        out_shared.data(), out_shared.size(), peer_pt.get(), local.p256_key.get(), nullptr);
    ERR_clear_error();
    if (n != 32 || is_all_zero(out_shared)) {
        OPENSSL_cleanse(out_shared.data(), out_shared.size());
        return false;
    }
    return true;
}

bool aead_seal_bssl(IpsecCipher cipher,
                    std::span<const uint8_t> key,
                    std::span<const uint8_t, 12> nonce,
                    std::span<const uint8_t> aad,
                    std::span<const uint8_t> plaintext,
                    std::span<uint8_t> out_ct_and_tag) {
    if (out_ct_and_tag.size() != plaintext.size() + 16) {
        return false;
    }
    if (cipher == IpsecCipher::Sm4Gcm) {
        if (key.size() != 16) {
            return false;
        }
        return gm::sm4_gcm_seal(
            std::span<const uint8_t, 16>(key.data(), 16),
            nonce,
            aad,
            plaintext,
            out_ct_and_tag.first(plaintext.size()),
            std::span<uint8_t, 16>(out_ct_and_tag.data() + plaintext.size(), 16));
    }
    const EVP_AEAD* aead = (cipher == IpsecCipher::ChaCha20Poly1305)
                               ? EVP_aead_chacha20_poly1305()
                               : EVP_aead_aes_256_gcm();
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (EVP_AEAD_CTX_init(&ctx, aead, key.data(), key.size(), 16, nullptr) != 1) {
        ERR_clear_error();
        return false;
    }
    size_t out_len = 0;
    const uint8_t dummy = 0;
    const int rc = EVP_AEAD_CTX_seal(
        &ctx,
        out_ct_and_tag.data(),
        &out_len,
        out_ct_and_tag.size(),
        nonce.data(),
        nonce.size(),
        plaintext.empty() ? &dummy : plaintext.data(),
        plaintext.size(),
        aad.empty() ? nullptr : aad.data(),
        aad.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    ERR_clear_error();
    return rc == 1 && out_len == out_ct_and_tag.size();
}

bool aead_open_bssl(IpsecCipher cipher,
                    std::span<const uint8_t> key,
                    std::span<const uint8_t, 12> nonce,
                    std::span<const uint8_t> aad,
                    std::span<const uint8_t> ct_and_tag,
                    std::span<uint8_t> out_plaintext) {
    if (ct_and_tag.size() < 16 || out_plaintext.size() != ct_and_tag.size() - 16) {
        return false;
    }
    if (cipher == IpsecCipher::Sm4Gcm) {
        if (key.size() != 16) {
            return false;
        }
        const size_t ct_len = ct_and_tag.size() - 16;
        return gm::sm4_gcm_open(
            std::span<const uint8_t, 16>(key.data(), 16),
            nonce,
            aad,
            ct_and_tag.first(ct_len),
            std::span<const uint8_t, 16>(ct_and_tag.data() + ct_len, 16),
            out_plaintext);
    }
    const EVP_AEAD* aead = (cipher == IpsecCipher::ChaCha20Poly1305)
                               ? EVP_aead_chacha20_poly1305()
                               : EVP_aead_aes_256_gcm();
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (EVP_AEAD_CTX_init(&ctx, aead, key.data(), key.size(), 16, nullptr) != 1) {
        ERR_clear_error();
        return false;
    }
    size_t out_len = 0;
    uint8_t dummy = 0;
    const int rc = EVP_AEAD_CTX_open(
        &ctx,
        out_plaintext.empty() ? &dummy : out_plaintext.data(),
        &out_len,
        out_plaintext.size(),
        nonce.data(),
        nonce.size(),
        ct_and_tag.data(),
        ct_and_tag.size(),
        aad.empty() ? nullptr : aad.data(),
        aad.size());
    EVP_AEAD_CTX_cleanup(&ctx);
    ERR_clear_error();
    return rc == 1 && out_len == out_plaintext.size();
}

struct CryptoKeyDir {
    std::array<uint8_t, 32> enc_key{};
    size_t enc_key_len{0};
    std::array<uint8_t, 4> salt{};
    std::array<uint8_t, 32> integ_key{};
    uint64_t iv_base{0};
    uint64_t iv_counter{0};

    ~CryptoKeyDir() {
        OPENSSL_cleanse(enc_key.data(), enc_key.size());
        OPENSSL_cleanse(salt.data(), salt.size());
        OPENSSL_cleanse(integ_key.data(), integ_key.size());
    }
};

struct FragmentReassembly {
    bool active{false};
    uint32_t msg_id{0};
    uint8_t exchange_type{0};
    uint8_t flags{0};
    uint16_t total_fragments{0};
    uint8_t first_inner_payload{0};
    std::vector<std::optional<std::vector<uint8_t>>> parts;

    void reset() {
        active = false;
        msg_id = 0;
        exchange_type = 0;
        flags = 0;
        total_fragments = 0;
        first_inner_payload = 0;
        for (auto& p : parts) {
            if (p && !p->empty()) {
                OPENSSL_cleanse(p->data(), p->size());
            }
        }
        parts.clear();
    }
};

struct IkeSaState {
    std::array<uint8_t, 8> spi_i{};
    std::array<uint8_t, 8> spi_r{};
    bool is_original_initiator{false};
    std::array<uint8_t, 32> sk_d{};
    std::array<uint8_t, 32> sk_pi{};
    std::array<uint8_t, 32> sk_pr{};
    CryptoKeyDir tx_crypto;
    CryptoKeyDir rx_crypto;
    uint32_t next_tx_req_msg_id{0};
    uint32_t expected_rx_req_msg_id{0};
    uint64_t tx_messages{0};
    uint64_t rx_messages{0};
    int64_t activated_ns{0};
    int64_t soft_rekey_deadline_ns{0};
    int64_t hard_rekey_deadline_ns{0};
    FragmentReassembly rx_frag;

    ~IkeSaState() {
        OPENSSL_cleanse(sk_d.data(), sk_d.size());
        OPENSSL_cleanse(sk_pi.data(), sk_pi.size());
        OPENSSL_cleanse(sk_pr.data(), sk_pr.size());
        rx_frag.reset();
    }
};

struct ChildSaState {
    uint32_t inbound_spi{0};
    uint32_t outbound_spi{0};
    CryptoKeyDir tx_crypto;
    CryptoKeyDir rx_crypto;
    uint64_t tx_seq{0};
    uint64_t tx_packets{0};
    uint64_t rx_packets{0};
    uint32_t replay_max_seq{0};
    uint64_t replay_bitmap{0};
    int64_t activated_ns{0};
    int64_t soft_rekey_deadline_ns{0};
    int64_t hard_rekey_deadline_ns{0};
};

bool anti_replay_accept_check(const ChildSaState& sa, uint32_t seq) noexcept {
    if (seq == 0) {
        return false;
    }
    if (seq > sa.replay_max_seq) {
        return true;
    }
    const uint32_t diff = sa.replay_max_seq - seq;
    if (diff >= 64) {
        return false;
    }
    return ((sa.replay_bitmap >> diff) & 1ULL) == 0;
}

void anti_replay_commit(ChildSaState& sa, uint32_t seq) noexcept {
    if (seq > sa.replay_max_seq) {
        const uint32_t shift = seq - sa.replay_max_seq;
        if (shift >= 64) {
            sa.replay_bitmap = 1ULL;
        } else {
            sa.replay_bitmap = (sa.replay_bitmap << shift) | 1ULL;
        }
        sa.replay_max_seq = seq;
    } else {
        const uint32_t diff = sa.replay_max_seq - seq;
        sa.replay_bitmap |= (1ULL << diff);
    }
}

uint16_t cipher_wire_transform_id(const IpsecLinkConfig& cfg) noexcept {
    switch (cfg.cipher) {
        case IpsecCipher::Aes256Gcm:
            return kEncrAesGcm16;
        case IpsecCipher::ChaCha20Poly1305:
            return kEncrChaCha20Poly1305;
        case IpsecCipher::Sm4Gcm:
            return cfg.gm_transforms.encr_sm4_gcm;
        case IpsecCipher::Sm4Cbc:
            return cfg.gm_transforms.encr_sm4_cbc;
    }
    return kEncrAesGcm16;
}

uint16_t cipher_wire_key_bits(IpsecCipher c) noexcept {
    switch (c) {
        case IpsecCipher::Aes256Gcm:
            return 256;
        case IpsecCipher::ChaCha20Poly1305:
            return 0;  // Fixed key length transform per RFC 7634
        case IpsecCipher::Sm4Gcm:
        case IpsecCipher::Sm4Cbc:
            return 128;
    }
    return 0;
}

uint16_t dh_wire_transform_id(const IpsecLinkConfig& cfg) noexcept {
    switch (cfg.dh_group) {
        case IpsecDhGroup::P256:
            return kDhEcp256;
        case IpsecDhGroup::X25519:
            return kDhX25519;
        case IpsecDhGroup::Sm2P256v1:
            return cfg.gm_transforms.dh_sm2p256v1;
    }
    return kDhEcp256;
}

uint16_t prf_wire_transform_id(const IpsecLinkConfig& cfg) noexcept {
    return (cfg.profile == IpsecProfile::ShangMiGmt0022)
               ? cfg.gm_transforms.prf_hmac_sm3
               : kPrfHmacSha256;
}

struct IkePayloadItem {
    uint8_t type{0};
    std::vector<uint8_t> body;
};

std::vector<uint8_t> serialize_payload_chain(const std::vector<IkePayloadItem>& items,
                                             uint8_t& out_first_type) {
    if (items.empty()) {
        out_first_type = kPayNone;
        return {};
    }
    out_first_type = items.front().type;
    std::vector<uint8_t> out;
    size_t total = 0;
    for (const auto& item : items) {
        total += 4 + item.body.size();
    }
    out.reserve(total);
    for (size_t i = 0; i < items.size(); ++i) {
        const uint8_t next_type = (i + 1 < items.size()) ? items[i + 1].type : kPayNone;
        out.push_back(next_type);
        out.push_back(0x00);
        append_be16(out, static_cast<uint16_t>(4 + items[i].body.size()));
        out.insert(out.end(), items[i].body.begin(), items[i].body.end());
    }
    return out;
}

bool parse_payload_chain(uint8_t first_type,
                         std::span<const uint8_t> buf,
                         std::vector<IkePayloadItem>& out_items) {
    out_items.clear();
    uint8_t cur_type = first_type;
    size_t off = 0;
    while (cur_type != kPayNone) {
        if (off + 4 > buf.size()) {
            return false;
        }
        const uint8_t next_type = buf[off];
        const uint8_t crit      = buf[off + 1];
        const uint16_t pay_len  = get_be16(buf.data() + off + 2);
        if ((crit & 0x7f) != 0 || pay_len < 4 || off + pay_len > buf.size()) {
            return false;
        }
        const bool known = (cur_type == kPaySa || cur_type == kPayKe || cur_type == kPayIdi ||
                            cur_type == kPayIdr || cur_type == kPayCert || cur_type == kPayAuth ||
                            cur_type == kPayNonce || cur_type == kPayNotify ||
                            cur_type == kPayDelete || cur_type == kPayTsi || cur_type == kPayTsr);
        if (!known && (crit & 0x80) != 0) {
            return false;
        }
        IkePayloadItem item;
        item.type = cur_type;
        item.body.assign(buf.begin() + static_cast<std::ptrdiff_t>(off + 4),
                         buf.begin() + static_cast<std::ptrdiff_t>(off + pay_len));
        out_items.push_back(std::move(item));
        off += pay_len;
        cur_type = next_type;
    }
    return off == buf.size();
}

std::vector<uint8_t> encode_transform(bool last,
                                      uint8_t trans_type,
                                      uint16_t trans_id,
                                      uint16_t key_bits = 0) {
    std::vector<uint8_t> t;
    const uint16_t len = (key_bits > 0) ? 12 : 8;
    t.reserve(len);
    t.push_back(last ? 0 : 3);
    t.push_back(0);
    append_be16(t, len);
    t.push_back(trans_type);
    t.push_back(0);
    append_be16(t, trans_id);
    if (key_bits > 0) {
        append_be16(t, 0x800e);  // Key Length TV attribute (14)
        append_be16(t, key_bits);
    }
    return t;
}

std::vector<uint8_t> build_ike_sa_payload_body(const IpsecLinkConfig& cfg,
                                               std::span<const uint8_t> spi_opt = {}) {
    std::vector<std::vector<uint8_t>> transforms;
    transforms.push_back(encode_transform(false, kTransEncr, cipher_wire_transform_id(cfg),
                                          cipher_wire_key_bits(cfg.cipher)));
    transforms.push_back(encode_transform(false, kTransPrf, prf_wire_transform_id(cfg)));
    if (cfg.cipher == IpsecCipher::Sm4Cbc) {
        transforms.push_back(
            encode_transform(false, kTransInteg, cfg.gm_transforms.integ_hmac_sm3));
    }
    transforms.push_back(encode_transform(true, kTransDh, dh_wire_transform_id(cfg)));

    size_t trans_bytes = 0;
    for (const auto& t : transforms) {
        trans_bytes += t.size();
    }

    std::vector<uint8_t> prop;
    const uint16_t prop_len = static_cast<uint16_t>(8 + spi_opt.size() + trans_bytes);
    prop.reserve(prop_len);
    prop.push_back(0);  // Last proposal
    prop.push_back(0);
    append_be16(prop, prop_len);
    prop.push_back(1);  // Proposal #1
    prop.push_back(kProtoIke);
    prop.push_back(static_cast<uint8_t>(spi_opt.size()));
    prop.push_back(static_cast<uint8_t>(transforms.size()));
    prop.insert(prop.end(), spi_opt.begin(), spi_opt.end());
    for (const auto& t : transforms) {
        prop.insert(prop.end(), t.begin(), t.end());
    }
    return prop;
}

std::vector<uint8_t> build_esp_sa_payload_body(const IpsecLinkConfig& cfg, uint32_t esp_spi) {
    std::vector<std::vector<uint8_t>> transforms;
    transforms.push_back(encode_transform(false, kTransEncr, cipher_wire_transform_id(cfg),
                                          cipher_wire_key_bits(cfg.cipher)));
    if (cfg.cipher == IpsecCipher::Sm4Cbc) {
        transforms.push_back(
            encode_transform(false, kTransInteg, cfg.gm_transforms.integ_hmac_sm3));
    }
    transforms.push_back(encode_transform(true, kTransEsn, kEsnNo));

    size_t trans_bytes = 0;
    for (const auto& t : transforms) {
        trans_bytes += t.size();
    }

    std::vector<uint8_t> prop;
    const uint16_t prop_len = static_cast<uint16_t>(8 + 4 + trans_bytes);
    prop.reserve(prop_len);
    prop.push_back(0);
    prop.push_back(0);
    append_be16(prop, prop_len);
    prop.push_back(1);
    prop.push_back(kProtoEsp);
    prop.push_back(4);
    prop.push_back(static_cast<uint8_t>(transforms.size()));
    append_be32(prop, esp_spi);
    for (const auto& t : transforms) {
        prop.insert(prop.end(), t.begin(), t.end());
    }
    return prop;
}

bool validate_sa_payload_body(const IpsecLinkConfig& cfg,
                              uint8_t expected_proto,
                              size_t expected_spi_size,
                              std::span<const uint8_t> body,
                              std::vector<uint8_t>& out_spi) {
    if (body.size() < 8 + expected_spi_size) {
        return false;
    }
    const uint8_t last_prop  = body[0];
    const uint16_t prop_len  = get_be16(body.data() + 2);
    const uint8_t proto_id   = body[5];
    const uint8_t spi_size   = body[6];
    const uint8_t num_trans  = body[7];
    if (last_prop != 0 || prop_len != body.size() || proto_id != expected_proto ||
        spi_size != expected_spi_size || num_trans == 0) {
        return false;
    }
    out_spi.assign(body.begin() + 8,
                   body.begin() + static_cast<std::ptrdiff_t>(8 + expected_spi_size));

    bool saw_encr  = false;
    bool saw_prf   = false;
    bool saw_integ = false;
    bool saw_dh    = false;
    bool saw_esn   = false;

    size_t off = 8 + expected_spi_size;
    for (uint8_t i = 0; i < num_trans; ++i) {
        if (off + 8 > body.size()) {
            return false;
        }
        const uint8_t last_t   = body[off];
        const uint16_t t_len   = get_be16(body.data() + off + 2);
        const uint8_t t_type   = body[off + 4];
        const uint16_t t_id    = get_be16(body.data() + off + 6);
        const bool is_last     = (i + 1 == num_trans);
        if ((is_last && last_t != 0) || (!is_last && last_t != 3) ||
            t_len < 8 || off + t_len > body.size()) {
            return false;
        }

        uint16_t attr_key_bits = 0;
        size_t aoff = off + 8;
        while (aoff < off + t_len) {
            if (aoff + 4 > off + t_len) {
                return false;
            }
            const uint16_t af_type = get_be16(body.data() + aoff);
            const uint16_t af_val  = get_be16(body.data() + aoff + 2);
            if ((af_type & 0x8000) == 0 || af_type != 0x800e) {
                return false;
            }
            attr_key_bits = af_val;
            aoff += 4;
        }

        if (t_type == kTransEncr) {
            if (saw_encr || t_id != cipher_wire_transform_id(cfg) ||
                attr_key_bits != cipher_wire_key_bits(cfg.cipher)) {
                return false;
            }
            saw_encr = true;
        } else if (t_type == kTransPrf) {
            if (expected_proto != kProtoIke || saw_prf || t_id != prf_wire_transform_id(cfg) ||
                attr_key_bits != 0) {
                return false;
            }
            saw_prf = true;
        } else if (t_type == kTransInteg) {
            if (cfg.cipher != IpsecCipher::Sm4Cbc || saw_integ ||
                t_id != cfg.gm_transforms.integ_hmac_sm3 || attr_key_bits != 0) {
                return false;
            }
            saw_integ = true;
        } else if (t_type == kTransDh) {
            if (expected_proto != kProtoIke || saw_dh || t_id != dh_wire_transform_id(cfg) ||
                attr_key_bits != 0) {
                return false;
            }
            saw_dh = true;
        } else if (t_type == kTransEsn) {
            if (expected_proto != kProtoEsp || saw_esn || t_id != kEsnNo || attr_key_bits != 0) {
                return false;
            }
            saw_esn = true;
        } else {
            return false;
        }
        off += t_len;
    }
    if (off != body.size() || !saw_encr) {
        return false;
    }
    if (cfg.cipher == IpsecCipher::Sm4Cbc && !saw_integ) {
        return false;
    }
    if (expected_proto == kProtoIke && (!saw_prf || !saw_dh)) {
        return false;
    }
    if (expected_proto == kProtoEsp && !saw_esn) {
        return false;
    }
    return true;
}

std::vector<uint8_t> build_ke_payload_body(const IpsecLinkConfig& cfg,
                                           std::span<const uint8_t> pub_wire) {
    std::vector<uint8_t> body;
    body.reserve(4 + pub_wire.size());
    append_be16(body, dh_wire_transform_id(cfg));
    append_be16(body, 0);
    body.insert(body.end(), pub_wire.begin(), pub_wire.end());
    return body;
}

std::vector<uint8_t> build_notify_payload_body(uint8_t proto_id,
                                               std::span<const uint8_t> spi,
                                               uint16_t notify_type,
                                               std::span<const uint8_t> data = {}) {
    std::vector<uint8_t> body;
    body.reserve(4 + spi.size() + data.size());
    body.push_back(proto_id);
    body.push_back(static_cast<uint8_t>(spi.size()));
    append_be16(body, notify_type);
    body.insert(body.end(), spi.begin(), spi.end());
    body.insert(body.end(), data.begin(), data.end());
    return body;
}

std::array<uint8_t, 20> compute_nat_detection_hash(std::span<const uint8_t, 8> spi_i,
                                                   std::span<const uint8_t, 8> spi_r,
                                                   uint16_t port) {
    uint8_t buf[22]{};
    std::memcpy(buf, spi_i.data(), 8);
    std::memcpy(buf + 8, spi_r.data(), 8);
    // Neutral wildcard IPv4 0.0.0.0 + port (`22` bytes per RFC 7296 §2.23)
    put_be16(buf + 20, port);
    std::array<uint8_t, 20> out{};
    SHA1(buf, sizeof(buf), out.data());
    return out;
}

std::vector<uint8_t> build_full_range_ts_body() {
    std::vector<uint8_t> body;
    body.reserve(4 + 16 + 40);
    body.push_back(2);  // 2 Traffic Selectors (IPv4 0/0 + IPv6 ::/0)
    body.push_back(0);
    body.push_back(0);
    body.push_back(0);

    // TS 1: TS_IPV4_ADDR_RANGE (7), proto 0, len 16, ports 0..65535, 0.0.0.0..255.255.255.255
    body.push_back(7);
    body.push_back(0);
    append_be16(body, 16);
    append_be16(body, 0);
    append_be16(body, 65535);
    body.insert(body.end(), 4, 0x00);
    body.insert(body.end(), 4, 0xff);

    // TS 2: TS_IPV6_ADDR_RANGE (8), proto 0, len 40, ports 0..65535, ::..ffff:...
    body.push_back(8);
    body.push_back(0);
    append_be16(body, 40);
    append_be16(body, 0);
    append_be16(body, 65535);
    body.insert(body.end(), 16, 0x00);
    body.insert(body.end(), 16, 0xff);
    return body;
}

bool validate_full_range_ts_body(std::span<const uint8_t> body) {
    const auto expected = build_full_range_ts_body();
    return body.size() == expected.size() &&
           std::memcmp(body.data(), expected.data(), expected.size()) == 0;
}

bool looks_like_fqdn(std::string_view s) {
    if (s.find('.') == std::string_view::npos) {
        return false;
    }
    for (char c : s) {
        const auto uc = static_cast<unsigned char>(c);
        if (!(std::isalnum(uc) || c == '.' || c == '-')) {
            return false;
        }
    }
    return s.front() != '.' && s.back() != '.';
}

std::vector<uint8_t> encode_ike_id_body(const std::string& id_str) {
    std::vector<uint8_t> body;
    in_addr v4{};
    if (::inet_pton(AF_INET, id_str.c_str(), &v4) == 1) {
        body.resize(8, 0);
        body[0] = kIdIpv4Addr;
        std::memcpy(body.data() + 4, &v4, 4);
        return body;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, id_str.c_str(), &v6) == 1) {
        body.resize(20, 0);
        body[0] = kIdIpv6Addr;
        std::memcpy(body.data() + 4, &v6, 16);
        return body;
    }
    if (id_str.size() > 1 && id_str.front() == '@') {
        body.resize(4 + id_str.size() - 1, 0);
        body[0] = kIdFqdn;
        std::memcpy(body.data() + 4, id_str.data() + 1, id_str.size() - 1);
        return body;
    }
    const uint8_t id_type = looks_like_fqdn(id_str) ? kIdFqdn : kIdKeyId;
    body.resize(4 + id_str.size(), 0);
    body[0] = id_type;
    std::memcpy(body.data() + 4, id_str.data(), id_str.size());
    return body;
}

std::vector<uint8_t> build_signed_octets(IpsecProfile profile,
                                         std::span<const uint8_t> real_init_msg,
                                         std::span<const uint8_t> peer_nonce,
                                         std::span<const uint8_t, 32> sk_p,
                                         std::span<const uint8_t> id_body) {
    const auto maced_id = prf_eval(profile, sk_p, id_body);
    std::vector<uint8_t> octets;
    octets.reserve(real_init_msg.size() + peer_nonce.size() + maced_id.size());
    octets.insert(octets.end(), real_init_msg.begin(), real_init_msg.end());
    octets.insert(octets.end(), peer_nonce.begin(), peer_nonce.end());
    octets.insert(octets.end(), maced_id.begin(), maced_id.end());
    return octets;
}

bool compute_local_auth_body(const IpsecLinkConfig& cfg,
                             std::span<const uint8_t> signed_octets,
                             std::vector<uint8_t>& out_auth_body) {
    out_auth_body.clear();
    if (cfg.auth_mode == IpsecAuthMode::Psk) {
        static constexpr uint8_t kKeyPad[] = {
            'K', 'e', 'y', ' ', 'P', 'a', 'd', ' ', 'f', 'o', 'r', ' ', 'I', 'K', 'E', 'v', '2'};
        auto k_auth = prf_eval(cfg.profile, cfg.psk, kKeyPad);
        auto mac = prf_eval(cfg.profile, k_auth, signed_octets);
        OPENSSL_cleanse(k_auth.data(), k_auth.size());
        out_auth_body.assign(4, 0);
        out_auth_body[0] = kAuthMethodPsk;
        out_auth_body.insert(out_auth_body.end(), mac.begin(), mac.end());
        return true;
    }

    if (cfg.auth_mode == IpsecAuthMode::Ed25519Pin) {
        uint8_t pub[32];
        uint8_t priv64[64];
        ED25519_keypair_from_seed(pub, priv64, cfg.ed25519_private_seed.data());
        uint8_t sig[64];
        const int ok = ED25519_sign(sig, signed_octets.data(), signed_octets.size(), priv64);
        OPENSSL_cleanse(priv64, sizeof(priv64));
        if (ok != 1) {
            return false;
        }
        out_auth_body.assign(4, 0);
        out_auth_body[0] = kAuthMethodDigitalSig;
        out_auth_body.insert(out_auth_body.end(), std::begin(kAlgIdEd25519),
                             std::end(kAlgIdEd25519));
        out_auth_body.insert(out_auth_body.end(), sig, sig + 64);
        return true;
    }

    if (cfg.auth_mode == IpsecAuthMode::X509Ca) {
        UniqueBio key_bio(
            BIO_new_mem_buf(cfg.sign_key_pem.data(), static_cast<int>(cfg.sign_key_pem.size())));
        UniqueEvpPkey pkey(key_bio
                               ? PEM_read_bio_PrivateKey(
                                     key_bio.get(), nullptr,
                                     [](char*, int, int, void*) -> int { return 0; }, nullptr)
                               : nullptr);
        ERR_clear_error();
        if (!pkey) {
            return false;
        }
        const int key_id = EVP_PKEY_id(pkey.get());
        const EVP_MD* md = (key_id == EVP_PKEY_ED25519) ? nullptr : EVP_sha256();
        EVP_MD_CTX* mctx = EVP_MD_CTX_new();
        if (!mctx) {
            return false;
        }
        size_t sig_len = 0;
        bool ok = EVP_DigestSignInit(mctx, nullptr, md, nullptr, pkey.get()) == 1 &&
                  EVP_DigestSign(mctx, nullptr, &sig_len,
                                 signed_octets.data(), signed_octets.size()) == 1;
        std::vector<uint8_t> sig(sig_len);
        if (ok) {
            ok = EVP_DigestSign(mctx, sig.data(), &sig_len,
                                signed_octets.data(), signed_octets.size()) == 1;
            sig.resize(sig_len);
        }
        EVP_MD_CTX_free(mctx);
        ERR_clear_error();
        if (!ok) {
            return false;
        }
        out_auth_body.assign(4, 0);
        out_auth_body[0] = kAuthMethodDigitalSig;
        if (key_id == EVP_PKEY_EC) {
            out_auth_body.insert(out_auth_body.end(), std::begin(kAlgIdEcdsaSha256),
                                 std::end(kAlgIdEcdsaSha256));
        } else if (key_id == EVP_PKEY_RSA) {
            out_auth_body.insert(out_auth_body.end(), std::begin(kAlgIdRsaSha256),
                                 std::end(kAlgIdRsaSha256));
        } else {
            out_auth_body.insert(out_auth_body.end(), std::begin(kAlgIdEd25519),
                                 std::end(kAlgIdEd25519));
        }
        out_auth_body.insert(out_auth_body.end(), sig.begin(), sig.end());
        return true;
    }

    // `GmDualCertCa` or `GmDualKeyPin` — sign exclusively with `sm2_sign_private`!
    std::vector<uint8_t> sm2_sig;
    if (!gm::sm2_sign_sm3(cfg.sm2_sign_private, signed_octets, sm2_sig)) {
        return false;
    }
    out_auth_body.assign(4, 0);
    out_auth_body[0] = kAuthMethodDigitalSig;
    out_auth_body.insert(out_auth_body.end(), std::begin(kAlgIdSm2Sm3), std::end(kAlgIdSm2Sm3));
    out_auth_body.insert(out_auth_body.end(), sm2_sig.begin(), sm2_sig.end());
    return true;
}

bool verify_peer_auth_and_certs(const IpsecLinkConfig& cfg,
                                const std::vector<std::vector<uint8_t>>& peer_certs_der,
                                std::span<const uint8_t> auth_body,
                                std::span<const uint8_t> signed_octets,
                                std::string& error) {
    if (auth_body.size() < 4 || auth_body[1] != 0 || auth_body[2] != 0 || auth_body[3] != 0) {
        error = "malformed IKE_AUTH AUTH header";
        return false;
    }
    const uint8_t method = auth_body[0];
    const auto auth_data = auth_body.subspan(4);

    if (cfg.auth_mode == IpsecAuthMode::Psk) {
        if (!peer_certs_der.empty() || method != kAuthMethodPsk || auth_data.size() != 32) {
            error = "unexpected AUTH method or CERT payload in PSK mode";
            return false;
        }
        static constexpr uint8_t kKeyPad[] = {
            'K', 'e', 'y', ' ', 'P', 'a', 'd', ' ', 'f', 'o', 'r', ' ', 'I', 'K', 'E', 'v', '2'};
        auto k_auth = prf_eval(cfg.profile, cfg.psk, kKeyPad);
        auto expected = prf_eval(cfg.profile, k_auth, signed_octets);
        OPENSSL_cleanse(k_auth.data(), k_auth.size());
        const bool ok = ct_equal(auth_data, expected);
        OPENSSL_cleanse(expected.data(), expected.size());
        if (!ok) {
            error = "peer PSK AUTH verification failed";
        }
        return ok;
    }

    if (method != kAuthMethodDigitalSig) {
        error = "expected RFC 7427 Digital Signature AUTH method";
        return false;
    }

    if (cfg.auth_mode == IpsecAuthMode::Ed25519Pin) {
        if (!peer_certs_der.empty() ||
            auth_data.size() != sizeof(kAlgIdEd25519) + 64 ||
            std::memcmp(auth_data.data(), kAlgIdEd25519, sizeof(kAlgIdEd25519)) != 0) {
            error = "invalid Ed25519 RFC 8420 AUTH payload";
            return false;
        }
        const uint8_t* sig = auth_data.data() + sizeof(kAlgIdEd25519);
        if (ED25519_verify(signed_octets.data(), signed_octets.size(), sig,
                           cfg.ed25519_peer_public.data()) != 1) {
            error = "peer Ed25519 signature verification failed";
            return false;
        }
        return true;
    }

    if (cfg.auth_mode == IpsecAuthMode::X509Ca) {
        if (peer_certs_der.size() != 1) {
            error = "expected peer X.509 CERT payload in IKE_AUTH";
            return false;
        }
        const uint8_t* p = peer_certs_der[0].data();
        UniqueX509 peer_x509(d2i_X509(nullptr, &p, static_cast<long>(peer_certs_der[0].size())));
        ERR_clear_error();
        if (!peer_x509 || p != peer_certs_der[0].data() + peer_certs_der[0].size()) {
            error = "invalid peer X.509 DER certificate";
            return false;
        }
        std::string reason;
        if (!verify_x509_leaf_against_ca(peer_x509.get(), cfg.ca_cert_pem, reason)) {
            error = "peer X.509 validation failed: " + reason;
            return false;
        }
        UniqueEvpPkey peer_pkey(X509_get_pubkey(peer_x509.get()));
        ERR_clear_error();
        if (!peer_pkey) {
            error = "failed extracting peer X.509 public key";
            return false;
        }
        const int key_id = EVP_PKEY_id(peer_pkey.get());
        size_t prefix_len = 0;
        if (key_id == EVP_PKEY_EC && auth_data.size() > sizeof(kAlgIdEcdsaSha256) &&
            std::memcmp(auth_data.data(), kAlgIdEcdsaSha256, sizeof(kAlgIdEcdsaSha256)) == 0) {
            prefix_len = sizeof(kAlgIdEcdsaSha256);
        } else if (key_id == EVP_PKEY_RSA && auth_data.size() > sizeof(kAlgIdRsaSha256) &&
                   std::memcmp(auth_data.data(), kAlgIdRsaSha256, sizeof(kAlgIdRsaSha256)) == 0) {
            prefix_len = sizeof(kAlgIdRsaSha256);
        } else if (key_id == EVP_PKEY_ED25519 && auth_data.size() == sizeof(kAlgIdEd25519) + 64 &&
                   std::memcmp(auth_data.data(), kAlgIdEd25519, sizeof(kAlgIdEd25519)) == 0) {
            prefix_len = sizeof(kAlgIdEd25519);
        } else {
            error = "peer RFC 7427 AlgorithmIdentifier does not match X.509 key";
            return false;
        }
        const auto sig = auth_data.subspan(prefix_len);
        const EVP_MD* md = (key_id == EVP_PKEY_ED25519) ? nullptr : EVP_sha256();
        EVP_MD_CTX* mctx = EVP_MD_CTX_new();
        if (!mctx) {
            error = "failed allocating EVP_MD_CTX";
            return false;
        }
        const bool ok = EVP_DigestVerifyInit(mctx, nullptr, md, nullptr, peer_pkey.get()) == 1 &&
                        EVP_DigestVerify(mctx, sig.data(), sig.size(),
                                         signed_octets.data(), signed_octets.size()) == 1;
        EVP_MD_CTX_free(mctx);
        ERR_clear_error();
        if (!ok) {
            error = "peer X.509 AUTH signature verification failed";
            return false;
        }
        return true;
    }

    // `GmDualCertCa` or `GmDualKeyPin`
    if (peer_certs_der.size() != 2) {
        error = "expected GM/T 0015 dual [signCert, encCert] payloads in IKE_AUTH";
        return false;
    }
    if (auth_data.size() <= sizeof(kAlgIdSm2Sm3) ||
        std::memcmp(auth_data.data(), kAlgIdSm2Sm3, sizeof(kAlgIdSm2Sm3)) != 0) {
        error = "invalid sm2sign-with-sm3 AlgorithmIdentifier in AUTH";
        return false;
    }
    std::array<uint8_t, 65> peer_sign_pub{};
    std::array<uint8_t, 65> peer_enc_pub{};
    std::string reason;
    if (cfg.auth_mode == IpsecAuthMode::GmDualCertCa) {
        if (!gm::verify_peer_gmt0015_dual_certs_ca(peer_certs_der[0], peer_certs_der[1],
                                                   cfg.ca_cert_pem, peer_sign_pub, peer_enc_pub,
                                                   reason)) {
            error = "peer GM/T 0015 CA validation failed: " + reason;
            return false;
        }
        if (cfg.has_peer_sm2_sign_pin && !ct_equal(peer_sign_pub, cfg.peer_sm2_sign_public)) {
            error = "peer SM2 signing certificate does not match peerSignPublicKey pin";
            return false;
        }
        if (cfg.has_peer_sm2_enc_pin && !ct_equal(peer_enc_pub, cfg.peer_sm2_enc_public)) {
            error = "peer SM2 encryption certificate does not match peerEncPublicKey pin";
            return false;
        }
    } else {
        if (!gm::verify_peer_gmt0015_dual_certs_pinned(
                peer_certs_der[0], peer_certs_der[1], cfg.peer_sm2_sign_public,
                cfg.peer_sm2_enc_public, reason)) {
            error = "peer GM/T 0015 pinned dual-cert check failed: " + reason;
            return false;
        }
        peer_sign_pub = cfg.peer_sm2_sign_public;
    }

    const auto der_sig = auth_data.subspan(sizeof(kAlgIdSm2Sm3));
    if (!gm::sm2_verify_sm3(peer_sign_pub, signed_octets, der_sig)) {
        error = "peer SM2 AUTH signature verification failed";
        return false;
    }
    return true;
}

bool read_exact(InboundStream& io, uint8_t* dst, size_t n, std::string& error) {
    size_t done = 0;
    while (done < n) {
        size_t got = 0;
        try {
            got = io.read(dst + done, n - done);
        } catch (const std::exception&) {
            error = "stream read error";
            return false;
        }
        if (got == 0) {
            error = "unexpected stream EOF";
            return false;
        }
        done += got;
    }
    return true;
}

bool write_all(InboundStream& io, std::span<const uint8_t> data, std::string& error) {
    size_t done = 0;
    while (done < data.size()) {
        size_t put = 0;
        try {
            put = io.write(data.data() + done, data.size() - done);
        } catch (const std::exception&) {
            error = "stream write error";
            return false;
        }
        if (put == 0) {
            error = "stream write returned zero bytes";
            return false;
        }
        done += put;
    }
    return true;
}

void silent_bounded_drain_and_abort(InboundStream& io) noexcept {
    uint8_t drain[256];
    const int64_t sniffed = io.read_sniff(drain, sizeof(drain), 25);
    if (sniffed < -1) {
        const int fd = io.splice_read_fd();
        if (fd >= 0) {
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN) != 0) {
                (void)::recv(fd, drain, sizeof(drain), MSG_DONTWAIT);
            }
        }
    }
    io.abort();
}

std::vector<uint8_t> wrap_rfc9329_ike_frame(std::span<const uint8_t> ike_msg) {
    const size_t total = 2 + 4 + ike_msg.size();
    std::vector<uint8_t> frame(total, 0);
    put_be16(frame.data(), static_cast<uint16_t>(total));
    // bytes [2..6) remain 00 00 00 00 (RFC 9329 Non-ESP Marker)
    std::memcpy(frame.data() + 6, ike_msg.data(), ike_msg.size());
    return frame;
}

enum class PendingExchangeKind : uint8_t {
    None       = 0,
    Dpd        = 1,
    ChildRekey = 2,
    IkeRekey   = 3,
    DeleteSa   = 4,
};

int compare_nonce32(const std::array<uint8_t, 32>& a, const std::array<uint8_t, 32>& b) noexcept {
    return std::memcmp(a.data(), b.data(), 32);
}

class IpsecTcpSessionImpl final : public IpsecTcpSession {
public:
    IpsecTcpSessionImpl(const IpsecLinkConfig& cfg, bool is_dialer)
        : cfg_(cfg), is_dialer_(is_dialer) {}

    ~IpsecTcpSessionImpl() override = default;

    bool handshake(InboundStream& io, std::string& error) override {
        std::lock_guard<std::mutex> rx_lock(rx_io_mutex_);
        std::lock_guard<std::mutex> tx_lock(tx_io_mutex_);
        if (handshake_done_) {
            error = "handshake already completed";
            return false;
        }
        return is_dialer_ ? handshake_dialer(io, error) : handshake_listener(io, error);
    }

    bool send_control_record(InboundStream& io,
                             std::span<const uint8_t> record,
                             std::string& error) override {
        if (record.empty() || record.size() > 16400) {
            error = "invalid Nitrogen control record size";
            return false;
        }
        std::lock_guard<std::mutex> tx_lock(tx_io_mutex_);
        std::vector<uint8_t> frame;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            if (!check_ready_and_child_bounds_locked(error)) {
                return false;
            }
            if (!seal_esp_frame_locked(*active_child_, kEspNextControl, record,
                                       /*pad_short_control=*/true, frame, error)) {
                return false;
            }
        }
        return write_all(io, frame, error);
    }

    bool send_ip_packet(InboundStream& io,
                        std::span<const uint8_t> ip_packet,
                        std::string& error) override {
        if (ip_packet.size() < 20 || ip_packet.size() > 16384) {
            error = "IP packet length out of bounds";
            return false;
        }
        const uint8_t version = static_cast<uint8_t>(ip_packet[0] >> 4);
        uint8_t next_hdr = 0;
        if (version == 4) {
            const size_t ihl = static_cast<size_t>(ip_packet[0] & 0x0f) * 4;
            const uint16_t tot_len = get_be16(ip_packet.data() + 2);
            if (ihl < 20 || tot_len != ip_packet.size()) {
                error = "malformed IPv4 packet length";
                return false;
            }
            next_hdr = kEspNextIpv4;
        } else if (version == 6) {
            if (ip_packet.size() < 40) {
                error = "truncated IPv6 header";
                return false;
            }
            const uint16_t pay_len = get_be16(ip_packet.data() + 4);
            if (static_cast<size_t>(40) + pay_len != ip_packet.size()) {
                error = "malformed IPv6 payload length";
                return false;
            }
            next_hdr = kEspNextIpv6;
        } else {
            error = "unsupported IP packet version";
            return false;
        }

        std::lock_guard<std::mutex> tx_lock(tx_io_mutex_);
        std::vector<uint8_t> frame;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            if (!check_ready_and_child_bounds_locked(error)) {
                return false;
            }
            if (!seal_esp_frame_locked(*active_child_, next_hdr, ip_packet,
                                       /*pad_short_control=*/false, frame, error)) {
                return false;
            }
        }
        return write_all(io, frame, error);
    }

    bool send_dpd_probe(InboundStream& io, std::string& error) override {
        std::lock_guard<std::mutex> tx_lock(tx_io_mutex_);
        std::vector<std::vector<uint8_t>> frames;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            if (!check_ready_and_ike_bounds_locked(error)) {
                return false;
            }
            const int64_t now = steady_now_ns();
            if (pending_exchange_ != PendingExchangeKind::None) {
                if (!pending_dpd_.load(std::memory_order_relaxed)) {
                    queued_dpd_ = true;
                    pending_dpd_sent_ns_.store(now, std::memory_order_relaxed);
                    pending_dpd_.store(true, std::memory_order_release);
                }
                return true;
            }
            if (!emit_dpd_request_locked(now, frames, error)) {
                return false;
            }
        }
        for (const auto& f : frames) {
            if (!write_all(io, f, error)) {
                return false;
            }
        }
        return true;
    }

    bool poll_maintenance(InboundStream& io, std::string& error) override {
        std::lock_guard<std::mutex> tx_lock(tx_io_mutex_);
        std::vector<std::vector<uint8_t>> frames;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            if (!handshake_done_ || !active_ike_ || !active_child_) {
                error = "IPsec session is not established";
                return false;
            }
            const int64_t now = steady_now_ns();
            if (now >= active_child_->hard_rekey_deadline_ns ||
                active_child_->tx_packets >= kHardPacketLimit ||
                active_child_->rx_packets >= kHardPacketLimit) {
                error = "Child SA hard key lifetime expired";
                return false;
            }
            if (now >= active_ike_->hard_rekey_deadline_ns ||
                active_ike_->tx_messages >= kHardPacketLimit ||
                active_ike_->rx_messages >= kHardPacketLimit) {
                error = "IKE SA hard key lifetime expired";
                return false;
            }

            if (pending_exchange_ == PendingExchangeKind::None) {
                const bool need_ike_rekey = (now >= active_ike_->soft_rekey_deadline_ns) ||
                                            (active_ike_->tx_messages >= kSoftPacketLimit) ||
                                            (active_ike_->rx_messages >= kSoftPacketLimit);
                const bool need_child_rekey = (now >= active_child_->soft_rekey_deadline_ns) ||
                                              (active_child_->tx_packets >= kSoftPacketLimit) ||
                                              (active_child_->rx_packets >= kSoftPacketLimit);
                if (need_ike_rekey) {
                    if (!initiate_ike_rekey_locked(frames, error)) {
                        return false;
                    }
                } else if (need_child_rekey) {
                    if (!initiate_child_rekey_locked(frames, error)) {
                        return false;
                    }
                } else if (queued_dpd_) {
                    queued_dpd_ = false;
                    if (!emit_dpd_request_locked(
                            pending_dpd_sent_ns_.load(std::memory_order_relaxed), frames, error)) {
                        return false;
                    }
                }
            }
        }
        for (const auto& f : frames) {
            if (!write_all(io, f, error)) {
                return false;
            }
        }
        return true;
    }

    bool receive_frame(InboundStream& io,
                       IpsecDecodedFrame& out,
                       std::string& error) override {
        out.kind = IpsecRxKind::IkeControl;
        out.payload.clear();

        std::vector<uint8_t> raw_body;
        {
            std::lock_guard<std::mutex> rx_lock(rx_io_mutex_);
            uint8_t len_hdr[2];
            if (!read_exact(io, len_hdr, 2, error)) {
                return false;
            }
            const uint16_t total_len = get_be16(len_hdr);
            if (total_len < 34 || total_len > kMaxRfc9329FrameLen) {
                silent_bounded_drain_and_abort(io);
                error = "invalid RFC 9329 frame length";
                return false;
            }
            raw_body.resize(total_len - 2);
            if (!read_exact(io, raw_body.data(), raw_body.size(), error)) {
                return false;
            }
        }

        const uint32_t spi = get_be32(raw_body.data());
        if (spi != 0) {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            if (!handshake_done_ || !active_child_) {
                error = "received ESP packet before IKE_AUTH completion";
                return false;
            }
            return open_esp_frame_locked(raw_body, spi, out, error);
        }

        // SPI == 0 (Non-ESP Marker): post-handshake IKEv2 control message
        std::lock_guard<std::mutex> tx_lock(tx_io_mutex_);
        std::vector<std::vector<uint8_t>> replies;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            if (!handshake_done_ || !active_ike_) {
                error = "received post-handshake IKE frame before establishment";
                return false;
            }
            if (!handle_post_handshake_ike_locked(
                    std::span<const uint8_t>(raw_body.data() + 4, raw_body.size() - 4),
                    replies, error)) {
                return false;
            }
        }
        for (const auto& f : replies) {
            if (!write_all(io, f, error)) {
                return false;
            }
        }
        out.kind = IpsecRxKind::IkeControl;
        out.payload.clear();
        return true;
    }

    int64_t last_rx_authenticated_ns() const noexcept override {
        return last_rx_authenticated_ns_.load(std::memory_order_acquire);
    }

    bool has_pending_dpd() const noexcept override {
        return pending_dpd_.load(std::memory_order_acquire);
    }

    int64_t pending_dpd_sent_ns() const noexcept override {
        return pending_dpd_sent_ns_.load(std::memory_order_acquire);
    }

    uint32_t last_dpd_rtt_us() const noexcept override {
        return last_dpd_rtt_us_.load(std::memory_order_acquire);
    }

private:
    static uint32_t random_nonzero_u32() {
        uint32_t v = 0;
        do {
            RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v));
        } while (v == 0);
        return v;
    }

    static std::array<uint8_t, 8> random_nonzero_spi8() {
        std::array<uint8_t, 8> s{};
        do {
            RAND_bytes(s.data(), s.size());
        } while (is_all_zero(s));
        return s;
    }

    int64_t sample_soft_deadline_ns(int64_t now_ns, uint64_t budget_sec) const {
        const int64_t hard_delta_ns = static_cast<int64_t>(budget_sec) * 1'000'000'000LL;
        // Sample inside 90% ± 10% (`[81%, 96%]`), staggered slightly between dialer and listener
        // to minimize simultaneous rekey races while remaining strictly below 100% hard bound.
        uint16_t r = 0;
        RAND_bytes(reinterpret_cast<uint8_t*>(&r), sizeof(r));
        const int64_t min_bp = is_dialer_ ? 8100 : 8850;  // basis points (10000 = 100%)
        const int64_t span_bp = 700;
        const int64_t bp = min_bp + static_cast<int64_t>(r % span_bp);
        const int64_t soft_delta_ns = std::max<int64_t>(1, (hard_delta_ns / 10000) * bp);
        return now_ns + std::min<int64_t>(soft_delta_ns, std::max<int64_t>(1, hard_delta_ns - 1));
    }

    static void init_crypto_dir(IpsecCipher cipher,
                                std::span<const uint8_t> enc_and_salt,
                                std::span<const uint8_t> integ,
                                CryptoKeyDir& dir) {
        const size_t klen = cipher_key_len(cipher);
        const size_t slen = cipher_salt_len(cipher);
        dir.enc_key_len = klen;
        std::memcpy(dir.enc_key.data(), enc_and_salt.data(), klen);
        if (slen > 0) {
            std::memcpy(dir.salt.data(), enc_and_salt.data() + klen, slen);
        }
        if (!integ.empty()) {
            std::memcpy(dir.integ_key.data(), integ.data(), integ.size());
        }
        RAND_bytes(reinterpret_cast<uint8_t*>(&dir.iv_base), sizeof(dir.iv_base));
        dir.iv_counter = 0;
    }

    bool derive_ike_sa_keys(const std::array<uint8_t, 32>& skeyseed,
                            const std::array<uint8_t, 32>& ni,
                            const std::array<uint8_t, 32>& nr,
                            const std::array<uint8_t, 8>& spi_i,
                            const std::array<uint8_t, 8>& spi_r,
                            bool local_is_initiator,
                            IkeSaState& out_sa) const {
        const size_t a_len = cipher_integ_key_len(cfg_.cipher);
        const size_t e_len = cipher_key_len(cfg_.cipher) + cipher_salt_len(cfg_.cipher);
        const size_t total_len = 32 + 2 * a_len + 2 * e_len + 64;

        std::vector<uint8_t> seed;
        seed.reserve(32 + 32 + 8 + 8);
        seed.insert(seed.end(), ni.begin(), ni.end());
        seed.insert(seed.end(), nr.begin(), nr.end());
        seed.insert(seed.end(), spi_i.begin(), spi_i.end());
        seed.insert(seed.end(), spi_r.begin(), spi_r.end());

        auto mat = prf_plus_eval(cfg_.profile, skeyseed, seed, total_len);
        OPENSSL_cleanse(seed.data(), seed.size());
        if (mat.size() != total_len) {
            return false;
        }

        size_t off = 0;
        std::memcpy(out_sa.sk_d.data(), mat.data() + off, 32);
        off += 32;
        const std::span<const uint8_t> sk_ai(mat.data() + off, a_len);
        off += a_len;
        const std::span<const uint8_t> sk_ar(mat.data() + off, a_len);
        off += a_len;
        const std::span<const uint8_t> sk_ei(mat.data() + off, e_len);
        off += e_len;
        const std::span<const uint8_t> sk_er(mat.data() + off, e_len);
        off += e_len;
        std::memcpy(out_sa.sk_pi.data(), mat.data() + off, 32);
        off += 32;
        std::memcpy(out_sa.sk_pr.data(), mat.data() + off, 32);

        if (local_is_initiator) {
            init_crypto_dir(cfg_.cipher, sk_ei, sk_ai, out_sa.tx_crypto);
            init_crypto_dir(cfg_.cipher, sk_er, sk_ar, out_sa.rx_crypto);
        } else {
            init_crypto_dir(cfg_.cipher, sk_er, sk_ar, out_sa.tx_crypto);
            init_crypto_dir(cfg_.cipher, sk_ei, sk_ai, out_sa.rx_crypto);
        }
        OPENSSL_cleanse(mat.data(), mat.size());

        out_sa.spi_i = spi_i;
        out_sa.spi_r = spi_r;
        out_sa.is_original_initiator = local_is_initiator;
        const int64_t now = steady_now_ns();
        out_sa.activated_ns = now;
        const uint64_t ike_budget_sec = static_cast<uint64_t>(cfg_.rekey_seconds) * 8ULL;
        out_sa.hard_rekey_deadline_ns =
            now + static_cast<int64_t>(ike_budget_sec) * 1'000'000'000LL;
        out_sa.soft_rekey_deadline_ns = sample_soft_deadline_ns(now, ike_budget_sec);
        return true;
    }

    bool derive_child_sa_keys(const std::array<uint8_t, 32>& sk_d,
                              const std::array<uint8_t, 32>& ni,
                              const std::array<uint8_t, 32>& nr,
                              uint32_t local_inbound_spi,
                              uint32_t peer_inbound_spi,
                              bool local_initiated_exchange,
                              ChildSaState& out_child) const {
        const size_t enc_salt_len = cipher_key_len(cfg_.cipher) + cipher_salt_len(cfg_.cipher);
        const size_t integ_len    = cipher_integ_key_len(cfg_.cipher);
        const size_t dir_len      = enc_salt_len + integ_len;

        std::vector<uint8_t> seed;
        seed.reserve(64);
        seed.insert(seed.end(), ni.begin(), ni.end());
        seed.insert(seed.end(), nr.begin(), nr.end());
        auto keymat = prf_plus_eval(cfg_.profile, sk_d, seed, 2 * dir_len);
        OPENSSL_cleanse(seed.data(), seed.size());
        if (keymat.size() != 2 * dir_len) {
            return false;
        }

        const std::span<const uint8_t> i2r_enc(keymat.data(), enc_salt_len);
        const std::span<const uint8_t> i2r_int(keymat.data() + enc_salt_len, integ_len);
        const std::span<const uint8_t> r2i_enc(keymat.data() + dir_len, enc_salt_len);
        const std::span<const uint8_t> r2i_int(keymat.data() + dir_len + enc_salt_len, integ_len);

        if (local_initiated_exchange) {
            init_crypto_dir(cfg_.cipher, i2r_enc, i2r_int, out_child.tx_crypto);
            init_crypto_dir(cfg_.cipher, r2i_enc, r2i_int, out_child.rx_crypto);
        } else {
            init_crypto_dir(cfg_.cipher, r2i_enc, r2i_int, out_child.tx_crypto);
            init_crypto_dir(cfg_.cipher, i2r_enc, i2r_int, out_child.rx_crypto);
        }
        OPENSSL_cleanse(keymat.data(), keymat.size());

        out_child.inbound_spi  = local_inbound_spi;
        out_child.outbound_spi = peer_inbound_spi;
        const int64_t now = steady_now_ns();
        out_child.activated_ns = now;
        out_child.hard_rekey_deadline_ns =
            now + static_cast<int64_t>(cfg_.rekey_seconds) * 1'000'000'000LL;
        out_child.soft_rekey_deadline_ns = sample_soft_deadline_ns(now, cfg_.rekey_seconds);
        return true;
    }

    bool seal_single_ike_sk_or_skf(IkeSaState& sa,
                                   uint8_t exchange_type,
                                   bool is_response,
                                   uint32_t msg_id,
                                   bool is_skf,
                                   uint8_t inner_next_payload,
                                   uint16_t frag_num,
                                   uint16_t total_frags,
                                   std::span<const uint8_t> chunk,
                                   std::vector<uint8_t>& out_rfc9329_frame) {
        const uint8_t flags =
            (sa.is_original_initiator ? kFlagInitiator : 0) | (is_response ? kFlagResponse : 0);
        const size_t sk_hdr_len = is_skf ? 8 : 4;
        const size_t iv_len     = cipher_explicit_iv_len(cfg_.cipher);
        const size_t icv_len    = 16;

        std::vector<uint8_t> ike_msg;
        if (is_aead_cipher(cfg_.cipher)) {
            const size_t pt_len = chunk.size() + 1;  // + Pad Length (0)
            const size_t sk_pay_len = sk_hdr_len + iv_len + pt_len + icv_len;
            const size_t ike_len = 28 + sk_pay_len;
            ike_msg.assign(ike_len, 0);

            std::memcpy(ike_msg.data(), sa.spi_i.data(), 8);
            std::memcpy(ike_msg.data() + 8, sa.spi_r.data(), 8);
            ike_msg[16] = is_skf ? kPaySkf : kPaySk;
            ike_msg[17] = 0x20;
            ike_msg[18] = exchange_type;
            ike_msg[19] = flags;
            put_be32(ike_msg.data() + 20, msg_id);
            put_be32(ike_msg.data() + 24, static_cast<uint32_t>(ike_len));

            ike_msg[28] = inner_next_payload;
            ike_msg[29] = 0x00;
            put_be16(ike_msg.data() + 30, static_cast<uint16_t>(sk_pay_len));
            if (is_skf) {
                put_be16(ike_msg.data() + 32, frag_num);
                put_be16(ike_msg.data() + 34, total_frags);
            }

            const uint64_t explicit_iv_val = sa.tx_crypto.iv_base ^ (++sa.tx_crypto.iv_counter);
            uint8_t* iv_dst = ike_msg.data() + 28 + sk_hdr_len;
            put_be64(iv_dst, explicit_iv_val);

            std::array<uint8_t, 12> nonce{};
            std::memcpy(nonce.data(), sa.tx_crypto.salt.data(), 4);
            std::memcpy(nonce.data() + 4, iv_dst, 8);

            std::vector<uint8_t> pt(pt_len, 0);
            if (!chunk.empty()) {
                std::memcpy(pt.data(), chunk.data(), chunk.size());
            }
            pt.back() = 0;  // Pad Length = 0

            const std::span<const uint8_t> key(sa.tx_crypto.enc_key.data(),
                                               sa.tx_crypto.enc_key_len);
            const std::span<const uint8_t> aad(ike_msg.data(), 28 + sk_hdr_len);
            std::span<uint8_t> ct_and_tag(iv_dst + iv_len, pt_len + icv_len);
            const bool ok = aead_seal_bssl(cfg_.cipher, key, nonce, aad, pt, ct_and_tag);
            OPENSSL_cleanse(pt.data(), pt.size());
            if (!ok) {
                return false;
            }
        } else {
            // SM4-CBC + HMAC-SM3-128
            const size_t pad_len = (16 - ((chunk.size() + 1) % 16)) % 16;
            const size_t pt_len  = chunk.size() + pad_len + 1;
            const size_t sk_pay_len = sk_hdr_len + iv_len + pt_len + icv_len;
            const size_t ike_len = 28 + sk_pay_len;
            ike_msg.assign(ike_len, 0);

            std::memcpy(ike_msg.data(), sa.spi_i.data(), 8);
            std::memcpy(ike_msg.data() + 8, sa.spi_r.data(), 8);
            ike_msg[16] = is_skf ? kPaySkf : kPaySk;
            ike_msg[17] = 0x20;
            ike_msg[18] = exchange_type;
            ike_msg[19] = flags;
            put_be32(ike_msg.data() + 20, msg_id);
            put_be32(ike_msg.data() + 24, static_cast<uint32_t>(ike_len));

            ike_msg[28] = inner_next_payload;
            ike_msg[29] = 0x00;
            put_be16(ike_msg.data() + 30, static_cast<uint16_t>(sk_pay_len));
            if (is_skf) {
                put_be16(ike_msg.data() + 32, frag_num);
                put_be16(ike_msg.data() + 34, total_frags);
            }

            uint8_t* iv_dst = ike_msg.data() + 28 + sk_hdr_len;
            RAND_bytes(iv_dst, 16);

            std::vector<uint8_t> pt(pt_len, 0);
            if (!chunk.empty()) {
                std::memcpy(pt.data(), chunk.data(), chunk.size());
            }
            pt.back() = static_cast<uint8_t>(pad_len);

            uint8_t* ct_dst = iv_dst + 16;
            const bool enc_ok = gm::sm4_cbc_encrypt(
                std::span<const uint8_t, 16>(sa.tx_crypto.enc_key.data(), 16),
                std::span<const uint8_t, 16>(iv_dst, 16),
                pt,
                std::span<uint8_t>(ct_dst, pt_len));
            OPENSSL_cleanse(pt.data(), pt.size());
            if (!enc_ok) {
                return false;
            }
            const auto full_mac = gm::hmac_sm3(
                sa.tx_crypto.integ_key,
                std::span<const uint8_t>(ike_msg.data(), ike_len - icv_len));
            std::memcpy(ike_msg.data() + ike_len - icv_len, full_mac.data(), icv_len);
        }

        ++sa.tx_messages;
        out_rfc9329_frame = wrap_rfc9329_ike_frame(ike_msg);
        return true;
    }

    bool seal_ike_encrypted_exchange(IkeSaState& sa,
                                     uint8_t exchange_type,
                                     bool is_response,
                                     uint32_t msg_id,
                                     const std::vector<IkePayloadItem>& inner_items,
                                     std::vector<std::vector<uint8_t>>& out_frames) {
        out_frames.clear();
        uint8_t first_inner = kPayNone;
        const auto inner_bytes = serialize_payload_chain(inner_items, first_inner);

        if (peer_supports_frag_ && inner_bytes.size() > kIkeFragmentThreshold) {
            const size_t nfrags =
                (inner_bytes.size() + kIkeFragmentChunkSize - 1) / kIkeFragmentChunkSize;
            if (nfrags > 32) {
                return false;
            }
            for (size_t i = 0; i < nfrags; ++i) {
                const size_t off = i * kIkeFragmentChunkSize;
                const size_t len = std::min<size_t>(kIkeFragmentChunkSize, inner_bytes.size() - off);
                const uint8_t np = (i == 0) ? first_inner : kPayNone;
                std::vector<uint8_t> frame;
                if (!seal_single_ike_sk_or_skf(
                        sa, exchange_type, is_response, msg_id, /*is_skf=*/true, np,
                        static_cast<uint16_t>(i + 1), static_cast<uint16_t>(nfrags),
                        std::span<const uint8_t>(inner_bytes.data() + off, len), frame)) {
                    return false;
                }
                out_frames.push_back(std::move(frame));
            }
            return true;
        }

        std::vector<uint8_t> frame;
        if (!seal_single_ike_sk_or_skf(sa, exchange_type, is_response, msg_id,
                                       /*is_skf=*/false, first_inner, 0, 0, inner_bytes, frame)) {
            return false;
        }
        out_frames.push_back(std::move(frame));
        return true;
    }

    enum class OpenIkeResult : uint8_t {
        Invalid        = 0,
        FragmentStored = 1,
        Complete       = 2,
    };

    OpenIkeResult open_ike_encrypted_frame(IkeSaState& sa,
                                           std::span<const uint8_t> ike_msg,
                                           uint8_t& out_exchange_type,
                                           uint8_t& out_flags,
                                           uint32_t& out_msg_id,
                                           std::vector<IkePayloadItem>& out_items) {
        if (ike_msg.size() < 28 + 4 + 8 + 1 + 16) {
            return OpenIkeResult::Invalid;
        }
        if (!ct_equal(ike_msg.first(8), sa.spi_i) || !ct_equal(ike_msg.subspan(8, 8), sa.spi_r)) {
            return OpenIkeResult::Invalid;
        }
        const uint8_t outer_np = ike_msg[16];
        const uint8_t version  = ike_msg[17];
        out_exchange_type      = ike_msg[18];
        out_flags              = ike_msg[19];
        out_msg_id             = get_be32(ike_msg.data() + 20);
        const uint32_t ike_len = get_be32(ike_msg.data() + 24);
        if (version != 0x20 || ike_len != ike_msg.size() ||
            (outer_np != kPaySk && outer_np != kPaySkf)) {
            return OpenIkeResult::Invalid;
        }

        // Verify RFC 7296 §3.1 Initiator bit reflects peer's role on this IKE SA
        const bool peer_has_i_bit = (out_flags & kFlagInitiator) != 0;
        if (peer_has_i_bit == sa.is_original_initiator) {
            return OpenIkeResult::Invalid;
        }

        const bool is_skf = (outer_np == kPaySkf);
        const size_t sk_hdr_len = is_skf ? 8 : 4;
        const size_t iv_len     = cipher_explicit_iv_len(cfg_.cipher);
        const size_t icv_len    = 16;
        if (ike_msg.size() < 28 + sk_hdr_len + iv_len + 1 + icv_len) {
            return OpenIkeResult::Invalid;
        }
        const uint8_t inner_np    = ike_msg[28];
        const uint16_t sk_pay_len = get_be16(ike_msg.data() + 30);
        if (28 + static_cast<size_t>(sk_pay_len) != ike_msg.size()) {
            return OpenIkeResult::Invalid;
        }
        uint16_t frag_num = 1;
        uint16_t total_frags = 1;
        if (is_skf) {
            frag_num    = get_be16(ike_msg.data() + 32);
            total_frags = get_be16(ike_msg.data() + 34);
            if (frag_num == 0 || total_frags == 0 || frag_num > total_frags || total_frags > 32) {
                return OpenIkeResult::Invalid;
            }
            if (frag_num > 1 && inner_np != kPayNone) {
                return OpenIkeResult::Invalid;
            }
        }

        std::vector<uint8_t> chunk;
        const uint8_t* iv_ptr = ike_msg.data() + 28 + sk_hdr_len;
        if (is_aead_cipher(cfg_.cipher)) {
            std::array<uint8_t, 12> nonce{};
            std::memcpy(nonce.data(), sa.rx_crypto.salt.data(), 4);
            std::memcpy(nonce.data() + 4, iv_ptr, 8);
            const auto ct_and_tag = ike_msg.subspan(28 + sk_hdr_len + 8);
            std::vector<uint8_t> pt(ct_and_tag.size() - 16);
            const std::span<const uint8_t> key(sa.rx_crypto.enc_key.data(),
                                               sa.rx_crypto.enc_key_len);
            const std::span<const uint8_t> aad(ike_msg.data(), 28 + sk_hdr_len);
            if (!aead_open_bssl(cfg_.cipher, key, nonce, aad, ct_and_tag, pt) || pt.empty()) {
                return OpenIkeResult::Invalid;
            }
            const uint8_t pad_len = pt.back();
            if (static_cast<size_t>(pad_len) + 1 > pt.size()) {
                OPENSSL_cleanse(pt.data(), pt.size());
                return OpenIkeResult::Invalid;
            }
            chunk.assign(pt.begin(),
                         pt.end() - static_cast<std::ptrdiff_t>(static_cast<size_t>(pad_len) + 1));
            OPENSSL_cleanse(pt.data(), pt.size());
        } else {
            // Verify HMAC-SM3-128 before decrypting SM4-CBC
            const size_t mac_covered = ike_msg.size() - icv_len;
            const auto full_mac =
                gm::hmac_sm3(sa.rx_crypto.integ_key, ike_msg.first(mac_covered));
            if (CRYPTO_memcmp(full_mac.data(), ike_msg.data() + mac_covered, icv_len) != 0) {
                return OpenIkeResult::Invalid;
            }
            const size_t ct_len = mac_covered - (28 + sk_hdr_len + 16);
            if (ct_len == 0 || (ct_len % 16) != 0) {
                return OpenIkeResult::Invalid;
            }
            std::vector<uint8_t> pt(ct_len);
            if (!gm::sm4_cbc_decrypt(
                    std::span<const uint8_t, 16>(sa.rx_crypto.enc_key.data(), 16),
                    std::span<const uint8_t, 16>(iv_ptr, 16),
                    std::span<const uint8_t>(iv_ptr + 16, ct_len),
                    pt)) {
                return OpenIkeResult::Invalid;
            }
            const uint8_t pad_len = pt.back();
            if (static_cast<size_t>(pad_len) + 1 > pt.size()) {
                OPENSSL_cleanse(pt.data(), pt.size());
                return OpenIkeResult::Invalid;
            }
            chunk.assign(pt.begin(),
                         pt.end() - static_cast<std::ptrdiff_t>(static_cast<size_t>(pad_len) + 1));
            OPENSSL_cleanse(pt.data(), pt.size());
        }

        ++sa.rx_messages;
        last_rx_authenticated_ns_.store(steady_now_ns(), std::memory_order_release);

        if (!is_skf) {
            if (!parse_payload_chain(inner_np, chunk, out_items)) {
                OPENSSL_cleanse(chunk.data(), chunk.size());
                return OpenIkeResult::Invalid;
            }
            OPENSSL_cleanse(chunk.data(), chunk.size());
            return OpenIkeResult::Complete;
        }

        // RFC 7383 SKF reassembly
        auto& rf = sa.rx_frag;
        if (!rf.active || rf.msg_id != out_msg_id) {
            rf.reset();
            rf.active          = true;
            rf.msg_id          = out_msg_id;
            rf.exchange_type   = out_exchange_type;
            rf.flags           = out_flags;
            rf.total_fragments = total_frags;
            rf.parts.resize(total_frags);
        } else if (rf.exchange_type != out_exchange_type || rf.flags != out_flags ||
                   rf.total_fragments != total_frags) {
            rf.reset();
            return OpenIkeResult::Invalid;
        }
        if (frag_num == 1) {
            rf.first_inner_payload = inner_np;
        }
        rf.parts[frag_num - 1] = std::move(chunk);

        for (const auto& part : rf.parts) {
            if (!part.has_value()) {
                return OpenIkeResult::FragmentStored;
            }
        }
        std::vector<uint8_t> assembled;
        size_t total_bytes = 0;
        for (const auto& part : rf.parts) {
            total_bytes += part->size();
        }
        assembled.reserve(total_bytes);
        for (const auto& part : rf.parts) {
            assembled.insert(assembled.end(), part->begin(), part->end());
        }
        const uint8_t first_type = rf.first_inner_payload;
        rf.reset();

        const bool ok = parse_payload_chain(first_type, assembled, out_items);
        OPENSSL_cleanse(assembled.data(), assembled.size());
        return ok ? OpenIkeResult::Complete : OpenIkeResult::Invalid;
    }

    bool read_handshake_ike_msg(InboundStream& io,
                                std::vector<uint8_t>& out_ike_msg,
                                std::string& error) {
        uint8_t hdr[6];
        if (!read_exact(io, hdr, sizeof(hdr), error)) {
            return false;
        }
        const uint16_t total_len = get_be16(hdr);
        const uint32_t marker    = get_be32(hdr + 2);
        if (total_len < 34 || total_len > kMaxRfc9329FrameLen || marker != 0) {
            silent_bounded_drain_and_abort(io);
            error = "invalid RFC 9329 IKE frame header during handshake";
            return false;
        }
        out_ike_msg.resize(total_len - 6);
        return read_exact(io, out_ike_msg.data(), out_ike_msg.size(), error);
    }

    std::vector<uint8_t> build_ike_sa_init_msg(const std::array<uint8_t, 8>& spi_i,
                                               const std::array<uint8_t, 8>& spi_r,
                                               bool is_response,
                                               std::span<const uint8_t> dh_pub,
                                               const std::array<uint8_t, 32>& nonce) const {
        std::vector<IkePayloadItem> items;
        items.push_back({kPaySa, build_ike_sa_payload_body(cfg_)});
        items.push_back({kPayKe, build_ke_payload_body(cfg_, dh_pub)});
        items.push_back({kPayNonce, std::vector<uint8_t>(nonce.begin(), nonce.end())});

        const auto nat_src = compute_nat_detection_hash(spi_i, spi_r, 4500);
        const auto nat_dst = compute_nat_detection_hash(spi_i, spi_r, 4500);
        items.push_back({kPayNotify, build_notify_payload_body(0, {}, kNotifyNatDetectionSrcIp,
                                                               nat_src)});
        items.push_back({kPayNotify, build_notify_payload_body(0, {}, kNotifyNatDetectionDstIp,
                                                               nat_dst)});
        items.push_back(
            {kPayNotify, build_notify_payload_body(0, {}, kNotifyFragmentationSupported)});
        if (cfg_.profile == IpsecProfile::StandardRfc9329) {
            static constexpr uint8_t kSha256HashAlg[2] = {0x00, 0x02};  // SHA2-256 (RFC 7427)
            items.push_back({kPayNotify, build_notify_payload_body(
                                             0, {}, kNotifySignatureHashAlgorithms, kSha256HashAlg)});
        }

        uint8_t first_np = kPayNone;
        const auto payloads = serialize_payload_chain(items, first_np);
        std::vector<uint8_t> ike_msg(28 + payloads.size(), 0);
        std::memcpy(ike_msg.data(), spi_i.data(), 8);
        std::memcpy(ike_msg.data() + 8, spi_r.data(), 8);
        ike_msg[16] = first_np;
        ike_msg[17] = 0x20;
        ike_msg[18] = kExchIkeSaInit;
        ike_msg[19] = is_response ? kFlagResponse : kFlagInitiator;
        put_be32(ike_msg.data() + 20, 0);
        put_be32(ike_msg.data() + 24, static_cast<uint32_t>(ike_msg.size()));
        std::memcpy(ike_msg.data() + 28, payloads.data(), payloads.size());
        return ike_msg;
    }

    bool parse_ike_sa_init_msg(std::span<const uint8_t> ike_msg,
                               bool expect_response,
                               std::array<uint8_t, 8>& out_spi_i,
                               std::array<uint8_t, 8>& out_spi_r,
                               std::vector<uint8_t>& out_peer_ke,
                               std::array<uint8_t, 32>& out_peer_nonce,
                               bool& out_frag_supported,
                               std::string& error) const {
        if (ike_msg.size() < 28) {
            error = "truncated IKE_SA_INIT message";
            return false;
        }
        std::memcpy(out_spi_i.data(), ike_msg.data(), 8);
        std::memcpy(out_spi_r.data(), ike_msg.data() + 8, 8);
        const uint8_t first_np = ike_msg[16];
        const uint8_t version  = ike_msg[17];
        const uint8_t exch     = ike_msg[18];
        const uint8_t flags    = ike_msg[19];
        const uint32_t msg_id  = get_be32(ike_msg.data() + 20);
        const uint32_t len     = get_be32(ike_msg.data() + 24);
        const uint8_t expected_flags = expect_response ? kFlagResponse : kFlagInitiator;
        if (version != 0x20 || exch != kExchIkeSaInit || flags != expected_flags || msg_id != 0 ||
            len != ike_msg.size() || is_all_zero(out_spi_i) ||
            (expect_response && is_all_zero(out_spi_r)) ||
            (!expect_response && !is_all_zero(out_spi_r))) {
            error = "invalid IKE_SA_INIT header";
            return false;
        }

        std::vector<IkePayloadItem> items;
        if (!parse_payload_chain(first_np, ike_msg.subspan(28), items)) {
            error = "malformed IKE_SA_INIT payload chain";
            return false;
        }

        bool saw_sa    = false;
        bool saw_ke    = false;
        bool saw_nonce = false;
        out_frag_supported = false;

        for (const auto& it : items) {
            if (it.type == kPaySa) {
                std::vector<uint8_t> spi_unused;
                if (saw_sa || !validate_sa_payload_body(cfg_, kProtoIke, 0, it.body, spi_unused)) {
                    error = "peer IKE_SA_INIT SA proposal does not match configured suite";
                    return false;
                }
                saw_sa = true;
            } else if (it.type == kPayKe) {
                if (saw_ke || it.body.size() < 4 ||
                    get_be16(it.body.data()) != dh_wire_transform_id(cfg_) ||
                    get_be16(it.body.data() + 2) != 0) {
                    error = "invalid KE payload in IKE_SA_INIT";
                    return false;
                }
                out_peer_ke.assign(it.body.begin() + 4, it.body.end());
                saw_ke = true;
            } else if (it.type == kPayNonce) {
                if (saw_nonce || it.body.size() != 32) {
                    error = "invalid Nonce payload in IKE_SA_INIT";
                    return false;
                }
                std::memcpy(out_peer_nonce.data(), it.body.data(), 32);
                saw_nonce = true;
            } else if (it.type == kPayNotify && it.body.size() >= 4) {
                const uint16_t ntype = get_be16(it.body.data() + 2);
                if (ntype == kNotifyFragmentationSupported) {
                    out_frag_supported = true;
                }
            }
        }
        if (!saw_sa || !saw_ke || !saw_nonce) {
            error = "missing required SA/KE/Nonce payload in IKE_SA_INIT";
            return false;
        }
        return true;
    }

    void append_local_cert_payloads(std::vector<IkePayloadItem>& items) const {
        auto add_cert = [&](const std::vector<uint8_t>& der) {
            std::vector<uint8_t> body;
            body.reserve(1 + der.size());
            body.push_back(kCertEncodingX509Sig);
            body.insert(body.end(), der.begin(), der.end());
            items.push_back({kPayCert, std::move(body)});
        };
        if (cfg_.auth_mode == IpsecAuthMode::X509Ca) {
            add_cert(cfg_.local_sign_cert_der);
        } else if (cfg_.auth_mode == IpsecAuthMode::GmDualCertCa ||
                   cfg_.auth_mode == IpsecAuthMode::GmDualKeyPin) {
            add_cert(cfg_.local_sign_cert_der);
            add_cert(cfg_.local_enc_cert_der);
        }
    }

    bool receive_complete_ike_auth(InboundStream& io,
                                   IkeSaState& sa,
                                   bool expect_response,
                                   std::vector<IkePayloadItem>& out_items,
                                   std::string& error) {
        for (size_t frames = 0; frames < 36; ++frames) {
            std::vector<uint8_t> ike_msg;
            if (!read_handshake_ike_msg(io, ike_msg, error)) {
                return false;
            }
            uint8_t exch = 0;
            uint8_t flags = 0;
            uint32_t msg_id = 0;
            const auto res = open_ike_encrypted_frame(sa, ike_msg, exch, flags, msg_id, out_items);
            if (res == OpenIkeResult::Invalid) {
                error = "IKE_AUTH decryption or integrity verification failed";
                return false;
            }
            const bool is_resp = (flags & kFlagResponse) != 0;
            if (exch != kExchIkeAuth || is_resp != expect_response || msg_id != 1) {
                error = "unexpected exchange type or Message ID during IKE_AUTH";
                return false;
            }
            if (res == OpenIkeResult::Complete) {
                return true;
            }
        }
        error = "too many IKE_AUTH SKF fragments";
        return false;
    }

    bool parse_and_verify_ike_auth_payloads(const std::vector<IkePayloadItem>& items,
                                            bool from_initiator,
                                            std::span<const uint8_t> peer_real_init_msg,
                                            const std::array<uint8_t, 32>& local_nonce,
                                            const std::array<uint8_t, 32>& peer_sk_p,
                                            uint32_t& out_peer_esp_spi,
                                            std::string& error) const {
        const uint8_t expected_id_type = from_initiator ? kPayIdi : kPayIdr;
        std::optional<std::vector<uint8_t>> peer_id_body;
        std::vector<std::vector<uint8_t>> peer_certs;
        std::optional<std::vector<uint8_t>> auth_body;
        std::optional<uint32_t> esp_spi;
        bool saw_tsi = false;
        bool saw_tsr = false;

        for (const auto& it : items) {
            if (it.type == expected_id_type) {
                if (peer_id_body.has_value()) {
                    error = "duplicate ID payload in IKE_AUTH";
                    return false;
                }
                peer_id_body = it.body;
            } else if (it.type == kPayCert) {
                if (it.body.size() < 2 || it.body[0] != kCertEncodingX509Sig ||
                    peer_certs.size() >= 4) {
                    error = "invalid CERT payload in IKE_AUTH";
                    return false;
                }
                peer_certs.emplace_back(it.body.begin() + 1, it.body.end());
            } else if (it.type == kPayAuth) {
                if (auth_body.has_value()) {
                    error = "duplicate AUTH payload in IKE_AUTH";
                    return false;
                }
                auth_body = it.body;
            } else if (it.type == kPaySa) {
                std::vector<uint8_t> spi_bytes;
                if (esp_spi.has_value() ||
                    !validate_sa_payload_body(cfg_, kProtoEsp, 4, it.body, spi_bytes)) {
                    error = "invalid Child SA proposal in IKE_AUTH";
                    return false;
                }
                const uint32_t s = get_be32(spi_bytes.data());
                if (s == 0) {
                    error = "zero Child SA ESP SPI is forbidden";
                    return false;
                }
                esp_spi = s;
            } else if (it.type == kPayTsi) {
                if (saw_tsi || !validate_full_range_ts_body(it.body)) {
                    error = "invalid TSi traffic selectors in IKE_AUTH";
                    return false;
                }
                saw_tsi = true;
            } else if (it.type == kPayTsr) {
                if (saw_tsr || !validate_full_range_ts_body(it.body)) {
                    error = "invalid TSr traffic selectors in IKE_AUTH";
                    return false;
                }
                saw_tsr = true;
            }
        }

        if (!peer_id_body || !auth_body || !esp_spi || !saw_tsi || !saw_tsr) {
            error = "missing required ID/AUTH/SA/TSi/TSr payload in IKE_AUTH";
            return false;
        }
        const auto expected_peer_id = encode_ike_id_body(cfg_.peer_id);
        if (!ct_equal(*peer_id_body, expected_peer_id)) {
            error = "peer IKE identity does not match configured peerId";
            return false;
        }

        const auto signed_octets = build_signed_octets(
            cfg_.profile, peer_real_init_msg, local_nonce, peer_sk_p, *peer_id_body);
        if (!verify_peer_auth_and_certs(cfg_, peer_certs, *auth_body, signed_octets, error)) {
            return false;
        }
        out_peer_esp_spi = *esp_spi;
        return true;
    }

    bool handshake_dialer(InboundStream& io, std::string& error) {
        if (!write_all(io, kIkeTcpMagic, error)) {
            return false;
        }

        const auto spi_i = random_nonzero_spi8();
        const std::array<uint8_t, 8> zero_spi_r{};
        EphemeralDhPair dh;
        if (!generate_dh_keypair(cfg_.dh_group, dh)) {
            error = "failed generating ephemeral DH key pair";
            return false;
        }
        std::array<uint8_t, 32> ni{};
        RAND_bytes(ni.data(), ni.size());

        const auto init_req = build_ike_sa_init_msg(spi_i, zero_spi_r, /*is_response=*/false,
                                                    dh.pub_wire, ni);
        if (!write_all(io, wrap_rfc9329_ike_frame(init_req), error)) {
            return false;
        }

        std::vector<uint8_t> init_rsp;
        if (!read_handshake_ike_msg(io, init_rsp, error)) {
            return false;
        }
        std::array<uint8_t, 8> rx_spi_i{};
        std::array<uint8_t, 8> spi_r{};
        std::vector<uint8_t> peer_ke;
        std::array<uint8_t, 32> nr{};
        if (!parse_ike_sa_init_msg(init_rsp, /*expect_response=*/true, rx_spi_i, spi_r, peer_ke,
                                   nr, peer_supports_frag_, error) ||
            !ct_equal(rx_spi_i, spi_i)) {
            if (error.empty()) {
                error = "mismatched Initiator SPI in IKE_SA_INIT response";
            }
            return false;
        }

        std::array<uint8_t, 32> dh_shared{};
        if (!compute_dh_shared_secret(dh, peer_ke, dh_shared)) {
            error = "IKE_SA_INIT DH key agreement failed";
            return false;
        }

        std::vector<uint8_t> nonces(64);
        std::memcpy(nonces.data(), ni.data(), 32);
        std::memcpy(nonces.data() + 32, nr.data(), 32);
        auto skeyseed = prf_eval(cfg_.profile, nonces, dh_shared);
        OPENSSL_cleanse(dh_shared.data(), dh_shared.size());
        OPENSSL_cleanse(nonces.data(), nonces.size());

        auto ike_sa = std::make_unique<IkeSaState>();
        if (!derive_ike_sa_keys(skeyseed, ni, nr, spi_i, spi_r, /*local_is_initiator=*/true,
                                *ike_sa)) {
            OPENSSL_cleanse(skeyseed.data(), skeyseed.size());
            error = "failed deriving IKE SA keys";
            return false;
        }
        OPENSSL_cleanse(skeyseed.data(), skeyseed.size());

        const auto idi_body = encode_ike_id_body(cfg_.local_id);
        const auto init_signed_octets =
            build_signed_octets(cfg_.profile, init_req, nr, ike_sa->sk_pi, idi_body);
        std::vector<uint8_t> auth_body;
        if (!compute_local_auth_body(cfg_, init_signed_octets, auth_body)) {
            error = "failed computing local IKE_AUTH authenticator";
            return false;
        }

        const uint32_t local_esp_spi = random_nonzero_u32();
        std::vector<IkePayloadItem> auth_req_items;
        auth_req_items.push_back({kPayIdi, idi_body});
        append_local_cert_payloads(auth_req_items);
        auth_req_items.push_back({kPayAuth, std::move(auth_body)});
        auth_req_items.push_back({kPaySa, build_esp_sa_payload_body(cfg_, local_esp_spi)});
        auth_req_items.push_back({kPayTsi, build_full_range_ts_body()});
        auth_req_items.push_back({kPayTsr, build_full_range_ts_body()});

        std::vector<std::vector<uint8_t>> auth_req_frames;
        if (!seal_ike_encrypted_exchange(*ike_sa, kExchIkeAuth, /*is_response=*/false,
                                         /*msg_id=*/1, auth_req_items, auth_req_frames)) {
            error = "failed encrypting IKE_AUTH request";
            return false;
        }
        for (const auto& f : auth_req_frames) {
            if (!write_all(io, f, error)) {
                return false;
            }
        }

        std::vector<IkePayloadItem> auth_rsp_items;
        if (!receive_complete_ike_auth(io, *ike_sa, /*expect_response=*/true, auth_rsp_items,
                                       error)) {
            return false;
        }

        uint32_t peer_esp_spi = 0;
        if (!parse_and_verify_ike_auth_payloads(auth_rsp_items, /*from_initiator=*/false, init_rsp,
                                                ni, ike_sa->sk_pr, peer_esp_spi, error)) {
            return false;
        }

        auto child_sa = std::make_unique<ChildSaState>();
        if (!derive_child_sa_keys(ike_sa->sk_d, ni, nr, local_esp_spi, peer_esp_spi,
                                  /*local_initiated_exchange=*/true, *child_sa)) {
            error = "failed deriving Child SA ESP keys";
            return false;
        }

        ike_sa->next_tx_req_msg_id     = 2;
        ike_sa->expected_rx_req_msg_id = 0;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            active_ike_   = std::move(ike_sa);
            active_child_ = std::move(child_sa);
            handshake_done_ = true;
        }
        return true;
    }

    bool handshake_listener(InboundStream& io, std::string& error) {
        uint8_t prefix[6];
        if (!read_exact(io, prefix, sizeof(prefix), error) ||
            std::memcmp(prefix, kIkeTcpMagic, sizeof(kIkeTcpMagic)) != 0) {
            silent_bounded_drain_and_abort(io);
            error = "invalid RFC 9329 IKETCP stream prefix";
            return false;
        }

        std::vector<uint8_t> init_req;
        if (!read_handshake_ike_msg(io, init_req, error)) {
            return false;
        }
        std::array<uint8_t, 8> spi_i{};
        std::array<uint8_t, 8> zero_spi_r{};
        std::vector<uint8_t> peer_ke;
        std::array<uint8_t, 32> ni{};
        if (!parse_ike_sa_init_msg(init_req, /*expect_response=*/false, spi_i, zero_spi_r,
                                   peer_ke, ni, peer_supports_frag_, error)) {
            silent_bounded_drain_and_abort(io);
            return false;
        }

        EphemeralDhPair dh;
        if (!generate_dh_keypair(cfg_.dh_group, dh)) {
            error = "failed generating ephemeral DH key pair";
            return false;
        }
        std::array<uint8_t, 32> dh_shared{};
        if (!compute_dh_shared_secret(dh, peer_ke, dh_shared)) {
            silent_bounded_drain_and_abort(io);
            error = "IKE_SA_INIT DH key agreement failed";
            return false;
        }

        const auto spi_r = random_nonzero_spi8();
        std::array<uint8_t, 32> nr{};
        RAND_bytes(nr.data(), nr.size());

        const auto init_rsp =
            build_ike_sa_init_msg(spi_i, spi_r, /*is_response=*/true, dh.pub_wire, nr);
        if (!write_all(io, wrap_rfc9329_ike_frame(init_rsp), error)) {
            OPENSSL_cleanse(dh_shared.data(), dh_shared.size());
            return false;
        }

        std::vector<uint8_t> nonces(64);
        std::memcpy(nonces.data(), ni.data(), 32);
        std::memcpy(nonces.data() + 32, nr.data(), 32);
        auto skeyseed = prf_eval(cfg_.profile, nonces, dh_shared);
        OPENSSL_cleanse(dh_shared.data(), dh_shared.size());
        OPENSSL_cleanse(nonces.data(), nonces.size());

        auto ike_sa = std::make_unique<IkeSaState>();
        if (!derive_ike_sa_keys(skeyseed, ni, nr, spi_i, spi_r, /*local_is_initiator=*/false,
                                *ike_sa)) {
            OPENSSL_cleanse(skeyseed.data(), skeyseed.size());
            error = "failed deriving IKE SA keys";
            return false;
        }
        OPENSSL_cleanse(skeyseed.data(), skeyseed.size());

        std::vector<IkePayloadItem> auth_req_items;
        if (!receive_complete_ike_auth(io, *ike_sa, /*expect_response=*/false, auth_req_items,
                                       error)) {
            return false;
        }

        uint32_t peer_esp_spi = 0;
        if (!parse_and_verify_ike_auth_payloads(auth_req_items, /*from_initiator=*/true, init_req,
                                                nr, ike_sa->sk_pi, peer_esp_spi, error)) {
            return false;
        }

        const auto idr_body = encode_ike_id_body(cfg_.local_id);
        const auto resp_signed_octets =
            build_signed_octets(cfg_.profile, init_rsp, ni, ike_sa->sk_pr, idr_body);
        std::vector<uint8_t> auth_body;
        if (!compute_local_auth_body(cfg_, resp_signed_octets, auth_body)) {
            error = "failed computing local IKE_AUTH authenticator";
            return false;
        }

        const uint32_t local_esp_spi = random_nonzero_u32();
        std::vector<IkePayloadItem> auth_rsp_items;
        auth_rsp_items.push_back({kPayIdr, idr_body});
        append_local_cert_payloads(auth_rsp_items);
        auth_rsp_items.push_back({kPayAuth, std::move(auth_body)});
        auth_rsp_items.push_back({kPaySa, build_esp_sa_payload_body(cfg_, local_esp_spi)});
        auth_rsp_items.push_back({kPayTsi, build_full_range_ts_body()});
        auth_rsp_items.push_back({kPayTsr, build_full_range_ts_body()});

        std::vector<std::vector<uint8_t>> auth_rsp_frames;
        if (!seal_ike_encrypted_exchange(*ike_sa, kExchIkeAuth, /*is_response=*/true,
                                         /*msg_id=*/1, auth_rsp_items, auth_rsp_frames)) {
            error = "failed encrypting IKE_AUTH response";
            return false;
        }
        for (const auto& f : auth_rsp_frames) {
            if (!write_all(io, f, error)) {
                return false;
            }
        }

        auto child_sa = std::make_unique<ChildSaState>();
        if (!derive_child_sa_keys(ike_sa->sk_d, ni, nr, local_esp_spi, peer_esp_spi,
                                  /*local_initiated_exchange=*/false, *child_sa)) {
            error = "failed deriving Child SA ESP keys";
            return false;
        }

        ike_sa->next_tx_req_msg_id     = 0;
        ike_sa->expected_rx_req_msg_id = 2;
        {
            std::lock_guard<std::mutex> st_lock(state_mutex_);
            active_ike_   = std::move(ike_sa);
            active_child_ = std::move(child_sa);
            handshake_done_ = true;
        }
        return true;
    }

    bool check_ready_and_child_bounds_locked(std::string& error) const {
        if (!handshake_done_ || !active_ike_ || !active_child_) {
            error = "IPsec session is not established";
            return false;
        }
        const int64_t now = steady_now_ns();
        if (now >= active_child_->hard_rekey_deadline_ns ||
            active_child_->tx_packets >= kHardPacketLimit ||
            active_child_->rx_packets >= kHardPacketLimit) {
            error = "Child SA hard lifetime bound exceeded";
            return false;
        }
        return true;
    }

    bool check_ready_and_ike_bounds_locked(std::string& error) const {
        if (!handshake_done_ || !active_ike_ || !active_child_) {
            error = "IPsec session is not established";
            return false;
        }
        const int64_t now = steady_now_ns();
        if (now >= active_ike_->hard_rekey_deadline_ns ||
            active_ike_->tx_messages >= kHardPacketLimit ||
            active_ike_->rx_messages >= kHardPacketLimit) {
            error = "IKE SA hard lifetime bound exceeded";
            return false;
        }
        return true;
    }

    bool seal_esp_frame_locked(ChildSaState& sa,
                               uint8_t next_hdr,
                               std::span<const uint8_t> payload,
                               bool pad_short_control,
                               std::vector<uint8_t>& out_frame,
                               std::string& error) {
        if (sa.tx_seq >= 0xffffffffULL) {
            error = "ESP 32-bit sequence space exhausted";
            return false;
        }
        const uint32_t seq = static_cast<uint32_t>(++sa.tx_seq);
        const size_t align = is_aead_cipher(cfg_.cipher) ? 4 : 16;

        size_t min_pt_len = payload.size() + 2;
        if (pad_short_control && payload.size() < 60) {
            if (payload.size() == 9) {
                min_pt_len = is_aead_cipher(cfg_.cipher) ? 44 : 48;
            } else {
                min_pt_len = std::max<size_t>(min_pt_len, 64);
            }
        }
        const size_t rem = min_pt_len % align;
        const size_t pt_len = (rem == 0) ? min_pt_len : (min_pt_len + (align - rem));
        const size_t pad_len = pt_len - payload.size() - 2;
        if (pad_len > 255) {
            error = "ESP padding length exceeds 255";
            return false;
        }

        std::vector<uint8_t> pt(pt_len);
        if (!payload.empty()) {
            std::memcpy(pt.data(), payload.data(), payload.size());
        }
        // RFC 4303 §2.4 monotonic padding pattern: 1, 2, 3, ...
        for (size_t i = 0; i < pad_len; ++i) {
            pt[payload.size() + i] = static_cast<uint8_t>(i + 1);
        }
        pt[pt_len - 2] = static_cast<uint8_t>(pad_len);
        pt[pt_len - 1] = next_hdr;

        const size_t iv_len  = cipher_explicit_iv_len(cfg_.cipher);
        const size_t icv_len = 16;
        const size_t total_len = 2 + 4 + 4 + iv_len + pt_len + icv_len;
        if (total_len > kMaxRfc9329FrameLen) {
            OPENSSL_cleanse(pt.data(), pt.size());
            error = "ESP packet exceeds RFC 9329 frame limit";
            return false;
        }

        out_frame.assign(total_len, 0);
        put_be16(out_frame.data(), static_cast<uint16_t>(total_len));
        put_be32(out_frame.data() + 2, sa.outbound_spi);
        put_be32(out_frame.data() + 6, seq);
        uint8_t* iv_dst = out_frame.data() + 10;

        bool ok = false;
        if (is_aead_cipher(cfg_.cipher)) {
            const uint64_t explicit_iv = sa.tx_crypto.iv_base ^ (++sa.tx_crypto.iv_counter);
            put_be64(iv_dst, explicit_iv);

            std::array<uint8_t, 12> nonce{};
            std::memcpy(nonce.data(), sa.tx_crypto.salt.data(), 4);
            std::memcpy(nonce.data() + 4, iv_dst, 8);

            const std::span<const uint8_t> key(sa.tx_crypto.enc_key.data(),
                                               sa.tx_crypto.enc_key_len);
            const std::span<const uint8_t> aad(out_frame.data() + 2, 8);  // SPI || Seq
            std::span<uint8_t> ct_and_tag(iv_dst + 8, pt_len + 16);
            ok = aead_seal_bssl(cfg_.cipher, key, nonce, aad, pt, ct_and_tag);
        } else {
            RAND_bytes(iv_dst, 16);
            uint8_t* ct_dst = iv_dst + 16;
            ok = gm::sm4_cbc_encrypt(
                std::span<const uint8_t, 16>(sa.tx_crypto.enc_key.data(), 16),
                std::span<const uint8_t, 16>(iv_dst, 16),
                pt,
                std::span<uint8_t>(ct_dst, pt_len));
            if (ok) {
                const auto full_mac = gm::hmac_sm3(
                    sa.tx_crypto.integ_key,
                    std::span<const uint8_t>(out_frame.data() + 2, 8 + 16 + pt_len));
                std::memcpy(ct_dst + pt_len, full_mac.data(), 16);
            }
        }
        OPENSSL_cleanse(pt.data(), pt.size());
        if (!ok) {
            error = "ESP encryption failed";
            return false;
        }
        ++sa.tx_packets;
        return true;
    }

    bool open_esp_frame_locked(std::span<const uint8_t> esp_pkt,
                               uint32_t spi,
                               IpsecDecodedFrame& out,
                               std::string& error) {
        ChildSaState* sa = nullptr;
        if (active_child_ && active_child_->inbound_spi == spi) {
            sa = active_child_.get();
        } else if (previous_child_ && previous_child_->inbound_spi == spi) {
            sa = previous_child_.get();
        } else {
            error = "unknown inbound ESP SPI";
            return false;
        }

        const int64_t now = steady_now_ns();
        if (now >= sa->hard_rekey_deadline_ns || sa->rx_packets >= kHardPacketLimit) {
            error = "inbound Child SA hard lifetime bound exceeded";
            return false;
        }

        const size_t iv_len  = cipher_explicit_iv_len(cfg_.cipher);
        const size_t icv_len = 16;
        if (esp_pkt.size() < 8 + iv_len + 2 + icv_len) {
            error = "truncated ESP packet";
            return false;
        }
        const uint32_t seq = get_be32(esp_pkt.data() + 4);
        if (!anti_replay_accept_check(*sa, seq)) {
            error = "ESP packet rejected by 64-packet anti-replay window";
            return false;
        }

        std::vector<uint8_t> pt;
        const uint8_t* iv_ptr = esp_pkt.data() + 8;
        if (is_aead_cipher(cfg_.cipher)) {
            const size_t ct_tag_len = esp_pkt.size() - 16;
            const size_t pt_len     = ct_tag_len - 16;
            if ((pt_len % 4) != 0 || pt_len < 2) {
                error = "unaligned AEAD ESP ciphertext";
                return false;
            }
            std::array<uint8_t, 12> nonce{};
            std::memcpy(nonce.data(), sa->rx_crypto.salt.data(), 4);
            std::memcpy(nonce.data() + 4, iv_ptr, 8);
            pt.resize(pt_len);
            const std::span<const uint8_t> key(sa->rx_crypto.enc_key.data(),
                                               sa->rx_crypto.enc_key_len);
            if (!aead_open_bssl(cfg_.cipher, key, nonce, esp_pkt.first(8),
                                esp_pkt.subspan(16), pt)) {
                error = "ESP AEAD authentication failed";
                return false;
            }
        } else {
            const size_t covered = esp_pkt.size() - icv_len;
            const size_t ct_len  = covered - 24;
            if (ct_len < 16 || (ct_len % 16) != 0) {
                error = "unaligned SM4-CBC ESP ciphertext";
                return false;
            }
            const auto full_mac = gm::hmac_sm3(sa->rx_crypto.integ_key, esp_pkt.first(covered));
            if (CRYPTO_memcmp(full_mac.data(), esp_pkt.data() + covered, icv_len) != 0) {
                error = "ESP HMAC-SM3 authentication failed";
                return false;
            }
            pt.resize(ct_len);
            if (!gm::sm4_cbc_decrypt(
                    std::span<const uint8_t, 16>(sa->rx_crypto.enc_key.data(), 16),
                    std::span<const uint8_t, 16>(iv_ptr, 16),
                    std::span<const uint8_t>(iv_ptr + 16, ct_len),
                    pt)) {
                error = "ESP SM4-CBC decryption failed";
                return false;
            }
        }

        anti_replay_commit(*sa, seq);
        ++sa->rx_packets;
        last_rx_authenticated_ns_.store(now, std::memory_order_release);

        const uint8_t pad_len  = pt[pt.size() - 2];
        const uint8_t next_hdr = pt[pt.size() - 1];
        if (static_cast<size_t>(pad_len) + 2 > pt.size()) {
            OPENSSL_cleanse(pt.data(), pt.size());
            error = "invalid ESP Pad Length";
            return false;
        }
        const size_t pay_len = pt.size() - 2 - static_cast<size_t>(pad_len);
        // Verify RFC 4303 §2.4 monotonic padding pattern: 1, 2, ..., PadLen
        for (size_t i = 0; i < pad_len; ++i) {
            if (pt[pay_len + i] != static_cast<uint8_t>(i + 1)) {
                OPENSSL_cleanse(pt.data(), pt.size());
                error = "invalid RFC 4303 ESP padding bytes";
                return false;
            }
        }

        if (next_hdr == kEspNextDummy) {
            OPENSSL_cleanse(pt.data(), pt.size());
            out.kind = IpsecRxKind::IkeControl;
            out.payload.clear();
            return true;
        }
        if (next_hdr == kEspNextIpv4) {
            if (pay_len < 20 || (pt[0] >> 4) != 4 ||
                static_cast<size_t>(pt[0] & 0x0f) * 4 < 20 ||
                get_be16(pt.data() + 2) != pay_len) {
                OPENSSL_cleanse(pt.data(), pt.size());
                error = "malformed inner IPv4 packet inside ESP";
                return false;
            }
            out.kind = IpsecRxKind::Ipv4Packet;
            out.payload.assign(pt.begin(), pt.begin() + static_cast<std::ptrdiff_t>(pay_len));
            OPENSSL_cleanse(pt.data(), pt.size());
            return true;
        }
        if (next_hdr == kEspNextIpv6) {
            if (pay_len < 40 || (pt[0] >> 4) != 6 ||
                static_cast<size_t>(40) + get_be16(pt.data() + 4) != pay_len) {
                OPENSSL_cleanse(pt.data(), pt.size());
                error = "malformed inner IPv6 packet inside ESP";
                return false;
            }
            out.kind = IpsecRxKind::Ipv6Packet;
            out.payload.assign(pt.begin(), pt.begin() + static_cast<std::ptrdiff_t>(pay_len));
            OPENSSL_cleanse(pt.data(), pt.size());
            return true;
        }
        if (next_hdr == kEspNextControl) {
            if (pay_len == 0) {
                OPENSSL_cleanse(pt.data(), pt.size());
                error = "empty Nitrogen control record inside ESP";
                return false;
            }
            out.kind = IpsecRxKind::ControlRecord;
            out.payload.assign(pt.begin(), pt.begin() + static_cast<std::ptrdiff_t>(pay_len));
            OPENSSL_cleanse(pt.data(), pt.size());
            return true;
        }

        OPENSSL_cleanse(pt.data(), pt.size());
        error = "unsupported ESP Next Header protocol";
        return false;
    }

    bool emit_dpd_request_locked(int64_t sent_ns,
                                 std::vector<std::vector<uint8_t>>& out_frames,
                                 std::string& error) {
        const uint32_t msg_id = active_ike_->next_tx_req_msg_id++;
        if (!seal_ike_encrypted_exchange(*active_ike_, kExchInformational, /*is_response=*/false,
                                         msg_id, {}, out_frames)) {
            error = "failed sealing INFORMATIONAL DPD probe";
            return false;
        }
        pending_exchange_   = PendingExchangeKind::Dpd;
        pending_req_msg_id_ = msg_id;
        pending_ike_spi_i_  = active_ike_->spi_i;
        pending_ike_spi_r_  = active_ike_->spi_r;
        pending_dpd_sent_ns_.store(sent_ns, std::memory_order_relaxed);
        pending_dpd_.store(true, std::memory_order_release);
        return true;
    }

    bool initiate_child_rekey_locked(std::vector<std::vector<uint8_t>>& out_frames,
                                     std::string& error) {
        pending_child_local_spi_ = random_nonzero_u32();
        while (pending_child_local_spi_ == active_child_->inbound_spi) {
            pending_child_local_spi_ = random_nonzero_u32();
        }
        RAND_bytes(pending_local_nonce_.data(), pending_local_nonce_.size());
        pending_collision_lost_ = false;

        uint8_t old_spi_be[4];
        put_be32(old_spi_be, active_child_->inbound_spi);

        std::vector<IkePayloadItem> items;
        items.push_back({kPayNotify, build_notify_payload_body(kProtoEsp, old_spi_be,
                                                               kNotifyRekeySa)});
        items.push_back({kPaySa, build_esp_sa_payload_body(cfg_, pending_child_local_spi_)});
        items.push_back({kPayNonce, std::vector<uint8_t>(pending_local_nonce_.begin(),
                                                         pending_local_nonce_.end())});
        items.push_back({kPayTsi, build_full_range_ts_body()});
        items.push_back({kPayTsr, build_full_range_ts_body()});

        const uint32_t msg_id = active_ike_->next_tx_req_msg_id++;
        if (!seal_ike_encrypted_exchange(*active_ike_, kExchCreateChildSa, /*is_response=*/false,
                                         msg_id, items, out_frames)) {
            error = "failed sealing Child SA CREATE_CHILD_SA request";
            return false;
        }
        pending_exchange_   = PendingExchangeKind::ChildRekey;
        pending_req_msg_id_ = msg_id;
        pending_ike_spi_i_  = active_ike_->spi_i;
        pending_ike_spi_r_  = active_ike_->spi_r;
        return true;
    }

    bool initiate_ike_rekey_locked(std::vector<std::vector<uint8_t>>& out_frames,
                                   std::string& error) {
        pending_new_ike_spi_i_ = random_nonzero_spi8();
        if (!generate_dh_keypair(cfg_.dh_group, pending_ike_dh_)) {
            error = "failed generating DH key pair for IKE SA rekey";
            return false;
        }
        RAND_bytes(pending_local_nonce_.data(), pending_local_nonce_.size());
        pending_collision_lost_ = false;

        std::vector<IkePayloadItem> items;
        items.push_back({kPaySa, build_ike_sa_payload_body(cfg_, pending_new_ike_spi_i_)});
        items.push_back({kPayNonce, std::vector<uint8_t>(pending_local_nonce_.begin(),
                                                         pending_local_nonce_.end())});
        items.push_back({kPayKe, build_ke_payload_body(cfg_, pending_ike_dh_.pub_wire)});

        const uint32_t msg_id = active_ike_->next_tx_req_msg_id++;
        if (!seal_ike_encrypted_exchange(*active_ike_, kExchCreateChildSa, /*is_response=*/false,
                                         msg_id, items, out_frames)) {
            error = "failed sealing IKE SA CREATE_CHILD_SA request";
            return false;
        }
        pending_exchange_   = PendingExchangeKind::IkeRekey;
        pending_req_msg_id_ = msg_id;
        pending_ike_spi_i_  = active_ike_->spi_i;
        pending_ike_spi_r_  = active_ike_->spi_r;
        return true;
    }

    bool emit_esp_delete_locked(uint32_t old_inbound_spi,
                                std::vector<std::vector<uint8_t>>& out_frames,
                                std::string& error) {
        std::vector<uint8_t> del_body;
        del_body.reserve(8);
        del_body.push_back(kProtoEsp);
        del_body.push_back(4);
        append_be16(del_body, 1);
        append_be32(del_body, old_inbound_spi);

        const uint32_t msg_id = active_ike_->next_tx_req_msg_id++;
        std::vector<std::vector<uint8_t>> frames;
        if (!seal_ike_encrypted_exchange(*active_ike_, kExchInformational, /*is_response=*/false,
                                         msg_id, {{kPayDelete, std::move(del_body)}}, frames)) {
            error = "failed sealing INFORMATIONAL Child SA DELETE";
            return false;
        }
        for (auto& f : frames) {
            out_frames.push_back(std::move(f));
        }
        pending_exchange_   = PendingExchangeKind::DeleteSa;
        pending_req_msg_id_ = msg_id;
        pending_ike_spi_i_  = active_ike_->spi_i;
        pending_ike_spi_r_  = active_ike_->spi_r;
        return true;
    }

    bool emit_ike_delete_on_sa_locked(IkeSaState& target_sa,
                                      std::vector<std::vector<uint8_t>>& out_frames,
                                      std::string& error) {
        // RFC 7296 §3.11: Protocol ID = 1 (IKE), SPI Size = 0, Num SPIs = 0
        std::vector<uint8_t> del_body = {kProtoIke, 0, 0, 0};
        const uint32_t msg_id = target_sa.next_tx_req_msg_id++;
        std::vector<std::vector<uint8_t>> frames;
        if (!seal_ike_encrypted_exchange(target_sa, kExchInformational, /*is_response=*/false,
                                         msg_id, {{kPayDelete, std::move(del_body)}}, frames)) {
            error = "failed sealing INFORMATIONAL IKE SA DELETE";
            return false;
        }
        for (auto& f : frames) {
            out_frames.push_back(std::move(f));
        }
        return true;
    }

    bool handle_post_handshake_ike_locked(std::span<const uint8_t> ike_msg,
                                          std::vector<std::vector<uint8_t>>& out_replies,
                                          std::string& error) {
        if (ike_msg.size() < 28) {
            error = "truncated IKEv2 message";
            return false;
        }

        IkeSaState* sa = nullptr;
        bool on_previous_ike = false;
        if (active_ike_ && ct_equal(ike_msg.first(8), active_ike_->spi_i) &&
            ct_equal(ike_msg.subspan(8, 8), active_ike_->spi_r)) {
            sa = active_ike_.get();
        } else if (previous_ike_ && ct_equal(ike_msg.first(8), previous_ike_->spi_i) &&
                   ct_equal(ike_msg.subspan(8, 8), previous_ike_->spi_r)) {
            sa = previous_ike_.get();
            on_previous_ike = true;
        } else {
            error = "unknown IKE SA SPIs";
            return false;
        }

        uint8_t exch = 0;
        uint8_t flags = 0;
        uint32_t msg_id = 0;
        std::vector<IkePayloadItem> items;
        const auto res = open_ike_encrypted_frame(*sa, ike_msg, exch, flags, msg_id, items);
        if (res == OpenIkeResult::Invalid) {
            error = "post-handshake IKE message authentication failed";
            return false;
        }
        if (res == OpenIkeResult::FragmentStored) {
            return true;
        }

        const bool is_response = (flags & kFlagResponse) != 0;
        if (is_response) {
            return handle_ike_response_locked(*sa, on_previous_ike, exch, msg_id, items,
                                              out_replies, error);
        }
        return handle_ike_request_locked(*sa, on_previous_ike, exch, msg_id, items,
                                         out_replies, error);
    }

    bool handle_ike_request_locked(IkeSaState& sa,
                                   bool on_previous_ike,
                                   uint8_t exch,
                                   uint32_t msg_id,
                                   const std::vector<IkePayloadItem>& items,
                                   std::vector<std::vector<uint8_t>>& out_replies,
                                   std::string& error) {
        if (msg_id != sa.expected_rx_req_msg_id) {
            error = "unexpected inbound IKE request Message ID";
            return false;
        }
        ++sa.expected_rx_req_msg_id;

        if (exch == kExchInformational) {
            std::vector<IkePayloadItem> resp_items;
            bool retire_prev_ike = false;
            for (const auto& it : items) {
                if (it.type != kPayDelete) {
                    continue;
                }
                if (it.body.size() < 4) {
                    error = "malformed DELETE payload";
                    return false;
                }
                const uint8_t proto    = it.body[0];
                const uint8_t spi_size = it.body[1];
                const uint16_t count   = get_be16(it.body.data() + 2);
                if (it.body.size() != 4 + static_cast<size_t>(spi_size) * count) {
                    error = "invalid DELETE SPI list length";
                    return false;
                }
                if (proto == kProtoIke && spi_size == 0) {
                    if (on_previous_ike) {
                        retire_prev_ike = true;
                    }
                } else if (proto == kProtoEsp && spi_size == 4) {
                    std::vector<uint32_t> reply_spis;
                    for (uint16_t i = 0; i < count; ++i) {
                        const uint32_t peer_del_spi = get_be32(it.body.data() + 4 + i * 4);
                        if (previous_child_ && previous_child_->outbound_spi == peer_del_spi) {
                            reply_spis.push_back(previous_child_->inbound_spi);
                            previous_child_.reset();
                        }
                    }
                    if (!reply_spis.empty()) {
                        std::vector<uint8_t> dbody;
                        dbody.push_back(kProtoEsp);
                        dbody.push_back(4);
                        append_be16(dbody, static_cast<uint16_t>(reply_spis.size()));
                        for (uint32_t s : reply_spis) {
                            append_be32(dbody, s);
                        }
                        resp_items.push_back({kPayDelete, std::move(dbody)});
                    }
                }
            }
            if (!seal_ike_encrypted_exchange(sa, kExchInformational, /*is_response=*/true,
                                             msg_id, resp_items, out_replies)) {
                error = "failed sealing INFORMATIONAL response";
                return false;
            }
            if (retire_prev_ike) {
                previous_ike_.reset();
            }
            return true;
        }

        if (exch != kExchCreateChildSa || on_previous_ike) {
            error = "unsupported inbound IKE request exchange";
            return false;
        }

        // Distinguish IKE SA rekey (`Protocol ID = 1`, `SPI Size = 8`) from Child SA rekey (`Protocol ID = 3`, `SPI Size = 4`)
        const IkePayloadItem* sa_item = nullptr;
        for (const auto& it : items) {
            if (it.type == kPaySa) {
                sa_item = &it;
                break;
            }
        }
        if (!sa_item || sa_item->body.size() < 8) {
            error = "missing SA payload in CREATE_CHILD_SA request";
            return false;
        }
        const uint8_t proto_id = sa_item->body[5];
        if (proto_id == kProtoEsp) {
            return handle_inbound_child_rekey_req_locked(sa, msg_id, items, out_replies, error);
        }
        if (proto_id == kProtoIke) {
            return handle_inbound_ike_rekey_req_locked(sa, msg_id, items, out_replies, error);
        }
        error = "invalid SA Protocol ID in CREATE_CHILD_SA";
        return false;
    }

    bool handle_inbound_child_rekey_req_locked(IkeSaState& sa,
                                               uint32_t msg_id,
                                               const std::vector<IkePayloadItem>& items,
                                               std::vector<std::vector<uint8_t>>& out_replies,
                                               std::string& error) {
        std::optional<uint32_t> peer_new_spi;
        std::optional<std::array<uint8_t, 32>> ni;
        bool saw_tsi = false;
        bool saw_tsr = false;

        for (const auto& it : items) {
            if (it.type == kPaySa) {
                std::vector<uint8_t> spi_bytes;
                if (peer_new_spi.has_value() ||
                    !validate_sa_payload_body(cfg_, kProtoEsp, 4, it.body, spi_bytes)) {
                    error = "invalid ESP SA in CREATE_CHILD_SA";
                    return false;
                }
                const uint32_t s = get_be32(spi_bytes.data());
                if (s == 0) {
                    error = "zero ESP SPI in CREATE_CHILD_SA";
                    return false;
                }
                peer_new_spi = s;
            } else if (it.type == kPayNonce) {
                if (ni.has_value() || it.body.size() != 32) {
                    error = "invalid Nonce in CREATE_CHILD_SA";
                    return false;
                }
                std::array<uint8_t, 32> n{};
                std::memcpy(n.data(), it.body.data(), 32);
                ni = n;
            } else if (it.type == kPayTsi) {
                if (saw_tsi || !validate_full_range_ts_body(it.body)) {
                    error = "invalid TSi in CREATE_CHILD_SA";
                    return false;
                }
                saw_tsi = true;
            } else if (it.type == kPayTsr) {
                if (saw_tsr || !validate_full_range_ts_body(it.body)) {
                    error = "invalid TSr in CREATE_CHILD_SA";
                    return false;
                }
                saw_tsr = true;
            }
        }
        if (!peer_new_spi || !ni || !saw_tsi || !saw_tsr) {
            error = "incomplete Child SA CREATE_CHILD_SA request";
            return false;
        }

        uint32_t local_new_spi = random_nonzero_u32();
        while (active_child_ && local_new_spi == active_child_->inbound_spi) {
            local_new_spi = random_nonzero_u32();
        }
        std::array<uint8_t, 32> nr{};
        RAND_bytes(nr.data(), nr.size());

        auto cand_child = std::make_unique<ChildSaState>();
        if (!derive_child_sa_keys(sa.sk_d, *ni, nr, local_new_spi, *peer_new_spi,
                                  /*local_initiated_exchange=*/false, *cand_child)) {
            error = "failed deriving rekeyed Child SA keys";
            return false;
        }

        std::vector<IkePayloadItem> rsp_items;
        rsp_items.push_back({kPaySa, build_esp_sa_payload_body(cfg_, local_new_spi)});
        rsp_items.push_back({kPayNonce, std::vector<uint8_t>(nr.begin(), nr.end())});
        rsp_items.push_back({kPayTsi, build_full_range_ts_body()});
        rsp_items.push_back({kPayTsr, build_full_range_ts_body()});
        if (!seal_ike_encrypted_exchange(sa, kExchCreateChildSa, /*is_response=*/true,
                                         msg_id, rsp_items, out_replies)) {
            error = "failed sealing Child SA CREATE_CHILD_SA response";
            return false;
        }

        // RFC 7296 §2.8.1 simultaneous Child SA rekey tie-break
        if (pending_exchange_ == PendingExchangeKind::ChildRekey) {
            const auto& min_peer = (compare_nonce32(*ni, nr) < 0) ? *ni : nr;
            if (compare_nonce32(pending_local_nonce_, min_peer) < 0) {
                // Our in-flight request has the lowest nonce so far -> peer's exchange wins!
                pending_collision_lost_ = true;
                previous_child_ = std::move(active_child_);
                active_child_   = std::move(cand_child);
            } else {
                // Keep peer's candidate in `collision_peer_child_` until our response arrives to compare 4th nonce
                collision_peer_min_nonce_ = min_peer;
                collision_peer_child_     = std::move(cand_child);
            }
            return true;
        }

        previous_child_ = std::move(active_child_);
        active_child_   = std::move(cand_child);
        return true;
    }

    bool handle_inbound_ike_rekey_req_locked(IkeSaState& sa,
                                             uint32_t msg_id,
                                             const std::vector<IkePayloadItem>& items,
                                             std::vector<std::vector<uint8_t>>& out_replies,
                                             std::string& error) {
        std::optional<std::array<uint8_t, 8>> peer_new_spi_i;
        std::optional<std::array<uint8_t, 32>> ni;
        std::vector<uint8_t> peer_ke;

        for (const auto& it : items) {
            if (it.type == kPaySa) {
                std::vector<uint8_t> spi_bytes;
                if (peer_new_spi_i.has_value() ||
                    !validate_sa_payload_body(cfg_, kProtoIke, 8, it.body, spi_bytes)) {
                    error = "invalid IKE SA proposal in CREATE_CHILD_SA";
                    return false;
                }
                std::array<uint8_t, 8> s{};
                std::memcpy(s.data(), spi_bytes.data(), 8);
                if (is_all_zero(s)) {
                    error = "zero IKE SPI in CREATE_CHILD_SA";
                    return false;
                }
                peer_new_spi_i = s;
            } else if (it.type == kPayNonce) {
                if (ni.has_value() || it.body.size() != 32) {
                    error = "invalid Nonce in IKE SA CREATE_CHILD_SA";
                    return false;
                }
                std::array<uint8_t, 32> n{};
                std::memcpy(n.data(), it.body.data(), 32);
                ni = n;
            } else if (it.type == kPayKe) {
                if (!peer_ke.empty() || it.body.size() < 4 ||
                    get_be16(it.body.data()) != dh_wire_transform_id(cfg_) ||
                    get_be16(it.body.data() + 2) != 0) {
                    error = "invalid KE in IKE SA CREATE_CHILD_SA";
                    return false;
                }
                peer_ke.assign(it.body.begin() + 4, it.body.end());
            }
        }
        if (!peer_new_spi_i || !ni || peer_ke.empty()) {
            error = "incomplete IKE SA CREATE_CHILD_SA request";
            return false;
        }

        EphemeralDhPair dh;
        if (!generate_dh_keypair(cfg_.dh_group, dh)) {
            error = "failed generating DH key pair for IKE SA rekey response";
            return false;
        }
        std::array<uint8_t, 32> dh_shared{};
        if (!compute_dh_shared_secret(dh, peer_ke, dh_shared)) {
            error = "IKE SA CREATE_CHILD_SA DH computation failed";
            return false;
        }

        const auto new_spi_r = random_nonzero_spi8();
        std::array<uint8_t, 32> nr{};
        RAND_bytes(nr.data(), nr.size());

        std::vector<uint8_t> seed;
        seed.reserve(32 + 64);
        seed.insert(seed.end(), dh_shared.begin(), dh_shared.end());
        seed.insert(seed.end(), ni->begin(), ni->end());
        seed.insert(seed.end(), nr.begin(), nr.end());
        auto new_skeyseed = prf_eval(cfg_.profile, sa.sk_d, seed);
        OPENSSL_cleanse(dh_shared.data(), dh_shared.size());
        OPENSSL_cleanse(seed.data(), seed.size());

        auto new_ike = std::make_unique<IkeSaState>();
        if (!derive_ike_sa_keys(new_skeyseed, *ni, nr, *peer_new_spi_i, new_spi_r,
                                /*local_is_initiator=*/false, *new_ike)) {
            OPENSSL_cleanse(new_skeyseed.data(), new_skeyseed.size());
            error = "failed deriving rekeyed IKE SA keys";
            return false;
        }
        OPENSSL_cleanse(new_skeyseed.data(), new_skeyseed.size());

        std::vector<IkePayloadItem> rsp_items;
        rsp_items.push_back({kPaySa, build_ike_sa_payload_body(cfg_, new_spi_r)});
        rsp_items.push_back({kPayNonce, std::vector<uint8_t>(nr.begin(), nr.end())});
        rsp_items.push_back({kPayKe, build_ke_payload_body(cfg_, dh.pub_wire)});
        if (!seal_ike_encrypted_exchange(sa, kExchCreateChildSa, /*is_response=*/true,
                                         msg_id, rsp_items, out_replies)) {
            error = "failed sealing IKE SA CREATE_CHILD_SA response";
            return false;
        }

        if (pending_exchange_ == PendingExchangeKind::IkeRekey) {
            const auto& min_peer = (compare_nonce32(*ni, nr) < 0) ? *ni : nr;
            if (compare_nonce32(pending_local_nonce_, min_peer) < 0) {
                pending_collision_lost_ = true;
                previous_ike_ = std::move(active_ike_);
                active_ike_   = std::move(new_ike);
            } else {
                collision_peer_min_nonce_ = min_peer;
                collision_peer_ike_       = std::move(new_ike);
            }
            return true;
        }

        previous_ike_ = std::move(active_ike_);
        active_ike_   = std::move(new_ike);
        return true;
    }

    bool handle_ike_response_locked(IkeSaState& sa,
                                    bool on_previous_ike,
                                    uint8_t exch,
                                    uint32_t msg_id,
                                    const std::vector<IkePayloadItem>& items,
                                    std::vector<std::vector<uint8_t>>& out_replies,
                                    std::string& error) {
        if (on_previous_ike && exch == kExchInformational) {
            previous_ike_.reset();
            return true;
        }
        if (pending_exchange_ == PendingExchangeKind::None || msg_id != pending_req_msg_id_ ||
            !ct_equal(sa.spi_i, pending_ike_spi_i_) || !ct_equal(sa.spi_r, pending_ike_spi_r_)) {
            error = "unexpected IKE response Message ID";
            return false;
        }

        const PendingExchangeKind completed = pending_exchange_;
        pending_exchange_ = PendingExchangeKind::None;

        if (completed == PendingExchangeKind::Dpd) {
            if (exch != kExchInformational) {
                error = "mismatched exchange type for DPD response";
                return false;
            }
            const int64_t now = steady_now_ns();
            const int64_t sent = pending_dpd_sent_ns_.load(std::memory_order_relaxed);
            const int64_t rtt_ns = std::max<int64_t>(1000, now - sent);
            const uint64_t rtt_us = static_cast<uint64_t>(rtt_ns / 1000);
            last_dpd_rtt_us_.store(
                static_cast<uint32_t>(std::min<uint64_t>(rtt_us, 0xffffffffULL)),
                std::memory_order_release);
            pending_dpd_.store(false, std::memory_order_release);
            return true;
        }

        if (completed == PendingExchangeKind::DeleteSa) {
            if (exch != kExchInformational) {
                error = "mismatched exchange type for DELETE response";
                return false;
            }
            previous_child_.reset();
            if (queued_dpd_) {
                queued_dpd_ = false;
                if (!emit_dpd_request_locked(
                        pending_dpd_sent_ns_.load(std::memory_order_relaxed), out_replies, error)) {
                    return false;
                }
            }
            return true;
        }

        if (exch != kExchCreateChildSa) {
            error = "mismatched exchange type for CREATE_CHILD_SA response";
            return false;
        }

        if (completed == PendingExchangeKind::ChildRekey) {
            std::optional<uint32_t> peer_new_spi;
            std::optional<std::array<uint8_t, 32>> nr;
            bool saw_tsi = false;
            bool saw_tsr = false;
            for (const auto& it : items) {
                if (it.type == kPaySa) {
                    std::vector<uint8_t> spi_bytes;
                    if (peer_new_spi.has_value() ||
                        !validate_sa_payload_body(cfg_, kProtoEsp, 4, it.body, spi_bytes)) {
                        error = "invalid ESP SA in CREATE_CHILD_SA response";
                        return false;
                    }
                    const uint32_t s = get_be32(spi_bytes.data());
                    if (s == 0) {
                        error = "zero ESP SPI in CREATE_CHILD_SA response";
                        return false;
                    }
                    peer_new_spi = s;
                } else if (it.type == kPayNonce) {
                    if (nr.has_value() || it.body.size() != 32) {
                        error = "invalid Nonce in CREATE_CHILD_SA response";
                        return false;
                    }
                    std::array<uint8_t, 32> n{};
                    std::memcpy(n.data(), it.body.data(), 32);
                    nr = n;
                } else if (it.type == kPayTsi) {
                    saw_tsi = validate_full_range_ts_body(it.body);
                } else if (it.type == kPayTsr) {
                    saw_tsr = validate_full_range_ts_body(it.body);
                }
            }
            if (!peer_new_spi || !nr || !saw_tsi || !saw_tsr) {
                error = "incomplete Child SA CREATE_CHILD_SA response";
                return false;
            }

            auto our_child = std::make_unique<ChildSaState>();
            if (!derive_child_sa_keys(sa.sk_d, pending_local_nonce_, *nr,
                                      pending_child_local_spi_, *peer_new_spi,
                                      /*local_initiated_exchange=*/true, *our_child)) {
                error = "failed deriving rekeyed Child SA keys";
                return false;
            }

            if (pending_collision_lost_) {
                pending_collision_lost_ = false;
                return emit_esp_delete_locked(our_child->inbound_spi, out_replies, error);
            }
            if (collision_peer_child_) {
                const auto& min_ours =
                    (compare_nonce32(pending_local_nonce_, *nr) < 0) ? pending_local_nonce_ : *nr;
                if (compare_nonce32(min_ours, collision_peer_min_nonce_) < 0) {
                    // Our exchange had the lowest of the 4 nonces -> peer's Child SA wins!
                    previous_child_ = std::move(active_child_);
                    active_child_   = std::move(collision_peer_child_);
                    return emit_esp_delete_locked(our_child->inbound_spi, out_replies, error);
                }
                collision_peer_child_.reset();
            }

            const uint32_t old_inbound_spi = active_child_->inbound_spi;
            previous_child_ = std::move(active_child_);
            active_child_   = std::move(our_child);
            return emit_esp_delete_locked(old_inbound_spi, out_replies, error);
        }

        if (completed == PendingExchangeKind::IkeRekey) {
            std::optional<std::array<uint8_t, 8>> peer_new_spi_r;
            std::optional<std::array<uint8_t, 32>> nr;
            std::vector<uint8_t> peer_ke;
            for (const auto& it : items) {
                if (it.type == kPaySa) {
                    std::vector<uint8_t> spi_bytes;
                    if (peer_new_spi_r.has_value() ||
                        !validate_sa_payload_body(cfg_, kProtoIke, 8, it.body, spi_bytes)) {
                        error = "invalid IKE SA in CREATE_CHILD_SA response";
                        return false;
                    }
                    std::array<uint8_t, 8> s{};
                    std::memcpy(s.data(), spi_bytes.data(), 8);
                    if (is_all_zero(s)) {
                        error = "zero IKE SPI in CREATE_CHILD_SA response";
                        return false;
                    }
                    peer_new_spi_r = s;
                } else if (it.type == kPayNonce) {
                    if (nr.has_value() || it.body.size() != 32) {
                        error = "invalid Nonce in IKE SA CREATE_CHILD_SA response";
                        return false;
                    }
                    std::array<uint8_t, 32> n{};
                    std::memcpy(n.data(), it.body.data(), 32);
                    nr = n;
                } else if (it.type == kPayKe) {
                    if (!peer_ke.empty() || it.body.size() < 4 ||
                        get_be16(it.body.data()) != dh_wire_transform_id(cfg_) ||
                        get_be16(it.body.data() + 2) != 0) {
                        error = "invalid KE in IKE SA CREATE_CHILD_SA response";
                        return false;
                    }
                    peer_ke.assign(it.body.begin() + 4, it.body.end());
                }
            }
            if (!peer_new_spi_r || !nr || peer_ke.empty()) {
                error = "incomplete IKE SA CREATE_CHILD_SA response";
                return false;
            }

            std::array<uint8_t, 32> dh_shared{};
            if (!compute_dh_shared_secret(pending_ike_dh_, peer_ke, dh_shared)) {
                error = "IKE SA rekey DH computation failed";
                return false;
            }
            std::vector<uint8_t> seed;
            seed.reserve(96);
            seed.insert(seed.end(), dh_shared.begin(), dh_shared.end());
            seed.insert(seed.end(), pending_local_nonce_.begin(), pending_local_nonce_.end());
            seed.insert(seed.end(), nr->begin(), nr->end());
            auto new_skeyseed = prf_eval(cfg_.profile, sa.sk_d, seed);
            OPENSSL_cleanse(dh_shared.data(), dh_shared.size());
            OPENSSL_cleanse(seed.data(), seed.size());

            auto our_new_ike = std::make_unique<IkeSaState>();
            if (!derive_ike_sa_keys(new_skeyseed, pending_local_nonce_, *nr,
                                    pending_new_ike_spi_i_, *peer_new_spi_r,
                                    /*local_is_initiator=*/true, *our_new_ike)) {
                OPENSSL_cleanse(new_skeyseed.data(), new_skeyseed.size());
                error = "failed deriving rekeyed IKE SA keys";
                return false;
            }
            OPENSSL_cleanse(new_skeyseed.data(), new_skeyseed.size());

            if (pending_collision_lost_) {
                pending_collision_lost_ = false;
                return emit_ike_delete_on_sa_locked(*our_new_ike, out_replies, error);
            }
            if (collision_peer_ike_) {
                const auto& min_ours =
                    (compare_nonce32(pending_local_nonce_, *nr) < 0) ? pending_local_nonce_ : *nr;
                if (compare_nonce32(min_ours, collision_peer_min_nonce_) < 0) {
                    previous_ike_ = std::move(active_ike_);
                    active_ike_   = std::move(collision_peer_ike_);
                    return emit_ike_delete_on_sa_locked(*our_new_ike, out_replies, error);
                }
                collision_peer_ike_.reset();
            }

            // Retire superseded IKE SA via INFORMATIONAL DELETE on the old IKE SA before switching
            if (!emit_ike_delete_on_sa_locked(*active_ike_, out_replies, error)) {
                return false;
            }
            previous_ike_ = std::move(active_ike_);
            active_ike_   = std::move(our_new_ike);

            if (queued_dpd_) {
                queued_dpd_ = false;
                if (!emit_dpd_request_locked(
                        pending_dpd_sent_ns_.load(std::memory_order_relaxed), out_replies, error)) {
                    return false;
                }
            }
            return true;
        }
        return true;
    }

    IpsecLinkConfig cfg_;
    bool is_dialer_{false};
    bool peer_supports_frag_{false};

    mutable std::mutex rx_io_mutex_;
    mutable std::mutex tx_io_mutex_;
    mutable std::mutex state_mutex_;

    bool handshake_done_{false};
    std::unique_ptr<IkeSaState> active_ike_;
    std::unique_ptr<IkeSaState> previous_ike_;
    std::unique_ptr<ChildSaState> active_child_;
    std::unique_ptr<ChildSaState> previous_child_;

    PendingExchangeKind pending_exchange_{PendingExchangeKind::None};
    uint32_t pending_req_msg_id_{0};
    std::array<uint8_t, 8> pending_ike_spi_i_{};
    std::array<uint8_t, 8> pending_ike_spi_r_{};
    uint32_t pending_child_local_spi_{0};
    std::array<uint8_t, 8> pending_new_ike_spi_i_{};
    std::array<uint8_t, 32> pending_local_nonce_{};
    EphemeralDhPair pending_ike_dh_;
    bool pending_collision_lost_{false};
    std::array<uint8_t, 32> collision_peer_min_nonce_{};
    std::unique_ptr<ChildSaState> collision_peer_child_;
    std::unique_ptr<IkeSaState> collision_peer_ike_;
    bool queued_dpd_{false};

    std::atomic<int64_t> last_rx_authenticated_ns_{0};
    std::atomic<bool> pending_dpd_{false};
    std::atomic<int64_t> pending_dpd_sent_ns_{0};
    std::atomic<uint32_t> last_dpd_rtt_us_{0};
};

}  // namespace

std::unique_ptr<IpsecTcpSession> IpsecTcpSession::create_dialer(const IpsecLinkConfig& cfg) {
    return std::make_unique<IpsecTcpSessionImpl>(cfg, /*is_dialer=*/true);
}

std::unique_ptr<IpsecTcpSession> IpsecTcpSession::create_listener(const IpsecLinkConfig& cfg) {
    return std::make_unique<IpsecTcpSessionImpl>(cfg, /*is_dialer=*/false);
}

}  // namespace kerlico::nitrogen
