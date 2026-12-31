#include "gm_crypto.hpp"

#include <gmssl/asn1.h>
#include <gmssl/base64.h>
#include <gmssl/oid.h>
#include <gmssl/sm2.h>
#include <gmssl/sm3.h>
#include <gmssl/sm4.h>
#include <gmssl/x509.h>
#include <gmssl/x509_alg.h>
#include <gmssl/x509_ext.h>
#include <gmssl/x509_key.h>

#include <algorithm>
#include <cctype>
#include <cstring>

namespace kerlico::nitrogen::gm {

void secure_zero(void* ptr, size_t len) noexcept {
    if (!ptr || len == 0) {
        return;
    }
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<uint8_t>(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

std::array<uint8_t, 32> sm3_digest(std::span<const uint8_t> data) {
    SM3_CTX ctx;
    std::array<uint8_t, 32> out{};
    sm3_init(&ctx);
    if (!data.empty()) {
        sm3_update(&ctx, data.data(), data.size());
    }
    sm3_finish(&ctx, out.data());
    secure_zero(&ctx, sizeof(ctx));
    return out;
}

std::array<uint8_t, 32> hmac_sm3(std::span<const uint8_t> key,
                                 std::span<const uint8_t> data) {
    SM3_HMAC_CTX ctx;
    std::array<uint8_t, 32> out{};
    const uint8_t dummy = 0;
    sm3_hmac_init(&ctx, key.empty() ? &dummy : key.data(), key.size());
    if (!data.empty()) {
        sm3_hmac_update(&ctx, data.data(), data.size());
    }
    sm3_hmac_finish(&ctx, out.data());
    secure_zero(&ctx, sizeof(ctx));
    return out;
}

std::vector<uint8_t> prf_plus_hmac_sm3(std::span<const uint8_t> key,
                                       std::span<const uint8_t> seed,
                                       size_t out_len) {
    if (out_len == 0 || out_len > 255 * 32) {
        return {};
    }
    std::vector<uint8_t> out;
    out.reserve(((out_len + 31) / 32) * 32);

    std::array<uint8_t, 32> prev_t{};
    uint8_t counter = 1;
    const uint8_t dummy = 0;
    while (out.size() < out_len) {
        SM3_HMAC_CTX ctx;
        sm3_hmac_init(&ctx, key.empty() ? &dummy : key.data(), key.size());
        if (counter > 1) {
            sm3_hmac_update(&ctx, prev_t.data(), prev_t.size());
        }
        if (!seed.empty()) {
            sm3_hmac_update(&ctx, seed.data(), seed.size());
        }
        sm3_hmac_update(&ctx, &counter, 1);
        sm3_hmac_finish(&ctx, prev_t.data());
        secure_zero(&ctx, sizeof(ctx));

        const size_t take = std::min<size_t>(32, out_len - out.size());
        out.insert(out.end(), prev_t.begin(), prev_t.begin() + static_cast<std::ptrdiff_t>(take));
        if (counter == 255 && out.size() < out_len) {
            secure_zero(prev_t.data(), prev_t.size());
            secure_zero(out.data(), out.size());
            return {};
        }
        ++counter;
    }
    secure_zero(prev_t.data(), prev_t.size());
    return out;
}

bool sm4_gcm_seal(std::span<const uint8_t, 16> key,
                  std::span<const uint8_t, 12> iv,
                  std::span<const uint8_t> aad,
                  std::span<const uint8_t> plaintext,
                  std::span<uint8_t> ciphertext,
                  std::span<uint8_t, 16> tag) {
    if (ciphertext.size() != plaintext.size()) {
        return false;
    }
    SM4_KEY sm4_key;
    sm4_set_encrypt_key(&sm4_key, key.data());
    uint8_t dummy_in = 0;
    uint8_t dummy_out = 0;
    const uint8_t* aad_ptr = aad.empty() ? nullptr : aad.data();
    const uint8_t* in_ptr = plaintext.empty() ? &dummy_in : plaintext.data();
    uint8_t* out_ptr = ciphertext.empty() ? &dummy_out : ciphertext.data();
    const int rc = sm4_gcm_encrypt(&sm4_key, iv.data(), iv.size(), aad_ptr, aad.size(),
                                   in_ptr, plaintext.size(), out_ptr, tag.size(), tag.data());
    secure_zero(&sm4_key, sizeof(sm4_key));
    return rc == 1;
}

bool sm4_gcm_open(std::span<const uint8_t, 16> key,
                  std::span<const uint8_t, 12> iv,
                  std::span<const uint8_t> aad,
                  std::span<const uint8_t> ciphertext,
                  std::span<const uint8_t, 16> tag,
                  std::span<uint8_t> plaintext) {
    if (plaintext.size() != ciphertext.size()) {
        return false;
    }
    SM4_KEY sm4_key;
    sm4_set_encrypt_key(&sm4_key, key.data());
    uint8_t dummy_in = 0;
    uint8_t dummy_out = 0;
    const uint8_t* aad_ptr = aad.empty() ? nullptr : aad.data();
    const uint8_t* in_ptr = ciphertext.empty() ? &dummy_in : ciphertext.data();
    uint8_t* out_ptr = plaintext.empty() ? &dummy_out : plaintext.data();
    const int rc = sm4_gcm_decrypt(&sm4_key, iv.data(), iv.size(), aad_ptr, aad.size(),
                                   in_ptr, ciphertext.size(), tag.data(), tag.size(), out_ptr);
    secure_zero(&sm4_key, sizeof(sm4_key));
    return rc == 1;
}

bool sm4_cbc_encrypt(std::span<const uint8_t, 16> key,
                     std::span<const uint8_t, 16> iv,
                     std::span<const uint8_t> plaintext_blocks,
                     std::span<uint8_t> ciphertext_blocks) {
    if (plaintext_blocks.empty() || (plaintext_blocks.size() % 16) != 0 ||
        ciphertext_blocks.size() != plaintext_blocks.size()) {
        return false;
    }
    SM4_KEY sm4_key;
    uint8_t iv_mut[16];
    std::memcpy(iv_mut, iv.data(), 16);
    sm4_set_encrypt_key(&sm4_key, key.data());
    sm4_cbc_encrypt_blocks(&sm4_key, iv_mut, plaintext_blocks.data(),
                           plaintext_blocks.size() / 16, ciphertext_blocks.data());
    secure_zero(&sm4_key, sizeof(sm4_key));
    secure_zero(iv_mut, sizeof(iv_mut));
    return true;
}

bool sm4_cbc_decrypt(std::span<const uint8_t, 16> key,
                     std::span<const uint8_t, 16> iv,
                     std::span<const uint8_t> ciphertext_blocks,
                     std::span<uint8_t> plaintext_blocks) {
    if (ciphertext_blocks.empty() || (ciphertext_blocks.size() % 16) != 0 ||
        plaintext_blocks.size() != ciphertext_blocks.size()) {
        return false;
    }
    SM4_KEY sm4_key;
    uint8_t iv_mut[16];
    std::memcpy(iv_mut, iv.data(), 16);
    sm4_set_decrypt_key(&sm4_key, key.data());
    sm4_cbc_decrypt_blocks(&sm4_key, iv_mut, ciphertext_blocks.data(),
                           ciphertext_blocks.size() / 16, plaintext_blocks.data());
    secure_zero(&sm4_key, sizeof(sm4_key));
    secure_zero(iv_mut, sizeof(iv_mut));
    return true;
}

namespace {

bool load_sm2_key_from_scalar(std::span<const uint8_t, 32> private_scalar, SM2_KEY& out_key) {
    sm2_z256_t priv;
    sm2_z256_from_bytes(priv, private_scalar.data());
    const int rc = sm2_key_set_private_key(&out_key, priv);
    secure_zero(priv, sizeof(priv));
    return rc == 1;
}

bool load_sm2_public_key_from_uncompressed(std::span<const uint8_t, 65> uncompressed,
                                           SM2_KEY& out_key) {
    if (uncompressed[0] != 0x04) {
        return false;
    }
    SM2_Z256_POINT pt;
    if (sm2_z256_point_from_octets(&pt, uncompressed.data(), uncompressed.size()) != 1 ||
        sm2_z256_point_is_at_infinity(&pt) == 1) {
        return false;
    }
    return sm2_key_set_public_key(&out_key, &pt) == 1;
}

/// Deterministic SM2 signature over a 32-byte digest (`SM3(ZA || M)`), deriving nonce `k`
/// via `HMAC-SM3(priv_bytes, dgst || be32(counter))` so synthesized certificates are
/// 100% deterministic across startups while producing standard `SM2Signature` DER.
bool sm2_deterministic_sign_digest(const SM2_KEY& key,
                                   std::span<const uint8_t, 32> priv_bytes,
                                   const uint8_t dgst[32],
                                   uint8_t* sig_out,
                                   size_t* sig_len_out) {
    SM2_Z256_POINT P;
    sm2_z256_t d_inv;
    sm2_z256_t e;
    sm2_z256_t k;
    sm2_z256_t x;
    sm2_z256_t t;
    sm2_z256_t r;
    sm2_z256_t s;

    sm2_z256_modn_add(d_inv, key.private_key, sm2_z256_one());
    if (sm2_z256_is_zero(d_inv)) {
        return false;
    }
    sm2_z256_modn_to_mont(d_inv, d_inv);
    sm2_z256_modn_mont_inv(d_inv, d_inv);
    sm2_z256_from_bytes(e, dgst);
    if (sm2_z256_cmp(e, sm2_z256_order()) >= 0) {
        sm2_z256_sub(e, e, sm2_z256_order());
    }

    SM2_SIGNATURE sig{};
    bool ok = false;
    for (uint32_t counter = 1; counter <= 1024; ++counter) {
        uint8_t seed[36];
        std::memcpy(seed, dgst, 32);
        seed[32] = static_cast<uint8_t>((counter >> 24) & 0xff);
        seed[33] = static_cast<uint8_t>((counter >> 16) & 0xff);
        seed[34] = static_cast<uint8_t>((counter >> 8) & 0xff);
        seed[35] = static_cast<uint8_t>(counter & 0xff);
        auto k_bytes = hmac_sm3(priv_bytes, seed);
        secure_zero(seed, sizeof(seed));

        sm2_z256_from_bytes(k, k_bytes.data());
        secure_zero(k_bytes.data(), k_bytes.size());
        if (sm2_z256_is_zero(k) || sm2_z256_cmp(k, sm2_z256_order()) >= 0) {
            continue;
        }

        sm2_z256_point_mul_generator(&P, k);
        if (sm2_z256_point_get_xy(&P, x, nullptr) != 1) {
            continue;
        }
        if (sm2_z256_cmp(x, sm2_z256_order()) >= 0) {
            sm2_z256_sub(x, x, sm2_z256_order());
        }
        sm2_z256_modn_add(r, e, x);

        sm2_z256_add(t, r, k);
        if (sm2_z256_is_zero(r) || sm2_z256_cmp(t, sm2_z256_order()) == 0) {
            continue;
        }

        sm2_z256_modn_to_mont(r, t);
        sm2_z256_modn_mont_mul(t, t, key.private_key);
        sm2_z256_modn_sub(k, k, t);
        sm2_z256_modn_mont_mul(s, d_inv, k);
        if (sm2_z256_is_zero(s)) {
            continue;
        }

        sm2_z256_to_bytes(r, sig.r);
        sm2_z256_to_bytes(s, sig.s);
        ok = true;
        break;
    }

    secure_zero(&P, sizeof(P));
    secure_zero(d_inv, sizeof(d_inv));
    secure_zero(k, sizeof(k));
    secure_zero(t, sizeof(t));
    if (!ok) {
        return false;
    }
    if (sm2_do_verify(&key, dgst, &sig) != 1) {
        return false;
    }
    uint8_t* p = sig_out;
    size_t len = 0;
    if (sm2_signature_to_der(&sig, &p, &len) != 1) {
        return false;
    }
    *sig_len_out = len;
    return true;
}

struct PemBlock {
    std::string label;
    std::vector<uint8_t> der;
};

bool decode_base64_lines(std::string_view b64_body, std::vector<uint8_t>& out) {
    out.clear();
    std::string cleaned;
    cleaned.reserve(b64_body.size() + 2);
    for (char ch : b64_body) {
        if (ch == ' ' || ch == '\t') {
            continue;
        }
        cleaned.push_back(ch);
    }
    if (cleaned.empty()) {
        return false;
    }
    if (cleaned.back() != '\n') {
        cleaned.push_back('\n');
    }
    out.resize((cleaned.size() / 4 + 4) * 3 + 64);
    BASE64_CTX ctx;
    base64_decode_init(&ctx);
    int part1 = 0;
    int part2 = 0;
    if (base64_decode_update_ex(&ctx, reinterpret_cast<const uint8_t*>(cleaned.data()),
                                static_cast<int>(cleaned.size()), out.data(), &part1,
                                out.size()) < 0 ||
        part1 < 0) {
        secure_zero(cleaned.data(), cleaned.size());
        secure_zero(out.data(), out.size());
        out.clear();
        return false;
    }
    if (base64_decode_finish_ex(&ctx, out.data() + part1, &part2,
                                out.size() - static_cast<size_t>(part1)) != 1 ||
        part2 < 0) {
        secure_zero(cleaned.data(), cleaned.size());
        secure_zero(out.data(), out.size());
        out.clear();
        return false;
    }
    secure_zero(cleaned.data(), cleaned.size());
    out.resize(static_cast<size_t>(part1 + part2));
    return !out.empty();
}

bool parse_pem_blocks(std::string_view pem, std::vector<PemBlock>& blocks) {
    blocks.clear();
    size_t pos = 0;
    constexpr std::string_view kBeginPrefix = "-----BEGIN ";
    constexpr std::string_view kDashSuffix = "-----";
    constexpr std::string_view kEndPrefix = "-----END ";

    while (pos < pem.size()) {
        while (pos < pem.size() && std::isspace(static_cast<unsigned char>(pem[pos]))) {
            ++pos;
        }
        if (pos >= pem.size()) {
            break;
        }
        if (pem.substr(pos).find(kBeginPrefix) != 0) {
            return false;
        }
        const size_t label_start = pos + kBeginPrefix.size();
        const size_t begin_end = pem.find(kDashSuffix, label_start);
        if (begin_end == std::string_view::npos) {
            return false;
        }
        const std::string_view label = pem.substr(label_start, begin_end - label_start);
        if (label.empty() || label.size() > 48) {
            return false;
        }
        size_t body_start = begin_end + kDashSuffix.size();
        if (body_start < pem.size() && pem[body_start] == '\r') {
            ++body_start;
        }
        if (body_start >= pem.size() || pem[body_start] != '\n') {
            return false;
        }
        ++body_start;

        std::string end_marker;
        end_marker.reserve(kEndPrefix.size() + label.size() + kDashSuffix.size());
        end_marker.append(kEndPrefix);
        end_marker.append(label);
        end_marker.append(kDashSuffix);

        const size_t end_pos = pem.find(end_marker, body_start);
        if (end_pos == std::string_view::npos) {
            return false;
        }
        const std::string_view body = pem.substr(body_start, end_pos - body_start);
        PemBlock blk;
        blk.label = std::string(label);
        if (!decode_base64_lines(body, blk.der)) {
            return false;
        }
        blocks.push_back(std::move(blk));
        pos = end_pos + end_marker.size();
    }
    return !blocks.empty();
}

std::string encode_pem_block(std::string_view label, std::span<const uint8_t> der) {
    if (der.empty()) {
        return {};
    }
    BASE64_CTX ctx;
    base64_encode_init(&ctx);
    std::vector<uint8_t> b64(BASE64_ENCODE_LENGTH(der.size()) + 64);
    int out1 = 0;
    int out2 = 0;
    base64_encode_update(&ctx, der.data(), static_cast<int>(der.size()), b64.data(), &out1);
    base64_encode_finish(&ctx, b64.data() + out1, &out2);

    std::string pem;
    pem.reserve(label.size() * 2 + static_cast<size_t>(out1 + out2) + 48);
    pem.append("-----BEGIN ");
    pem.append(label);
    pem.append("-----\n");
    pem.append(reinterpret_cast<const char*>(b64.data()), static_cast<size_t>(out1 + out2));
    if (!pem.empty() && pem.back() != '\n') {
        pem.push_back('\n');
    }
    pem.append("-----END ");
    pem.append(label);
    pem.append("-----\n");
    secure_zero(b64.data(), b64.size());
    return pem;
}

struct ParsedGmCert {
    int version{0};
    int tbs_sig_algor{0};
    int sig_algor{0};
    std::time_t not_before{0};
    std::time_t not_after{0};
    const uint8_t* issuer{nullptr};
    size_t issuer_len{0};
    const uint8_t* subject{nullptr};
    size_t subject_len{0};
    const uint8_t* exts{nullptr};
    size_t exts_len{0};
    X509_KEY pub_x509_key{};
    std::array<uint8_t, 65> pub_uncompressed{};
    bool has_basic_constraints{false};
    bool is_ca{false};
    int path_len_constraint{-1};
    bool has_key_usage{false};
    int key_usage_bits{0};
};

bool parse_gmt0015_cert_der(std::span<const uint8_t> der,
                            ParsedGmCert& out,
                            std::string& error_reason) {
    out = ParsedGmCert{};
    const uint8_t* cert_slice = nullptr;
    size_t cert_slice_len = 0;
    const uint8_t* cursor = der.data();
    size_t rem = der.size();
    if (der.empty() || x509_cert_from_der(&cert_slice, &cert_slice_len, &cursor, &rem) != 1 ||
        rem != 0 || cert_slice_len != der.size()) {
        error_reason = "malformed X.509 DER certificate";
        return false;
    }

    const uint8_t* serial = nullptr;
    size_t serial_len = 0;
    const uint8_t* sig = nullptr;
    size_t sig_len = 0;
    if (x509_cert_get_details(
            der.data(), der.size(),
            &out.version,
            &serial, &serial_len,
            &out.tbs_sig_algor,
            &out.issuer, &out.issuer_len,
            &out.not_before, &out.not_after,
            &out.subject, &out.subject_len,
            &out.pub_x509_key,
            nullptr, nullptr,
            nullptr, nullptr,
            &out.exts, &out.exts_len,
            &out.sig_algor,
            &sig, &sig_len) != 1) {
        error_reason = "failed to decode GM/T 0015 certificate fields";
        return false;
    }

    if (out.version != X509_version_v3) {
        error_reason = "GM/T 0015 certificate must be X.509v3";
        return false;
    }
    if (!serial || serial_len == 0 || serial_len > X509_SERIAL_NUMBER_MAX_LEN) {
        error_reason = "invalid X.509 certificate serial number";
        return false;
    }
    if (out.tbs_sig_algor != OID_sm2sign_with_sm3 || out.sig_algor != OID_sm2sign_with_sm3) {
        error_reason = "certificate signature algorithm is not sm2sign-with-sm3";
        return false;
    }
    if (out.pub_x509_key.algor != OID_ec_public_key || out.pub_x509_key.algor_param != OID_sm2) {
        error_reason = "certificate public key is not sm2p256v1";
        return false;
    }
    if (sm2_z256_point_to_uncompressed_octets(&out.pub_x509_key.u.sm2_key.public_key,
                                              out.pub_uncompressed.data()) != 1) {
        error_reason = "invalid SM2 public point in certificate";
        return false;
    }

    if (out.exts && out.exts_len > 0) {
        int critical = 0;
        const uint8_t* ext_val = nullptr;
        size_t ext_vlen = 0;
        const int ku_rc = x509_exts_get_ext_by_oid(
            out.exts, out.exts_len, OID_ce_key_usage, &critical, &ext_val, &ext_vlen);
        if (ku_rc < 0) {
            error_reason = "malformed KeyUsage extension";
            return false;
        }
        if (ku_rc == 1) {
            const uint8_t* p = ext_val;
            size_t plen = ext_vlen;
            if (x509_key_usage_from_der(&out.key_usage_bits, &p, &plen) != 1 || plen != 0) {
                error_reason = "invalid KeyUsage DER encoding";
                return false;
            }
            out.has_key_usage = true;
        }

        const int bc_rc = x509_exts_get_ext_by_oid(
            out.exts, out.exts_len, OID_ce_basic_constraints, &critical, &ext_val, &ext_vlen);
        if (bc_rc < 0) {
            error_reason = "malformed BasicConstraints extension";
            return false;
        }
        if (bc_rc == 1) {
            const uint8_t* p = ext_val;
            size_t plen = ext_vlen;
            int ca_flag = 0;
            int path_len = -1;
            if (x509_basic_constraints_from_der(&ca_flag, &path_len, &p, &plen) != 1 || plen != 0) {
                error_reason = "invalid BasicConstraints DER encoding";
                return false;
            }
            out.has_basic_constraints = true;
            out.is_ca = (ca_flag != 0);
            out.path_len_constraint = path_len;
        }
    }
    return true;
}

bool check_cert_time_valid(const ParsedGmCert& cert, std::time_t now, std::string& error_reason) {
    if (cert.not_before > cert.not_after) {
        error_reason = "certificate validity range is inverted";
        return false;
    }
    if (now < cert.not_before) {
        error_reason = "certificate is not yet valid";
        return false;
    }
    if (now > cert.not_after) {
        error_reason = "certificate has expired";
        return false;
    }
    return true;
}

bool check_gmt0015_sign_cert_usage(const ParsedGmCert& cert, std::string& error_reason) {
    if (cert.is_ca) {
        error_reason = "signing certificate cannot be a CA certificate";
        return false;
    }
    if (!cert.has_key_usage) {
        error_reason = "signing certificate is missing KeyUsage extension";
        return false;
    }
    const int sign_bits = kKuDigitalSignature | kKuNonRepudiation;
    const int forbidden_bits =
        kKuKeyEncipherment | kKuDataEncipherment | kKuKeyAgreement | kKuKeyCertSign;
    if ((cert.key_usage_bits & sign_bits) == 0) {
        error_reason = "signing certificate lacks digitalSignature/nonRepudiation KeyUsage";
        return false;
    }
    if ((cert.key_usage_bits & forbidden_bits) != 0) {
        error_reason = "signing certificate violates GM/T 0015 KeyUsage separation";
        return false;
    }
    return true;
}

bool check_gmt0015_enc_cert_usage(const ParsedGmCert& cert, std::string& error_reason) {
    if (cert.is_ca) {
        error_reason = "encryption certificate cannot be a CA certificate";
        return false;
    }
    if (!cert.has_key_usage) {
        error_reason = "encryption certificate is missing KeyUsage extension";
        return false;
    }
    const int enc_bits = kKuKeyEncipherment | kKuDataEncipherment | kKuKeyAgreement;
    const int forbidden_bits = kKuDigitalSignature | kKuNonRepudiation | kKuKeyCertSign;
    if ((cert.key_usage_bits & enc_bits) == 0) {
        error_reason = "encryption certificate lacks encipherment/keyAgreement KeyUsage";
        return false;
    }
    if ((cert.key_usage_bits & forbidden_bits) != 0) {
        error_reason = "encryption certificate violates GM/T 0015 KeyUsage separation";
        return false;
    }
    return true;
}

bool parse_and_validate_ca_bundle(std::string_view ca_pem,
                                  std::time_t now,
                                  std::vector<std::vector<uint8_t>>& out_ca_ders,
                                  std::string& error_reason) {
    out_ca_ders.clear();
    std::vector<PemBlock> blocks;
    if (!parse_pem_blocks(ca_pem, blocks) || blocks.size() > 16) {
        error_reason = "invalid CA PEM bundle";
        return false;
    }
    for (auto& blk : blocks) {
        if (blk.label != "CERTIFICATE") {
            error_reason = "unexpected PEM block in CA file";
            return false;
        }
        ParsedGmCert ca_info;
        if (!parse_gmt0015_cert_der(blk.der, ca_info, error_reason)) {
            return false;
        }
        if (!check_cert_time_valid(ca_info, now, error_reason)) {
            return false;
        }
        if (!ca_info.has_basic_constraints || !ca_info.is_ca) {
            error_reason = "CA certificate lacks BasicConstraints CA=TRUE";
            return false;
        }
        if (ca_info.has_key_usage && (ca_info.key_usage_bits & kKuKeyCertSign) == 0) {
            error_reason = "CA certificate lacks keyCertSign KeyUsage";
            return false;
        }
        if (x509_name_equ(ca_info.issuer, ca_info.issuer_len,
                          ca_info.subject, ca_info.subject_len) == 1) {
            if (x509_cert_verify_by_ca_cert(blk.der.data(), blk.der.size(),
                                            blk.der.data(), blk.der.size(),
                                            SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1) {
                error_reason = "self-signed CA certificate failed SM2 signature check";
                return false;
            }
        }
        out_ca_ders.push_back(std::move(blk.der));
    }
    return !out_ca_ders.empty();
}

bool verify_cert_against_ca_bundle(std::span<const uint8_t> cert_der,
                                   const std::vector<std::vector<uint8_t>>& ca_ders,
                                   int depth = 0) {
    if (depth > 6) {
        return false;
    }
    for (const auto& ca : ca_ders) {
        if (x509_cert_verify_by_ca_cert(cert_der.data(), cert_der.size(),
                                        ca.data(), ca.size(),
                                        SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) == 1) {
            const uint8_t* ca_issuer = nullptr;
            size_t ca_issuer_len = 0;
            const uint8_t* ca_subject = nullptr;
            size_t ca_subject_len = 0;
            if (x509_cert_get_issuer(ca.data(), ca.size(), &ca_issuer, &ca_issuer_len) == 1 &&
                x509_cert_get_subject(ca.data(), ca.size(), &ca_subject, &ca_subject_len) == 1 &&
                x509_name_equ(ca_issuer, ca_issuer_len, ca_subject, ca_subject_len) == 1) {
                return true;
            }
            if (verify_cert_against_ca_bundle(ca, ca_ders, depth + 1)) {
                return true;
            }
        }
    }
    return false;
}

bool contains_forbidden_brand_substring(std::string_view s) {
    std::string lower;
    lower.reserve(s.size());
    for (char c : s) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return lower.find("kerlico") != std::string::npos ||
           lower.find("nitrogen") != std::string::npos;
}

std::string hex_prefix(std::span<const uint8_t> bytes, size_t nbytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    const size_t count = std::min(bytes.size(), nbytes);
    std::string out;
    out.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
        out.push_back(kHex[(bytes[i] >> 4) & 0x0f]);
        out.push_back(kHex[bytes[i] & 0x0f]);
    }
    return out;
}

std::string sanitize_neutral_cn(std::string_view raw_id, std::span<const uint8_t> fallback_key) {
    bool ascii_clean = !raw_id.empty() && raw_id.size() <= 48 &&
                       !contains_forbidden_brand_substring(raw_id);
    for (char c : raw_id) {
        const auto uc = static_cast<unsigned char>(c);
        if (!(std::isalnum(uc) || c == '.' || c == '-' || c == '_' || c == ':')) {
            ascii_clean = false;
            break;
        }
    }
    if (ascii_clean) {
        return std::string(raw_id);
    }
    std::vector<uint8_t> buf;
    buf.reserve(raw_id.size() + fallback_key.size());
    buf.insert(buf.end(), reinterpret_cast<const uint8_t*>(raw_id.data()),
               reinterpret_cast<const uint8_t*>(raw_id.data()) + raw_id.size());
    buf.insert(buf.end(), fallback_key.begin(), fallback_key.end());
    auto dgst = sm3_digest(buf);
    return "gw-" + hex_prefix(dgst, 8);
}

bool sign_tbs_and_encode_cert_deterministic(int version,
                                            std::span<const uint8_t> serial,
                                            const uint8_t* issuer,
                                            size_t issuer_len,
                                            std::time_t not_before,
                                            std::time_t not_after,
                                            const uint8_t* subject,
                                            size_t subject_len,
                                            const X509_KEY& subject_pub_key,
                                            const uint8_t* exts,
                                            size_t exts_len,
                                            const SM2_KEY& signer_sm2_key,
                                            std::span<const uint8_t, 32> signer_priv_bytes,
                                            std::vector<uint8_t>& out_cert_der) {
    size_t tbs_inner_len = 0;
    if (x509_tbs_cert_to_der(version, serial.data(), serial.size(), OID_sm2sign_with_sm3,
                             issuer, issuer_len, not_before, not_after,
                             subject, subject_len, &subject_pub_key,
                             nullptr, 0, nullptr, 0, exts, exts_len,
                             nullptr, &tbs_inner_len) != 1) {
        return false;
    }
    std::vector<uint8_t> tbs_der(tbs_inner_len + 16);
    uint8_t* tbs_p = tbs_der.data();
    size_t tbs_len = 0;
    if (x509_tbs_cert_to_der(version, serial.data(), serial.size(), OID_sm2sign_with_sm3,
                             issuer, issuer_len, not_before, not_after,
                             subject, subject_len, &subject_pub_key,
                             nullptr, 0, nullptr, 0, exts, exts_len,
                             &tbs_p, &tbs_len) != 1) {
        return false;
    }
    tbs_der.resize(tbs_len);

    uint8_t za[32];
    if (sm2_compute_z(za, &signer_sm2_key.public_key,
                      SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1) {
        return false;
    }
    SM3_CTX sm3;
    uint8_t tbs_dgst[32];
    sm3_init(&sm3);
    sm3_update(&sm3, za, sizeof(za));
    sm3_update(&sm3, tbs_der.data(), tbs_der.size());
    sm3_finish(&sm3, tbs_dgst);
    secure_zero(&sm3, sizeof(sm3));

    uint8_t sig_der[SM2_MAX_SIGNATURE_SIZE];
    size_t sig_der_len = 0;
    if (!sm2_deterministic_sign_digest(signer_sm2_key, signer_priv_bytes, tbs_dgst,
                                       sig_der, &sig_der_len)) {
        return false;
    }

    size_t cert_body_len = tbs_der.size();
    if (x509_signature_algor_to_der(OID_sm2sign_with_sm3, nullptr, &cert_body_len) != 1 ||
        asn1_bit_octets_to_der(sig_der, sig_der_len, nullptr, &cert_body_len) != 1) {
        return false;
    }
    size_t total_cert_len = 0;
    if (asn1_sequence_header_to_der(cert_body_len, nullptr, &total_cert_len) != 1) {
        return false;
    }
    total_cert_len += cert_body_len;
    out_cert_der.assign(total_cert_len + 16, 0);
    uint8_t* cert_p = out_cert_der.data();
    size_t cert_written = 0;
    if (asn1_sequence_header_to_der(cert_body_len, &cert_p, &cert_written) != 1) {
        out_cert_der.clear();
        return false;
    }
    std::memcpy(cert_p, tbs_der.data(), tbs_der.size());
    cert_p += tbs_der.size();
    cert_written += tbs_der.size();
    if (x509_signature_algor_to_der(OID_sm2sign_with_sm3, &cert_p, &cert_written) != 1 ||
        asn1_bit_octets_to_der(sig_der, sig_der_len, &cert_p, &cert_written) != 1) {
        out_cert_der.clear();
        return false;
    }
    out_cert_der.resize(cert_written);
    return true;
}

}  // namespace

bool sm2_derive_public_uncompressed(std::span<const uint8_t, 32> private_scalar,
                                    std::array<uint8_t, 65>& out_uncompressed) {
    SM2_KEY key;
    if (!load_sm2_key_from_scalar(private_scalar, key)) {
        secure_zero(&key, sizeof(key));
        return false;
    }
    const int rc = sm2_z256_point_to_uncompressed_octets(&key.public_key, out_uncompressed.data());
    secure_zero(&key, sizeof(key));
    return rc == 1;
}

bool sm2_compress_public(std::span<const uint8_t, 65> uncompressed,
                         std::array<uint8_t, 33>& out_compressed) {
    SM2_KEY key;
    if (!load_sm2_public_key_from_uncompressed(uncompressed, key)) {
        return false;
    }
    return sm2_z256_point_to_compressed_octets(&key.public_key, out_compressed.data()) == 1;
}

bool sm2_decompress_public(std::span<const uint8_t> point_bytes,
                           std::array<uint8_t, 65>& out_uncompressed) {
    const bool valid_compressed =
        point_bytes.size() == 33 && (point_bytes[0] == 0x02 || point_bytes[0] == 0x03);
    const bool valid_uncompressed = point_bytes.size() == 65 && point_bytes[0] == 0x04;
    if (!valid_compressed && !valid_uncompressed) {
        return false;
    }
    SM2_Z256_POINT pt;
    if (sm2_z256_point_from_octets(&pt, point_bytes.data(), point_bytes.size()) != 1 ||
        sm2_z256_point_is_at_infinity(&pt) == 1) {
        return false;
    }
    SM2_KEY key;
    if (sm2_key_set_public_key(&key, &pt) != 1) {
        return false;
    }
    return sm2_z256_point_to_uncompressed_octets(&key.public_key, out_uncompressed.data()) == 1;
}

bool sm2_ephemeral_keypair(std::array<uint8_t, 32>& out_private_scalar,
                           std::array<uint8_t, 64>& out_wire_xy) {
    SM2_KEY key;
    if (sm2_key_generate(&key) != 1) {
        secure_zero(&key, sizeof(key));
        return false;
    }
    sm2_z256_to_bytes(key.private_key, out_private_scalar.data());
    uint8_t uncompressed[65];
    const int rc = sm2_z256_point_to_uncompressed_octets(&key.public_key, uncompressed);
    secure_zero(&key, sizeof(key));
    if (rc != 1 || uncompressed[0] != 0x04) {
        secure_zero(out_private_scalar.data(), out_private_scalar.size());
        return false;
    }
    std::memcpy(out_wire_xy.data(), uncompressed + 1, 64);
    return true;
}

bool sm2_ecdh_shared_secret(std::span<const uint8_t, 32> local_private_scalar,
                            std::span<const uint8_t, 64> peer_wire_xy,
                            std::array<uint8_t, 32>& out_shared_x) {
    SM2_KEY local_key;
    if (!load_sm2_key_from_scalar(local_private_scalar, local_key)) {
        secure_zero(&local_key, sizeof(local_key));
        return false;
    }

    std::array<uint8_t, 65> peer_octets{};
    peer_octets[0] = 0x04;
    std::memcpy(peer_octets.data() + 1, peer_wire_xy.data(), 64);

    SM2_KEY peer_key;
    if (!load_sm2_public_key_from_uncompressed(peer_octets, peer_key)) {
        secure_zero(&local_key, sizeof(local_key));
        return false;
    }

    SM2_Z256_POINT shared_pt;
    sm2_z256_t shared_x;
    sm2_z256_point_mul(&shared_pt, local_key.private_key, &peer_key.public_key);
    const bool ok = (sm2_z256_point_is_at_infinity(&shared_pt) == 0) &&
                    (sm2_z256_point_get_xy(&shared_pt, shared_x, nullptr) == 1);
    if (ok) {
        sm2_z256_to_bytes(shared_x, out_shared_x.data());
    }
    secure_zero(&local_key, sizeof(local_key));
    secure_zero(&shared_pt, sizeof(shared_pt));
    secure_zero(shared_x, sizeof(shared_x));
    return ok && !constant_time_equal(out_shared_x, std::array<uint8_t, 32>{});
}

bool sm2_sign_sm3(std::span<const uint8_t, 32> private_scalar,
                  std::span<const uint8_t> message,
                  std::vector<uint8_t>& out_der_sig,
                  std::string_view user_id) {
    if (user_id.size() > SM2_MAX_ID_LENGTH) {
        return false;
    }
    SM2_KEY key;
    if (!load_sm2_key_from_scalar(private_scalar, key)) {
        secure_zero(&key, sizeof(key));
        return false;
    }
    uint8_t za[32];
    if (sm2_compute_z(za, &key.public_key, user_id.data(), user_id.size()) != 1) {
        secure_zero(&key, sizeof(key));
        return false;
    }
    SM3_CTX sm3;
    uint8_t dgst[32];
    sm3_init(&sm3);
    sm3_update(&sm3, za, sizeof(za));
    if (!message.empty()) {
        sm3_update(&sm3, message.data(), message.size());
    }
    sm3_finish(&sm3, dgst);
    secure_zero(&sm3, sizeof(sm3));

    uint8_t sig_buf[SM2_MAX_SIGNATURE_SIZE];
    size_t sig_len = 0;
    const int rc = sm2_sign(&key, dgst, sig_buf, &sig_len);
    secure_zero(&key, sizeof(key));
    secure_zero(dgst, sizeof(dgst));
    if (rc != 1 || sig_len == 0) {
        return false;
    }
    out_der_sig.assign(sig_buf, sig_buf + sig_len);
    return true;
}

bool sm2_verify_sm3(std::span<const uint8_t, 65> public_uncompressed,
                    std::span<const uint8_t> message,
                    std::span<const uint8_t> der_sig,
                    std::string_view user_id) {
    if (der_sig.empty() || der_sig.size() > SM2_MAX_SIGNATURE_SIZE ||
        user_id.size() > SM2_MAX_ID_LENGTH) {
        return false;
    }
    SM2_KEY key;
    if (!load_sm2_public_key_from_uncompressed(public_uncompressed, key)) {
        return false;
    }
    SM2_VERIFY_CTX vctx;
    if (sm2_verify_init(&vctx, &key, user_id.data(), user_id.size()) != 1) {
        return false;
    }
    if (!message.empty() && sm2_verify_update(&vctx, message.data(), message.size()) != 1) {
        return false;
    }
    return sm2_verify_finish(&vctx, der_sig.data(), der_sig.size()) == 1;
}

bool parse_sm2_private_key_pem(std::string_view pem,
                               std::array<uint8_t, 32>& out_private_scalar,
                               std::array<uint8_t, 65>& out_public_uncompressed) {
    std::vector<PemBlock> blocks;
    if (!parse_pem_blocks(pem, blocks) || blocks.size() != 1) {
        return false;
    }
    SM2_KEY key{};
    const uint8_t* p = blocks[0].der.data();
    size_t len = blocks[0].der.size();
    bool ok = false;
    if (blocks[0].label == "PRIVATE KEY") {
        const uint8_t* attrs = nullptr;
        size_t attrs_len = 0;
        ok = (sm2_private_key_info_from_der(&key, &attrs, &attrs_len, &p, &len) == 1 && len == 0);
    } else if (blocks[0].label == "EC PRIVATE KEY") {
        ok = (sm2_private_key_from_der(&key, &p, &len) == 1 && len == 0);
    }
    secure_zero(blocks[0].der.data(), blocks[0].der.size());
    if (!ok) {
        secure_zero(&key, sizeof(key));
        return false;
    }
    sm2_z256_to_bytes(key.private_key, out_private_scalar.data());
    const int pub_rc =
        sm2_z256_point_to_uncompressed_octets(&key.public_key, out_public_uncompressed.data());
    secure_zero(&key, sizeof(key));
    if (pub_rc != 1) {
        secure_zero(out_private_scalar.data(), out_private_scalar.size());
        return false;
    }
    return true;
}

bool validate_and_load_gmt0015_dual_pki(std::string_view sign_cert_pem,
                                        std::string_view sign_key_pem,
                                        std::string_view enc_cert_pem,
                                        std::string_view enc_key_pem,
                                        std::string_view ca_pem,
                                        std::array<uint8_t, 32>& out_sign_priv,
                                        std::array<uint8_t, 65>& out_sign_pub,
                                        std::array<uint8_t, 32>& out_enc_priv,
                                        std::array<uint8_t, 65>& out_enc_pub,
                                        std::vector<uint8_t>& out_sign_cert_der,
                                        std::vector<uint8_t>& out_enc_cert_der,
                                        std::string& error_reason) {
    if (!parse_sm2_private_key_pem(sign_key_pem, out_sign_priv, out_sign_pub)) {
        error_reason = "invalid SM2 signing private key PEM";
        return false;
    }
    if (!parse_sm2_private_key_pem(enc_key_pem, out_enc_priv, out_enc_pub)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        error_reason = "invalid SM2 encryption private key PEM";
        return false;
    }
    if (constant_time_equal(out_sign_priv, out_enc_priv) ||
        constant_time_equal(out_sign_pub, out_enc_pub)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "SM2 signing and encryption keys must be distinct";
        return false;
    }

    std::vector<PemBlock> sign_blocks;
    std::vector<PemBlock> enc_blocks;
    if (!parse_pem_blocks(sign_cert_pem, sign_blocks) || sign_blocks.size() != 1 ||
        sign_blocks[0].label != "CERTIFICATE") {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "invalid SM2 signing certificate PEM";
        return false;
    }
    if (!parse_pem_blocks(enc_cert_pem, enc_blocks) || enc_blocks.size() != 1 ||
        enc_blocks[0].label != "CERTIFICATE") {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "invalid SM2 encryption certificate PEM";
        return false;
    }

    const std::time_t now = std::time(nullptr);
    std::vector<std::vector<uint8_t>> ca_ders;
    if (!parse_and_validate_ca_bundle(ca_pem, now, ca_ders, error_reason)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        return false;
    }

    ParsedGmCert sign_cert_info;
    ParsedGmCert enc_cert_info;
    if (!parse_gmt0015_cert_der(sign_blocks[0].der, sign_cert_info, error_reason) ||
        !check_cert_time_valid(sign_cert_info, now, error_reason) ||
        !check_gmt0015_sign_cert_usage(sign_cert_info, error_reason)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        return false;
    }
    if (!parse_gmt0015_cert_der(enc_blocks[0].der, enc_cert_info, error_reason) ||
        !check_cert_time_valid(enc_cert_info, now, error_reason) ||
        !check_gmt0015_enc_cert_usage(enc_cert_info, error_reason)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        return false;
    }

    if (!constant_time_equal(sign_cert_info.pub_uncompressed, out_sign_pub)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "SM2 signing certificate public key does not match signKeyFile";
        return false;
    }
    if (!constant_time_equal(enc_cert_info.pub_uncompressed, out_enc_pub)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "SM2 encryption certificate public key does not match encKeyFile";
        return false;
    }
    if (!verify_cert_against_ca_bundle(sign_blocks[0].der, ca_ders)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "SM2 signing certificate is not trusted by caFile";
        return false;
    }
    if (!verify_cert_against_ca_bundle(enc_blocks[0].der, ca_ders)) {
        secure_zero(out_sign_priv.data(), out_sign_priv.size());
        secure_zero(out_enc_priv.data(), out_enc_priv.size());
        error_reason = "SM2 encryption certificate is not trusted by caFile";
        return false;
    }

    out_sign_cert_der = std::move(sign_blocks[0].der);
    out_enc_cert_der = std::move(enc_blocks[0].der);
    return true;
}

bool synthesize_gmt0015_dual_certs(std::span<const uint8_t, 32> sign_private,
                                   std::span<const uint8_t, 32> enc_private,
                                   std::string_view local_id,
                                   std::vector<uint8_t>& out_sign_cert_der,
                                   std::vector<uint8_t>& out_enc_cert_der,
                                   std::string& error_reason) {
    if (constant_time_equal(sign_private, enc_private)) {
        error_reason = "SM2 signing and encryption keys must be distinct";
        return false;
    }
    SM2_KEY sign_sm2{};
    SM2_KEY enc_sm2{};
    if (!load_sm2_key_from_scalar(sign_private, sign_sm2)) {
        secure_zero(&sign_sm2, sizeof(sign_sm2));
        error_reason = "invalid SM2 signing scalar";
        return false;
    }
    if (!load_sm2_key_from_scalar(enc_private, enc_sm2)) {
        secure_zero(&sign_sm2, sizeof(sign_sm2));
        secure_zero(&enc_sm2, sizeof(enc_sm2));
        error_reason = "invalid SM2 encryption scalar";
        return false;
    }

    std::array<uint8_t, 65> sign_pub{};
    std::array<uint8_t, 65> enc_pub{};
    sm2_z256_point_to_uncompressed_octets(&sign_sm2.public_key, sign_pub.data());
    sm2_z256_point_to_uncompressed_octets(&enc_sm2.public_key, enc_pub.data());

    X509_KEY sign_x509{};
    X509_KEY enc_x509{};
    x509_key_set_sm2_key(&sign_x509, &sign_sm2);
    x509_key_set_sm2_key(&enc_x509, &enc_sm2);

    const std::string cn = sanitize_neutral_cn(local_id, sign_pub);
    uint8_t dn_buf[256];
    size_t dn_len = 0;
    if (x509_name_set(dn_buf, &dn_len, sizeof(dn_buf),
                      "CN", nullptr, nullptr,
                      "Enterprise Network", "IPsec VPN", cn.c_str()) != 1) {
        secure_zero(&sign_sm2, sizeof(sign_sm2));
        secure_zero(&enc_sm2, sizeof(enc_sm2));
        secure_zero(&sign_x509, sizeof(sign_x509));
        secure_zero(&enc_x509, sizeof(enc_x509));
        error_reason = "failed to encode GM/T 0015 X.509 Name";
        return false;
    }

    // Fixed deterministic UTC window: 2025-01-01T00:00:00Z .. 2035-01-01T00:00:00Z (3652 days).
    constexpr std::time_t kNotBefore = 1735689600;
    constexpr std::time_t kNotAfter  = 2051222400;

    static constexpr uint8_t kSignSerialTag[] = "gmt0015-sign-serial";
    static constexpr uint8_t kEncSerialTag[]  = "gmt0015-enc-serial";
    auto sign_serial_full = hmac_sm3(sign_pub, kSignSerialTag);
    auto enc_serial_full  = hmac_sm3(enc_pub, kEncSerialTag);
    std::array<uint8_t, 16> sign_serial{};
    std::array<uint8_t, 16> enc_serial{};
    std::memcpy(sign_serial.data(), sign_serial_full.data(), 16);
    std::memcpy(enc_serial.data(), enc_serial_full.data(), 16);
    sign_serial[0] = static_cast<uint8_t>((sign_serial[0] & 0x7f) | 0x01);
    enc_serial[0]  = static_cast<uint8_t>((enc_serial[0] & 0x7f) | 0x01);

    uint8_t sign_exts[256];
    size_t sign_exts_len = 0;
    if (x509_exts_add_basic_constraints(sign_exts, &sign_exts_len, sizeof(sign_exts),
                                        X509_critical, 0, -1) != 1 ||
        x509_exts_add_subject_key_identifier_ex(sign_exts, &sign_exts_len, sizeof(sign_exts),
                                                X509_non_critical, &sign_x509) != 1 ||
        x509_exts_add_key_usage(sign_exts, &sign_exts_len, sizeof(sign_exts),
                                X509_critical, kKuDigitalSignature | kKuNonRepudiation) != 1) {
        secure_zero(&sign_sm2, sizeof(sign_sm2));
        secure_zero(&enc_sm2, sizeof(enc_sm2));
        secure_zero(&sign_x509, sizeof(sign_x509));
        secure_zero(&enc_x509, sizeof(enc_x509));
        error_reason = "failed to encode signing certificate extensions";
        return false;
    }

    uint8_t enc_exts[256];
    size_t enc_exts_len = 0;
    if (x509_exts_add_basic_constraints(enc_exts, &enc_exts_len, sizeof(enc_exts),
                                        X509_critical, 0, -1) != 1 ||
        x509_exts_add_subject_key_identifier_ex(enc_exts, &enc_exts_len, sizeof(enc_exts),
                                                X509_non_critical, &enc_x509) != 1 ||
        x509_exts_add_key_usage(
            enc_exts, &enc_exts_len, sizeof(enc_exts), X509_critical,
            kKuKeyEncipherment | kKuDataEncipherment | kKuKeyAgreement) != 1) {
        secure_zero(&sign_sm2, sizeof(sign_sm2));
        secure_zero(&enc_sm2, sizeof(enc_sm2));
        secure_zero(&sign_x509, sizeof(sign_x509));
        secure_zero(&enc_x509, sizeof(enc_x509));
        error_reason = "failed to encode encryption certificate extensions";
        return false;
    }

    const bool ok_sign = sign_tbs_and_encode_cert_deterministic(
        X509_version_v3, sign_serial, dn_buf, dn_len, kNotBefore, kNotAfter,
        dn_buf, dn_len, sign_x509, sign_exts, sign_exts_len, sign_sm2, sign_private,
        out_sign_cert_der);
    const bool ok_enc = ok_sign && sign_tbs_and_encode_cert_deterministic(
        X509_version_v3, enc_serial, dn_buf, dn_len, kNotBefore, kNotAfter,
        dn_buf, dn_len, enc_x509, enc_exts, enc_exts_len, sign_sm2, sign_private,
        out_enc_cert_der);

    secure_zero(&sign_sm2, sizeof(sign_sm2));
    secure_zero(&enc_sm2, sizeof(enc_sm2));
    secure_zero(&sign_x509, sizeof(sign_x509));
    secure_zero(&enc_x509, sizeof(enc_x509));
    if (!ok_sign || !ok_enc) {
        out_sign_cert_der.clear();
        out_enc_cert_der.clear();
        error_reason = "failed to synthesize GM/T 0015 dual certificates";
        return false;
    }
    return true;
}

bool verify_peer_gmt0015_dual_certs_ca(std::span<const uint8_t> sign_cert_der,
                                       std::span<const uint8_t> enc_cert_der,
                                       std::string_view ca_pem,
                                       std::array<uint8_t, 65>& out_peer_sign_pub,
                                       std::array<uint8_t, 65>& out_peer_enc_pub,
                                       std::string& error_reason) {
    const std::time_t now = std::time(nullptr);
    std::vector<std::vector<uint8_t>> ca_ders;
    if (!parse_and_validate_ca_bundle(ca_pem, now, ca_ders, error_reason)) {
        return false;
    }

    ParsedGmCert sign_info;
    ParsedGmCert enc_info;
    if (!parse_gmt0015_cert_der(sign_cert_der, sign_info, error_reason) ||
        !check_cert_time_valid(sign_info, now, error_reason) ||
        !check_gmt0015_sign_cert_usage(sign_info, error_reason)) {
        return false;
    }
    if (!parse_gmt0015_cert_der(enc_cert_der, enc_info, error_reason) ||
        !check_cert_time_valid(enc_info, now, error_reason) ||
        !check_gmt0015_enc_cert_usage(enc_info, error_reason)) {
        return false;
    }
    if (constant_time_equal(sign_info.pub_uncompressed, enc_info.pub_uncompressed)) {
        error_reason = "peer signing and encryption SM2 certificates share the same key";
        return false;
    }
    if (!verify_cert_against_ca_bundle(sign_cert_der, ca_ders)) {
        error_reason = "peer signing SM2 certificate failed CA verification";
        return false;
    }
    if (!verify_cert_against_ca_bundle(enc_cert_der, ca_ders)) {
        error_reason = "peer encryption SM2 certificate failed CA verification";
        return false;
    }

    out_peer_sign_pub = sign_info.pub_uncompressed;
    out_peer_enc_pub = enc_info.pub_uncompressed;
    return true;
}

bool verify_peer_gmt0015_dual_certs_pinned(std::span<const uint8_t> sign_cert_der,
                                           std::span<const uint8_t> enc_cert_der,
                                           std::span<const uint8_t, 65> expected_sign_pub,
                                           std::span<const uint8_t, 65> expected_enc_pub,
                                           std::string& error_reason) {
    const std::time_t now = std::time(nullptr);
    ParsedGmCert sign_info;
    ParsedGmCert enc_info;
    if (!parse_gmt0015_cert_der(sign_cert_der, sign_info, error_reason) ||
        !check_cert_time_valid(sign_info, now, error_reason) ||
        !check_gmt0015_sign_cert_usage(sign_info, error_reason)) {
        return false;
    }
    if (!parse_gmt0015_cert_der(enc_cert_der, enc_info, error_reason) ||
        !check_cert_time_valid(enc_info, now, error_reason) ||
        !check_gmt0015_enc_cert_usage(enc_info, error_reason)) {
        return false;
    }
    if (!constant_time_equal(sign_info.pub_uncompressed, expected_sign_pub)) {
        error_reason = "peer SM2 signing public key does not match configured pin";
        return false;
    }
    if (!constant_time_equal(enc_info.pub_uncompressed, expected_enc_pub)) {
        error_reason = "peer SM2 encryption public key does not match configured pin";
        return false;
    }
    if (constant_time_equal(sign_info.pub_uncompressed, enc_info.pub_uncompressed)) {
        error_reason = "peer SM2 signing and encryption keys must be distinct";
        return false;
    }
    if (x509_signed_verify(sign_cert_der.data(), sign_cert_der.size(), &sign_info.pub_x509_key,
                           SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1 ||
        x509_signed_verify(enc_cert_der.data(), enc_cert_der.size(), &sign_info.pub_x509_key,
                           SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1) {
        error_reason = "peer synthesized GM/T 0015 certificate failed signature check";
        return false;
    }
    return true;
}

bool encode_sm2_private_key_pem(std::span<const uint8_t, 32> private_scalar,
                                std::string& out_pem) {
    SM2_KEY key{};
    if (!load_sm2_key_from_scalar(private_scalar, key)) {
        secure_zero(&key, sizeof(key));
        return false;
    }
    uint8_t der[256];
    uint8_t* p = der;
    size_t len = 0;
    const int rc = sm2_private_key_info_to_der(&key, &p, &len);
    secure_zero(&key, sizeof(key));
    if (rc != 1 || len == 0) {
        secure_zero(der, sizeof(der));
        return false;
    }
    out_pem = encode_pem_block("PRIVATE KEY", std::span<const uint8_t>(der, len));
    secure_zero(der, sizeof(der));
    return !out_pem.empty();
}

bool build_gmt0015_ca_cert_pem(std::span<const uint8_t, 32> ca_private_scalar,
                               std::string_view common_name,
                               std::time_t not_before,
                               std::time_t not_after,
                               std::string& out_ca_pem) {
    SM2_KEY ca_sm2{};
    if (!load_sm2_key_from_scalar(ca_private_scalar, ca_sm2)) {
        secure_zero(&ca_sm2, sizeof(ca_sm2));
        return false;
    }
    X509_KEY ca_x509{};
    x509_key_set_sm2_key(&ca_x509, &ca_sm2);

    std::string cn(common_name.empty() ? "Enterprise Root CA" : common_name);
    uint8_t dn_buf[256];
    size_t dn_len = 0;
    if (x509_name_set(dn_buf, &dn_len, sizeof(dn_buf),
                      "CN", nullptr, nullptr,
                      "Enterprise PKI", "Trust Anchor", cn.c_str()) != 1) {
        secure_zero(&ca_sm2, sizeof(ca_sm2));
        secure_zero(&ca_x509, sizeof(ca_x509));
        return false;
    }

    uint8_t pub[65];
    sm2_z256_point_to_uncompressed_octets(&ca_sm2.public_key, pub);
    auto serial_hash = sm3_digest(pub);
    std::array<uint8_t, 16> serial{};
    std::memcpy(serial.data(), serial_hash.data(), 16);
    serial[0] = static_cast<uint8_t>((serial[0] & 0x7f) | 0x01);

    uint8_t exts[256];
    size_t exts_len = 0;
    if (x509_exts_add_basic_constraints(exts, &exts_len, sizeof(exts),
                                        X509_critical, 1, 2) != 1 ||
        x509_exts_add_subject_key_identifier_ex(exts, &exts_len, sizeof(exts),
                                                X509_non_critical, &ca_x509) != 1 ||
        x509_exts_add_key_usage(exts, &exts_len, sizeof(exts),
                                X509_critical, kKuKeyCertSign | kKuCrlSign) != 1) {
        secure_zero(&ca_sm2, sizeof(ca_sm2));
        secure_zero(&ca_x509, sizeof(ca_x509));
        return false;
    }

    std::vector<uint8_t> der;
    const bool ok = sign_tbs_and_encode_cert_deterministic(
        X509_version_v3, serial, dn_buf, dn_len, not_before, not_after,
        dn_buf, dn_len, ca_x509, exts, exts_len, ca_sm2, ca_private_scalar, der);
    secure_zero(&ca_sm2, sizeof(ca_sm2));
    secure_zero(&ca_x509, sizeof(ca_x509));
    if (!ok) {
        return false;
    }
    out_ca_pem = encode_pem_block("CERTIFICATE", der);
    return !out_ca_pem.empty();
}

bool build_gmt0015_leaf_cert_pem(std::span<const uint8_t, 32> leaf_private_scalar,
                                 std::string_view common_name,
                                 int key_usage_bits,
                                 std::time_t not_before,
                                 std::time_t not_after,
                                 std::string_view ca_cert_pem,
                                 std::span<const uint8_t, 32> ca_private_scalar,
                                 std::string& out_cert_pem) {
    std::vector<PemBlock> ca_blocks;
    if (!parse_pem_blocks(ca_cert_pem, ca_blocks) || ca_blocks.empty() ||
        ca_blocks[0].label != "CERTIFICATE") {
        return false;
    }
    const uint8_t* issuer = nullptr;
    size_t issuer_len = 0;
    if (x509_cert_get_subject(ca_blocks[0].der.data(), ca_blocks[0].der.size(),
                              &issuer, &issuer_len) != 1) {
        return false;
    }

    SM2_KEY leaf_sm2{};
    SM2_KEY ca_sm2{};
    if (!load_sm2_key_from_scalar(leaf_private_scalar, leaf_sm2) ||
        !load_sm2_key_from_scalar(ca_private_scalar, ca_sm2)) {
        secure_zero(&leaf_sm2, sizeof(leaf_sm2));
        secure_zero(&ca_sm2, sizeof(ca_sm2));
        return false;
    }
    X509_KEY leaf_x509{};
    x509_key_set_sm2_key(&leaf_x509, &leaf_sm2);

    std::string cn(common_name.empty() ? "gw.enterprise.internal" : common_name);
    uint8_t subj_buf[256];
    size_t subj_len = 0;
    if (x509_name_set(subj_buf, &subj_len, sizeof(subj_buf),
                      "CN", nullptr, nullptr,
                      "Enterprise PKI", "IPsec Gateway", cn.c_str()) != 1) {
        secure_zero(&leaf_sm2, sizeof(leaf_sm2));
        secure_zero(&ca_sm2, sizeof(ca_sm2));
        secure_zero(&leaf_x509, sizeof(leaf_x509));
        return false;
    }

    uint8_t pub[65];
    sm2_z256_point_to_uncompressed_octets(&leaf_sm2.public_key, pub);
    uint8_t ku_tag[4] = {
        static_cast<uint8_t>((key_usage_bits >> 24) & 0xff),
        static_cast<uint8_t>((key_usage_bits >> 16) & 0xff),
        static_cast<uint8_t>((key_usage_bits >> 8) & 0xff),
        static_cast<uint8_t>(key_usage_bits & 0xff),
    };
    auto serial_hash = hmac_sm3(pub, ku_tag);
    std::array<uint8_t, 16> serial{};
    std::memcpy(serial.data(), serial_hash.data(), 16);
    serial[0] = static_cast<uint8_t>((serial[0] & 0x7f) | 0x01);

    uint8_t exts[256];
    size_t exts_len = 0;
    if (x509_exts_add_basic_constraints(exts, &exts_len, sizeof(exts),
                                        X509_critical, 0, -1) != 1 ||
        x509_exts_add_subject_key_identifier_ex(exts, &exts_len, sizeof(exts),
                                                X509_non_critical, &leaf_x509) != 1 ||
        x509_exts_add_key_usage(exts, &exts_len, sizeof(exts),
                                X509_critical, key_usage_bits) != 1) {
        secure_zero(&leaf_sm2, sizeof(leaf_sm2));
        secure_zero(&ca_sm2, sizeof(ca_sm2));
        secure_zero(&leaf_x509, sizeof(leaf_x509));
        return false;
    }

    std::vector<uint8_t> der;
    const bool ok = sign_tbs_and_encode_cert_deterministic(
        X509_version_v3, serial, issuer, issuer_len, not_before, not_after,
        subj_buf, subj_len, leaf_x509, exts, exts_len, ca_sm2, ca_private_scalar, der);
    secure_zero(&leaf_sm2, sizeof(leaf_sm2));
    secure_zero(&ca_sm2, sizeof(ca_sm2));
    secure_zero(&leaf_x509, sizeof(leaf_x509));
    if (!ok) {
        return false;
    }
    out_cert_pem = encode_pem_block("CERTIFICATE", der);
    return !out_cert_pem.empty();
}

}  // namespace kerlico::nitrogen::gm
