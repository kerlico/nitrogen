#include "gm_crypto.hpp"
#include "ipsec.hpp"

#include <openssl/base64.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace kerlico;
using namespace kerlico::nitrogen;

std::vector<uint8_t> hex_to_vec(std::string_view hex) {
    assert(hex.size() % 2 == 0);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        assert(false);
        return 0;
    };
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
    }
    return out;
}

std::string to_base64(std::span<const uint8_t> bytes) {
    std::string out(((bytes.size() + 2) / 3) * 4 + 1, '\0');
    const size_t n =
        EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out.data()), bytes.data(), bytes.size());
    out.resize(n);
    return out;
}

bool contains_subspan(std::span<const uint8_t> haystack, std::span<const uint8_t> needle) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    return std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
           haystack.end();
}

bool contains_ascii_ci(std::span<const uint8_t> haystack, std::string_view needle) {
    std::string lower_h(haystack.size(), '\0');
    for (size_t i = 0; i < haystack.size(); ++i) {
        const unsigned char c = haystack[i];
        lower_h[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
    }
    std::string lower_n(needle.size(), '\0');
    for (size_t i = 0; i < needle.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(needle[i]);
        lower_n[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c);
    }
    return lower_h.find(lower_n) != std::string::npos;
}

/// Thread-safe in-memory duplex `InboundStream` pair that records complete raw wire transcripts
/// and individual `write()` frame sizes in both directions.
struct DuplexPipe {
    struct HalfChannel {
        std::mutex mu;
        std::condition_variable cv;
        std::deque<uint8_t> queue;
        std::vector<uint8_t> transcript;
        std::vector<size_t> write_lengths;
        bool closed{false};
    };

    class Endpoint final : public InboundStream {
    public:
        Endpoint(std::shared_ptr<HalfChannel> rx, std::shared_ptr<HalfChannel> tx)
            : rx_(std::move(rx)), tx_(std::move(tx)) {}

        size_t read(uint8_t* buffer, size_t capacity) override {
            std::unique_lock<std::mutex> lk(rx_->mu);
            rx_->cv.wait(lk, [&] { return !rx_->queue.empty() || rx_->closed; });
            if (rx_->queue.empty()) {
                return 0;
            }
            const size_t n = std::min(capacity, rx_->queue.size());
            for (size_t i = 0; i < n; ++i) {
                buffer[i] = rx_->queue.front();
                rx_->queue.pop_front();
            }
            return n;
        }

        size_t write(const uint8_t* data, size_t length) override {
            std::lock_guard<std::mutex> lk(tx_->mu);
            if (tx_->closed) {
                throw OpenError(OpenError::Kind::Transport);
            }
            tx_->write_lengths.push_back(length);
            tx_->transcript.insert(tx_->transcript.end(), data, data + length);
            for (size_t i = 0; i < length; ++i) {
                tx_->queue.push_back(data[i]);
            }
            tx_->cv.notify_all();
            return length;
        }

        void close_write() override {
            std::lock_guard<std::mutex> lk(tx_->mu);
            tx_->closed = true;
            tx_->cv.notify_all();
        }

        void abort() override {
            {
                std::lock_guard<std::mutex> lk(tx_->mu);
                tx_->closed = true;
                tx_->cv.notify_all();
            }
            {
                std::lock_guard<std::mutex> lk(rx_->mu);
                rx_->closed = true;
                rx_->cv.notify_all();
            }
        }

        int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
            std::unique_lock<std::mutex> lk(rx_->mu);
            if (rx_->queue.empty() && !rx_->closed) {
                rx_->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                                 [&] { return !rx_->queue.empty() || rx_->closed; });
            }
            if (rx_->queue.empty()) {
                return rx_->closed ? 0 : -1;
            }
            const size_t n = std::min(capacity, rx_->queue.size());
            for (size_t i = 0; i < n; ++i) {
                buffer[i] = rx_->queue.front();
                rx_->queue.pop_front();
            }
            return static_cast<int64_t>(n);
        }

        std::vector<uint8_t> tx_transcript() const {
            std::lock_guard<std::mutex> lk(tx_->mu);
            return tx_->transcript;
        }

        std::vector<size_t> tx_write_lengths() const {
            std::lock_guard<std::mutex> lk(tx_->mu);
            return tx_->write_lengths;
        }

        void inject_raw_to_peer(std::span<const uint8_t> raw) {
            std::lock_guard<std::mutex> lk(tx_->mu);
            for (uint8_t b : raw) {
                tx_->queue.push_back(b);
            }
            tx_->cv.notify_all();
        }

    private:
        std::shared_ptr<HalfChannel> rx_;
        std::shared_ptr<HalfChannel> tx_;
    };

    std::shared_ptr<HalfChannel> d2l = std::make_shared<HalfChannel>();
    std::shared_ptr<HalfChannel> l2d = std::make_shared<HalfChannel>();
    Endpoint dialer_io{l2d, d2l};
    Endpoint listener_io{d2l, l2d};
};

struct TempTestDir {
    std::filesystem::path dir;

    TempTestDir() {
        char tmpl[] = "/tmp/nitrogen-ipsec-test-XXXXXX";
        char* made = ::mkdtemp(tmpl);
        assert(made != nullptr);
        dir = made;
    }

    ~TempTestDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    std::string write_file(const std::string& name, std::string_view content, mode_t mode = 0600) {
        const auto p = dir / name;
        {
            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            assert(ofs.good());
            ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
            assert(ofs.good());
        }
        assert(::chmod(p.c_str(), mode) == 0);
        return p.string();
    }
};

std::vector<uint8_t> make_ipv4_packet(size_t total_len, uint8_t id_seed) {
    assert(total_len >= 20 && total_len <= 9000);
    std::vector<uint8_t> pkt(total_len, 0);
    pkt[0] = 0x45;  // IPv4, IHL=5 (20B)
    pkt[1] = 0x00;
    pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xff);
    pkt[3] = static_cast<uint8_t>(total_len & 0xff);
    pkt[4] = id_seed;
    pkt[5] = static_cast<uint8_t>(id_seed ^ 0x5a);
    pkt[8] = 64;    // TTL
    pkt[9] = 6;     // TCP
    pkt[12] = 10;
    pkt[13] = 1;
    pkt[14] = 0;
    pkt[15] = 1;
    pkt[16] = 10;
    pkt[17] = 2;
    pkt[18] = 0;
    pkt[19] = 1;
    for (size_t i = 20; i < total_len; ++i) {
        pkt[i] = static_cast<uint8_t>((i + id_seed) & 0xff);
    }
    return pkt;
}

std::vector<uint8_t> make_ipv6_packet(size_t payload_len, uint8_t seed) {
    const size_t total = 40 + payload_len;
    std::vector<uint8_t> pkt(total, 0);
    pkt[0] = 0x60;  // IPv6
    pkt[4] = static_cast<uint8_t>((payload_len >> 8) & 0xff);
    pkt[5] = static_cast<uint8_t>(payload_len & 0xff);
    pkt[6] = 17;    // UDP
    pkt[7] = 64;    // Hop Limit
    pkt[8] = 0x20;
    pkt[9] = 0x01;
    pkt[10] = 0x0d;
    pkt[11] = 0xb8;
    pkt[23] = 0x01;
    pkt[24] = 0x20;
    pkt[25] = 0x01;
    pkt[26] = 0x0d;
    pkt[27] = 0xb8;
    pkt[39] = 0x02;
    for (size_t i = 40; i < total; ++i) {
        pkt[i] = static_cast<uint8_t>((i ^ seed) & 0xff);
    }
    return pkt;
}

/// Generates an ECDSA P-256 CA + two leaf X.509v3 PEM certificates/keys using BoringSSL.
struct StandardX509TestPki {
    std::string ca_pem;
    std::string a_cert_pem;
    std::string a_key_pem;
    std::string b_cert_pem;
    std::string b_key_pem;
};

bool add_x509v3_ext(X509* issuer, X509* subj, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, nullptr, nullptr, 0);
    X509_EXTENSION* ex = X509V3_EXT_nconf_nid(nullptr, &ctx, nid, value);
    if (!ex) {
        return false;
    }
    const int ok = X509_add_ext(subj, ex, -1);
    X509_EXTENSION_free(ex);
    return ok == 1;
}

EVP_PKEY* generate_p256_evp_key(std::string& out_pem) {
    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    assert(ec != nullptr);
    assert(EC_KEY_generate_key(ec) == 1);
    EVP_PKEY* pkey = EVP_PKEY_new();
    assert(pkey != nullptr);
    assert(EVP_PKEY_assign_EC_KEY(pkey, ec) == 1);

    BIO* bio = BIO_new(BIO_s_mem());
    assert(PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    const uint8_t* data = nullptr;
    size_t len = 0;
    assert(BIO_mem_contents(bio, &data, &len) == 1);
    out_pem.assign(reinterpret_cast<const char*>(data), len);
    BIO_free(bio);
    return pkey;
}

std::string x509_to_pem_str(X509* cert) {
    BIO* bio = BIO_new(BIO_s_mem());
    assert(PEM_write_bio_X509(bio, cert) == 1);
    const uint8_t* data = nullptr;
    size_t len = 0;
    assert(BIO_mem_contents(bio, &data, &len) == 1);
    std::string s(reinterpret_cast<const char*>(data), len);
    BIO_free(bio);
    return s;
}

StandardX509TestPki make_standard_x509_pki() {
    StandardX509TestPki pki;
    std::string ca_key_pem;
    EVP_PKEY* ca_key = generate_p256_evp_key(ca_key_pem);
    X509* ca = X509_new();
    assert(X509_set_version(ca, 2) == 1);
    ASN1_INTEGER_set(X509_get_serialNumber(ca), 1);
    X509_gmtime_adj(X509_getm_notBefore(ca), -3600);
    X509_gmtime_adj(X509_getm_notAfter(ca), 86400 * 365);
    X509_NAME* ca_name = X509_get_subject_name(ca);
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Enterprise Test Root CA"),
                               -1, -1, 0);
    X509_set_issuer_name(ca, ca_name);
    X509_set_pubkey(ca, ca_key);
    assert(add_x509v3_ext(ca, ca, NID_basic_constraints, "critical,CA:TRUE") == true);
    assert(add_x509v3_ext(ca, ca, NID_key_usage, "critical,keyCertSign,cRLSign") == true);
    assert(X509_sign(ca, ca_key, EVP_sha256()) > 0);
    pki.ca_pem = x509_to_pem_str(ca);

    auto make_leaf = [&](long serial, const char* cn, std::string& cert_pem, std::string& key_pem) {
        EVP_PKEY* lkey = generate_p256_evp_key(key_pem);
        X509* leaf = X509_new();
        assert(X509_set_version(leaf, 2) == 1);
        ASN1_INTEGER_set(X509_get_serialNumber(leaf), serial);
        X509_gmtime_adj(X509_getm_notBefore(leaf), -3600);
        X509_gmtime_adj(X509_getm_notAfter(leaf), 86400 * 180);
        X509_NAME* sname = X509_get_subject_name(leaf);
        X509_NAME_add_entry_by_txt(sname, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
        X509_set_issuer_name(leaf, ca_name);
        X509_set_pubkey(leaf, lkey);
        assert(add_x509v3_ext(ca, leaf, NID_basic_constraints, "critical,CA:FALSE") == true);
        assert(add_x509v3_ext(ca, leaf, NID_key_usage, "critical,digitalSignature") == true);
        assert(X509_sign(leaf, ca_key, EVP_sha256()) > 0);
        cert_pem = x509_to_pem_str(leaf);
        X509_free(leaf);
        EVP_PKEY_free(lkey);
    };

    make_leaf(101, "gw-a.enterprise.example", pki.a_cert_pem, pki.a_key_pem);
    make_leaf(102, "gw-b.enterprise.example", pki.b_cert_pem, pki.b_key_pem);
    X509_free(ca);
    EVP_PKEY_free(ca_key);
    return pki;
}

void test_shangmi_vectors_and_gmt0015() {
    // 1. GB/T 32905 SM3 official test vectors
    const std::string v1 = "abc";
    const auto d1 = gm::sm3_digest(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(v1.data()), v1.size()));
    const auto exp_d1 =
        hex_to_vec("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");
    assert(std::equal(d1.begin(), d1.end(), exp_d1.begin()));

    std::string v2;
    for (int i = 0; i < 16; ++i) {
        v2 += "abcd";
    }
    const auto d2 = gm::sm3_digest(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(v2.data()), v2.size()));
    const auto exp_d2 =
        hex_to_vec("debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732");
    assert(std::equal(d2.begin(), d2.end(), exp_d2.begin()));

    // 2. HMAC-SM3 & RFC 7296 prf+
    const auto h1 = gm::hmac_sm3(exp_d1, exp_d2);
    const auto h1_again = gm::hmac_sm3(exp_d1, exp_d2);
    assert(h1 == h1_again);
    const auto prfp_80 = gm::prf_plus_hmac_sm3(exp_d1, exp_d2, 80);
    const auto prfp_32 = gm::prf_plus_hmac_sm3(exp_d1, exp_d2, 32);
    assert(prfp_80.size() == 80 && prfp_32.size() == 32);
    assert(std::equal(prfp_32.begin(), prfp_32.end(), prfp_80.begin()));

    // 3. GB/T 32907 SM4-CBC official single-block vector (zero IV -> raw block encryption)
    const auto sm4_key_vec = hex_to_vec("0123456789abcdeffedcba9876543210");
    const auto sm4_pt_vec  = hex_to_vec("0123456789abcdeffedcba9876543210");
    const auto sm4_exp_ct  = hex_to_vec("681edf34d206965e86b3e94f536e4246");
    std::array<uint8_t, 16> sm4_key{};
    std::array<uint8_t, 16> zero_iv{};
    std::memcpy(sm4_key.data(), sm4_key_vec.data(), 16);
    std::vector<uint8_t> cbc_ct(16);
    std::vector<uint8_t> cbc_rt(16);
    assert(gm::sm4_cbc_encrypt(sm4_key, zero_iv, sm4_pt_vec, cbc_ct));
    assert(cbc_ct == sm4_exp_ct);
    assert(gm::sm4_cbc_decrypt(sm4_key, zero_iv, cbc_ct, cbc_rt));
    assert(cbc_rt == sm4_pt_vec);

    // 4. RFC 8998 Appendix A.1 SM4-GCM official test vector!
    const auto gcm_key_v = hex_to_vec("0123456789abcdeffedcba9876543210");
    const auto gcm_iv_v  = hex_to_vec("00001234567800000000abcd");
    const auto gcm_aad_v = hex_to_vec("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    const auto gcm_pt_v  = hex_to_vec(
        "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbccccccccccccccccdddddddddddddddd"
        "eeeeeeeeeeeeeeeeffffffffffffffffeeeeeeeeeeeeeeeeaaaaaaaaaaaaaaaa");
    const auto gcm_exp_ct = hex_to_vec(
        "17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735"
        "d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d");
    const auto gcm_exp_tag = hex_to_vec("83de3541e4c2b58177e065a9bf7b62ec");

    std::array<uint8_t, 16> gcm_key{};
    std::array<uint8_t, 12> gcm_iv{};
    std::array<uint8_t, 16> gcm_tag{};
    std::memcpy(gcm_key.data(), gcm_key_v.data(), 16);
    std::memcpy(gcm_iv.data(), gcm_iv_v.data(), 12);
    std::vector<uint8_t> gcm_ct(gcm_pt_v.size());
    assert(gm::sm4_gcm_seal(gcm_key, gcm_iv, gcm_aad_v, gcm_pt_v, gcm_ct, gcm_tag));
    assert(gcm_ct == gcm_exp_ct);
    assert(std::equal(gcm_tag.begin(), gcm_tag.end(), gcm_exp_tag.begin()));

    std::vector<uint8_t> gcm_opened(gcm_ct.size());
    assert(gm::sm4_gcm_open(gcm_key, gcm_iv, gcm_aad_v, gcm_ct, gcm_tag, gcm_opened));
    assert(gcm_opened == gcm_pt_v);

    // Tamper tag & empty plaintext SM4-GCM check (used by empty DPD frames!)
    auto bad_tag = gcm_tag;
    bad_tag[0] ^= 0x01;
    assert(!gm::sm4_gcm_open(gcm_key, gcm_iv, gcm_aad_v, gcm_ct, bad_tag, gcm_opened));
    std::span<uint8_t> empty_out;
    std::array<uint8_t, 16> empty_tag{};
    assert(gm::sm4_gcm_seal(gcm_key, gcm_iv, gcm_aad_v, {}, empty_out, empty_tag));
    assert(gm::sm4_gcm_open(gcm_key, gcm_iv, gcm_aad_v, {}, empty_tag, empty_out));

    // 5. SM2 keygen, point compression/decompression, off-curve rejection, sign/verify, ECDH
    std::array<uint8_t, 32> eph_a_priv{}, eph_b_priv{};
    std::array<uint8_t, 64> eph_a_xy{}, eph_b_xy{};
    assert(gm::sm2_ephemeral_keypair(eph_a_priv, eph_a_xy));
    assert(gm::sm2_ephemeral_keypair(eph_b_priv, eph_b_xy));

    std::array<uint8_t, 32> shared_ab{}, shared_ba{};
    assert(gm::sm2_ecdh_shared_secret(eph_a_priv, eph_b_xy, shared_ab));
    assert(gm::sm2_ecdh_shared_secret(eph_b_priv, eph_a_xy, shared_ba));
    assert(shared_ab == shared_ba);

    // Corrupt curve point -> rejected!
    auto bad_xy = eph_b_xy;
    bad_xy[63] ^= 0x01;
    assert(!gm::sm2_ecdh_shared_secret(eph_a_priv, bad_xy, shared_ab));

    std::array<uint8_t, 65> pub_a_uncomp{};
    std::array<uint8_t, 33> pub_a_comp{};
    std::array<uint8_t, 65> pub_a_decomp{};
    assert(gm::sm2_derive_public_uncompressed(eph_a_priv, pub_a_uncomp));
    assert(gm::sm2_compress_public(pub_a_uncomp, pub_a_comp));
    assert(gm::sm2_decompress_public(pub_a_comp, pub_a_decomp));
    assert(pub_a_uncomp == pub_a_decomp);
    const std::array<uint8_t, 1> inf_oct{0x00};
    assert(!gm::sm2_decompress_public(inf_oct, pub_a_decomp));

    std::vector<uint8_t> sig;
    assert(gm::sm2_sign_sm3(eph_a_priv, gcm_pt_v, sig));
    assert(gm::sm2_verify_sm3(pub_a_uncomp, gcm_pt_v, sig));
    auto tampered_msg = gcm_pt_v;
    tampered_msg[0] ^= 0x80;
    assert(!gm::sm2_verify_sm3(pub_a_uncomp, tampered_msg, sig));

    // 6. GM/T 0015 deterministic dual-cert synthesis & zero "kerlico"/"nitrogen" strings
    std::vector<uint8_t> sign_der_1, enc_der_1, sign_der_2, enc_der_2;
    std::string reason;
    assert(gm::synthesize_gmt0015_dual_certs(
        eph_a_priv, eph_b_priv, "kerlico-nitrogen-test-id", sign_der_1, enc_der_1, reason));
    assert(gm::synthesize_gmt0015_dual_certs(
        eph_a_priv, eph_b_priv, "kerlico-nitrogen-test-id", sign_der_2, enc_der_2, reason));
    assert(sign_der_1 == sign_der_2);
    assert(enc_der_1 == enc_der_2);
    assert(!contains_ascii_ci(sign_der_1, "kerlico"));
    assert(!contains_ascii_ci(sign_der_1, "nitrogen"));
    assert(!contains_ascii_ci(enc_der_1, "kerlico"));
    assert(!contains_ascii_ci(enc_der_1, "nitrogen"));

    std::array<uint8_t, 65> pub_b_uncomp{};
    assert(gm::sm2_derive_public_uncompressed(eph_b_priv, pub_b_uncomp));
    assert(gm::verify_peer_gmt0015_dual_certs_pinned(
        sign_der_1, enc_der_1, pub_a_uncomp, pub_b_uncomp, reason));
    // Swapping signCert & encCert must fail KeyUsage separation!
    assert(!gm::verify_peer_gmt0015_dual_certs_pinned(
        enc_der_1, sign_der_1, pub_b_uncomp, pub_a_uncomp, reason));
}

void test_settings_validation_and_redaction() {
    TempTestDir tmp;
    std::array<uint8_t, 32> secret{};
    RAND_bytes(secret.data(), secret.size());
    const std::string secret_b64 = to_base64(secret);

    // 1. Group/world readable secret file rejected, and error contains neither path nor secret!
    const std::string bad_perm_psk = tmp.write_file("leaky.psk", secret_b64 + "\n", 0644);
    IpsecLinkConfig cfg;
    std::string err;
    nlohmann::json j = {
        {"framing", "ipsec-tcp"},
        {"linkId", "11223344556677889900aabbccddeeff"},
        {"localId", "10.1.0.1"},
        {"peerId", "10.2.0.1"},
        {"pskFile", bad_perm_psk},
    };
    assert(!parse_and_validate_ipsec_settings("bj-sh", j, cfg, err));
    assert(err.find("leaky.psk") == std::string::npos);
    assert(err.find(secret_b64) == std::string::npos);

    // 2. All-zero PSK rejected
    std::array<uint8_t, 32> zeros{};
    const std::string zero_psk = tmp.write_file("zero.psk", to_base64(zeros) + "\n", 0600);
    j["pskFile"] = zero_psk;
    assert(!parse_and_validate_ipsec_settings("bj-sh", j, cfg, err));

    // 3. Inline secret / unknown JSON key rejected
    const std::string ok_psk = tmp.write_file("ok.psk", secret_b64 + "\n", 0600);
    j["pskFile"] = ok_psk;
    assert(parse_and_validate_ipsec_settings("bj-sh", j, cfg, err));

    nlohmann::json j_inline = j;
    j_inline["psk"] = secret_b64;
    assert(!parse_and_validate_ipsec_settings("bj-sh", j_inline, cfg, err));
    assert(err.find(secret_b64) == std::string::npos);

    // 4. Ed25519 self-pin rejected
    uint8_t ed_pub[32];
    uint8_t ed_priv64[64];
    ED25519_keypair_from_seed(ed_pub, ed_priv64, secret.data());
    const std::string ed_seed_file = tmp.write_file("ed.key", secret_b64, 0600);
    nlohmann::json j_self_ed = {
        {"framing", "ipsec-tcp"},
        {"linkId", "11223344556677889900aabbccddeeff"},
        {"localId", "10.1.0.1"},
        {"peerId", "10.2.0.1"},
        {"privateKeyFile", ed_seed_file},
        {"peerPublicKey", to_base64(ed_pub)},
    };
    assert(!parse_and_validate_ipsec_settings("self-ed", j_self_ed, cfg, err));

    // 5. Identical SM2 sign & enc private keys rejected
    std::array<uint8_t, 32> sm2_s1{}, sm2_s2{}, sm2_s3{};
    std::array<uint8_t, 64> xy_unused{};
    assert(gm::sm2_ephemeral_keypair(sm2_s1, xy_unused));
    assert(gm::sm2_ephemeral_keypair(sm2_s2, xy_unused));
    assert(gm::sm2_ephemeral_keypair(sm2_s3, xy_unused));
    std::array<uint8_t, 65> sm2_p2{}, sm2_p3{};
    assert(gm::sm2_derive_public_uncompressed(sm2_s2, sm2_p2));
    assert(gm::sm2_derive_public_uncompressed(sm2_s3, sm2_p3));

    const std::string sm2_k1 = tmp.write_file("sm2-1.key", to_base64(sm2_s1), 0600);
    nlohmann::json j_same_sm2 = {
        {"framing", "gm-ipsec-tcp"},
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"localId", "10.1.0.1"},
        {"peerId", "10.2.0.1"},
        {"signKeyFile", sm2_k1},
        {"encKeyFile", sm2_k1},
        {"peerSignPublicKey", to_base64(sm2_p2)},
        {"peerEncPublicKey", to_base64(sm2_p3)},
    };
    assert(!parse_and_validate_ipsec_settings("gm-same", j_same_sm2, cfg, err));

    // 6. Expired GM/T 0015 certificate and wrong KeyUsage separation rejected
    std::array<uint8_t, 32> ca_priv{};
    assert(gm::sm2_ephemeral_keypair(ca_priv, xy_unused));
    const std::time_t now = std::time(nullptr);
    std::string ca_pem, sign_key_pem, enc_key_pem, expired_sign_cert, bad_ku_enc_cert, ok_sign_cert;
    assert(gm::encode_sm2_private_key_pem(sm2_s1, sign_key_pem));
    assert(gm::encode_sm2_private_key_pem(sm2_s2, enc_key_pem));
    assert(gm::build_gmt0015_ca_cert_pem(ca_priv, "Test GM CA", now - 3600, now + 86400, ca_pem));
    assert(gm::build_gmt0015_leaf_cert_pem(sm2_s1, "gw-a", gm::kKuDigitalSignature,
                                           now - 7200, now - 60, ca_pem, ca_priv,
                                           expired_sign_cert));
    assert(gm::build_gmt0015_leaf_cert_pem(sm2_s1, "gw-a", gm::kKuDigitalSignature,
                                           now - 3600, now + 86400, ca_pem, ca_priv, ok_sign_cert));
    // Bad encCert carrying digitalSignature!
    assert(gm::build_gmt0015_leaf_cert_pem(
        sm2_s2, "gw-a", gm::kKuKeyEncipherment | gm::kKuDigitalSignature,
        now - 3600, now + 86400, ca_pem, ca_priv, bad_ku_enc_cert));

    const std::string ca_f    = tmp.write_file("gm-ca.pem", ca_pem, 0644);
    const std::string sk_f    = tmp.write_file("gm-sk.pem", sign_key_pem, 0600);
    const std::string ek_f    = tmp.write_file("gm-ek.pem", enc_key_pem, 0600);
    const std::string exp_sc  = tmp.write_file("gm-exp-sc.pem", expired_sign_cert, 0644);
    const std::string ok_sc   = tmp.write_file("gm-ok-sc.pem", ok_sign_cert, 0644);
    const std::string bad_ec  = tmp.write_file("gm-bad-ec.pem", bad_ku_enc_cert, 0644);

    nlohmann::json j_gm_pki = {
        {"framing", "gm-ipsec-tcp"},
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"localId", "10.1.0.1"},
        {"peerId", "10.2.0.1"},
        {"signCertFile", exp_sc},
        {"signKeyFile", sk_f},
        {"encCertFile", bad_ec},
        {"encKeyFile", ek_f},
        {"caFile", ca_f},
    };
    assert(!parse_and_validate_ipsec_settings("gm-exp", j_gm_pki, cfg, err));
    j_gm_pki["signCertFile"] = ok_sc;
    assert(!parse_and_validate_ipsec_settings("gm-bad-ku", j_gm_pki, cfg, err));

    // 7. Invalid gmTransforms ID (< 128) rejected
    const std::string sm2_k2 = tmp.write_file("sm2-2.key", to_base64(sm2_s2), 0600);
    nlohmann::json j_bad_trans = {
        {"framing", "gm-ipsec-tcp"},
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"localId", "10.1.0.1"},
        {"peerId", "10.2.0.1"},
        {"signKeyFile", sm2_k1},
        {"encKeyFile", sm2_k2},
        {"peerSignPublicKey", to_base64(sm2_p3)},
        {"peerEncPublicKey", to_base64(sm2_p2)},
        {"gmTransforms", {{"encr", 20}}},
    };
    assert(!parse_and_validate_ipsec_settings("gm-bad-id", j_bad_trans, cfg, err));
}

struct SessionRunSummary {
    std::vector<uint8_t> d2l_transcript;
    std::vector<uint8_t> l2d_transcript;
    std::vector<size_t> d2l_write_sizes;
    size_t handshake_d2l_frames{0};
};

SessionRunSummary run_full_session_verification(const IpsecLinkConfig& dialer_cfg,
                                                const IpsecLinkConfig& listener_cfg,
                                                bool expect_aead_exact_wire_sizes,
                                                bool expect_fragmented_ike_auth) {
    DuplexPipe pipe;
    auto dialer   = IpsecTcpSession::create_dialer(dialer_cfg);
    auto listener = IpsecTcpSession::create_listener(listener_cfg);

    std::string d_err, l_err;
    bool d_ok = false, l_ok = false;
    std::thread t_listener([&] { l_ok = listener->handshake(pipe.listener_io, l_err); });
    d_ok = dialer->handshake(pipe.dialer_io, d_err);
    t_listener.join();
    if (!d_ok || !l_ok) {
        std::cerr << "Handshake failed: dialer=" << d_err << " listener=" << l_err << "\n";
    }
    assert(d_ok && l_ok);

    const auto hs_writes = pipe.dialer_io.tx_write_lengths();
    const size_t hs_frame_count = hs_writes.size();
    // write[0] = "IKETCP" (6B), write[1] = IKE_SA_INIT, write[2..] = IKE_AUTH (1 SK or >=2 SKF)
    assert(hs_frame_count >= 3);
    assert(hs_writes[0] == 6);
    if (expect_fragmented_ike_auth) {
        assert(hs_frame_count >= 4);  // Multiple RFC 7383 SKF fragments!
        const auto hs_raw = pipe.dialer_io.tx_transcript();
        // Verify outer IKEv2 header of first IKE_AUTH frame has Next Payload = 53 (SKF)
        const size_t init_frame_len = hs_writes[1];
        const size_t auth_frame_off = 6 + init_frame_len;
        assert(auth_frame_off + 6 + 28 <= hs_raw.size());
        assert(hs_raw[auth_frame_off + 6 + 16] == 53);
    }

    // 1. 40 B IPv4 packet -> exact 78 B RFC 9329 frame on AEAD suites
    const auto v4_40 = make_ipv4_packet(40, 0x11);
    assert(dialer->send_ip_packet(pipe.dialer_io, v4_40, d_err));
    IpsecDecodedFrame rx;
    assert(listener->receive_frame(pipe.listener_io, rx, l_err));
    assert(rx.kind == IpsecRxKind::Ipv4Packet && rx.payload == v4_40);

    // 2. 1,360 B IPv4 packet -> exact 1,398 B RFC 9329 frame on AEAD suites
    const auto v4_1360 = make_ipv4_packet(1360, 0x22);
    assert(dialer->send_ip_packet(pipe.dialer_io, v4_1360, d_err));
    assert(listener->receive_frame(pipe.listener_io, rx, l_err));
    assert(rx.kind == IpsecRxKind::Ipv4Packet && rx.payload == v4_1360);

    // 3. 9 B BGP_ACK control record -> exact 78 B padded RFC 9329 frame on AEAD suites
    const std::array<uint8_t, 9> bgp_ack = {0x11, 0, 0, 0, 0, 0, 0, 0x04, 0x00};
    assert(dialer->send_control_record(pipe.dialer_io, bgp_ack, d_err));
    assert(listener->receive_frame(pipe.listener_io, rx, l_err));
    assert(rx.kind == IpsecRxKind::ControlRecord);
    assert(rx.payload.size() == 9 &&
           std::equal(bgp_ack.begin(), bgp_ack.end(), rx.payload.begin()));

    // 4. 20 B OPEN+linkId short control record (< 60 B) -> >= 98 B padded frame
    std::vector<uint8_t> open_rec = {0x01};
    open_rec.insert(open_rec.end(), dialer_cfg.link_id.begin(), dialer_cfg.link_id.end());
    open_rec.push_back(0x00);
    open_rec.push_back(0x05);
    open_rec.push_back(0x50);
    assert(dialer->send_control_record(pipe.dialer_io, open_rec, d_err));
    assert(listener->receive_frame(pipe.listener_io, rx, l_err));
    assert(rx.kind == IpsecRxKind::ControlRecord && rx.payload == open_rec);

    // 5. Reverse direction IPv6 + large BGP_DATA control record
    const auto v6_200 = make_ipv6_packet(160, 0x77);
    assert(listener->send_ip_packet(pipe.listener_io, v6_200, l_err));
    assert(dialer->receive_frame(pipe.dialer_io, rx, d_err));
    assert(rx.kind == IpsecRxKind::Ipv6Packet && rx.payload == v6_200);

    std::vector<uint8_t> bgp_data(512, 0x10);
    for (size_t i = 1; i < bgp_data.size(); ++i) {
        bgp_data[i] = static_cast<uint8_t>(i & 0xff);
    }
    assert(listener->send_control_record(pipe.listener_io, bgp_data, l_err));
    assert(dialer->receive_frame(pipe.dialer_io, rx, d_err));
    assert(rx.kind == IpsecRxKind::ControlRecord && rx.payload == bgp_data);

    const auto post_writes = pipe.dialer_io.tx_write_lengths();
    assert(post_writes.size() == hs_frame_count + 4);
    if (expect_aead_exact_wire_sizes) {
        assert(post_writes[hs_frame_count + 0] == 78);    // 40 B IPv4 -> 78 B
        assert(post_writes[hs_frame_count + 1] == 1398);  // 1,360 B IPv4 -> 1,398 B
        assert(post_writes[hs_frame_count + 2] == 78);    // 9 B BGP_ACK -> 78 B
        assert(post_writes[hs_frame_count + 3] == 98);    // 20 B OPEN -> 98 B (64 B AEAD pt)
    }

    // 6. DPD probe & automatic empty INFORMATIONAL response
    assert(!dialer->has_pending_dpd());
    assert(dialer->last_dpd_rtt_us() == 0);
    assert(dialer->send_dpd_probe(pipe.dialer_io, d_err));
    assert(dialer->has_pending_dpd());
    assert(dialer->pending_dpd_sent_ns() > 0);

    // Listener receives DPD probe and automatically emits empty encrypted INFORMATIONAL reply
    assert(listener->receive_frame(pipe.listener_io, rx, l_err));
    assert(rx.kind == IpsecRxKind::IkeControl && rx.payload.empty());

    const int64_t prev_rx_ns = dialer->last_rx_authenticated_ns();
    assert(dialer->receive_frame(pipe.dialer_io, rx, d_err));
    assert(rx.kind == IpsecRxKind::IkeControl && rx.payload.empty());
    assert(!dialer->has_pending_dpd());
    assert(dialer->last_dpd_rtt_us() >= 1);
    assert(dialer->last_rx_authenticated_ns() >= prev_rx_ns);

    SessionRunSummary summary;
    summary.d2l_transcript = pipe.dialer_io.tx_transcript();
    summary.l2d_transcript = pipe.listener_io.tx_transcript();
    summary.d2l_write_sizes = post_writes;
    summary.handshake_d2l_frames = hs_frame_count;

    // 7. Wire privacy checks: "IKETCP" ONLY at dialer offset 0; zero cleartext IDs, linkId, or certs!
    assert(summary.d2l_transcript.size() > 64);
    assert(std::memcmp(summary.d2l_transcript.data(), "IKETCP", 6) == 0);
    assert(std::memcmp(summary.l2d_transcript.data(), "IKETCP", 6) != 0);

    const std::span<const uint8_t> local_id_bytes(
        reinterpret_cast<const uint8_t*>(dialer_cfg.local_id.data()), dialer_cfg.local_id.size());
    const std::span<const uint8_t> peer_id_bytes(
        reinterpret_cast<const uint8_t*>(dialer_cfg.peer_id.data()), dialer_cfg.peer_id.size());

    for (const auto* raw : {&summary.d2l_transcript, &summary.l2d_transcript}) {
        assert(!contains_subspan(*raw, local_id_bytes));
        assert(!contains_subspan(*raw, peer_id_bytes));
        assert(!contains_subspan(*raw, dialer_cfg.link_id));
        if (!dialer_cfg.local_sign_cert_der.empty()) {
            assert(!contains_subspan(*raw, dialer_cfg.local_sign_cert_der));
        }
        if (!dialer_cfg.local_enc_cert_der.empty()) {
            assert(!contains_subspan(*raw, dialer_cfg.local_enc_cert_der));
        }
        if (!listener_cfg.local_sign_cert_der.empty()) {
            assert(!contains_subspan(*raw, listener_cfg.local_sign_cert_der));
        }
        if (!listener_cfg.local_enc_cert_der.empty()) {
            assert(!contains_subspan(*raw, listener_cfg.local_enc_cert_der));
        }
    }
    return summary;
}

void test_ipsec_tcp_all_modes_and_ciphers() {
    TempTestDir tmp;
    std::string err;

    // Mode 1: PSK + AES-256-GCM + P-256 (IPv4 IDs)
    std::array<uint8_t, 32> psk{};
    RAND_bytes(psk.data(), psk.size());
    const std::string psk_f = tmp.write_file("a.psk", to_base64(psk) + "\n", 0600);

    IpsecLinkConfig d_psk, l_psk;
    assert(parse_and_validate_ipsec_settings(
        "d-psk",
        {{"framing", "ipsec-tcp"},
         {"linkId", "0123456789abcdef0123456789abcdef"},
         {"cipher", "aes-256-gcm"},
         {"ikeDhGroup", "p256"},
         {"pskFile", psk_f},
         {"localId", "10.10.1.1"},
         {"peerId", "10.10.2.1"}},
        d_psk, err));
    assert(parse_and_validate_ipsec_settings(
        "l-psk",
        {{"framing", "ipsec-tcp"},
         {"linkId", "0123456789abcdef0123456789abcdef"},
         {"cipher", "aes-256-gcm"},
         {"ikeDhGroup", "p256"},
         {"pskFile", psk_f},
         {"localId", "10.10.2.1"},
         {"peerId", "10.10.1.1"}},
        l_psk, err));
    run_full_session_verification(d_psk, l_psk, /*expect_aead_exact_wire_sizes=*/true,
                                  /*expect_fragmented_ike_auth=*/false);

    // Mode 2: Ed25519 Pin (RFC 8420) + ChaCha20-Poly1305 + X25519 (IPv6 & KEY_ID IDs)
    std::array<uint8_t, 32> seed_a{}, seed_b{};
    RAND_bytes(seed_a.data(), seed_a.size());
    RAND_bytes(seed_b.data(), seed_b.size());
    uint8_t pub_a[32], pub_b[32], priv_tmp[64];
    ED25519_keypair_from_seed(pub_a, priv_tmp, seed_a.data());
    ED25519_keypair_from_seed(pub_b, priv_tmp, seed_b.data());
    const std::string ed_a_f = tmp.write_file("ed-a.key", to_base64(seed_a), 0600);
    const std::string ed_b_f = tmp.write_file("ed-b.key", to_base64(seed_b), 0600);

    IpsecLinkConfig d_ed, l_ed;
    assert(parse_and_validate_ipsec_settings(
        "d-ed",
        {{"framing", "ipsec-tcp"},
         {"linkId", "abcdef0123456789abcdef0123456789"},
         {"cipher", "chacha20-poly1305"},
         {"ikeDhGroup", "x25519"},
         {"privateKeyFile", ed_a_f},
         {"peerPublicKey", to_base64(pub_b)},
         {"localId", "2001:db8:100::1"},
         {"peerId", "router-shanghai-core"}},
        d_ed, err));
    assert(parse_and_validate_ipsec_settings(
        "l-ed",
        {{"framing", "ipsec-tcp"},
         {"linkId", "abcdef0123456789abcdef0123456789"},
         {"cipher", "chacha20-poly1305"},
         {"ikeDhGroup", "x25519"},
         {"privateKeyFile", ed_b_f},
         {"peerPublicKey", to_base64(pub_a)},
         {"localId", "router-shanghai-core"},
         {"peerId", "2001:db8:100::1"}},
        l_ed, err));
    run_full_session_verification(d_ed, l_ed, /*expect_aead_exact_wire_sizes=*/true,
                                  /*expect_fragmented_ike_auth=*/false);

    // Mode 3: X.509 CA + AES-256-GCM + P-256 (FQDN IDs, verifies encrypted IKE_AUTH)
    const auto pki = make_standard_x509_pki();
    const std::string ca_f   = tmp.write_file("x509-ca.pem", pki.ca_pem, 0644);
    const std::string ac_f   = tmp.write_file("x509-a.crt", pki.a_cert_pem, 0644);
    const std::string ak_f   = tmp.write_file("x509-a.key", pki.a_key_pem, 0600);
    const std::string bc_f   = tmp.write_file("x509-b.crt", pki.b_cert_pem, 0644);
    const std::string bk_f   = tmp.write_file("x509-b.key", pki.b_key_pem, 0600);

    IpsecLinkConfig d_x509, l_x509;
    assert(parse_and_validate_ipsec_settings(
        "d-x509",
        {{"framing", "ipsec-tcp"},
         {"linkId", "99887766554433221100ffeeddccbbaa"},
         {"cipher", "aes-256-gcm"},
         {"signCertFile", ac_f},
         {"signKeyFile", ak_f},
         {"caFile", ca_f},
         {"localId", "gw-a.enterprise.example"},
         {"peerId", "gw-b.enterprise.example"}},
        d_x509, err));
    assert(parse_and_validate_ipsec_settings(
        "l-x509",
        {{"framing", "ipsec-tcp"},
         {"linkId", "99887766554433221100ffeeddccbbaa"},
         {"cipher", "aes-256-gcm"},
         {"signCertFile", bc_f},
         {"signKeyFile", bk_f},
         {"caFile", ca_f},
         {"localId", "gw-b.enterprise.example"},
         {"peerId", "gw-a.enterprise.example"}},
        l_x509, err));
    run_full_session_verification(d_x509, l_x509, /*expect_aead_exact_wire_sizes=*/true,
                                  /*expect_fragmented_ike_auth=*/false);
}

void test_gm_ipsec_tcp_all_modes_ciphers_and_fragmentation() {
    TempTestDir tmp;
    std::string err;

    std::array<uint8_t, 32> a_sign_s{}, a_enc_s{}, b_sign_s{}, b_enc_s{}, ca_s{};
    std::array<uint8_t, 64> xy_unused{};
    assert(gm::sm2_ephemeral_keypair(a_sign_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(a_enc_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(b_sign_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(b_enc_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(ca_s, xy_unused));

    std::array<uint8_t, 65> a_sign_pub{}, a_enc_pub{}, b_sign_pub{}, b_enc_pub{};
    std::array<uint8_t, 33> b_sign_pub_comp{}, b_enc_pub_comp{};
    assert(gm::sm2_derive_public_uncompressed(a_sign_s, a_sign_pub));
    assert(gm::sm2_derive_public_uncompressed(a_enc_s, a_enc_pub));
    assert(gm::sm2_derive_public_uncompressed(b_sign_s, b_sign_pub));
    assert(gm::sm2_derive_public_uncompressed(b_enc_s, b_enc_pub));
    assert(gm::sm2_compress_public(b_sign_pub, b_sign_pub_comp));
    assert(gm::sm2_compress_public(b_enc_pub, b_enc_pub_comp));

    // Mode 1: GmDualKeyPin + SM4-GCM + RFC 7383 SKF encrypted fragmentation
    // (Dialer pins compressed 33B peer keys; Listener pins uncompressed 65B peer keys!)
    const std::string ask_raw = tmp.write_file("a-sm2-sign.key", to_base64(a_sign_s), 0600);
    const std::string aek_raw = tmp.write_file("a-sm2-enc.key", to_base64(a_enc_s), 0600);
    const std::string bsk_raw = tmp.write_file("b-sm2-sign.key", to_base64(b_sign_s), 0600);
    const std::string bek_raw = tmp.write_file("b-sm2-enc.key", to_base64(b_enc_s), 0600);

    IpsecLinkConfig d_gm_pin, l_gm_pin;
    assert(parse_and_validate_ipsec_settings(
        "d-gm-pin",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "fedcba98765432100123456789abcdef"},
         {"cipher", "sm4-gcm"},
         {"signKeyFile", ask_raw},
         {"encKeyFile", aek_raw},
         {"peerSignPublicKey", to_base64(b_sign_pub_comp)},
         {"peerEncPublicKey", to_base64(b_enc_pub_comp)},
         {"localId", "10.100.1.1"},
         {"peerId", "10.100.2.1"}},
        d_gm_pin, err));
    assert(parse_and_validate_ipsec_settings(
        "l-gm-pin",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "fedcba98765432100123456789abcdef"},
         {"cipher", "sm4-gcm"},
         {"signKeyFile", bsk_raw},
         {"encKeyFile", bek_raw},
         {"peerSignPublicKey", to_base64(a_sign_pub)},
         {"peerEncPublicKey", to_base64(a_enc_pub)},
         {"localId", "10.100.2.1"},
         {"peerId", "10.100.1.1"}},
        l_gm_pin, err));
    // Two synthesized GM/T 0015 DER certificates > 900B -> triggers RFC 7383 SKF fragmentation!
    run_full_session_verification(d_gm_pin, l_gm_pin, /*expect_aead_exact_wire_sizes=*/true,
                                  /*expect_fragmented_ike_auth=*/true);

    // Mode 2: GmDualCertCa (external GM/T 0015 PKI) + SM4-CBC + custom gmTransforms + SKF fragmentation
    const std::time_t now = std::time(nullptr);
    std::string ca_pem, ask_pem, aek_pem, bsk_pem, bek_pem, asc_pem, aec_pem, bsc_pem, bec_pem;
    assert(gm::build_gmt0015_ca_cert_pem(ca_s, "ShangMi Enterprise Root CA",
                                         now - 3600, now + 86400 * 365, ca_pem));
    assert(gm::encode_sm2_private_key_pem(a_sign_s, ask_pem));
    assert(gm::encode_sm2_private_key_pem(a_enc_s, aek_pem));
    assert(gm::encode_sm2_private_key_pem(b_sign_s, bsk_pem));
    assert(gm::encode_sm2_private_key_pem(b_enc_s, bek_pem));

    assert(gm::build_gmt0015_leaf_cert_pem(
        a_sign_s, "bj-gw.corp.cn", gm::kKuDigitalSignature | gm::kKuNonRepudiation,
        now - 3600, now + 86400 * 90, ca_pem, ca_s, asc_pem));
    assert(gm::build_gmt0015_leaf_cert_pem(
        a_enc_s, "bj-gw.corp.cn", gm::kKuKeyEncipherment | gm::kKuKeyAgreement,
        now - 3600, now + 86400 * 90, ca_pem, ca_s, aec_pem));
    assert(gm::build_gmt0015_leaf_cert_pem(
        b_sign_s, "sh-gw.corp.cn", gm::kKuDigitalSignature,
        now - 3600, now + 86400 * 90, ca_pem, ca_s, bsc_pem));
    assert(gm::build_gmt0015_leaf_cert_pem(
        b_enc_s, "sh-gw.corp.cn", gm::kKuDataEncipherment | gm::kKuKeyEncipherment,
        now - 3600, now + 86400 * 90, ca_pem, ca_s, bec_pem));

    const std::string gm_ca_f  = tmp.write_file("gm-root.pem", ca_pem, 0644);
    const std::string gm_ask_f = tmp.write_file("gm-a-sk.pem", ask_pem, 0600);
    const std::string gm_aek_f = tmp.write_file("gm-a-ek.pem", aek_pem, 0600);
    const std::string gm_bsk_f = tmp.write_file("gm-b-sk.pem", bsk_pem, 0600);
    const std::string gm_bek_f = tmp.write_file("gm-b-ek.pem", bek_pem, 0600);
    const std::string gm_asc_f = tmp.write_file("gm-a-sc.pem", asc_pem, 0644);
    const std::string gm_aec_f = tmp.write_file("gm-a-ec.pem", aec_pem, 0644);
    const std::string gm_bsc_f = tmp.write_file("gm-b-sc.pem", bsc_pem, 0644);
    const std::string gm_bec_f = tmp.write_file("gm-b-ec.pem", bec_pem, 0644);

    const nlohmann::json custom_gm_trans = {
        {"encr", 140},
        {"prf", 141},
        {"integ", 142},
        {"dh", 2048},
    };
    IpsecLinkConfig d_gm_ca, l_gm_ca;
    assert(parse_and_validate_ipsec_settings(
        "d-gm-ca",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "13579bdf2468ace013579bdf2468ace0"},
         {"cipher", "sm4-cbc"},
         {"gmTransforms", custom_gm_trans},
         {"signCertFile", gm_asc_f},
         {"signKeyFile", gm_ask_f},
         {"encCertFile", gm_aec_f},
         {"encKeyFile", gm_aek_f},
         {"caFile", gm_ca_f},
         {"peerSignPublicKey", to_base64(b_sign_pub_comp)},
         {"localId", "@bj-gw.corp.cn"},
         {"peerId", "@sh-gw.corp.cn"}},
        d_gm_ca, err));
    assert(parse_and_validate_ipsec_settings(
        "l-gm-ca",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "13579bdf2468ace013579bdf2468ace0"},
         {"cipher", "sm4-cbc"},
         {"gmTransforms", custom_gm_trans},
         {"signCertFile", gm_bsc_f},
         {"signKeyFile", gm_bsk_f},
         {"encCertFile", gm_bec_f},
         {"encKeyFile", gm_bek_f},
         {"caFile", gm_ca_f},
         {"localId", "@sh-gw.corp.cn"},
         {"peerId", "@bj-gw.corp.cn"}},
        l_gm_ca, err));
    run_full_session_verification(d_gm_ca, l_gm_ca, /*expect_aead_exact_wire_sizes=*/false,
                                  /*expect_fragmented_ike_auth=*/true);

    // Mode 3: Gm PSK + SM4-GCM
    std::array<uint8_t, 32> gm_psk{};
    RAND_bytes(gm_psk.data(), gm_psk.size());
    const std::string gm_psk_f = tmp.write_file("gm.psk", to_base64(gm_psk), 0600);
    IpsecLinkConfig d_gm_psk, l_gm_psk;
    assert(parse_and_validate_ipsec_settings(
        "d-gm-psk",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "2468ace013579bdf2468ace013579bdf"},
         {"cipher", "sm4-gcm"},
         {"pskFile", gm_psk_f},
         {"localId", "172.16.1.1"},
         {"peerId", "172.16.2.1"}},
        d_gm_psk, err));
    assert(parse_and_validate_ipsec_settings(
        "l-gm-psk",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "2468ace013579bdf2468ace013579bdf"},
         {"cipher", "sm4-gcm"},
         {"pskFile", gm_psk_f},
         {"localId", "172.16.2.1"},
         {"peerId", "172.16.1.1"}},
        l_gm_psk, err));
    run_full_session_verification(d_gm_psk, l_gm_psk, /*expect_aead_exact_wire_sizes=*/true,
                                  /*expect_fragmented_ike_auth=*/false);
}

void test_replay_tamper_and_credential_rejection() {
    TempTestDir tmp;
    std::string err;

    std::array<uint8_t, 32> psk1{}, psk2{};
    RAND_bytes(psk1.data(), psk1.size());
    RAND_bytes(psk2.data(), psk2.size());
    const std::string psk1_f = tmp.write_file("p1.psk", to_base64(psk1), 0600);
    const std::string psk2_f = tmp.write_file("p2.psk", to_base64(psk2), 0600);

    IpsecLinkConfig d_cfg, l_cfg, l_wrong_psk, l_wrong_peer_id;
    assert(parse_and_validate_ipsec_settings(
        "d",
        {{"framing", "ipsec-tcp"},
         {"linkId", "11112222333344445555666677778888"},
         {"pskFile", psk1_f},
         {"localId", "10.0.0.1"},
         {"peerId", "10.0.0.2"}},
        d_cfg, err));
    assert(parse_and_validate_ipsec_settings(
        "l",
        {{"framing", "ipsec-tcp"},
         {"linkId", "11112222333344445555666677778888"},
         {"pskFile", psk1_f},
         {"localId", "10.0.0.2"},
         {"peerId", "10.0.0.1"}},
        l_cfg, err));
    assert(parse_and_validate_ipsec_settings(
        "l-bad-psk",
        {{"framing", "ipsec-tcp"},
         {"linkId", "11112222333344445555666677778888"},
         {"pskFile", psk2_f},
         {"localId", "10.0.0.2"},
         {"peerId", "10.0.0.1"}},
        l_wrong_psk, err));
    assert(parse_and_validate_ipsec_settings(
        "l-bad-id",
        {{"framing", "ipsec-tcp"},
         {"linkId", "11112222333344445555666677778888"},
         {"pskFile", psk1_f},
         {"localId", "10.0.0.2"},
         {"peerId", "10.0.0.99"}},
        l_wrong_peer_id, err));

    // 1. Bad "IKETCP" prefix -> listener closes silently with ZERO bytes written!
    {
        DuplexPipe pipe;
        auto listener = IpsecTcpSession::create_listener(l_cfg);
        const uint8_t http_probe[] = {'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P'};
        pipe.dialer_io.inject_raw_to_peer(http_probe);
        pipe.dialer_io.close_write();
        std::string l_err;
        assert(!listener->handshake(pipe.listener_io, l_err));
        assert(pipe.listener_io.tx_transcript().empty());
    }

    // 2. Wrong PSK -> handshake rejected
    {
        DuplexPipe pipe;
        auto dialer   = IpsecTcpSession::create_dialer(d_cfg);
        auto listener = IpsecTcpSession::create_listener(l_wrong_psk);
        std::string d_err, l_err;
        bool l_ok = false;
        std::thread t([&] {
            l_ok = listener->handshake(pipe.listener_io, l_err);
            pipe.listener_io.abort();
        });
        const bool d_ok = dialer->handshake(pipe.dialer_io, d_err);
        t.join();
        assert(!l_ok && !d_ok);
    }

    // 3. Wrong peerId -> handshake rejected
    {
        DuplexPipe pipe;
        auto dialer   = IpsecTcpSession::create_dialer(d_cfg);
        auto listener = IpsecTcpSession::create_listener(l_wrong_peer_id);
        std::string d_err, l_err;
        bool l_ok = false;
        std::thread t([&] {
            l_ok = listener->handshake(pipe.listener_io, l_err);
            pipe.listener_io.abort();
        });
        const bool d_ok = dialer->handshake(pipe.dialer_io, d_err);
        t.join();
        assert(!l_ok && !d_ok);
    }

    // 4. ESP replay attack, out-of-window (< max_seq - 63), and ciphertext tamper rejection
    {
        DuplexPipe pipe;
        auto dialer   = IpsecTcpSession::create_dialer(d_cfg);
        auto listener = IpsecTcpSession::create_listener(l_cfg);
        std::string d_err, l_err;
        std::thread t([&] { assert(listener->handshake(pipe.listener_io, l_err)); });
        assert(dialer->handshake(pipe.dialer_io, d_err));
        t.join();

        const size_t before_esp = pipe.dialer_io.tx_transcript().size();
        const auto pkt1 = make_ipv4_packet(64, 1);
        assert(dialer->send_ip_packet(pipe.dialer_io, pkt1, d_err));
        const auto after_esp1 = pipe.dialer_io.tx_transcript();
        const std::vector<uint8_t> captured_esp1(
            after_esp1.begin() + static_cast<std::ptrdiff_t>(before_esp), after_esp1.end());

        IpsecDecodedFrame rx;
        assert(listener->receive_frame(pipe.listener_io, rx, l_err));
        assert(rx.kind == IpsecRxKind::Ipv4Packet && rx.payload == pkt1);

        // Exact replay of Seq=1 -> rejected!
        pipe.dialer_io.inject_raw_to_peer(captured_esp1);
        assert(!listener->receive_frame(pipe.listener_io, rx, l_err));

        // Send 70 fresh valid packets (Seq 2..71) so window advances to 71, while withholding Seq=2
        std::vector<uint8_t> captured_esp2;
        for (int s = 2; s <= 71; ++s) {
            const size_t off0 = pipe.dialer_io.tx_transcript().size();
            const auto p = make_ipv4_packet(64, static_cast<uint8_t>(s));
            assert(dialer->send_ip_packet(pipe.dialer_io, p, d_err));
            if (s == 2) {
                const auto tr = pipe.dialer_io.tx_transcript();
                captured_esp2.assign(tr.begin() + static_cast<std::ptrdiff_t>(off0), tr.end());
                // Drain Seq=2 from pipe without delivering it yet!
                std::vector<uint8_t> discard(captured_esp2.size());
                size_t got = 0;
                while (got < discard.size()) {
                    got += pipe.listener_io.read(discard.data() + got, discard.size() - got);
                }
            } else {
                assert(listener->receive_frame(pipe.listener_io, rx, l_err));
                assert(rx.payload == p);
            }
        }
        // Now max_seq == 71; Seq=2 is 69 behind (>= 64) -> MUST be rejected by anti-replay window!
        pipe.dialer_io.inject_raw_to_peer(captured_esp2);
        assert(!listener->receive_frame(pipe.listener_io, rx, l_err));

        // Tampered ESP ciphertext -> rejected without advancing replay window!
        const size_t off_t = pipe.dialer_io.tx_transcript().size();
        const auto pkt72 = make_ipv4_packet(64, 72);
        assert(dialer->send_ip_packet(pipe.dialer_io, pkt72, d_err));
        const auto tr72 = pipe.dialer_io.tx_transcript();
        std::vector<uint8_t> valid_esp72(tr72.begin() + static_cast<std::ptrdiff_t>(off_t),
                                         tr72.end());
        // Drain valid_esp72, inject bit-flipped copy first, then genuine copy!
        {
            std::vector<uint8_t> drain(valid_esp72.size());
            size_t got = 0;
            while (got < drain.size()) {
                got += pipe.listener_io.read(drain.data() + got, drain.size() - got);
            }
        }
        auto tampered_esp72 = valid_esp72;
        tampered_esp72[25] ^= 0x01;
        pipe.dialer_io.inject_raw_to_peer(tampered_esp72);
        assert(!listener->receive_frame(pipe.listener_io, rx, l_err));
        // Genuine Seq=72 still succeeds because failed AEAD did not mark replay bitmap!
        pipe.dialer_io.inject_raw_to_peer(valid_esp72);
        assert(listener->receive_frame(pipe.listener_io, rx, l_err));
        assert(rx.payload == pkt72);
    }
}

void test_inband_rekey_under_continuous_traffic_and_hard_expiry() {
    TempTestDir tmp;
    std::string err;

    std::array<uint8_t, 32> a_sign_s{}, a_enc_s{}, b_sign_s{}, b_enc_s{};
    std::array<uint8_t, 64> xy_unused{};
    assert(gm::sm2_ephemeral_keypair(a_sign_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(a_enc_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(b_sign_s, xy_unused));
    assert(gm::sm2_ephemeral_keypair(b_enc_s, xy_unused));
    std::array<uint8_t, 65> a_sign_pub{}, a_enc_pub{}, b_sign_pub{}, b_enc_pub{};
    assert(gm::sm2_derive_public_uncompressed(a_sign_s, a_sign_pub));
    assert(gm::sm2_derive_public_uncompressed(a_enc_s, a_enc_pub));
    assert(gm::sm2_derive_public_uncompressed(b_sign_s, b_sign_pub));
    assert(gm::sm2_derive_public_uncompressed(b_enc_s, b_enc_pub));

    const std::string ask_f = tmp.write_file("rk-ask.key", to_base64(a_sign_s), 0600);
    const std::string aek_f = tmp.write_file("rk-aek.key", to_base64(a_enc_s), 0600);
    const std::string bsk_f = tmp.write_file("rk-bsk.key", to_base64(b_sign_s), 0600);
    const std::string bek_f = tmp.write_file("rk-bek.key", to_base64(b_enc_s), 0600);

    // Configure `rekeySeconds = 1` so Child SA rekeys at ~0.81..0.88s and IKE SA rekeys at ~6.5s,
    // OR test Child SA + IKE SA rekeying under continuous bidirectional multithreaded traffic!
    // Wait: with `rekeySeconds = 1`, `8 * rekeySeconds = 8s`. Let's run 2.3s of continuous
    // bidirectional packet traffic (triggering >= 2 live Child SA CREATE_CHILD_SA + DELETE
    // rotations, surviving well past the initial 1.0s hard bound!) AND also test IKE SA rekey!
    IpsecLinkConfig d_cfg, l_cfg;
    assert(parse_and_validate_ipsec_settings(
        "d-rk",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "aaaaaaaaaaaaaaaa5555555555555555"},
         {"cipher", "sm4-gcm"},
         {"rekeySeconds", 1},
         {"signKeyFile", ask_f},
         {"encKeyFile", aek_f},
         {"peerSignPublicKey", to_base64(b_sign_pub)},
         {"peerEncPublicKey", to_base64(b_enc_pub)},
         {"localId", "10.9.1.1"},
         {"peerId", "10.9.2.1"}},
        d_cfg, err));
    assert(parse_and_validate_ipsec_settings(
        "l-rk",
        {{"framing", "gm-ipsec-tcp"},
         {"linkId", "aaaaaaaaaaaaaaaa5555555555555555"},
         {"cipher", "sm4-gcm"},
         {"rekeySeconds", 1},
         {"signKeyFile", bsk_f},
         {"encKeyFile", bek_f},
         {"peerSignPublicKey", to_base64(a_sign_pub)},
         {"peerEncPublicKey", to_base64(a_enc_pub)},
         {"localId", "10.9.2.1"},
         {"peerId", "10.9.1.1"}},
        l_cfg, err));

    // Also shorten IKE SA budget via a second sub-test or run 7.2s? Wait: 7.2s is fast (< 8s total!),
    // let's check: in 7.2s with `rekeySeconds = 1`, Child SA rekeys ~7 times AND IKE SA
    // (`8 * 1 = 8s`, soft deadline `81%..88%` of `8s` = `6.48s..7.04s`) ALSO rekeys in-band via
    // `CREATE_CHILD_SA` (`Protocol ID = 1`) + `INFORMATIONAL` `DELETE`, AND post-IKE-rekey DPD
    // and Child SA traffic keep flowing past `8.1s` (proving BOTH Child SA and IKE SA survived
    // their original hard deadlines)!
    {
        DuplexPipe pipe;
        auto dialer   = IpsecTcpSession::create_dialer(d_cfg);
        auto listener = IpsecTcpSession::create_listener(l_cfg);
        std::string d_hs_err, l_hs_err;
        std::thread ths([&] { assert(listener->handshake(pipe.listener_io, l_hs_err)); });
        assert(dialer->handshake(pipe.dialer_io, d_hs_err));
        ths.join();

        std::atomic<bool> stop_tx{false};
        std::atomic<uint64_t> d_sent{0}, l_sent{0}, d_rcvd_ip{0}, l_rcvd_ip{0};
        std::atomic<uint64_t> d_ike_ctrl{0}, l_ike_ctrl{0};

        std::thread t_d_rx([&] {
            IpsecDecodedFrame f;
            std::string e;
            while (dialer->receive_frame(pipe.dialer_io, f, e)) {
                if (f.kind == IpsecRxKind::Ipv4Packet) {
                    d_rcvd_ip.fetch_add(1, std::memory_order_relaxed);
                } else if (f.kind == IpsecRxKind::IkeControl) {
                    d_ike_ctrl.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });

        std::thread t_l_rx([&] {
            IpsecDecodedFrame f;
            std::string e;
            while (listener->receive_frame(pipe.listener_io, f, e)) {
                if (f.kind == IpsecRxKind::Ipv4Packet) {
                    l_rcvd_ip.fetch_add(1, std::memory_order_relaxed);
                } else if (f.kind == IpsecRxKind::IkeControl) {
                    l_ike_ctrl.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });

        std::thread t_d_tx([&] {
            std::string e;
            uint8_t seq = 0;
            while (!stop_tx.load(std::memory_order_relaxed)) {
                assert(dialer->poll_maintenance(pipe.dialer_io, e));
                const auto pkt = make_ipv4_packet(128, ++seq);
                assert(dialer->send_ip_packet(pipe.dialer_io, pkt, e));
                d_sent.fetch_add(1, std::memory_order_relaxed);
                if ((seq % 25) == 0) {
                    assert(dialer->send_dpd_probe(pipe.dialer_io, e));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            }
        });

        std::thread t_l_tx([&] {
            std::string e;
            uint8_t seq = 0;
            while (!stop_tx.load(std::memory_order_relaxed)) {
                assert(listener->poll_maintenance(pipe.listener_io, e));
                const auto pkt = make_ipv4_packet(128, ++seq);
                assert(listener->send_ip_packet(pipe.listener_io, pkt, e));
                l_sent.fetch_add(1, std::memory_order_relaxed);
                std::this_thread::sleep_for(std::chrono::milliseconds(15));
            }
        });

        // Run for 8.3 seconds (> 8 * rekeySeconds = 8.0s!) so BOTH multiple Child SA rotations
        // AND an in-band parent IKE SA rotation MUST complete before the 8.0s hard IKE deadline!
        std::this_thread::sleep_for(std::chrono::milliseconds(8300));
        stop_tx.store(true, std::memory_order_relaxed);
        t_d_tx.join();
        t_l_tx.join();

        // Drain any remaining in-flight packets cleanly
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        pipe.dialer_io.abort();
        pipe.listener_io.abort();
        t_d_rx.join();
        t_l_rx.join();

        assert(d_sent.load() > 200 && l_sent.load() > 200);
        assert(l_rcvd_ip.load() == d_sent.load());
        assert(d_rcvd_ip.load() == l_sent.load());
        // Multiple CREATE_CHILD_SA + DELETE + DPD IKE control frames processed on both sides!
        assert(d_ike_ctrl.load() >= 10 && l_ike_ctrl.load() >= 10);
        assert(dialer->last_dpd_rtt_us() >= 1);

        // Confirm on raw wire transcript that ESP SPI actually changed at least 4 times
        // and IKE SPI changed at least once!
        const auto d_wire = pipe.dialer_io.tx_transcript();
        std::vector<uint32_t> distinct_esp_spis;
        std::vector<uint64_t> distinct_ike_spis;
        size_t pos = 6;  // skip "IKETCP"
        while (pos + 6 <= d_wire.size()) {
            const uint16_t flen =
                static_cast<uint16_t>((static_cast<uint16_t>(d_wire[pos]) << 8) | d_wire[pos + 1]);
            assert(flen >= 34 && pos + flen <= d_wire.size());
            const uint32_t spi = (static_cast<uint32_t>(d_wire[pos + 2]) << 24) |
                                 (static_cast<uint32_t>(d_wire[pos + 3]) << 16) |
                                 (static_cast<uint32_t>(d_wire[pos + 4]) << 8) |
                                 static_cast<uint32_t>(d_wire[pos + 5]);
            if (spi != 0) {
                if (std::find(distinct_esp_spis.begin(), distinct_esp_spis.end(), spi) ==
                    distinct_esp_spis.end()) {
                    distinct_esp_spis.push_back(spi);
                }
            } else if (pos + 14 <= d_wire.size()) {
                uint64_t ike_spi_i = 0;
                std::memcpy(&ike_spi_i, d_wire.data() + pos + 6, 8);
                if (std::find(distinct_ike_spis.begin(), distinct_ike_spis.end(), ike_spi_i) ==
                    distinct_ike_spis.end()) {
                    distinct_ike_spis.push_back(ike_spi_i);
                }
            }
            pos += flen;
        }
        assert(pos == d_wire.size());
        assert(distinct_esp_spis.size() >= 5);  // Initial Child SA + >= 4 rotated Child SA SPIs!
        assert(distinct_ike_spis.size() >= 2);  // Initial IKE SA + rotated IKE SA SPI!
    }

    // Hard bound fail-closed check: without poll_maintenance rekeying, Child SA expires after 1s
    {
        DuplexPipe pipe;
        auto dialer   = IpsecTcpSession::create_dialer(d_cfg);
        auto listener = IpsecTcpSession::create_listener(l_cfg);
        std::string d_err, l_err;
        std::thread ths([&] { assert(listener->handshake(pipe.listener_io, l_err)); });
        assert(dialer->handshake(pipe.dialer_io, d_err));
        ths.join();

        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        assert(!dialer->poll_maintenance(pipe.dialer_io, d_err));
        assert(!dialer->send_ip_packet(pipe.dialer_io, make_ipv4_packet(40, 1), d_err));
    }
}

}  // namespace

int main() {
    test_shangmi_vectors_and_gmt0015();
    test_settings_validation_and_redaction();
    test_ipsec_tcp_all_modes_and_ciphers();
    test_gm_ipsec_tcp_all_modes_ciphers_and_fragmentation();
    test_replay_tamper_and_credential_rejection();
    test_inband_rekey_under_continuous_traffic_and_hard_expiry();
    std::cout << "All nitrogen_ipsec tests passed.\n";
    return 0;
}
