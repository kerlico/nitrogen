#include "kerlico/core/domain.hpp"
#include "kerlico/module/module.hpp"
#include "noise.hpp"
#include "session.hpp"

#include <openssl/rand.h>

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico::modules {
const ProtocolModule& nitrogen();
}

namespace {

using namespace kerlico;
using namespace kerlico::nitrogen;

std::string bytes_to_hex(std::span<const uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::vector<uint8_t> hex_to_bytes(std::string_view hex) {
    assert(hex.size() % 2 == 0);
    std::vector<uint8_t> out(hex.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
        assert(false);
        return 0;
    };
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
    }
    return out;
}

uint16_t pick_free_tcp_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    int rc = ::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin));
    assert(rc == 0);
    socklen_t len = sizeof(sin);
    rc = ::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &len);
    assert(rc == 0);
    uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    assert(port != 0);
    return port;
}

size_t count_open_fds() {
    size_t open_count = 0;
    for (int fd = 0; fd < 512; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) {
            ++open_count;
        }
    }
    return open_count;
}

struct TempSecretFile {
    std::string path;

    TempSecretFile(const std::string& content, mode_t mode = 0600) {
        char tmpl[] = "/tmp/kerlico-nitrogen-test-XXXXXX";
        int fd = ::mkstemp(tmpl);
        assert(fd >= 0);
        path = tmpl;
        assert(::fchmod(fd, mode) == 0);
        size_t off = 0;
        while (off < content.size()) {
            ssize_t w = ::write(fd, content.data() + off, content.size() - off);
            assert(w > 0);
            off += static_cast<size_t>(w);
        }
        ::close(fd);
    }

    ~TempSecretFile() {
        if (!path.empty()) {
            ::unlink(path.c_str());
        }
    }
};

template <typename Pred>
bool wait_until(Pred&& pred, int timeout_ms = 5000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

std::vector<uint8_t> build_ipv4_udp_packet(uint32_t src_be,
                                           uint32_t dst_be,
                                           uint16_t sport,
                                           uint16_t dport,
                                           std::span<const uint8_t> payload,
                                           uint16_t frag_id = 0x1234,
                                           uint16_t frag_flags_off = 0) {
    const uint16_t total_len = static_cast<uint16_t>(20 + 8 + payload.size());
    std::vector<uint8_t> pkt(total_len, 0);
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xFFu);
    pkt[3] = static_cast<uint8_t>(total_len & 0xFFu);
    pkt[4] = static_cast<uint8_t>((frag_id >> 8) & 0xFFu);
    pkt[5] = static_cast<uint8_t>(frag_id & 0xFFu);
    pkt[6] = static_cast<uint8_t>((frag_flags_off >> 8) & 0xFFu);
    pkt[7] = static_cast<uint8_t>(frag_flags_off & 0xFFu);
    pkt[8] = 64;
    pkt[9] = IPPROTO_UDP;
    std::memcpy(pkt.data() + 12, &src_be, 4);
    std::memcpy(pkt.data() + 16, &dst_be, 4);

    pkt[20] = static_cast<uint8_t>((sport >> 8) & 0xFFu);
    pkt[21] = static_cast<uint8_t>(sport & 0xFFu);
    pkt[22] = static_cast<uint8_t>((dport >> 8) & 0xFFu);
    pkt[23] = static_cast<uint8_t>(dport & 0xFFu);
    const uint16_t ulen = static_cast<uint16_t>(8 + payload.size());
    pkt[24] = static_cast<uint8_t>((ulen >> 8) & 0xFFu);
    pkt[25] = static_cast<uint8_t>(ulen & 0xFFu);
    if (!payload.empty()) {
        std::memcpy(pkt.data() + 28, payload.data(), payload.size());
    }
    return pkt;
}

std::vector<uint8_t> build_ipv6_frag_packet(uint8_t flow_idx,
                                            uint32_t frag_id,
                                            uint16_t frag_off_m,
                                            std::span<const uint8_t> payload) {
    // IPv6 base (40B) + Hop-by-Hop ext (8B) + Fragment ext (8B) + payload
    const uint16_t plen = static_cast<uint16_t>(8 + 8 + payload.size());
    std::vector<uint8_t> pkt(40 + plen, 0);
    pkt[0] = 0x60;
    pkt[1] = 0x00;
    pkt[2] = 0x00;
    pkt[3] = flow_idx;
    pkt[4] = static_cast<uint8_t>((plen >> 8) & 0xFFu);
    pkt[5] = static_cast<uint8_t>(plen & 0xFFu);
    pkt[6] = 0;   // Hop-by-Hop Options
    pkt[7] = 64;  // Hop Limit
    pkt[8] = 0xfd;
    pkt[23] = 0x01;
    pkt[24] = 0xfd;
    pkt[39] = 0x02;

    // Hop-by-Hop (8B) -> Next Header = 44 (Fragment)
    pkt[40] = 44;
    pkt[41] = 0;  // (0 + 1) * 8 = 8 bytes

    // Fragment Header (8B) -> Next Header = 17 (UDP)
    pkt[48] = IPPROTO_UDP;
    pkt[49] = 0;
    pkt[50] = static_cast<uint8_t>((frag_off_m >> 8) & 0xFFu);
    pkt[51] = static_cast<uint8_t>(frag_off_m & 0xFFu);
    pkt[52] = static_cast<uint8_t>((frag_id >> 24) & 0xFFu);
    pkt[53] = static_cast<uint8_t>((frag_id >> 16) & 0xFFu);
    pkt[54] = static_cast<uint8_t>((frag_id >> 8) & 0xFFu);
    pkt[55] = static_cast<uint8_t>(frag_id & 0xFFu);
    if (!payload.empty()) {
        std::memcpy(pkt.data() + 56, payload.data(), payload.size());
    }
    return pkt;
}

// -------------------------------------------- 1. Worked Wire Vector Test ---

void test_worked_wire_vector() {
    std::array<uint8_t, 32> dialer_static_priv{};
    std::array<uint8_t, 32> listener_static_priv{};
    std::array<uint8_t, 32> dialer_ephem_priv{};
    std::array<uint8_t, 32> listener_ephem_priv{};
    for (size_t i = 0; i < 32; ++i) {
        dialer_static_priv[i] = static_cast<uint8_t>(0x00 + i);
        listener_static_priv[i] = static_cast<uint8_t>(0x20 + i);
        dialer_ephem_priv[i] = static_cast<uint8_t>(0x40 + i);
        listener_ephem_priv[i] = static_cast<uint8_t>(0x60 + i);
    }

    NoiseLinkConfig dialer_cfg;
    NoiseLinkConfig listener_cfg;
    assert(parse_link_id_hex("00112233445566778899aabbccddeeff", dialer_cfg.link_id));
    listener_cfg.link_id = dialer_cfg.link_id;

    dialer_cfg.local_static_private = dialer_static_priv;
    derive_x25519_public(dialer_cfg.local_static_private, dialer_cfg.local_static_public);
    listener_cfg.local_static_private = listener_static_priv;
    derive_x25519_public(listener_cfg.local_static_private, listener_cfg.local_static_public);

    dialer_cfg.peer_static_public = listener_cfg.local_static_public;
    listener_cfg.peer_static_public = dialer_cfg.local_static_public;

    // Verify Server B's `peerPublicKey` in the specification matches `20..3f` public key!
    assert(encode_base64_32(listener_cfg.local_static_public) ==
           "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ=");

    std::string err;
    NoiseInitiatorHandshake init_hs;
    std::array<uint8_t, kNoiseM1WireBytes> m1_wire{};
    assert(init_hs.start(dialer_cfg, &dialer_ephem_priv, m1_wire, err));
    assert(m1_wire[0] == 0x00 && m1_wire[1] == 0x60);

    std::array<uint8_t, kNoiseM2WireBytes> m2_wire{};
    NoiseHandshakeOutput resp_split;
    assert(noise_respond_handshake(listener_cfg, m1_wire, &listener_ephem_priv, m2_wire,
                                   resp_split, err));
    assert(m2_wire[0] == 0x00 && m2_wire[1] == 0x30);

    NoiseHandshakeOutput init_split;
    assert(init_hs.finish(m2_wire, init_split, err));

    const std::string expected_h =
        "b9b934bdd976c1f23b124d48d70a8d39012c18433a21cef1592d836ce6a764cf";
    assert(bytes_to_hex(init_split.handshake_hash) == expected_h);
    assert(bytes_to_hex(resp_split.handshake_hash) == expected_h);

    NoiseTransportSession dialer_sess(std::move(init_split));
    NoiseTransportSession listener_sess(std::move(resp_split));

    // Record 1 (Dialer -> Listener, tx=0): OPEN `01 04 0550`
    const auto open_body = hex_to_bytes("040550");
    std::vector<uint8_t> open_wire;
    assert(dialer_sess.seal_record(kRecordOpen, open_body, open_wire, err));
    assert(bytes_to_hex(open_wire) == "0014d20781fac4196774240ce5256d487db0d2fa341d");

    uint8_t rx_kind = 0;
    std::vector<uint8_t> rx_body;
    assert(listener_sess.open_record_payload(
        std::span<const uint8_t, 2>(open_wire.data(), 2),
        std::span<const uint8_t>(open_wire.data() + 2, open_wire.size() - 2),
        rx_kind, rx_body, err));
    assert(rx_kind == kRecordOpen);
    assert(rx_body == open_body);

    // Record 2 (Listener -> Dialer, tx=0): OPEN_OK `02 10..1f 04 0550`
    const auto open_ok_body = hex_to_bytes("101112131415161718191a1b1c1d1e1f040550");
    std::vector<uint8_t> open_ok_wire;
    assert(listener_sess.seal_record(kRecordOpenOk, open_ok_body, open_ok_wire, err));
    assert(bytes_to_hex(open_ok_wire) ==
           "0024865a8ce117391f4d7a3385426b788715c7d5a408543dda6122c09eadb1218ca23dd01c33");

    assert(dialer_sess.open_record_payload(
        std::span<const uint8_t, 2>(open_ok_wire.data(), 2),
        std::span<const uint8_t>(open_ok_wire.data() + 2, open_ok_wire.size() - 2),
        rx_kind, rx_body, err));
    assert(rx_kind == kRecordOpenOk);
    assert(rx_body == open_ok_body);

    // Record 3 (Dialer -> Listener, tx=1): PING `20 0000000000000001`
    const auto ping_body = hex_to_bytes("0000000000000001");
    std::vector<uint8_t> ping_wire;
    assert(dialer_sess.seal_record(kRecordPing, ping_body, ping_wire, err));
    assert(bytes_to_hex(ping_wire) ==
           "001923d2823395fd141880a93a79b4350ee17f9c6668e534d357b5");

    assert(listener_sess.open_record_payload(
        std::span<const uint8_t, 2>(ping_wire.data(), 2),
        std::span<const uint8_t>(ping_wire.data() + 2, ping_wire.size() - 2),
        rx_kind, rx_body, err));
    assert(rx_kind == kRecordPing);
    assert(rx_body == ping_body);

    // Verify 1,360-byte IP packet yields exact 1,379-byte record with `05 61` prefix.
    std::vector<uint8_t> ip_1360(1360, 0x42);
    std::vector<uint8_t> ip_wire;
    assert(dialer_sess.seal_record(kRecordIpv4, ip_1360, ip_wire, err));
    assert(ip_wire.size() == 1379);
    assert(ip_wire[0] == 0x05 && ip_wire[1] == 0x61);
}

// ------------------------- 2. Suites, Tamper, and Short-Write Stream Test ---

class ShortWriteMemoryStream final : public InboundStream {
public:
    size_t read(uint8_t* dst, size_t cap) override {
        if (pos_ >= buf_.size()) return 0;
        const size_t n = std::min<size_t>({cap, buf_.size() - pos_, 7});
        std::memcpy(dst, buf_.data() + pos_, n);
        pos_ += n;
        return n;
    }

    size_t write(const uint8_t* src, size_t len) override {
        ++write_calls_;
        if ((write_calls_ % 2) == 1) {
            throw OpenError(OpenError::Kind::Again);
        }
        const size_t n = std::min<size_t>(len, 5);
        buf_.insert(buf_.end(), src, src + n);
        return n;
    }

private:
    std::vector<uint8_t> buf_;
    size_t pos_{0};
    size_t write_calls_{0};
};

void test_noise_suites_and_short_writes() {
    for (NoiseCipher cipher : {NoiseCipher::ChaCha20Poly1305, NoiseCipher::Aes256Gcm}) {
        for (bool use_psk : {false, true}) {
            NoiseLinkConfig a;
            NoiseLinkConfig b;
            a.cipher = b.cipher = cipher;
            a.has_psk = b.has_psk = use_psk;
            assert(parse_link_id_hex("fedcba98765432100123456789abcdef", a.link_id));
            b.link_id = a.link_id;

            (void)RAND_bytes(a.local_static_private.data(), 32);
            (void)RAND_bytes(b.local_static_private.data(), 32);
            derive_x25519_public(a.local_static_private, a.local_static_public);
            derive_x25519_public(b.local_static_private, b.local_static_public);
            a.peer_static_public = b.local_static_public;
            b.peer_static_public = a.local_static_public;
            if (use_psk) {
                (void)RAND_bytes(a.psk.data(), 32);
                b.psk = a.psk;
            }

            std::string err;
            NoiseInitiatorHandshake ihs;
            std::array<uint8_t, kNoiseM1WireBytes> m1{};
            assert(ihs.start(a, nullptr, m1, err));

            // Wrong peer pin on responder must fail closed.
            NoiseLinkConfig wrong_pin = b;
            wrong_pin.peer_static_public[0] ^= 0x01;
            std::array<uint8_t, kNoiseM2WireBytes> bad_m2{};
            NoiseHandshakeOutput bad_out;
            assert(!noise_respond_handshake(wrong_pin, m1, nullptr, bad_m2, bad_out, err));

            // Wrong PSK must fail authentication.
            if (use_psk) {
                NoiseLinkConfig wrong_psk = b;
                wrong_psk.psk[0] ^= 0x80;
                std::array<uint8_t, kNoiseM2WireBytes> m2_bad_psk{};
                NoiseHandshakeOutput out_bad_psk;
                assert(noise_respond_handshake(wrong_psk, m1, nullptr, m2_bad_psk, out_bad_psk,
                                               err));
                NoiseInitiatorHandshake ihs2;
                std::array<uint8_t, kNoiseM1WireBytes> m1_2{};
                assert(ihs2.start(a, nullptr, m1_2, err));
                assert(noise_respond_handshake(wrong_psk, m1_2, nullptr, m2_bad_psk, out_bad_psk,
                                               err));
                NoiseHandshakeOutput init_fail;
                assert(!ihs2.finish(m2_bad_psk, init_fail, err));
            }

            std::array<uint8_t, kNoiseM2WireBytes> m2{};
            NoiseHandshakeOutput resp_out;
            assert(noise_respond_handshake(b, m1, nullptr, m2, resp_out, err));
            NoiseHandshakeOutput init_out;
            assert(ihs.finish(m2, init_out, err));
            assert(init_out.handshake_hash == resp_out.handshake_hash);

            NoiseTransportSession tx_sess(std::move(init_out));
            NoiseTransportSession rx_sess(std::move(resp_out));

            // Test short-write retention across `OpenError::Kind::Again`.
            ShortWriteMemoryStream mem_io;
            std::vector<uint8_t> payload(257);
            for (size_t i = 0; i < payload.size(); ++i) {
                payload[i] = static_cast<uint8_t>(i & 0xFFu);
            }

            NoiseWriteStatus ws = tx_sess.send_record(mem_io, kRecordBgpData, payload, err);
            assert(ws == NoiseWriteStatus::Again);
            assert(tx_sess.tx_records() == 1);
            while (tx_sess.has_pending_tx()) {
                ws = tx_sess.flush_pending_tx(mem_io, err);
                assert(ws != NoiseWriteStatus::Error);
            }
            // Counter stayed at 1 across multiple partial flushes!
            assert(tx_sess.tx_records() == 1);

            uint8_t got_kind = 0;
            std::vector<uint8_t> got_body;
            assert(rx_sess.receive_record(mem_io, got_kind, got_body, err));
            assert(got_kind == kRecordBgpData);
            assert(got_body == payload);

            // Tampering with the 2-byte length AD must fail decryption!
            std::vector<uint8_t> raw_wire;
            assert(tx_sess.seal_record(kRecordReplace, {}, raw_wire, err));
            assert(raw_wire.size() == 2 + kNoiseMinRecordLen);
            uint8_t bad_hdr[2] = {raw_wire[0], static_cast<uint8_t>(raw_wire[1] ^ 0x01)};
            assert(!rx_sess.open_record_payload(
                std::span<const uint8_t, 2>(bad_hdr, 2),
                std::span<const uint8_t>(raw_wire.data() + 2, raw_wire.size() - 2),
                got_kind, got_body, err));
        }
    }
}

// ------------------------------- 3. Key Loader & Validator Security Tests ---

void test_key_loader_and_config_validation() {
    std::array<uint8_t, 32> k1{};
    std::array<uint8_t, 32> k2{};
    for (size_t i = 0; i < 32; ++i) {
        k1[i] = static_cast<uint8_t>(0x11 + i);
        k2[i] = static_cast<uint8_t>(0x51 + i);
    }
    std::array<uint8_t, 32> p1{};
    std::array<uint8_t, 32> p2{};
    derive_x25519_public(k1, p1);
    derive_x25519_public(k2, p2);

    const std::string k1_b64 = encode_base64_32(k1);
    const std::string p1_b64 = encode_base64_32(p1);
    const std::string p2_b64 = encode_base64_32(p2);

    TempSecretFile good_key(k1_b64 + "\n", 0600);
    TempSecretFile world_readable_key(k1_b64 + "\n", 0644);
    TempSecretFile zero_key(encode_base64_32(std::array<uint8_t, 32>{}) + "\n", 0600);

    // Non-canonical Base64: flip lowest bit of 43rd char ('A' -> 'B' sets pad bit).
    std::string non_canon = k1_b64;
    non_canon[42] = (non_canon[42] == 'A') ? 'B' : 'A';
    // Ensure bit 0 of sextet 42 is non-zero:
    non_canon[42] = 'B';  // sextet('B') = 1 -> low 2 bits = 01 (non-canonical!)
    TempSecretFile non_canon_key(non_canon + "\n", 0600);

    const auto& mod = modules::nitrogen();
    assert(std::string(mod.name) == "nitrogen");
    assert(mod.validate_link);
    assert(mod.make_link);

    auto base_spec = [&]() {
        LinkSpec s;
        s.name = "edge-a";
        s.protocol = "nitrogen";
        s.mode = LinkMode::Dial;
        s.address = "127.0.0.1";
        s.port = 14500;
        s.settings = {
            {"framing", "noise"},
            {"linkId", "00112233445566778899aabbccddeeff"},
            {"privateKeyFile", good_key.path},
            {"peerPublicKey", p2_b64},
        };
        return s;
    };

    // Valid default `noise` config and `LinkDefaults`.
    {
        LinkDefaults defs{};
        std::string err;
        LinkSpec s = base_spec();
        assert(mod.validate_link(s, &defs, err));
        assert(defs.streams == 4);
        assert(defs.probe_interval_ms == 1000);
        assert(defs.probe_timeout_ms == 3000);
        assert(defs.fast_failover_ms == 1500);
        assert(defs.bgp_keepalive_sec == 3);
        assert(defs.bgp_hold_time_sec == 9);

        // `noise` with explicit `streams: 0` defaults BGP timers to 60/180.
        s.streams = 0;
        s.streams_explicit = true;
        assert(mod.validate_link(s, &defs, err));
        assert(defs.bgp_keepalive_sec == 60);
        assert(defs.bgp_hold_time_sec == 180);
    }

    // Valid `ipsec-tcp` config and `LinkDefaults`.
    {
        LinkDefaults defs{};
        std::string err;
        LinkSpec s;
        s.name = "ipsec-hub";
        s.protocol = "nitrogen";
        s.mode = LinkMode::Listen;
        s.listen = "0.0.0.0";
        s.port = 4500;
        s.settings = {
            {"framing", "ipsec-tcp"},
            {"linkId", "11223344556677889900aabbccddeeff"},
            {"pskFile", good_key.path},
            {"localId", "10.2.0.1"},
            {"peerId", "10.1.0.1"},
        };
        assert(mod.validate_link(s, &defs, err));
        assert(defs.streams == 0);
        assert(defs.probe_interval_ms == 30000);
        assert(defs.probe_timeout_ms == 90000);
        assert(defs.fast_failover_ms == 5000);
        assert(defs.bgp_keepalive_sec == 60);
        assert(defs.bgp_hold_time_sec == 180);
    }

    // Reject world-readable key file without leaking secret or file path on startup (`make_link`)!
    {
        Stats st;
        std::string err;
        LinkSpec s = base_spec();
        s.settings["privateKeyFile"] = world_readable_key.path;
        assert(mod.validate_link(s, nullptr, err));  // pure `--check` passes schema
        assert(!mod.make_link(s, st, err));          // runtime startup fails closed
        assert(err.find(world_readable_key.path) == std::string::npos);
        assert(err.find(k1_b64) == std::string::npos);
    }

    // Reject missing file without leaking path on startup (`make_link`)!
    {
        Stats st;
        std::string err;
        LinkSpec s = base_spec();
        const std::string missing = "/tmp/nonexistent-nitrogen-secret-99999.key";
        s.settings["privateKeyFile"] = missing;
        assert(mod.validate_link(s, nullptr, err));
        assert(!mod.make_link(s, st, err));
        assert(err.find(missing) == std::string::npos);
    }

    // Reject directory (`!S_ISREG`), all-zero key, non-canonical Base64, self-pin on startup,
    // and reject inline secret, `plain` framing, unknown key, listener `via`, bad timers in pure `validate_link`.
    {
        Stats st;
        std::string err;
        LinkSpec s = base_spec();
        s.settings["privateKeyFile"] = "/tmp";
        assert(!mod.make_link(s, st, err));

        s = base_spec();
        s.settings["privateKeyFile"] = zero_key.path;
        assert(!mod.make_link(s, st, err));

        s = base_spec();
        s.settings["privateKeyFile"] = non_canon_key.path;
        assert(!mod.make_link(s, st, err));

        s = base_spec();
        s.settings["peerPublicKey"] = p1_b64;  // self-pin!
        assert(!mod.make_link(s, st, err));

        s = base_spec();
        s.settings["privateKey"] = k1_b64;  // inline secret forbidden!
        assert(!mod.validate_link(s, nullptr, err));
        assert(err.find(k1_b64) == std::string::npos);

        s = base_spec();
        s.settings["framing"] = "plain";
        assert(!mod.validate_link(s, nullptr, err));

        s = base_spec();
        s.settings["unknownOption"] = true;
        assert(!mod.validate_link(s, nullptr, err));

        s = base_spec();
        s.mode = LinkMode::Listen;
        s.listen = "127.0.0.1";
        s.via = "landing:site-c";
        assert(!mod.validate_link(s, nullptr, err));

        s = base_spec();
        s.probe_interval_ms = 2000;
        s.probe_timeout_ms = 2000;
        assert(!mod.validate_link(s, nullptr, err));
    }
}

// -------- 4. Multi-Stream Session, 64 KiB BGP Ring, and IPv4/IPv6 Striping ---

void test_multistream_session_bgp_and_flow_striping() {
    std::array<uint8_t, 32> ka{};
    std::array<uint8_t, 32> kb{};
    std::array<uint8_t, 32> psk{};
    (void)RAND_bytes(ka.data(), 32);
    (void)RAND_bytes(kb.data(), 32);
    (void)RAND_bytes(psk.data(), 32);

    std::array<uint8_t, 32> pa{};
    std::array<uint8_t, 32> pb{};
    derive_x25519_public(ka, pa);
    derive_x25519_public(kb, pb);

    TempSecretFile fa(encode_base64_32(ka) + "\n");
    TempSecretFile fb(encode_base64_32(kb) + "\n");
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");

    const uint16_t port = pick_free_tcp_port();
    const auto& mod = modules::nitrogen();
    Stats stats;
    std::string err;

    LinkSpec listen_spec;
    listen_spec.name = "hub-listen";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 4;
    listen_spec.streams_explicit = true;
    listen_spec.mtu = 1360;
    listen_spec.settings = {
        {"framing", "noise"},
        {"cipher", "aes-256-gcm"},
        {"linkId", "00112233445566778899aabbccddeeff"},
        {"privateKeyFile", fb.path},
        {"peerPublicKey", encode_base64_32(pa)},
        {"pskFile", fpsk.path},
    };

    LinkSpec dial_spec;
    dial_spec.name = "spoke-dial";
    dial_spec.protocol = "nitrogen";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.address = "127.0.0.1";
    dial_spec.port = port;
    dial_spec.streams = 4;
    dial_spec.streams_explicit = true;
    dial_spec.mtu = 1420;  // listener caps negotiated MTU at 1360
    dial_spec.settings = {
        {"framing", "noise"},
        {"cipher", "aes-256-gcm"},
        {"linkId", "00112233445566778899aabbccddeeff"},
        {"privateKeyFile", fa.path},
        {"peerPublicKey", encode_base64_32(pb)},
        {"pskFile", fpsk.path},
    };

    std::mutex rx_mu;
    std::vector<std::vector<uint8_t>> hub_rx_pkts;
    std::vector<std::vector<uint8_t>> spoke_rx_pkts;

    auto hub = mod.make_link(listen_spec, stats, err);
    assert(hub != nullptr);
    hub->set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lock(rx_mu);
        hub_rx_pkts.emplace_back(pkt.begin(), pkt.end());
    });

    auto spoke = mod.make_link(dial_spec, stats, err);
    assert(spoke != nullptr);
    spoke->set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lock(rx_mu);
        spoke_rx_pkts.emplace_back(pkt.begin(), pkt.end());
    });

    assert(wait_until([&]() {
        const auto hm = hub->metrics();
        const auto sm = spoke->metrics();
        return hm.state == LinkHealthState::Ready && sm.state == LinkHealthState::Ready &&
               hm.active_data_slots == 4 && sm.active_data_slots == 4;
    }));

    assert(spoke->effective_mtu() == 1360);
    assert(hub->effective_mtu() == 1360);
    assert(spoke->bgp_channel().session_open());
    assert(hub->bgp_channel().session_open());
    assert(spoke->bgp_channel().session_epoch() == 1);
    assert(hub->bgp_channel().session_epoch() == 1);
    assert(spoke->metrics().carrier_sharing == CarrierSharing::Dedicated);

    // Stream 120 KiB of BGP data (exceeding the 64 KiB unacknowledged ring) in both directions.
    std::vector<uint8_t> bgp_payload(120 * 1024);
    for (size_t i = 0; i < bgp_payload.size(); ++i) {
        bgp_payload[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFFu);
    }

    std::vector<uint8_t> hub_bgp_rx;
    hub_bgp_rx.reserve(bgp_payload.size());
    size_t tx_off = 0;
    uint8_t drain_buf[8192];
    const auto bgp_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (hub_bgp_rx.size() < bgp_payload.size() &&
           std::chrono::steady_clock::now() < bgp_deadline) {
        if (tx_off < bgp_payload.size()) {
            const size_t w = spoke->bgp_channel().try_write(
                std::span<const uint8_t>(bgp_payload.data() + tx_off,
                                         bgp_payload.size() - tx_off));
            tx_off += w;
        }
        const size_t r = hub->bgp_channel().try_read(drain_buf);
        if (r > 0) {
            hub_bgp_rx.insert(hub_bgp_rx.end(), drain_buf, drain_buf + r);
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    assert(tx_off == bgp_payload.size());
    assert(hub_bgp_rx == bgp_payload);

    // Send IPv4 flows, fragmented IPv4 packets, and IPv6 packets with extension headers.
    std::vector<uint8_t> pay(200, 0xAB);
    for (uint16_t flow = 0; flow < 12; ++flow) {
        auto v4 = build_ipv4_udp_packet(htonl(0x0a010001u), htonl(0x0a020001u),
                                        static_cast<uint16_t>(10000 + flow), 443, pay);
        assert(spoke->send_ip_packet(v4));
    }
    // Fragmented IPv4 pair (MF=1 offset 0, and MF=0 offset 32).
    auto frag0 = build_ipv4_udp_packet(htonl(0x0a010002u), htonl(0x0a020002u), 5000, 5001, pay,
                                       /*frag_id=*/0x7788, /*frag_flags_off=*/0x2000);
    auto frag1 = build_ipv4_udp_packet(htonl(0x0a010002u), htonl(0x0a020002u), 5000, 5001, pay,
                                       /*frag_id=*/0x7788, /*frag_flags_off=*/0x0004);
    assert(spoke->send_ip_packet(frag0));
    assert(spoke->send_ip_packet(frag1));

    // IPv6 packet with Hop-by-Hop + Fragment extension headers (Hub -> Spoke).
    auto v6f0 = build_ipv6_frag_packet(1, 0xdeadbeefu, 0x0001, pay);
    auto v6f1 = build_ipv6_frag_packet(1, 0xdeadbeefu, 0x0020, pay);
    assert(hub->send_ip_packet(v6f0));
    assert(hub->send_ip_packet(v6f1));

    // Reject oversized (> 1360) and malformed IP packets.
    std::vector<uint8_t> big_pay(1350, 0x11);
    auto oversized = build_ipv4_udp_packet(htonl(0x0a010001u), htonl(0x0a020001u), 1, 2, big_pay);
    assert(oversized.size() > 1360);
    assert(!spoke->send_ip_packet(oversized));

    assert(wait_until([&]() {
        std::lock_guard<std::mutex> lock(rx_mu);
        return hub_rx_pkts.size() == 14 && spoke_rx_pkts.size() == 2;
    }));

    assert(spoke->metrics().tx_packets == 14);
    assert(hub->metrics().rx_packets == 14);
    assert(hub->metrics().tx_packets == 2);
    assert(spoke->metrics().rx_packets == 2);

    spoke->stop();
    hub->stop();
}

// -------- 5. Hitless Slot-0 Rekey, Endpoint Pinning, Telemetry, and Reset ---

void test_hitless_rekey_pinning_telemetry_and_reset() {
    std::array<uint8_t, 32> ka{};
    std::array<uint8_t, 32> kb{};
    (void)RAND_bytes(ka.data(), 32);
    (void)RAND_bytes(kb.data(), 32);
    std::array<uint8_t, 32> pa{};
    std::array<uint8_t, 32> pb{};
    derive_x25519_public(ka, pa);
    derive_x25519_public(kb, pb);

    TempSecretFile fa(encode_base64_32(ka));
    TempSecretFile fb(encode_base64_32(kb));

    const uint16_t port = pick_free_tcp_port();
    const auto& mod = modules::nitrogen();
    Stats stats;
    std::string err;

    LinkSpec listen_spec;
    listen_spec.name = "rekey-hub";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 2;
    listen_spec.streams_explicit = true;
    listen_spec.probe_interval_ms = 80;
    listen_spec.probe_timeout_ms = 600;
    listen_spec.fast_failover_ms = 2000;
    listen_spec.fast_failover_explicit = true;
    listen_spec.settings = {
        {"framing", "noise"},
        {"linkId", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        {"privateKeyFile", fb.path},
        {"peerPublicKey", encode_base64_32(pa)},
        {"rekeySeconds", 1},  // Triggers planned hitless replacement at ~0.81..0.99s!
    };

    Outbound helper_outbound;
    std::mutex pin_mu;
    std::vector<std::string> seen_pins;
    std::atomic<int> session_generation{1};

    LinkSpec dial_spec;
    dial_spec.name = "rekey-spoke";
    dial_spec.protocol = "nitrogen";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.address = "127.0.0.1";
    dial_spec.port = port;
    dial_spec.streams = 2;
    dial_spec.streams_explicit = true;
    dial_spec.probe_interval_ms = 80;
    dial_spec.probe_timeout_ms = 600;
    dial_spec.fast_failover_ms = 2000;
    dial_spec.fast_failover_explicit = true;
    dial_spec.settings = {
        {"framing", "noise"},
        {"linkId", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        {"privateKeyFile", fa.path},
        {"peerPublicKey", encode_base64_32(pb)},
        {"rekeySeconds", 1},
    };
    dial_spec.dial = [&](const std::string& pinned_ep, std::string& dial_err) -> DialedLinkStream {
        {
            std::lock_guard<std::mutex> lock(pin_mu);
            seen_pins.push_back(pinned_ep);
        }
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            dial_err = "socket failed";
            return {};
        }
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
            ::close(fd);
            dial_err = "connect failed";
            return {};
        }

        // Minimal test wrapper stream using `fd`.
        class SimpleFdStream final : public InboundStream {
        public:
            explicit SimpleFdStream(int s) : fd_(s) {}
            ~SimpleFdStream() override {
                if (fd_ >= 0) ::close(fd_);
            }
            size_t read(uint8_t* b, size_t c) override {
                for (;;) {
                    ssize_t n = ::recv(fd_, b, c, 0);
                    if (n < 0 && errno == EINTR) continue;
                    if (n < 0) throw OpenError(OpenError::Kind::Transport);
                    return static_cast<size_t>(n);
                }
            }
            size_t write(const uint8_t* d, size_t l) override {
                for (;;) {
                    ssize_t w = ::send(fd_, d, l, 0);
                    if (w < 0 && errno == EINTR) continue;
                    if (w < 0) throw OpenError(OpenError::Kind::Transport);
                    return static_cast<size_t>(w);
                }
            }
            void abort() override {
                if (fd_ >= 0) (void)::shutdown(fd_, SHUT_RDWR);
            }
            int splice_read_fd() const override { return fd_; }
            int splice_write_fd() const override { return fd_; }

        private:
            int fd_{-1};
        };

        DialedLinkStream res;
        res.stream = std::make_shared<SimpleFdStream>(fd);
        res.endpoint_name =
            pinned_ep.empty()
                ? ("landing-ep-" + std::to_string(session_generation.load()))
                : pinned_ep;
        res.sharing = CarrierSharing::Shared;
        return res;
    };

    auto hub = mod.make_link(listen_spec, stats, err);
    assert(hub != nullptr);
    auto spoke = mod.make_link(dial_spec, stats, err);
    assert(spoke != nullptr);
    spoke->set_telemetry_enabled(true);

    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready &&
               spoke->metrics().active_data_slots == 2;
    }));
    assert(spoke->metrics().carrier_sharing == CarrierSharing::Shared);

    // Stream continuous BGP chunks across the 1-second key rotation boundary!
    std::vector<uint8_t> sent_all;
    std::vector<uint8_t> recv_all;
    const auto end_rekey =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(1600);
    uint8_t counter_byte = 0;
    uint8_t rbuf[4096];
    while (std::chrono::steady_clock::now() < end_rekey) {
        std::array<uint8_t, 512> chunk{};
        for (auto& b : chunk) b = ++counter_byte;
        const size_t w = spoke->bgp_channel().try_write(chunk);
        if (w > 0) {
            sent_all.insert(sent_all.end(), chunk.begin(), chunk.begin() + w);
        }
        const size_t r = hub->bgp_channel().try_read(rbuf);
        if (r > 0) {
            recv_all.insert(recv_all.end(), rbuf, rbuf + r);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    assert(wait_until([&]() {
        const size_t r = hub->bgp_channel().try_read(rbuf);
        if (r > 0) recv_all.insert(recv_all.end(), rbuf, rbuf + r);
        return recv_all.size() == sent_all.size() && spoke->metrics().slot_rebinds >= 3 &&
               spoke->metrics().data_rtt_us > 0;
    }));

    // Exact byte stream preserved AND session_epoch() stayed at 1 across hitless rebinds!
    assert(recv_all == sent_all);
    assert(spoke->bgp_channel().session_epoch() == 1);
    assert(hub->bgp_channel().session_epoch() == 1);

    // Verify endpoint pinning: initial OPEN passed `""`, every subsequent ATTACH passed `"landing-ep-1"`.
    {
        std::lock_guard<std::mutex> lock(pin_mu);
        assert(seen_pins.size() >= 4);
        assert(seen_pins[0].empty());
        for (size_t i = 1; i < seen_pins.size(); ++i) {
            assert(seen_pins[i] == "landing-ep-1");
        }
    }

    // Now reset the BGP session: pin must clear so the new session opens on `"landing-ep-2"`,
    // incrementing `session_epoch()` from 1 to 2!
    session_generation.store(2);
    spoke->bgp_channel().reset_session();

    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready &&
               spoke->bgp_channel().session_open() &&
               spoke->bgp_channel().session_epoch() >= 2 &&
               hub->bgp_channel().session_epoch() >= 2;
    }));

    {
        std::lock_guard<std::mutex> lock(pin_mu);
        bool saw_ep2 = false;
        for (const auto& p : seen_pins) {
            if (p == "landing-ep-2") saw_ep2 = true;
        }
        assert(saw_ep2);
    }

    spoke->stop();
    hub->stop();
}

// ---------------- 6. Single-Connection IPsec Profile & FD Parity Test ---

void test_single_stream_ipsec_and_fd_parity() {
    const size_t fds_before = count_open_fds();

    {
        std::array<uint8_t, 32> psk{};
        (void)RAND_bytes(psk.data(), 32);
        TempSecretFile fpsk(encode_base64_32(psk) + "\n");

        const uint16_t port = pick_free_tcp_port();
        const auto& mod = modules::nitrogen();
        Stats stats;
        std::string err;

        LinkSpec listen_spec;
        listen_spec.name = "bj-hub";
        listen_spec.protocol = "nitrogen";
        listen_spec.mode = LinkMode::Listen;
        listen_spec.listen = "127.0.0.1";
        listen_spec.port = port;
        listen_spec.probe_interval_ms = 120;
        listen_spec.probe_timeout_ms = 800;
        listen_spec.settings = {
            {"framing", "ipsec-tcp"},
            {"linkId", "11223344556677889900aabbccddeeff"},
            {"cipher", "aes-256-gcm"},
            {"pskFile", fpsk.path},
            {"localId", "10.2.0.1"},
            {"peerId", "10.1.0.1"},
        };

        LinkSpec dial_spec;
        dial_spec.name = "sh-spoke";
        dial_spec.protocol = "nitrogen";
        dial_spec.mode = LinkMode::Dial;
        dial_spec.address = "127.0.0.1";
        dial_spec.port = port;
        dial_spec.probe_interval_ms = 120;
        dial_spec.probe_timeout_ms = 800;
        dial_spec.settings = {
            {"framing", "ipsec-tcp"},
            {"linkId", "11223344556677889900aabbccddeeff"},
            {"cipher", "aes-256-gcm"},
            {"pskFile", fpsk.path},
            {"localId", "10.1.0.1"},
            {"peerId", "10.2.0.1"},
        };

        std::atomic<size_t> hub_pkts{0};
        auto hub = mod.make_link(listen_spec, stats, err);
        assert(hub != nullptr);
        hub->set_packet_sink([&](std::span<const uint8_t>) {
            hub_pkts.fetch_add(1, std::memory_order_relaxed);
        });

        auto spoke = mod.make_link(dial_spec, stats, err);
        assert(spoke != nullptr);

        assert(wait_until([&]() {
            return hub->metrics().state == LinkHealthState::Ready &&
                   spoke->metrics().state == LinkHealthState::Ready &&
                   spoke->metrics().active_data_slots == 1;
        }));

        // Multiplex BGP bytes and raw IPv4 packets over single `streams: 0` TCP connection.
        const std::string msg = "MP-BGP OPEN KEEPALIVE UPDATE OVER IPSEC-TCP";
        assert(spoke->bgp_channel().try_write(std::span<const uint8_t>(
                   reinterpret_cast<const uint8_t*>(msg.data()), msg.size())) == msg.size());

        std::vector<uint8_t> pay(128, 0x5A);
        for (int i = 0; i < 8; ++i) {
            auto pkt = build_ipv4_udp_packet(htonl(0x0a010001u), htonl(0x0a020001u), 1790, 8080,
                                             pay);
            assert(spoke->send_ip_packet(pkt));
        }

        std::string got_bgp;
        uint8_t buf[256];
        assert(wait_until([&]() {
            size_t r = hub->bgp_channel().try_read(buf);
            if (r > 0) got_bgp.append(reinterpret_cast<const char*>(buf), r);
            return got_bgp == msg && hub_pkts.load() == 8;
        }));

        // Remain idle briefly so activity-suppressed DPD triggers and records DPD RTT!
        assert(wait_until([&]() { return spoke->metrics().control_rtt_us > 0; }, 2000));

        spoke->stop();
        hub->stop();
    }

    const size_t fds_after = count_open_fds();
    assert(fds_after == fds_before);
}

// --- 7. Break-Before-Make Failover, NoData, Probe Stall & Displacement ---

void test_failover_nodata_stall_and_displacement() {
    std::array<uint8_t, 32> ka{};
    std::array<uint8_t, 32> kb{};
    (void)RAND_bytes(ka.data(), 32);
    (void)RAND_bytes(kb.data(), 32);
    std::array<uint8_t, 32> pa{};
    std::array<uint8_t, 32> pb{};
    derive_x25519_public(ka, pa);
    derive_x25519_public(kb, pb);

    TempSecretFile fa(encode_base64_32(ka));
    TempSecretFile fb(encode_base64_32(kb));

    const uint16_t port = pick_free_tcp_port();
    const auto& mod = modules::nitrogen();
    Stats stats;
    std::string err;

    LinkSpec listen_spec;
    listen_spec.name = "fsm-hub";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 1;
    listen_spec.streams_explicit = true;
    listen_spec.probe_interval_ms = 80;
    listen_spec.probe_timeout_ms = 240;
    listen_spec.fast_failover_ms = 1200;
    listen_spec.fast_failover_explicit = true;
    listen_spec.settings = {
        {"framing", "noise"},
        {"linkId", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
        {"privateKeyFile", fb.path},
        {"peerPublicKey", encode_base64_32(pa)},
    };

    class ControllableTcpStream final : public InboundStream {
    public:
        explicit ControllableTcpStream(int fd) : fd_(fd) {}
        ~ControllableTcpStream() override {
            abort();
            if (fd_ >= 0) ::close(fd_);
        }
        size_t read(uint8_t* b, size_t c) override {
            for (;;) {
                if (blackhole_rx_.load(std::memory_order_acquire)) {
                    std::unique_lock<std::mutex> lk(bh_mu_);
                    bh_cv_.wait(lk, [&]() {
                        return aborted_.load(std::memory_order_relaxed) ||
                               !blackhole_rx_.load(std::memory_order_relaxed);
                    });
                    if (aborted_.load(std::memory_order_relaxed)) return 0;
                }
                ssize_t n = ::recv(fd_, b, c, 0);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) throw OpenError(OpenError::Kind::Transport);
                return static_cast<size_t>(n);
            }
        }
        size_t write(const uint8_t* d, size_t l) override {
            for (;;) {
                ssize_t w = ::send(fd_, d, l, 0);
                if (w < 0 && errno == EINTR) continue;
                if (w < 0) throw OpenError(OpenError::Kind::Transport);
                return static_cast<size_t>(w);
            }
        }
        void abort() override {
            if (!aborted_.exchange(true, std::memory_order_acq_rel)) {
                if (fd_ >= 0) (void)::shutdown(fd_, SHUT_RDWR);
                bh_cv_.notify_all();
            }
        }
        void set_blackhole_rx(bool on) {
            blackhole_rx_.store(on, std::memory_order_release);
            bh_cv_.notify_all();
        }

    private:
        int fd_{-1};
        std::atomic<bool> aborted_{false};
        std::atomic<bool> blackhole_rx_{false};
        std::mutex bh_mu_;
        std::condition_variable bh_cv_;
    };

    std::mutex streams_mu;
    std::vector<std::shared_ptr<ControllableTcpStream>> dialed_streams;
    std::atomic<bool> block_new_dials{false};

    LinkSpec dial_spec;
    dial_spec.name = "fsm-spoke";
    dial_spec.protocol = "nitrogen";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.address = "127.0.0.1";
    dial_spec.port = port;
    dial_spec.streams = 1;
    dial_spec.streams_explicit = true;
    dial_spec.probe_interval_ms = 80;
    dial_spec.probe_timeout_ms = 240;
    dial_spec.fast_failover_ms = 350;
    dial_spec.fast_failover_explicit = true;
    dial_spec.settings = {
        {"framing", "noise"},
        {"linkId", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
        {"privateKeyFile", fa.path},
        {"peerPublicKey", encode_base64_32(pb)},
    };
    dial_spec.dial = [&](const std::string&, std::string& dial_err) -> DialedLinkStream {
        if (block_new_dials.load(std::memory_order_acquire)) {
            dial_err = "simulated outage";
            return {};
        }
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
            ::close(fd);
            dial_err = "connect failed";
            return {};
        }
        auto s = std::make_shared<ControllableTcpStream>(fd);
        {
            std::lock_guard<std::mutex> lk(streams_mu);
            dialed_streams.push_back(s);
        }
        DialedLinkStream out;
        out.stream = s;
        out.sharing = CarrierSharing::Dedicated;
        return out;
    };

    auto hub = mod.make_link(listen_spec, stats, err);
    assert(hub != nullptr);
    auto spoke = mod.make_link(dial_spec, stats, err);
    assert(spoke != nullptr);

    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready &&
               hub->metrics().state == LinkHealthState::Ready &&
               spoke->metrics().active_data_slots == 1;
    }));

    // 7a. Active session cannot be displaced by a stray authenticated OPEN!
    {
        int rogue_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(rogue_fd >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        assert(::connect(rogue_fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);

        ControllableTcpStream rogue_io(rogue_fd);
        NoiseLinkConfig rogue_cfg;
        assert(validate_nitrogen_link_spec(dial_spec, nullptr, nullptr, err));
        assert(parse_and_validate_noise_settings("rogue", dial_spec.settings, rogue_cfg, err));
        NoiseTransportSession rogue_sess;
        assert(noise_client_handshake(rogue_cfg, rogue_io, rogue_sess, err));
        const uint8_t open_body[3] = {1, 0x05, 0x50};
        assert(rogue_sess.send_record(rogue_io, kRecordOpen, open_body, err) ==
               NoiseWriteStatus::Ok);
        uint8_t rk = 0;
        std::vector<uint8_t> rb;
        // Hub must close the stray OPEN without sending OPEN_OK or disturbing epoch 1!
        assert(!rogue_sess.receive_record(rogue_io, rk, rb, err));
        assert(hub->bgp_channel().session_epoch() == 1);
        assert(hub->metrics().state == LinkHealthState::Ready);
    }

    // 7b. Break-before-make slot-0 recovery within `fastFailoverMs` preserves BGP bytes & epoch 1.
    std::shared_ptr<ControllableTcpStream> first_slot0;
    std::shared_ptr<ControllableTcpStream> first_slot1;
    {
        std::lock_guard<std::mutex> lk(streams_mu);
        assert(dialed_streams.size() == 2);
        first_slot0 = dialed_streams[0];
        first_slot1 = dialed_streams[1];
    }
    block_new_dials.store(true, std::memory_order_release);
    first_slot0->abort();

    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Recovering;
    }));
    // Enqueue BGP bytes WHILE slot 0 is down in `Recovering`!
    const std::string outage_msg = "BGP-UPDATE-QUEUED-DURING-RECOVERING";
    assert(spoke->bgp_channel().session_open());
    assert(spoke->bgp_channel().try_write(std::span<const uint8_t>(
               reinterpret_cast<const uint8_t*>(outage_msg.data()), outage_msg.size())) ==
           outage_msg.size());

    // Unblock dials before the 350 ms grace expires -> ATTACH(slot=0) replays queued bytes!
    block_new_dials.store(false, std::memory_order_release);
    std::string hub_got;
    uint8_t rbuf[128];
    assert(wait_until([&]() {
        const size_t r = hub->bgp_channel().try_read(rbuf);
        if (r > 0) hub_got.append(reinterpret_cast<const char*>(rbuf), r);
        return spoke->metrics().state == LinkHealthState::Ready && hub_got == outage_msg;
    }));
    assert(spoke->bgp_channel().session_epoch() == 1);
    assert(hub->bgp_channel().session_epoch() == 1);

    // 7c. `Ready -> NoData -> Ready` when sole dedicated data slot fails while slot 0 stays up.
    block_new_dials.store(true, std::memory_order_release);
    first_slot1->abort();
    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::NoData && !spoke->metrics().data_ready &&
               spoke->metrics().control_up;
    }));
    block_new_dials.store(false, std::memory_order_release);
    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready && spoke->metrics().data_ready;
    }));
    assert(spoke->bgp_channel().session_epoch() == 1);

    // 7d. One-way RX blackhole on data slot triggers activity-suppressed PING -> probe timeout ->
    // `slot_stalls` increment and automatic replacement!
    std::shared_ptr<ControllableTcpStream> latest_data_stream;
    {
        std::lock_guard<std::mutex> lk(streams_mu);
        latest_data_stream = dialed_streams.back();
    }
    const uint64_t rebinds_before_stall = spoke->metrics().slot_rebinds;
    latest_data_stream->set_blackhole_rx(true);
    assert(wait_until([&]() {
        return spoke->metrics().slot_stalls >= 1 &&
               spoke->metrics().slot_rebinds > rebinds_before_stall &&
               spoke->metrics().state == LinkHealthState::Ready;
    }));

    // 7e. `Recovering -> Down` when `fastFailoverMs` (350 ms) expires -> fresh OPEN increments epoch!
    block_new_dials.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(streams_mu);
        for (auto& s : dialed_streams) s->abort();
    }
    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Down &&
               !spoke->bgp_channel().session_open();
    }));
    block_new_dials.store(false, std::memory_order_release);
    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready &&
               spoke->bgp_channel().session_epoch() == 2 &&
               hub->bgp_channel().session_epoch() == 2;
    }));

    spoke->stop();
    hub->stop();
}

}  // namespace

int main() {
    test_worked_wire_vector();
    test_noise_suites_and_short_writes();
    test_key_loader_and_config_validation();
    test_multistream_session_bgp_and_flow_striping();
    test_hitless_rekey_pinning_telemetry_and_reset();
    test_single_stream_ipsec_and_fd_parity();
    test_failover_nodata_stall_and_displacement();
    return 0;
}
