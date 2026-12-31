#include "carrier.hpp"
#include "kerlico/module/module.hpp"
#include "low_entropy.hpp"
#include "session.hpp"

#include <openssl/rand.h>

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico::modules {
const ProtocolModule& nitrogen();
}

using namespace kerlico;
using namespace kerlico::nitrogen;

namespace {

struct TempSecretFile {
    std::string path;

    explicit TempSecretFile(const std::string& contents, mode_t mode = 0600) {
        char tmpl[] = "/tmp/kerlico-n2-carrier-XXXXXX";
        int fd = ::mkstemp(tmpl);
        assert(fd >= 0);
        path = tmpl;
        assert(::fchmod(fd, mode) == 0);
        size_t off = 0;
        while (off < contents.size()) {
            ssize_t w = ::write(fd, contents.data() + off, contents.size() - off);
            assert(w > 0);
            off += static_cast<size_t>(w);
        }
        ::close(fd);
    }

    ~TempSecretFile() {
        if (!path.empty()) ::unlink(path.c_str());
    }
};

uint16_t pick_free_tcp_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    assert(::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
    socklen_t len = sizeof(sin);
    assert(::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
    const uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    assert(port != 0);
    return port;
}

size_t count_open_fds() {
    size_t n = 0;
    for (int fd = 0; fd < 768; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) ++n;
    }
    return n;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 6000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

size_t longest_printable_ascii_run(std::span<const uint8_t> data) noexcept {
    size_t best = 0;
    size_t cur = 0;
    for (uint8_t b : data) {
        if (b >= 0x20u && b <= 0x7Eu) {
            ++cur;
            if (cur > best) best = cur;
        } else {
            cur = 0;
        }
    }
    return best;
}

/// Duplex in-memory `InboundStream` pair that records every wire byte AND every
/// individual `write()` call size in both directions, while optionally capping
/// per-call read/write chunk sizes to test short writes and TCP reassembly.
class RecordingPipe {
public:
    struct Direction {
        std::mutex mu;
        std::condition_variable cv;
        std::vector<uint8_t> queue;
        size_t head{0};
        std::vector<uint8_t> transcript;
        std::vector<size_t> write_chunks;
        bool closed{false};
        size_t max_write_chunk{65536};
        size_t max_read_chunk{65536};
    };

    class Endpoint final : public InboundStream {
    public:
        Endpoint(std::shared_ptr<Direction> tx, std::shared_ptr<Direction> rx)
            : tx_(std::move(tx)), rx_(std::move(rx)) {}

        size_t read(uint8_t* dst, size_t cap) override {
            std::unique_lock<std::mutex> lock(rx_->mu);
            rx_->cv.wait(lock, [&] { return rx_->head < rx_->queue.size() || rx_->closed; });
            if (rx_->head >= rx_->queue.size()) return 0;
            const size_t n =
                std::min({cap, rx_->queue.size() - rx_->head, rx_->max_read_chunk});
            std::memcpy(dst, rx_->queue.data() + rx_->head, n);
            rx_->head += n;
            if (rx_->head == rx_->queue.size()) {
                rx_->queue.clear();
                rx_->head = 0;
            }
            return n;
        }

        size_t write(const uint8_t* src, size_t len) override {
            std::lock_guard<std::mutex> lock(tx_->mu);
            if (tx_->closed) throw OpenError(OpenError::Kind::Transport);
            const size_t n = std::min(len, tx_->max_write_chunk);
            tx_->queue.insert(tx_->queue.end(), src, src + n);
            tx_->transcript.insert(tx_->transcript.end(), src, src + n);
            tx_->write_chunks.push_back(n);
            tx_->cv.notify_all();
            return n;
        }

        void close_write() noexcept override {
            std::lock_guard<std::mutex> lock(tx_->mu);
            tx_->closed = true;
            tx_->cv.notify_all();
        }

        void abort() noexcept override {
            {
                std::lock_guard<std::mutex> lock(tx_->mu);
                tx_->closed = true;
                tx_->cv.notify_all();
            }
            {
                std::lock_guard<std::mutex> lock(rx_->mu);
                rx_->closed = true;
                rx_->cv.notify_all();
            }
        }

    private:
        std::shared_ptr<Direction> tx_;
        std::shared_ptr<Direction> rx_;
    };

    std::shared_ptr<Direction> a_to_b = std::make_shared<Direction>();
    std::shared_ptr<Direction> b_to_a = std::make_shared<Direction>();
    std::shared_ptr<Endpoint> end_a = std::make_shared<Endpoint>(a_to_b, b_to_a);
    std::shared_ptr<Endpoint> end_b = std::make_shared<Endpoint>(b_to_a, a_to_b);
};

// 1. Statistical & cryptographic verification of the `15-to-17` hybrid low-entropy codec,
//    sandwich framing, 1-byte-granularity mod-8 uniformity, full 256-byte histogram coverage,
//    printable-ASCII preamble/suffix framing, and handshake TCP write segmentation:
void test_low_entropy_statistics_and_length_diversity() {
    std::array<uint8_t, 32> k1{}, k2{};
    (void)RAND_bytes(k1.data(), 32);
    (void)RAND_bytes(k2.data(), 32);

    LowEntropyTable tab1(k1);
    LowEntropyTable tab2(k2);
    assert(tab1.enc != tab2.enc);
    assert(tab1.raw_pos != tab2.raw_pos);

    // Exact roundtrip across 1..256 groups, distinct frame sequences, and all 256 raw byte values!
    for (uint64_t seq : {uint64_t(0), uint64_t(1), uint64_t(777), uint64_t(1234567)}) {
        for (size_t groups : {size_t(1), size_t(2), size_t(3), size_t(17), size_t(256)}) {
            std::vector<uint8_t> raw(groups * kLowEntropyRawGroupBytes);
            (void)RAND_bytes(raw.data(), raw.size());
            if (groups == 256) {
                // Deterministically exercise every possible byte value 0x00..0xFF in raw slot 14!
                for (size_t g = 0; g < 256; ++g) {
                    raw[g * kLowEntropyRawGroupBytes + 14] = static_cast<uint8_t>(g);
                }
            }
            std::vector<uint8_t> wire(groups * kLowEntropyWireGroupBytes);
            tab1.encode_groups(seq, 0, raw.data(), groups, wire.data());

            std::vector<uint8_t> decoded(groups * kLowEntropyRawGroupBytes);
            assert(tab1.decode_groups(seq, 0, wire.data(), groups, decoded.data()));
            assert(decoded == raw);

            // Decoding under a different frame sequence or different key must not recover `raw`.
            if (groups >= 4) {
                std::vector<uint8_t> wrong_seq_dec(groups * kLowEntropyRawGroupBytes);
                if (tab1.decode_groups(seq + 1, 0, wire.data(), groups, wrong_seq_dec.data())) {
                    assert(wrong_seq_dec != raw);
                }
                std::vector<uint8_t> wrong_key_dec(groups * kLowEntropyRawGroupBytes);
                if (tab2.decode_groups(seq, 0, wire.data(), groups, wrong_key_dec.data())) {
                    assert(wrong_key_dec != raw);
                }
            }
        }
    }

    // Reject invalid non-alphabet bytes in low-entropy lanes immediately.
    {
        uint8_t bad_wire[kLowEntropyWireGroupBytes];
        std::memset(bad_wire, 0xFF, sizeof(bad_wire));
        uint8_t out_raw[kLowEntropyRawGroupBytes]{};
        assert(!tab1.decode_groups(0, 0, bad_wire, 1, out_raw));
    }

    // Run 48 full handshakes + > 1 MiB of encrypted frames and measure real wire properties!
    std::array<uint8_t, 32> psk{};
    (void)RAND_bytes(psk.data(), 32);
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");

    CarrierLinkConfig cfg_a, cfg_b;
    std::string err;
    const nlohmann::json jcfg = {
        {"linkId", "00112233445566778899aabbccddeeff"},
        {"pskFile", fpsk.path},
        {"cipher", "aes-256-gcm"},
    };
    assert(parse_and_validate_carrier_settings("a", false, jcfg, cfg_a, err, true));
    assert(parse_and_validate_carrier_settings("b", false, jcfg, cfg_b, err, true));

    std::set<size_t> m1_lengths;
    std::set<size_t> m2_lengths;
    std::set<size_t> bulk_frame_lengths;
    std::array<size_t, 8> mod8_counts{};
    std::vector<uint8_t> all_wire_bytes;
    all_wire_bytes.reserve(1400000);

    for (int iter = 0; iter < 48; ++iter) {
        RecordingPipe pipe;
        CarrierSession sa, sb;
        std::string ea, eb;
        bool ok_a = false, ok_b = false;

        std::thread tb([&] { ok_b = carrier_server_handshake(cfg_b, *pipe.end_b, sb, eb); });
        ok_a = carrier_client_handshake(cfg_a, *pipe.end_a, sa, ea);
        tb.join();
        assert(ok_a && ok_b);
        assert(sa.transcript_id() == sb.transcript_id());

        const auto& m1 = pipe.a_to_b->transcript;
        const auto& m2 = pipe.b_to_a->transcript;
        m1_lengths.insert(m1.size());
        m2_lengths.insert(m2.size());
        ++mod8_counts[m1.size() & 7u];
        ++mod8_counts[m2.size() & 7u];

        // Handshake write segmentation: M1 and M2 must be split into 2 or 3 non-8-aligned TCP writes!
        assert(pipe.a_to_b->write_chunks.size() >= 2 && pipe.a_to_b->write_chunks.size() <= 3);
        assert((pipe.a_to_b->write_chunks[0] & 7u) != 0);
        assert(pipe.b_to_a->write_chunks.size() >= 2 && pipe.b_to_a->write_chunks.size() <= 3);
        assert((pipe.b_to_a->write_chunks[0] & 7u) != 0);

        // Leading 12 bytes are printable non-space ASCII `[0x21..0x7E]`, never TLS/HTTP/SSH/IKETCP,
        // and each handshake carries >= 36 contiguous printable ASCII bytes!
        assert(m1.size() >= 130 && m2.size() >= 140);
        for (size_t i = 0; i < kCarrierPreambleBytes; ++i) {
            assert(m1[i] >= 0x21u && m1[i] <= 0x7Eu);
            assert(m2[i] >= 0x21u && m2[i] <= 0x7Eu);
        }
        assert(!(m1[0] == 0x16 && m1[1] == 0x03));
        assert(std::memcmp(m1.data(), "IKETCP", 6) != 0);
        assert(std::memcmp(m1.data(), "GET ", 4) != 0);
        assert(std::memcmp(m1.data(), "POST", 4) != 0);
        assert(std::memcmp(m1.data(), "HTTP", 4) != 0);
        assert(std::memcmp(m1.data(), "SSH-", 4) != 0);
        assert(longest_printable_ascii_run(m1) >= 36);
        assert(longest_printable_ascii_run(m2) >= 36);

        all_wire_bytes.insert(all_wire_bytes.end(), m1.begin(), m1.end());
        all_wire_bytes.insert(all_wire_bytes.end(), m2.begin(), m2.end());

        if (iter == 0) {
            const size_t hs_prefix_bytes = pipe.a_to_b->transcript.size();

            // Check small-packet length diversity & mod-8 coverage across 96 identical 40 B ACKs!
            std::set<size_t> small_frame_sizes;
            std::vector<uint8_t> ack40(40, 0x45);
            for (int k = 0; k < 96; ++k) {
                size_t wb = 0;
                assert(sa.send_record(*pipe.end_a, kRecordIpv4, ack40, &wb, ea) ==
                       CarrierWriteStatus::Ok);
                small_frame_sizes.insert(wb);
                ++mod8_counts[wb & 7u];
                uint8_t rk = 0;
                std::vector<uint8_t> rb;
                assert(sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));
                assert(rk == kRecordIpv4 && rb == ack40);
            }
            assert(small_frame_sizes.size() >= 16);

            // Stream ~1.1 MiB in multi-record coalesced 16 KiB batches!
            for (int b = 0; b < 80; ++b) {
                std::vector<std::vector<uint8_t>> pkts(10);
                std::vector<LogicalRecordView> views;
                for (int p = 0; p < 10; ++p) {
                    pkts[p].resize(1360);
                    (void)RAND_bytes(pkts[p].data(), pkts[p].size());
                    views.push_back(LogicalRecordView{kRecordIpv4, pkts[p]});
                }
                size_t wb = 0;
                assert(sa.send_batch(*pipe.end_a, views, &wb, ea) == CarrierWriteStatus::Ok);
                assert(wb > 15000);
                bulk_frame_lengths.insert(wb);
                ++mod8_counts[wb & 7u];
                for (int p = 0; p < 10; ++p) {
                    uint8_t rk = 0;
                    std::vector<uint8_t> rb;
                    assert(sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));
                    assert(rk == kRecordIpv4 && rb == pkts[p]);
                }
            }
            all_wire_bytes.insert(all_wire_bytes.end(),
                                  pipe.a_to_b->transcript.begin() +
                                      static_cast<std::ptrdiff_t>(hs_prefix_bytes),
                                  pipe.a_to_b->transcript.end());
        }
    }

    // Handshake AND bulk 16 KiB frame lengths must vary dynamically in 1-byte increments,
    // and every `len % 8` remainder `0..7` must be populated (zero mod-8 alignment bias)!
    assert(m1_lengths.size() >= 12);
    assert(m2_lengths.size() >= 12);
    assert(bulk_frame_lengths.size() >= 10);
    for (size_t r = 0; r < 8; ++r) {
        assert(mod8_counts[r] >= 8);
    }

    // Measure empirical popcount, printable-ASCII ratio, Shannon entropy, AND full 256-byte
    // histogram support over > 1.1 MiB of wire data!
    assert(all_wire_bytes.size() > 1100000);
    std::array<uint64_t, 256> hist{};
    uint64_t total_ones = 0;
    uint64_t printable = 0;
    for (uint8_t b : all_wire_bytes) {
        ++hist[b];
        total_ones += static_cast<uint64_t>(__builtin_popcount(b));
        if ((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D) {
            ++printable;
        }
    }

    size_t nonzero_buckets = 0;
    for (uint64_t c : hist) {
        if (c > 0) ++nonzero_buckets;
    }
    // All 256 byte values (0x00..0xFF) must appear naturally — zero empty histogram buckets!
    assert(nonzero_buckets == 256);

    const double n = static_cast<double>(all_wire_bytes.size());
    const double mean_popcount = static_cast<double>(total_ones) / n;
    const double printable_ratio = static_cast<double>(printable) / n;
    double shannon = 0.0;
    for (uint64_t c : hist) {
        if (c > 0) {
            const double p = static_cast<double>(c) / n;
            shannon -= p * std::log2(p);
        }
    }

    assert(mean_popcount >= 3.15 && mean_popcount < 3.38);
    assert(printable_ratio > 0.70);
    assert(shannon <= 7.30);
}

// 2. Zero-response active-probe & anti-replay verification + short-write / chunked-read resilience.
void test_active_probe_silence_replay_and_short_writes() {
    std::array<uint8_t, 32> ka{}, kb{}, pa{}, pb{}, psk{};
    (void)RAND_bytes(ka.data(), 32);
    (void)RAND_bytes(kb.data(), 32);
    (void)RAND_bytes(psk.data(), 32);
    derive_x25519_public(ka, pa);
    derive_x25519_public(kb, pb);

    TempSecretFile fa(encode_base64_32(ka) + "\n");
    TempSecretFile fb(encode_base64_32(kb) + "\n");
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");

    CarrierLinkConfig cfg_a, cfg_b;
    std::string err;
    assert(parse_and_validate_carrier_settings(
        "a", false,
        {{"linkId", "11223344556677889900aabbccddeeff"},
         {"privateKeyFile", fa.path},
         {"peerPublicKey", encode_base64_32(pb)},
         {"pskFile", fpsk.path},
         {"cipher", "chacha20-poly1305"}},
        cfg_a, err, true));
    assert(parse_and_validate_carrier_settings(
        "b", false,
        {{"linkId", "11223344556677889900aabbccddeeff"},
         {"privateKeyFile", fb.path},
         {"peerPublicKey", encode_base64_32(pa)},
         {"pskFile", fpsk.path},
         {"cipher", "chacha20-poly1305"}},
        cfg_b, err, true));
    cfg_b.probe_tarpit_ms = 30;

    // Valid handshake under extreme 11-byte short writes & 7-byte short reads, capturing M1.
    std::vector<uint8_t> captured_m1;
    {
        RecordingPipe pipe;
        pipe.a_to_b->max_write_chunk = 11;
        pipe.a_to_b->max_read_chunk = 7;
        pipe.b_to_a->max_write_chunk = 13;
        pipe.b_to_a->max_read_chunk = 9;

        CarrierSession sa, sb;
        std::string ea, eb;
        bool ok_b = false;
        std::thread tb([&] { ok_b = carrier_server_handshake(cfg_b, *pipe.end_b, sb, eb); });
        assert(carrier_client_handshake(cfg_a, *pipe.end_a, sa, ea));
        tb.join();
        assert(ok_b);
        captured_m1 = pipe.a_to_b->transcript;

        // Verify short-write ciphertext retention on data batch.
        std::vector<uint8_t> msg(3000, 0x7A);
        std::thread rx_th([&] {
            uint8_t k = 0;
            std::vector<uint8_t> b;
            std::string re;
            assert(sb.receive_record(*pipe.end_b, k, b, nullptr, re));
            assert(k == kRecordIpv6 && b == msg);
        });
        assert(sa.send_record(*pipe.end_a, kRecordIpv6, msg, nullptr, ea) ==
               CarrierWriteStatus::Ok);
        rx_th.join();
    }

    // Capture a brand-new UNSEEN M1 (against an aborted responder before server reads it)
    // to prove tampering with the preamble, body, OR trailing outer suffix of a fresh M1
    // is rejected before replay-cache insertion with ZERO response bytes!
    std::vector<uint8_t> unseen_m1;
    {
        RecordingPipe pipe;
        pipe.end_b->close_write();
        CarrierSession sa_dummy;
        std::string ea_dummy;
        assert(!carrier_client_handshake(cfg_a, *pipe.end_a, sa_dummy, ea_dummy));
        unseen_m1 = pipe.a_to_b->transcript;
        assert(unseen_m1.size() >= 130);
    }

    std::vector<std::vector<uint8_t>> probes;
    const std::string http_req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    probes.emplace_back(http_req.begin(), http_req.end());
    std::vector<uint8_t> tls_hello(64, 0x01);
    tls_hello[0] = 0x16;
    tls_hello[1] = 0x03;
    tls_hello[2] = 0x01;
    probes.push_back(tls_hello);
    std::vector<uint8_t> garbage(128);
    (void)RAND_bytes(garbage.data(), garbage.size());
    probes.push_back(garbage);

    auto bad_preamble = unseen_m1;
    bad_preamble[0] = (bad_preamble[0] == 'A') ? 'B' : 'A';
    probes.push_back(bad_preamble);

    auto bad_body = unseen_m1;
    bad_body[40] ^= 0x01;
    probes.push_back(bad_body);

    auto bad_suffix = unseen_m1;
    bad_suffix.back() = (bad_suffix.back() == 'a') ? 'b' : 'a';
    probes.push_back(bad_suffix);

    probes.push_back(captured_m1);  // Exact replay of genuine M1!

    for (const auto& probe : probes) {
        RecordingPipe pipe;
        (void)pipe.end_a->write(probe.data(), probe.size());
        pipe.end_a->close_write();
        CarrierSession sb;
        std::string eb;
        assert(!carrier_server_handshake(cfg_b, *pipe.end_b, sb, eb));
        assert(pipe.b_to_a->transcript.empty());  // 0 bytes sent to prober!
    }
}

// 3. Config validation, secret file permissions & redaction, and `lowEntropy: false` via mode.
void test_config_validation_and_secret_hygiene() {
    std::array<uint8_t, 32> k1{}, k2{}, p1{}, p2{}, zero{};
    (void)RAND_bytes(k1.data(), 32);
    (void)RAND_bytes(k2.data(), 32);
    derive_x25519_public(k1, p1);
    derive_x25519_public(k2, p2);

    TempSecretFile good_key(encode_base64_32(k1) + "\n", 0600);
    TempSecretFile world_key(encode_base64_32(k1) + "\n", 0644);
    TempSecretFile zero_key(encode_base64_32(zero) + "\n", 0600);

    const auto& mod = modules::nitrogen();
    auto base_spec = [&]() {
        LinkSpec s;
        s.name = "edge-a";
        s.protocol = "nitrogen";
        s.mode = LinkMode::Dial;
        s.address = "127.0.0.1";
        s.port = 14500;
        s.settings = {
            {"linkId", "00112233445566778899aabbccddeeff"},
            {"privateKeyFile", good_key.path},
            {"peerPublicKey", encode_base64_32(p2)},
        };
        return s;
    };

    // Valid defaults (`streams == 4`, `keepalive == 30`, `hold == 90`; `streams: 0` -> `60/180`).
    {
        LinkDefaults defs{};
        std::string err;
        LinkSpec s = base_spec();
        assert(mod.validate_link(s, &defs, err));
        assert(defs.streams == 4);
        assert(defs.probe_interval_ms == 1000);
        assert(defs.probe_timeout_ms == 3000);
        assert(defs.fast_failover_ms == 1500);
        assert(defs.bgp_keepalive_sec == 30);
        assert(defs.bgp_hold_time_sec == 90);

        s.streams = 0;
        s.streams_explicit = true;
        assert(mod.validate_link(s, &defs, err));
        assert(defs.bgp_keepalive_sec == 60);
        assert(defs.bgp_hold_time_sec == 180);
    }

    // Valid `pskFile`-only config and `lowEntropy: false` direct binary framing roundtrip.
    {
        CarrierLinkConfig ca, cb;
        std::string err;
        const nlohmann::json j = {
            {"linkId", "11223344556677889900aabbccddeeff"},
            {"pskFile", good_key.path},
            {"lowEntropy", false},
            {"paddingMax", 16},
        };
        assert(parse_and_validate_carrier_settings("a", true, j, ca, err, true));
        assert(parse_and_validate_carrier_settings("b", true, j, cb, err, true));

        RecordingPipe pipe;
        CarrierSession sa, sb;
        std::string ea, eb;
        bool ok_b = false;
        std::thread tb([&] { ok_b = carrier_server_handshake(cb, *pipe.end_b, sb, eb); });
        assert(carrier_client_handshake(ca, *pipe.end_a, sa, ea));
        tb.join();
        assert(ok_b);

        // Nested `lowEntropy: false` mode does NOT split handshake writes into fragments.
        assert(pipe.a_to_b->write_chunks.size() == 1);
        assert(pipe.b_to_a->write_chunks.size() == 1);

        std::vector<uint8_t> payload(1400, 0xAB);
        size_t wb = 0;
        assert(sa.send_record(*pipe.end_a, kRecordIpv4, payload, &wb, ea) ==
               CarrierWriteStatus::Ok);
        assert(wb == 3 + 3 + 1400 + 16);  // 0% low-entropy expansion and 0 suffix on >=512B frame!
        uint8_t rk = 0;
        std::vector<uint8_t> rb;
        assert(sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));
        assert(rk == kRecordIpv4 && rb == payload);
    }

    // Reject insecure permissions, missing file, all-zero key, self-pin, legacy `framing`,
    // inline secrets, and ensure secret contents/paths are never leaked in `err`!
    {
        Stats st;
        std::string err;

        LinkSpec s = base_spec();
        s.settings["privateKeyFile"] = world_key.path;
        assert(mod.validate_link(s, nullptr, err));
        assert(!mod.make_link(s, st, err));
        assert(err.find(world_key.path) == std::string::npos);
        assert(err.find(encode_base64_32(k1)) == std::string::npos);

        s = base_spec();
        const std::string missing = "/tmp/nonexistent-n2-secret-99999.key";
        s.settings["privateKeyFile"] = missing;
        assert(!mod.make_link(s, st, err));
        assert(err.find(missing) == std::string::npos);

        s = base_spec();
        s.settings["privateKeyFile"] = zero_key.path;
        assert(!mod.make_link(s, st, err));

        s = base_spec();
        s.settings["peerPublicKey"] = encode_base64_32(p1);  // self-pin
        assert(!mod.make_link(s, st, err));

        s = base_spec();
        s.settings["framing"] = "ipsec-tcp";  // legacy framing rejected
        assert(!mod.validate_link(s, nullptr, err));

        s = base_spec();
        s.settings["psk"] = encode_base64_32(k1);  // inline secret rejected
        assert(!mod.validate_link(s, nullptr, err));
        assert(err.find(encode_base64_32(k1)) == std::string::npos);
    }
}

// 4. Multi-stream `NitrogenPeerLink`, `64 KiB` BGP ring, hitless `slot = 0` rekey
//    preserving `session_epoch()`, and telemetry RTT probing.
void test_multistream_session_bgp_and_hitless_rekey() {
    std::array<uint8_t, 32> psk{};
    (void)RAND_bytes(psk.data(), 32);
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");

    const uint16_t port = pick_free_tcp_port();
    const auto& mod = modules::nitrogen();
    Stats stats_a, stats_b;
    std::string err;

    LinkSpec listen_spec;
    listen_spec.name = "hub";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 4;
    listen_spec.streams_explicit = true;
    listen_spec.settings = {
        {"linkId", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        {"pskFile", fpsk.path},
        {"rekeySeconds", 1},  // Force hitless slot-0 & data-slot rotation after ~0.9 s!
    };

    LinkSpec dial_spec = listen_spec;
    dial_spec.name = "spoke";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.listen.clear();
    dial_spec.address = "127.0.0.1";

    auto hub = mod.make_link(listen_spec, stats_b, err);
    assert(hub != nullptr);
    auto spoke = mod.make_link(dial_spec, stats_a, err);
    assert(spoke != nullptr);
    spoke->set_telemetry_enabled(true);

    assert(wait_until([&] {
        return spoke->metrics().state == LinkHealthState::Ready &&
               spoke->metrics().active_data_slots == 4 &&
               hub->metrics().active_data_slots == 4;
    }));
    assert(spoke->bgp_channel().session_epoch() == 1);

    // Stream 128 KiB of continuous BGP data across live slot-0 key rotation!
    std::vector<uint8_t> tx_bgp(131072);
    for (size_t i = 0; i < tx_bgp.size(); ++i) tx_bgp[i] = static_cast<uint8_t>((i * 29u) & 0xFFu);
    std::vector<uint8_t> rx_bgp;
    rx_bgp.reserve(tx_bgp.size());

    size_t written = 0;
    uint8_t drain[8192];
    while (written < tx_bgp.size() || rx_bgp.size() < tx_bgp.size()) {
        if (written < tx_bgp.size()) {
            written += spoke->bgp_channel().try_write(
                std::span<const uint8_t>(tx_bgp.data() + written, tx_bgp.size() - written));
        }
        while (size_t n = hub->bgp_channel().try_read(drain)) {
            rx_bgp.insert(rx_bgp.end(), drain, drain + n);
        }
        if (rx_bgp.size() < tx_bgp.size()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    assert(rx_bgp == tx_bgp);

    // Wait for at least one hitless `rekeySeconds: 1` slot rotation and verify `session_epoch == 1`!
    assert(wait_until([&] {
        return spoke->metrics().slot_rebinds >= 1 && hub->metrics().slot_rebinds >= 1 &&
               spoke->metrics().data_rtt_us > 0;
    }, 4000));
    assert(spoke->bgp_channel().session_epoch() == 1);
    assert(hub->bgp_channel().session_epoch() == 1);

    spoke->stop();
    hub->stop();
}

// 5. Verify 0-byte idle silence (no 1 Hz heartbeat pulse during `10..30 s` idle window)
//    AND listener `allowFrom` source-IP / CIDR whitelist enforcement.
void test_idle_heartbeat_suppression_and_allow_from_acl() {
    std::array<uint8_t, 32> psk{};
    (void)RAND_bytes(psk.data(), 32);
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");
    const auto& mod = modules::nitrogen();

    // 5a. Listener `allowFrom` rejects non-whitelisted `127.0.0.1` immediately on accept()!
    {
        const uint16_t port = pick_free_tcp_port();
        Stats st_hub;
        std::string err;
        LinkSpec hub_spec;
        hub_spec.name = "acl-deny-hub";
        hub_spec.protocol = "nitrogen";
        hub_spec.mode = LinkMode::Listen;
        hub_spec.listen = "127.0.0.1";
        hub_spec.port = port;
        hub_spec.allow_from = {"192.0.2.0/24", "2001:db8::/32"};
        hub_spec.settings = {
            {"linkId", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
            {"pskFile", fpsk.path},
        };
        assert(mod.validate_link(hub_spec, nullptr, err));
        auto hub = mod.make_link(hub_spec, st_hub, err);
        assert(hub != nullptr);

        // Dialing from 127.0.0.1 must be torn down immediately by `allowFrom` before handshake.
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        assert(::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
        timeval tv{1, 0};
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        uint8_t buf[32];
        const ssize_t r = ::recv(fd, buf, sizeof(buf), 0);
        assert(r <= 0);  // 0 (EOF) or -1 (ECONNRESET from SO_LINGER RST), 0 bytes leaked!
        ::close(fd);
        hub->stop();
    }

    // 5b. Whitelisted `127.0.0.0/8` connects cleanly and stays 100% silent (`0` wire bytes)
    //     across 2.2 seconds of idle time (no 1 Hz heartbeat pulse)!
    {
        const uint16_t port = pick_free_tcp_port();
        Stats stats_spoke, stats_hub;
        std::string err;

        LinkSpec hub_spec;
        hub_spec.name = "acl-ok-hub";
        hub_spec.protocol = "nitrogen";
        hub_spec.mode = LinkMode::Listen;
        hub_spec.listen = "127.0.0.1";
        hub_spec.port = port;
        hub_spec.streams = 2;
        hub_spec.streams_explicit = true;
        hub_spec.allow_from = {"127.0.0.0/8"};
        hub_spec.settings = {
            {"linkId", "cccccccccccccccccccccccccccccccc"},
            {"pskFile", fpsk.path},
        };

        LinkSpec spoke_spec = hub_spec;
        spoke_spec.name = "acl-ok-spoke";
        spoke_spec.mode = LinkMode::Dial;
        spoke_spec.listen.clear();
        spoke_spec.allow_from.clear();
        spoke_spec.address = "127.0.0.1";

        // Dial link with `allowFrom` must fail validation.
        {
            LinkSpec bad_dial = spoke_spec;
            bad_dial.allow_from = {"127.0.0.1/32"};
            assert(!mod.validate_link(bad_dial, nullptr, err));
        }

        auto hub = mod.make_link(hub_spec, stats_hub, err);
        assert(hub != nullptr);
        auto spoke = mod.make_link(spoke_spec, stats_spoke, err);
        assert(spoke != nullptr);

        assert(wait_until([&] {
            return spoke->metrics().state == LinkHealthState::Ready &&
                   spoke->metrics().active_data_slots == 2 &&
                   hub->metrics().active_data_slots == 2;
        }));
        std::this_thread::sleep_for(std::chrono::milliseconds(100));

        const uint64_t spoke_up_before =
            stats_spoke.get("link>>>acl-ok-spoke>>>traffic>>>uplink");
        const uint64_t hub_up_before =
            stats_hub.get("link>>>acl-ok-hub>>>traffic>>>uplink");

        // Remain completely idle for 2,200 ms: neither spoke nor hub may emit 1 Hz pings!
        std::this_thread::sleep_for(std::chrono::milliseconds(2200));

        const uint64_t spoke_up_after =
            stats_spoke.get("link>>>acl-ok-spoke>>>traffic>>>uplink");
        const uint64_t hub_up_after =
            stats_hub.get("link>>>acl-ok-hub>>>traffic>>>uplink");
        assert(spoke_up_after == spoke_up_before);
        assert(hub_up_after == hub_up_before);

        spoke->stop();
        hub->stop();
    }
}

}  // namespace

int main() {
    const size_t baseline_fds = count_open_fds();
    test_low_entropy_statistics_and_length_diversity();
    test_active_probe_silence_replay_and_short_writes();
    test_config_validation_and_secret_hygiene();
    test_multistream_session_bgp_and_hitless_rekey();
    test_idle_heartbeat_suppression_and_allow_from_acl();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    assert(count_open_fds() <= baseline_fds);
    return 0;
}
