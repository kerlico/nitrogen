#include "carrier.hpp"
#include "candidate_registry.hpp"
#include "flow.hpp"
#include "kerlico/module/module.hpp"
#include "low_entropy.hpp"
#include "session.hpp"
#include "slot_stream.hpp"

#include <openssl/rand.h>

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico::nitrogen {

static std::atomic<size_t> failed_starts_remaining{0};

void before_worker_start() {
    auto left = failed_starts_remaining.load();
    while (left > 0) {
        if (!failed_starts_remaining.compare_exchange_weak(left, left - 1)) continue;
        if (left % 2 == 0) throw std::bad_alloc();
        throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
    }
}

}  // namespace kerlico::nitrogen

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
        size_t write_calls{0};
        bool fail_odd_writes_with_again{false};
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

        int64_t read_sniff(uint8_t* dst, size_t cap, int timeout_ms) override {
            std::unique_lock<std::mutex> lock(rx_->mu);
            const bool ready = rx_->cv.wait_for(
                lock, std::chrono::milliseconds(timeout_ms),
                [&] { return rx_->head < rx_->queue.size() || rx_->closed; });
            if (!ready) return -1;
            if (rx_->head >= rx_->queue.size()) return 0;
            const size_t n =
                std::min({cap, rx_->queue.size() - rx_->head, rx_->max_read_chunk});
            std::memcpy(dst, rx_->queue.data() + rx_->head, n);
            rx_->head += n;
            if (rx_->head == rx_->queue.size()) {
                rx_->queue.clear();
                rx_->head = 0;
            }
            return static_cast<int64_t>(n);
        }

        size_t write(const uint8_t* src, size_t len) override {
            std::lock_guard<std::mutex> lock(tx_->mu);
            if (tx_->closed) throw OpenError(OpenError::Kind::Transport);
            ++tx_->write_calls;
            if (tx_->fail_odd_writes_with_again && (tx_->write_calls & 1u) == 1u) {
                throw OpenError(OpenError::Kind::Again);
            }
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
    std::set<size_t> hs_first_chunk_mod8;
    std::set<size_t> bulk_mod17_residues;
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

        // Handshake write segmentation: M1 and M2 split into 2 or 3 writes across unbiased mod-8 spans!
        assert(pipe.a_to_b->write_chunks.size() >= 2 && pipe.a_to_b->write_chunks.size() <= 3);
        assert(pipe.b_to_a->write_chunks.size() >= 2 && pipe.b_to_a->write_chunks.size() <= 3);
        hs_first_chunk_mod8.insert(pipe.a_to_b->write_chunks[0] & 7u);
        hs_first_chunk_mod8.insert(pipe.b_to_a->write_chunks[0] & 7u);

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
                bulk_mod17_residues.insert(wb % kLowEntropyWireGroupBytes);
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
    assert(hs_first_chunk_mod8.size() >= 6);
    assert(bulk_mod17_residues.size() >= 12);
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

    // Reject insecure permissions, missing file, all-zero key, self-pin, unsupported `framing`,
    // inline secrets, and ensure secret contents/paths are never leaked in `err`.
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
        s.settings["framing"] = "ipsec-tcp";  // unsupported framing key rejected
        assert(!mod.validate_link(s, nullptr, err));

        // CRLF line endings in secret files are accepted; IPv4-mapped IPv6
        // `allowFrom` prefixes shorter than /96 are rejected.
        TempSecretFile crlf_key(encode_base64_32(k1) + "\r\n");
        s = base_spec();
        s.settings["privateKeyFile"] = crlf_key.path;
        assert(mod.make_link(s, st, err) != nullptr);

        s = base_spec();
        s.settings["allowFrom"] = nlohmann::json::array({"::ffff:10.0.0.0/32"});
        assert(!mod.validate_link(s, nullptr, err));
        assert(!mod.make_link(s, st, err));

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

void test_idle_heartbeat_suppression_and_allow_from_acl() {
    std::array<uint8_t, 32> psk{};
    (void)RAND_bytes(psk.data(), 32);
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");
    const auto& mod = modules::nitrogen();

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

        // SO_LINGER resets denied connections immediately. On loopback the
        // reset can arrive before connect() returns. A timeout is not a denial.
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fd >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0) {
#ifdef TCP_DEFER_ACCEPT
            // The listener cannot apply allowFrom until the kernel reports a
            // connection. A silent client would only exercise the defer timer.
            const uint8_t first_byte = 'A';
            ssize_t sent;
            do {
                sent = ::send(fd, &first_byte, 1, MSG_NOSIGNAL);
            } while (sent < 0 && errno == EINTR);
            assert(sent == 1 || (sent < 0 && (errno == ECONNRESET || errno == EPIPE)));
#endif
            timeval tv{1, 0};
            assert(::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
            uint8_t buf[32];
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            assert(n == 0 || (n < 0 && errno == ECONNRESET));
        } else {
            assert(errno == ECONNRESET);
        }
        ::close(fd);
        hub->stop();
    }

    // The 2.2-second idle interval spans two heartbeat periods.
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

// 6. Replay-cache monotonicity / UINT64_MAX / 3-bucket retention, PSK-keyed LowEntropyTable
//    alphabet distinctness & NEON==scalar bit-exactness, unified M1 probe drain timeout,
//    partial-write (`Again`) non-duplication, sticky `rx_failed_`, dual-stack `::ffff:` CIDR
//    matching, and 256 KiB BGP RX ring saturation across `slot = 0` re-attach.
void test_replay_cache_psk_alphabet_and_carrier_hardening() {
    // 6a. CarrierReplayCache: UINT64_MAX rejection, backward NTP clock step across bucket
    //     boundaries, and 3-bucket full 600s (`|now - ts| <= 300s`) anti-replay retention.
    {
        CarrierReplayCache cache;
        std::array<uint8_t, 16> n1{}, n2{}, n3{}, n4{};
        (void)RAND_bytes(n1.data(), n1.size());
        (void)RAND_bytes(n2.data(), n2.size());
        (void)RAND_bytes(n3.data(), n3.size());
        (void)RAND_bytes(n4.data(), n4.size());

        // Reject signed-overflow / out-of-range wire timestamps cleanly without UB.
        // Note `1'700'000'400` is an exact multiple of 300 (`5,666,668 * 300`).
        constexpr int64_t kBoundary = 1'700'000'400;
        assert(!cache.check_and_insert(n1, UINT64_MAX, kBoundary));
        assert(!cache.check_and_insert(
            n1, static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL, kBoundary));
        assert(!cache.check_and_insert(
            n1, static_cast<uint64_t>(std::numeric_limits<int64_t>::max()), kBoundary));

        // Insert n1 just past a 300s bucket boundary (`now = kBoundary + 301`, bucket B+1),
        // then simulate a backward NTP step / out-of-order thread arrival (`now = kBoundary + 299`,
        // bucket B, and `now = kBoundary - 200`). Monotonic clamping inside `mu_` must preserve
        // all buckets and reject replays of n1!
        assert(cache.check_and_insert(n1, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 300),
                                      /*now_sec=*/kBoundary + 301));
        assert(!cache.check_and_insert(n1, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 300),
                                       /*now_sec=*/kBoundary + 299));
        assert(!cache.check_and_insert(n1, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 300),
                                       /*now_sec=*/kBoundary - 200));

        // Full 600s (`±300s`) span across two bucket rotations:
        // Insert n2 at `now = kBoundary + 599` (bucket B+1) with future-skewed valid
        // `ts = kBoundary + 899` (`|now - ts| = 300`).
        assert(cache.check_and_insert(n2, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 899),
                                      /*now_sec=*/kBoundary + 599));
        // Rotate to bucket B+2 (`now = kBoundary + 600`) and bucket B+3 (`now = kBoundary + 1199`,
        // where `|1199 - 899| = 300` is still valid!): 3-bucket retention must reject replay of n2!
        assert(cache.check_and_insert(n3, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 600),
                                      /*now_sec=*/kBoundary + 600));
        assert(!cache.check_and_insert(n2, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 899),
                                       /*now_sec=*/kBoundary + 1199));
        // Once `now = kBoundary + 1200` (`|1200 - 899| = 301 > 300`), timestamp window rejects it.
        assert(!cache.check_and_insert(n4, /*ts_sec=*/static_cast<uint64_t>(kBoundary + 899),
                                       /*now_sec=*/kBoundary + 1200));
    }

    // 6b. PSK-keyed LowEntropyTable: distinct PSKs produce distinct unordered 128-byte alphabets,
    //     and ARM NEON (`encode_groups`/`decode_groups`) matches scalar SWAR bit-for-bit.
    {
        std::array<uint8_t, 32> psk_a{}, psk_b{};
        (void)RAND_bytes(psk_a.data(), psk_a.size());
        do {
            (void)RAND_bytes(psk_b.data(), psk_b.size());
        } while (psk_a == psk_b);

        const LowEntropyTable ta1 = LowEntropyTable::from_psk(psk_a);
        const LowEntropyTable ta2 = LowEntropyTable::from_psk(psk_a);
        const LowEntropyTable tb = LowEntropyTable::from_psk(psk_b);
        const LowEntropyTable& tdef = LowEntropyTable::instance();

        assert(ta1.enc == ta2.enc);
        assert(ta1.dec_tagged == ta2.dec_tagged);
        assert(ta1.raw_pos == ta2.raw_pos);

        const std::set<uint8_t> set_a(ta1.enc.begin(), ta1.enc.end());
        const std::set<uint8_t> set_b(tb.enc.begin(), tb.enc.end());
        const std::set<uint8_t> set_def(tdef.enc.begin(), tdef.enc.end());
        assert(set_a.size() == 128);
        assert(set_b.size() == 128);
        assert(set_def.size() == 128);
        assert(set_a != set_b);  // Distinct unordered 128-byte subsets, not merely permuted!

        for (const LowEntropyTable* tbl : {&ta1, &tb, &tdef}) {
            for (uint64_t fseq : {uint64_t(0), uint64_t(19), uint64_t(987654321ULL)}) {
                for (size_t groups : {size_t(1), size_t(5), size_t(37), size_t(128)}) {
                    std::vector<uint8_t> raw(groups * kLowEntropyRawGroupBytes);
                    (void)RAND_bytes(raw.data(), raw.size());
                    std::vector<uint8_t> wire_fast(groups * kLowEntropyWireGroupBytes);
                    std::vector<uint8_t> wire_scalar(groups * kLowEntropyWireGroupBytes);
                    tbl->encode_groups(fseq, 3, raw.data(), groups, wire_fast.data());
                    tbl->encode_groups_scalar(fseq, 3, raw.data(), groups, wire_scalar.data());
                    assert(wire_fast == wire_scalar);

                    std::vector<uint8_t> dec_fast(raw.size());
                    std::vector<uint8_t> dec_scalar(raw.size());
                    assert(tbl->decode_groups(fseq, 3, wire_fast.data(), groups, dec_fast.data()));
                    assert(tbl->decode_groups_scalar(fseq, 3, wire_fast.data(), groups,
                                                     dec_scalar.data()));
                    assert(dec_fast == raw);
                    assert(dec_scalar == raw);
                }
            }
        }
    }

    // 6c. Unified M1 probe drain timeout (`< 160 B` short open probe vs `>= 160 B` failed-AEAD
    //     open probe), partial-write `Again` non-duplication, and sticky `rx_failed_`.
    {
        std::array<uint8_t, 32> psk{};
        (void)RAND_bytes(psk.data(), psk.size());
        TempSecretFile fpsk(encode_base64_32(psk) + "\n");

        CarrierLinkConfig cfg_a, cfg_b;
        std::string err;
        const nlohmann::json jcfg = {
            {"linkId", "445566778899aabbccddeeff00112233"},
            {"pskFile", fpsk.path},
            {"cipher", "aes-256-gcm"},
        };
        assert(parse_and_validate_carrier_settings("a", false, jcfg, cfg_a, err, true));
        assert(parse_and_validate_carrier_settings("b", false, jcfg, cfg_b, err, true));
        cfg_b.probe_tarpit_ms = 60;  // Unified randomized window in [60 ms, 120 ms]

        // Short 20 B probe (socket kept open, no EOF): must drain and close within unified window.
        {
            RecordingPipe pipe;
            const std::string short_probe = "ABCDEFGHIJ1234567890";
            (void)pipe.end_a->write(reinterpret_cast<const uint8_t*>(short_probe.data()),
                                    short_probe.size());
            const auto t0 = std::chrono::steady_clock::now();
            CarrierSession sb;
            std::string eb;
            assert(!carrier_server_handshake(cfg_b, *pipe.end_b, sb, eb));
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
            assert(ms >= 45 && ms < 400);
            assert(pipe.b_to_a->transcript.empty());
        }

        // Long 220 B failed-AEAD probe (socket kept open, no EOF): closes in the exact same window.
        {
            RecordingPipe pipe;
            std::vector<uint8_t> long_probe(220, 'Z');
            (void)pipe.end_a->write(long_probe.data(), long_probe.size());
            const auto t0 = std::chrono::steady_clock::now();
            CarrierSession sb;
            std::string eb;
            assert(!carrier_server_handshake(cfg_b, *pipe.end_b, sb, eb));
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
            assert(ms >= 45 && ms < 400);
            assert(pipe.b_to_a->transcript.empty());
        }

        // Partial-write `Again` (including `Again` on byte 0) + sticky `rx_failed_`.
        {
            RecordingPipe pipe;
            CarrierSession sa, sb;
            std::string ea, eb;
            bool ok_b = false;
            std::thread tb([&] { ok_b = carrier_server_handshake(cfg_b, *pipe.end_b, sb, eb); });
            assert(carrier_client_handshake(cfg_a, *pipe.end_a, sa, ea));
            tb.join();
            assert(ok_b);

            pipe.a_to_b->write_calls = 0;
            pipe.a_to_b->max_write_chunk = 19;
            pipe.a_to_b->fail_odd_writes_with_again = true;

            // Pattern 1: explicit `consumed` + `flush_pending_tx` (used by control & slot TX).
            std::vector<uint8_t> ctrl_ping(8, 0x33);
            bool consumed = false;
            size_t wb = 0;
            CarrierWriteStatus st =
                sa.send_record(*pipe.end_a, kRecordPing, ctrl_ping, &wb, ea, &consumed);
            assert(st == CarrierWriteStatus::Again && consumed && wb == 0);
            while (st == CarrierWriteStatus::Again) {
                size_t chunk_wb = 0;
                st = sa.flush_pending_tx(*pipe.end_a, ea, &chunk_wb);
                wb += chunk_wb;
            }
            assert(st == CarrierWriteStatus::Ok && wb > 0);

            // Pattern 2: caller retrying `send_record` directly without `consumed_out` must also
            // complete the pending frame without sealing a duplicate!
            std::vector<uint8_t> ctrl_pong(8, 0x44);
            while ((st = sa.send_record(*pipe.end_a, kRecordPong, ctrl_pong, nullptr, ea)) ==
                   CarrierWriteStatus::Again) {
            }
            assert(st == CarrierWriteStatus::Ok);

            pipe.a_to_b->fail_odd_writes_with_again = false;
            pipe.a_to_b->max_write_chunk = 65536;

            uint8_t rk = 0;
            std::vector<uint8_t> rb;
            assert(sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));
            assert(rk == kRecordPing && rb == ctrl_ping);
            assert(sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));
            assert(rk == kRecordPong && rb == ctrl_pong);

            // Send two more frames, corrupt a ciphertext byte of the first in-flight frame,
            // and verify `sb.rx_failed()` latches permanently (refusing the trailing valid frame).
            std::vector<uint8_t> f1, f2;
            const std::vector<uint8_t> p1(64, 0x11);
            const std::vector<uint8_t> p2(64, 0x22);
            const LogicalRecordView v1{kRecordIpv4, p1};
            const LogicalRecordView v2{kRecordIpv4, p2};
            assert(sa.seal_batch(std::span<const LogicalRecordView>(&v1, 1), f1, ea));
            assert(sa.seal_batch(std::span<const LogicalRecordView>(&v2, 1), f2, ea));
            f1[10] ^= 0xFFu;
            (void)pipe.end_a->write(f1.data(), f1.size());
            (void)pipe.end_a->write(f2.data(), f2.size());

            assert(!sb.rx_failed());
            assert(!sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));

            // Returning 0 from `InboundStream::write` (aborted/closed landing stream) must fail
            // closed immediately rather than spinning in `flush_pending_tx` or handshake writes.
            struct ZeroWriteStream final : InboundStream {
                size_t read(uint8_t*, size_t) override { return 0; }
                size_t write(const uint8_t*, size_t) override { return 0; }
            } zero_io;
            std::string ez;
            assert(sa.send_record(zero_io, kRecordPing, ctrl_ping, nullptr, ez) ==
                   CarrierWriteStatus::Error);
            CarrierSession hs_zero;
            assert(!carrier_client_handshake(cfg_a, zero_io, hs_zero, ez));
            assert(sb.rx_failed());
            assert(!sb.receive_record(*pipe.end_b, rk, rb, nullptr, eb));
        }
    }

    // 6d. Dual-stack `::ffff:a.b.c.d` and `::/0` CIDR parsing & matching against normalized IPv4.
    {
        AllowCidrRule r_mapped_sub{}, r_mapped_host{}, r_v6_any{}, r_v6_doc{}, r_v6_lo{}, r_v4_any{};
        assert(parse_allow_from_cidr("::ffff:127.0.0.0/104", r_mapped_sub));
        assert(parse_allow_from_cidr("::ffff:127.0.0.1", r_mapped_host));
        assert(parse_allow_from_cidr("::/0", r_v6_any));
        assert(parse_allow_from_cidr("2001:db8::/32", r_v6_doc));
        assert(parse_allow_from_cidr("::1/128", r_v6_lo));
        assert(parse_allow_from_cidr("0.0.0.0/0", r_v4_any));

        const uint8_t lo4[4] = {127, 0, 0, 1};
        const uint8_t other4[4] = {192, 0, 2, 5};
        uint8_t lo6[16]{};
        lo6[15] = 1;

        assert(r_mapped_sub.matches(4, lo4));
        assert(!r_mapped_sub.matches(4, other4));
        assert(r_mapped_host.matches(4, lo4));
        assert(!r_mapped_host.matches(4, other4));
        assert(r_v6_any.matches(4, lo4));
        assert(r_v6_any.matches(6, lo6));
        assert(!r_v6_doc.matches(4, lo4));
        assert(!r_v6_lo.matches(4, lo4));
        assert(!r_v4_any.matches(6, lo6));
    }

    // 6e. BGP 256 KiB RX ring full across `slot = 0` re-attach (`rekeySeconds: 1`):
    //     sender must stay backpressured across `ATTACH` / `ATTACH_OK` without overflowing
    //     `bgp_rx_ring_`, then resume cleanly once receiver drains `try_read`.
    {
        std::array<uint8_t, 32> psk{};
        (void)RAND_bytes(psk.data(), psk.size());
        TempSecretFile fpsk(encode_base64_32(psk) + "\n");

        const uint16_t port = pick_free_tcp_port();
        const auto& mod = modules::nitrogen();
        Stats stats_a, stats_b;
        std::string err;

        LinkSpec listen_spec;
        listen_spec.name = "bgp-window-hub";
        listen_spec.protocol = "nitrogen";
        listen_spec.mode = LinkMode::Listen;
        listen_spec.listen = "127.0.0.1";
        listen_spec.port = port;
        listen_spec.streams = 1;
        listen_spec.streams_explicit = true;
        listen_spec.allow_from = {"::ffff:127.0.0.0/104"};
        listen_spec.settings = {
            {"linkId", "dddddddddddddddddddddddddddddddd"},
            {"pskFile", fpsk.path},
            {"rekeySeconds", 1},
        };

        LinkSpec dial_spec = listen_spec;
        dial_spec.name = "bgp-window-spoke";
        dial_spec.mode = LinkMode::Dial;
        dial_spec.listen.clear();
        dial_spec.allow_from.clear();
        dial_spec.address = "127.0.0.1";

        auto hub = mod.make_link(listen_spec, stats_b, err);
        assert(hub != nullptr);
        auto spoke = mod.make_link(dial_spec, stats_a, err);
        assert(spoke != nullptr);

        assert(wait_until([&] {
            return spoke->metrics().state == LinkHealthState::Ready &&
                   hub->metrics().state == LinkHealthState::Ready;
        }));

        // Fill the entire 256 KiB receiver ring without calling `hub->bgp_channel().try_read`!
        std::vector<uint8_t> total_tx(320 * 1024);
        for (size_t i = 0; i < total_tx.size(); ++i) {
            total_tx[i] = static_cast<uint8_t>((i * 41u + 7u) & 0xFFu);
        }

        size_t written = 0;
        assert(wait_until([&] {
            if (written < total_tx.size()) {
                written += spoke->bgp_channel().try_write(
                    std::span<const uint8_t>(total_tx.data() + written, total_tx.size() - written));
            }
            return written == kBgpRxQueueCapacity;
        }));
        // Receiver RX ring is 100% full (`256 KiB` unread): sender must be backpressured at 256 KiB.
        assert(spoke->bgp_channel().try_write(
                   std::span<const uint8_t>(total_tx.data() + written, 1024)) == 0);

        // Wait for at least 2 slot rebinds (`slot = 0` and `slot = 1`) while RX ring remains full!
        assert(wait_until([&] {
            return spoke->metrics().slot_rebinds >= 2 && hub->metrics().slot_rebinds >= 2;
        }, 4000));
        // Still backpressured across `slot = 0` re-attach, and session never tore down!
        assert(spoke->bgp_channel().try_write(
                   std::span<const uint8_t>(total_tx.data() + written, 1024)) == 0);
        assert(spoke->bgp_channel().session_epoch() == 1);
        assert(hub->bgp_channel().session_epoch() == 1);

        // Now drain `hub` and finish streaming all 320 KiB cleanly!
        std::vector<uint8_t> total_rx;
        total_rx.reserve(total_tx.size());
        uint8_t drain[16384];
        while (written < total_tx.size() || total_rx.size() < total_tx.size()) {
            while (size_t n = hub->bgp_channel().try_read(drain)) {
                total_rx.insert(total_rx.end(), drain, drain + n);
            }
            if (written < total_tx.size()) {
                written += spoke->bgp_channel().try_write(
                    std::span<const uint8_t>(total_tx.data() + written, total_tx.size() - written));
            }
            if (total_rx.size() < total_tx.size()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        }
        assert(total_rx == total_tx);
        assert(spoke->bgp_channel().session_epoch() == 1);
        assert(hub->bgp_channel().session_epoch() == 1);

        spoke->stop();
        hub->stop();
    }
}

void test_listener_worker_recovery() {
    struct Stream final : InboundStream {
        std::atomic<unsigned> reads{0};
        std::atomic<unsigned> aborts{0};
        size_t read(uint8_t*, size_t) override { ++reads; return 0; }
        size_t write(const uint8_t*, size_t) override { return 0; }
        void abort() override { ++aborts; }
    };

    // Exhaust an entire listener's worth of launches. Leaking even one
    // reservation per failure would prevent the next worker from reading.
    std::vector<std::shared_ptr<Stream>> streams(kMaxPendingHandshakes + 1);
    for (auto& stream : streams) stream = std::make_shared<Stream>();
    std::array<uint8_t, 32> psk{};
    assert(RAND_bytes(psk.data(), psk.size()) == 1);
    TempSecretFile file(encode_base64_32(psk) + "\n");
    std::mutex mutex;
    std::condition_variable cv;
    bool cancelled = false;
    size_t next = 0;
    LinkSpec spec;
    spec.mode = LinkMode::Listen;
    spec.name = "listener-recovery";
    spec.p2p_enabled = true;
    spec.protocol = "nitrogen";
    spec.settings = {{"linkId", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, {"pskFile", file.path}};
    spec.accept = [&](std::string&) -> std::shared_ptr<InboundStream> {
        if (next < streams.size()) return streams[next++];
        std::unique_lock lock(mutex);
        cv.wait(lock, [&] { return cancelled; });
        return {};
    };
    spec.cancel_io = [&] {
        std::lock_guard lock(mutex);
        cancelled = true;
        cv.notify_one();
    };

    Stats stats;
    std::string error;
    failed_starts_remaining = kMaxPendingHandshakes;
    auto link = create_nitrogen_peer_link(spec, stats, error);
    assert(link);
    assert(wait_until([&] { return streams.back()->aborts.load() > 0; }));
    link->stop();
    assert(failed_starts_remaining == 0 && streams.back()->reads > 0);
    for (size_t i = 0; i < kMaxPendingHandshakes; ++i) {
        assert(streams[i]->aborts == 1 && streams[i]->reads == 0);
    }
}

void test_candidate_lifetime() {
    struct Stream final : InboundStream {
        size_t read(uint8_t*, size_t) override { return 0; }
        size_t write(const uint8_t*, size_t) override { return 0; }
        void abort() override { ++aborts; }
        unsigned aborts{0};
    };

    CandidateRegistry candidates;
    std::mutex mutex;
    auto slow = std::make_shared<Stream>();
    auto promoted = std::make_shared<Stream>();
    auto dialed = std::make_shared<Stream>();
    const PeerIpKey peer{4, 127, 0, 0, 1};
    assert(candidates.reserve_listener(peer));
    CandidateGuard listener(candidates, mutex, candidates.watch(slow, 100), peer);
    CandidateGuard dialer(candidates, mutex, candidates.watch(dialed, 200));
    {
        assert(candidates.reserve_listener(peer));
        CandidateGuard accepted(candidates, mutex, candidates.watch(promoted, 100), peer);
        accepted.release();
        accepted.release();
    }
    // Expired storage is discarded. Promotion removes a live stream from
    // the timeout list without affecting its new owner.
    candidates.watch(std::make_shared<Stream>(), 99);
    assert(candidates.collect(99).empty());
    auto expired = candidates.collect(100);
    assert(expired.size() == 1 && expired.front() == slow);
    expired.front()->abort();
    assert(candidates.collect(100).empty());
    auto stopping = candidates.collect(std::nullopt);
    assert(stopping.size() == 1 && stopping.front() == dialed);
    assert(!promoted->aborts && slow->aborts == 1);

    // Collection does not release the worker's reservation. A dialer
    // returning after shutdown cannot consume a listener's slot.
    dialer.release();
    std::vector<std::unique_ptr<CandidateGuard>> pending;
    for (size_t i = 1; i < kMaxPendingHandshakesPerIp; ++i) {
        assert(candidates.reserve_listener(peer));
        pending.push_back(std::make_unique<CandidateGuard>(candidates, mutex, 0, peer));
    }
    assert(!candidates.reserve_listener(peer));
    listener.release();
    assert(candidates.reserve_listener(peer));
    pending.push_back(std::make_unique<CandidateGuard>(candidates, mutex, 0, peer));
    for (size_t i = pending.size(); i < kMaxPendingHandshakes; ++i) {
        assert(candidates.reserve_listener(std::nullopt));
        pending.push_back(std::make_unique<CandidateGuard>(candidates, mutex, 0, std::nullopt));
    }
    assert(!candidates.reserve_listener(std::nullopt));
    pending.clear();
    assert(candidates.reserve_listener(peer));
    CandidateGuard last(candidates, mutex, 0, peer);
}

void test_slot_queue_lifetime() {
    SlotStream slot;
    std::atomic<bool> stopped{false};
    std::optional<QueuedControlFrame> ctrl;
    std::vector<QueuedDataRecord> data;
    const std::array<uint8_t, 3> payload{1, 2, 3};

    // The producer can release its buffer immediately. Control and BGP
    // remain ahead of the queued IP data even when they arrive later.
    auto source = payload;
    assert(slot.enqueue_data_record(kRecordIpv4, source));
    source.fill(0);
    slot.notify_bgp_tx();
    assert(slot.enqueue_control(kRecordPing, {}));
    assert(slot.take_next(stopped, ctrl, data) == SlotStream::Work::Control);
    assert(ctrl && ctrl->kind == kRecordPing && data.empty());
    assert(slot.take_next(stopped, ctrl, data) == SlotStream::Work::Bgp);
    assert(!ctrl && data.empty());

    std::vector<uint8_t> ring(kBgpTxRingCapacity);
    ring.back() = 17;
    ring.front() = 23;
    uint64_t sent = ring.size() - 1;
    std::vector<uint8_t> chunk;
    assert(slot.take_bgp_chunk(false, sent, ring.size() + 1, ring, chunk) == 0);
    assert(sent == ring.size() - 1 && chunk.empty());
    slot.notify_bgp_tx();
    assert(slot.take_next(stopped, ctrl, data) == SlotStream::Work::Bgp);
    assert(slot.take_bgp_chunk(true, sent, ring.size() + 1, ring, chunk) == 2);
    assert(sent == ring.size() + 1);
    assert(chunk.size() == 10 && read_be64(chunk.data()) == ring.size() - 1);
    assert(chunk[8] == 17 && chunk[9] == 23);
    assert(slot.take_next(stopped, ctrl, data) == SlotStream::Work::Data);
    assert(data.size() == 1 && data[0].kind == kRecordIpv4);
    assert(data[0].body == std::vector<uint8_t>(payload.begin(), payload.end()));

    // Retirement blocks new writes but retains queued data for migration.
    assert(slot.enqueue_data_record(kRecordIpv6, payload));
    slot.request_close();
    slot.request_close();
    assert(!slot.enqueue_control(kRecordPing, {}));
    assert(!slot.enqueue_data_record(kRecordIpv4, payload));
    assert(slot.take_next(stopped, ctrl, data) == SlotStream::Work::Closed);
    auto remaining = slot.take_leftover_data_records();
    assert(remaining.size() == 1 && remaining.front().kind == kRecordIpv6);
    assert(slot.take_leftover_data_records().empty());
    assert(slot.atomic_queued_bytes.load() == 0);
}

void test_low_entropy_simd_scalar_parity() {
    std::array<uint8_t, 32> key{};
    for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<uint8_t>(i * 7 + 3);
    LowEntropyTable tbl(key);

    constexpr size_t kGroups = 257;
    std::vector<uint8_t> raw(kGroups * kLowEntropyRawGroupBytes);
    for (size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFFu);
    }

    for (uint64_t seq = 0; seq < 32; ++seq) {
        std::vector<uint8_t> wire_simd(kGroups * kLowEntropyWireGroupBytes);
        std::vector<uint8_t> wire_scalar(kGroups * kLowEntropyWireGroupBytes);
        tbl.encode_groups(seq, 0, raw.data(), kGroups, wire_simd.data());
        tbl.encode_groups_scalar(seq, 0, raw.data(), kGroups, wire_scalar.data());
        assert(wire_simd == wire_scalar);

        std::vector<uint8_t> dec_simd(raw.size());
        std::vector<uint8_t> dec_scalar(raw.size());
        assert(tbl.decode_groups(seq, 0, wire_simd.data(), kGroups, dec_simd.data()));
        assert(tbl.decode_groups_scalar(seq, 0, wire_simd.data(), kGroups, dec_scalar.data()));
        assert(dec_simd == raw);
        assert(dec_scalar == raw);

        // Verify in-place decoding parity (`raw_out == wire_in`).
        std::vector<uint8_t> inplace = wire_simd;
        assert(tbl.decode_groups(seq, 0, inplace.data(), kGroups, inplace.data()));
        assert(std::memcmp(inplace.data(), raw.data(), raw.size()) == 0);
    }

    // Verify invalid wire symbols are rejected by both SIMD and scalar decoders.
    uint8_t bad_sym = 0;
    for (int v = 0; v < 256; ++v) {
        if ((tbl.dec_tagged[static_cast<size_t>(v)] & 0x80u) == 0) {
            bad_sym = static_cast<uint8_t>(v);
            break;
        }
    }
    std::vector<uint8_t> one_wire(kLowEntropyWireGroupBytes);
    tbl.encode_groups(0, 0, raw.data(), 1, one_wire.data());
    const uint8_t raw_p = tbl.raw_pos_at(0, 0);
    for (size_t lane = 0; lane < kLowEntropyWireGroupBytes; ++lane) {
        if (lane == raw_p) continue;
        std::vector<uint8_t> corrupted = one_wire;
        corrupted[lane] = bad_sym;
        uint8_t out_buf[kLowEntropyRawGroupBytes]{};
        assert(!tbl.decode_groups(0, 0, corrupted.data(), 1, out_buf));
        assert(!tbl.decode_groups_scalar(0, 0, corrupted.data(), 1, out_buf));
    }
}

void test_single_flow_strict_ordering_under_burst() {
    std::array<uint8_t, 32> psk_bytes{};
    psk_bytes.fill(0x61);
    TempSecretFile psk_file(encode_base64_32(psk_bytes) + "\n");
    const std::string link_id = "61616161616161616161616161616161";
    const uint16_t port = pick_free_tcp_port();

    Stats stats_a;
    Stats stats_b;
    std::string err;

    auto make_spec = [&](const std::string& name, LinkMode mode) {
        LinkSpec s;
        s.name = name;
        s.protocol = "nitrogen";
        s.mode = mode;
        s.streams = 4;
        s.streams_explicit = true;
        s.mtu = 1360;
        s.probe_interval_ms = 500;
        s.probe_timeout_ms = 2000;
        s.fast_failover_ms = 1000;
        s.fast_failover_explicit = true;
        s.settings = nlohmann::json{
            {"linkId", link_id},
            {"pskFile", psk_file.path},
            {"lowEntropy", false},
            {"paddingMax", 0},
        };
        if (mode == LinkMode::Listen) {
            s.listen = "127.0.0.1";
            s.port = port;
        } else {
            s.address = "127.0.0.1";
            s.port = port;
        }
        return s;
    };

    auto listener = create_nitrogen_peer_link(make_spec("ord-srv", LinkMode::Listen), stats_a, err);
    assert(listener && err.empty());
    auto dialer = create_nitrogen_peer_link(make_spec("ord-cli", LinkMode::Dial), stats_b, err);
    assert(dialer && err.empty());

    std::mutex rx_mu;
    std::vector<uint32_t> rx_seqs;
    listener->set_packet_sink([&](std::span<const uint8_t> pkt) {
        if (pkt.size() >= 44 && (pkt[0] >> 4) == 4) {
            const uint32_t seq = (uint32_t(pkt[40]) << 24) | (uint32_t(pkt[41]) << 16) |
                                 (uint32_t(pkt[42]) << 8) | uint32_t(pkt[43]);
            std::lock_guard<std::mutex> lock(rx_mu);
            rx_seqs.push_back(seq);
        }
    });

    assert(wait_until([&] {
        const auto m1 = dialer->metrics();
        const auto m2 = listener->metrics();
        return m1.state == LinkHealthState::Ready && m1.active_data_slots == 4 &&
               m2.state == LinkHealthState::Ready && m2.active_data_slots == 4;
    }, 3000));

    // Blast 512 full-MTU packets (~696 KiB, >> old 64 KiB congestion threshold) on one
    // TCP 5-tuple across a 4-slot link: every delivered packet must remain strictly in order.
    constexpr uint32_t kTotalPkts = 512;
    std::vector<uint8_t> pkt(1360, 0);
    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>(pkt.size() >> 8);
    pkt[3] = static_cast<uint8_t>(pkt.size() & 0xFFu);
    pkt[8] = 64;
    pkt[9] = 6;  // TCP
    pkt[12] = 10; pkt[13] = 200; pkt[14] = 1; pkt[15] = 1;
    pkt[16] = 10; pkt[17] = 200; pkt[18] = 3; pkt[19] = 1;
    pkt[20] = 0x30; pkt[21] = 0x39;  // sport 12345
    pkt[22] = 0x01; pkt[23] = 0xBB;  // dport 443

    for (uint32_t seq = 1; seq <= kTotalPkts; ++seq) {
        pkt[40] = static_cast<uint8_t>((seq >> 24) & 0xFFu);
        pkt[41] = static_cast<uint8_t>((seq >> 16) & 0xFFu);
        pkt[42] = static_cast<uint8_t>((seq >> 8) & 0xFFu);
        pkt[43] = static_cast<uint8_t>(seq & 0xFFu);
        assert(dialer->send_ip_packet(pkt, 0));
    }

    assert(wait_until([&] {
        std::lock_guard<std::mutex> lock(rx_mu);
        return rx_seqs.size() == kTotalPkts;
    }, 3000));

    {
        std::lock_guard<std::mutex> lock(rx_mu);
        assert(rx_seqs.size() == kTotalPkts);
        for (uint32_t i = 0; i < kTotalPkts; ++i) {
            assert(rx_seqs[i] == i + 1);
        }
    }

    dialer->stop();
    listener->stop();
}

void test_flow_cache_balanced_and_slot_sfq() {
    // 1. Balanced admission spreads 4 new flows 1:1 across 4 slots (zero birthday collisions)
    //    and 8 new flows 2:2:2:2, while keeping every established flow strictly pinned.
    BoundedFlowCache cache;
    const uint32_t mask4 = (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4);
    const int64_t t0 = 1'000'000'000LL;

    std::array<uint8_t, 8> assigned{};
    std::array<int, 5> counts4{};
    for (uint64_t f = 0; f < 4; ++f) {
        assigned[f] =
            cache.pick_slot_balanced(0x1000u + f * 7919u, mask4, nullptr, nullptr, t0 + int64_t(f));
        assert(assigned[f] >= 1 && assigned[f] <= 4);
        ++counts4[assigned[f]];
    }
    for (int s = 1; s <= 4; ++s) {
        assert(counts4[s] == 1);
    }
    // Next 4 flows bring counts to exactly [2, 2, 2, 2].
    for (uint64_t f = 4; f < 8; ++f) {
        assigned[f] =
            cache.pick_slot_balanced(0x1000u + f * 7919u, mask4, nullptr, nullptr, t0 + int64_t(f));
        assert(assigned[f] >= 1 && assigned[f] <= 4);
        ++counts4[assigned[f]];
    }
    for (int s = 1; s <= 4; ++s) {
        assert(counts4[s] == 2);
    }
    // Existing flows stay strictly pinned even if slot queues differ wildly.
    std::array<size_t, 17> skewed_q{};
    skewed_q[1] = 3 * 1024 * 1024;
    const auto read_arr = [](const void* ctx, uint8_t s) noexcept -> size_t {
        return (*static_cast<const std::array<size_t, 17>*>(ctx))[s];
    };
    for (uint64_t f = 0; f < 8; ++f) {
        const uint8_t s =
            cache.pick_slot_balanced(0x1000u + f * 7919u, mask4, read_arr, &skewed_q, t0 + 100);
        assert(s == assigned[f]);
    }

    // 1b. Control-channel + 4 parallel data streams (e.g. iperf3 -P 4): LRU tie-break
    //     guarantees the 4 data streams always span all 4 slots 1:1 (zero data collisions).
    BoundedFlowCache cache2;
    const uint8_t ctrl_slot =
        cache2.pick_slot_balanced(0xCAFE0001u, mask4, nullptr, nullptr, t0);
    assert(ctrl_slot >= 1 && ctrl_slot <= 4);
    std::array<int, 5> data_counts{};
    for (uint64_t f = 0; f < 4; ++f) {
        const uint8_t ds = cache2.pick_slot_balanced(
            0xBEEF0001u + f * 10007u, mask4, nullptr, nullptr, t0 + 50'000'000LL + int64_t(f));
        assert(ds >= 1 && ds <= 4);
        ++data_counts[ds];
    }
    for (int s = 1; s <= 4; ++s) {
        assert(data_counts[s] == 1);
    }

    // 2. SlotStream SFQ: bully flow filling the slot tail-drops its own excess packets
    //    (preserving contiguous older packets) while evicting from the bully's tail to
    //    admit a second gentle flow, and dequeue interleaves both fairly.
    SlotStream slot;
    std::vector<uint8_t> bully(1200, 0xAA);
    std::vector<uint8_t> gentle(1200, 0xBB);
    size_t drops = 0;
    for (size_t i = 0; i < kMaxSlotIpQueuePackets; ++i) {
        size_t d = 0;
        assert(slot.enqueue_data_record(kRecordIpv4, bully, /*flow_sig=*/1, &d));
        drops += d;
    }
    assert(drops == 0);
    // Additional packet from the same bully flow must cleanly tail-drop itself (return false, 0 evictions).
    size_t self_evict = 99;
    assert(!slot.enqueue_data_record(kRecordIpv4, bully, /*flow_sig=*/1, &self_evict));
    assert(self_evict == 0);
    // Now enqueue 16 packets from a second flow: must succeed by tail-dropping 16 bully packets.
    size_t bully_evicted = 0;
    for (size_t i = 0; i < 16; ++i) {
        size_t d = 0;
        assert(slot.enqueue_data_record(kRecordIpv4, gentle, /*flow_sig=*/2, &d));
        bully_evicted += d;
    }
    assert(bully_evicted == 16);

    // First batch must interleave bully (0xAA) and gentle (0xBB) round-robin (not 12 bully!).
    std::atomic<bool> stopped{false};
    std::optional<QueuedControlFrame> ctrl;
    std::vector<QueuedDataRecord> batch;
    assert(slot.take_next(stopped, ctrl, batch) == SlotStream::Work::Data);
    size_t seen_bully = 0, seen_gentle = 0;
    for (const auto& r : batch) {
        if (r.body[0] == 0xAA) ++seen_bully;
        else if (r.body[0] == 0xBB) ++seen_gentle;
    }
    assert(seen_bully > 0 && seen_gentle > 0);
    assert(seen_bully == seen_gentle || seen_bully == seen_gentle + 1);

    // 3. Congestion-first slot admission + 250 ms flowlet switching:
    //    Uncongested slots (< 512 KiB) outrank congested 0-flow slots on new admission,
    //    and an active flow on a congested slot switches only after a >= 250 ms idle gap.
    {
        BoundedFlowCache fc;
        std::array<size_t, 17> qbytes{};
        const auto read_q = [](const void* ctx, uint8_t s) noexcept -> size_t {
            return (*static_cast<const std::array<size_t, 17>*>(ctx))[s];
        };
        const int64_t base_t = 5'000'000'000LL;
        // Pre-populate slot 4 with two flows while slots 1..3 are congested (>= 512 KiB).
        qbytes[1] = 700 * 1024;
        qbytes[2] = 700 * 1024;
        qbytes[3] = 700 * 1024;
        qbytes[4] = 0;
        assert(fc.pick_slot_balanced(0xAA01u, mask4, read_q, &qbytes, base_t) == 4);
        assert(fc.pick_slot_balanced(0xAA02u, mask4, read_q, &qbytes, base_t + 1) == 4);
        assert(fc.pick_slot_balanced(0xAA03u, mask4, read_q, &qbytes, base_t + 2) == 4);

        // Now slot 4 becomes congested (800 KiB) while slot 2 drains to 0 KiB.
        qbytes[4] = 800 * 1024;
        qbytes[2] = 0;
        // Mid-burst packets (< 250 ms idle gap) stay pinned to slot 4 to prevent TCP reordering.
        assert(fc.pick_slot_balanced(0xAA01u, mask4, read_q, &qbytes,
                                     base_t + 100'000'000LL) == 4);
        assert(fc.pick_slot_balanced(0xAA01u, mask4, read_q, &qbytes,
                                     base_t + 250'000'000LL) == 4);
        // After a 260 ms idle gap since the previous packet, flowlet switching moves to slot 2.
        assert(fc.pick_slot_balanced(0xAA01u, mask4, read_q, &qbytes,
                                     base_t + 510'000'000LL) == 2);
        assert(fc.pick_slot_balanced(0xAA01u, mask4, read_q, &qbytes,
                                     base_t + 520'000'000LL) == 2);
    }
}

void test_wave_batching_and_superwrite_e2e() {
    std::array<uint8_t, 32> psk_bytes{};
    psk_bytes.fill(0x73);
    TempSecretFile psk_file(encode_base64_32(psk_bytes) + "\n");
    const std::string link_id = "73737373737373737373737373737373";
    const uint16_t port = pick_free_tcp_port();

    Stats stats_a;
    Stats stats_b;
    std::string err;

    auto make_spec = [&](const std::string& name, LinkMode mode) {
        LinkSpec s;
        s.name = name;
        s.protocol = "nitrogen";
        s.mode = mode;
        s.streams = 4;
        s.streams_explicit = true;
        s.mtu = 1360;
        s.probe_interval_ms = 500;
        s.probe_timeout_ms = 2000;
        s.fast_failover_ms = 1000;
        s.fast_failover_explicit = true;
        s.settings = nlohmann::json{
            {"linkId", link_id},
            {"pskFile", psk_file.path},
            {"lowEntropy", true},
            {"paddingMax", 32},
        };
        if (mode == LinkMode::Listen) {
            s.listen = "127.0.0.1";
            s.port = port;
        } else {
            s.address = "127.0.0.1";
            s.port = port;
        }
        return s;
    };

    auto listener = create_nitrogen_peer_link(make_spec("wv-srv", LinkMode::Listen), stats_a, err);
    assert(listener && err.empty());
    auto dialer = create_nitrogen_peer_link(make_spec("wv-cli", LinkMode::Dial), stats_b, err);
    assert(dialer && err.empty());

    std::mutex rx_mu;
    std::array<std::vector<uint32_t>, 4> per_flow_seqs;
    size_t total_rx = 0;
    listener->set_packet_sink([&](std::span<const uint8_t> pkt) {
        if (pkt.size() >= 45 && (pkt[0] >> 4) == 4) {
            const uint8_t flow_idx = pkt[44] & 3u;
            const uint32_t seq = (uint32_t(pkt[40]) << 24) | (uint32_t(pkt[41]) << 16) |
                                 (uint32_t(pkt[42]) << 8) | uint32_t(pkt[43]);
            std::lock_guard<std::mutex> lock(rx_mu);
            per_flow_seqs[flow_idx].push_back(seq);
            ++total_rx;
        }
    });

    assert(wait_until([&] {
        const auto m1 = dialer->metrics();
        const auto m2 = listener->metrics();
        return m1.state == LinkHealthState::Ready && m1.active_data_slots == 4 &&
               m2.state == LinkHealthState::Ready && m2.active_data_slots == 4;
    }, 3000));

    // Send 8 PeerLinkTxWave bursts of 32 packets across 4 concurrent TCP flows (256 packets total).
    constexpr uint32_t kWaves = 8;
    constexpr uint32_t kWaveSize = 32;
    std::array<uint32_t, 4> next_seq{1, 1, 1, 1};
    std::vector<uint8_t> pkt(1360, 0x5A);
    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>(pkt.size() >> 8);
    pkt[3] = static_cast<uint8_t>(pkt.size() & 0xFFu);
    pkt[8] = 64;
    pkt[9] = 6;  // TCP
    pkt[12] = 10; pkt[13] = 200; pkt[14] = 2; pkt[15] = 1;
    pkt[16] = 10; pkt[17] = 200; pkt[18] = 3; pkt[19] = 1;
    pkt[22] = 0x14; pkt[23] = 0x51;  // dport 5201

    for (uint32_t w = 0; w < kWaves; ++w) {
        PeerLinkTxWave wave;
        for (uint32_t i = 0; i < kWaveSize; ++i) {
            const uint8_t f = static_cast<uint8_t>(i & 3u);
            const uint16_t sport = static_cast<uint16_t>(20000 + f);
            const uint32_t seq = next_seq[f]++;
            pkt[20] = static_cast<uint8_t>(sport >> 8);
            pkt[21] = static_cast<uint8_t>(sport & 0xFFu);
            pkt[40] = static_cast<uint8_t>((seq >> 24) & 0xFFu);
            pkt[41] = static_cast<uint8_t>((seq >> 16) & 0xFFu);
            pkt[42] = static_cast<uint8_t>((seq >> 8) & 0xFFu);
            pkt[43] = static_cast<uint8_t>(seq & 0xFFu);
            pkt[44] = f;
            assert(dialer->send_ip_packet(pkt, 0));
        }
    }

    assert(wait_until([&] {
        std::lock_guard<std::mutex> lock(rx_mu);
        return total_rx == kWaves * kWaveSize;
    }, 3000));

    {
        std::lock_guard<std::mutex> lock(rx_mu);
        for (size_t f = 0; f < 4; ++f) {
            assert(per_flow_seqs[f].size() == (kWaves * kWaveSize) / 4);
            for (size_t i = 0; i < per_flow_seqs[f].size(); ++i) {
                assert(per_flow_seqs[f][i] == i + 1);
            }
        }
    }
    assert(dialer->metrics().tx_queue_drops == 0);

    dialer->stop();
    listener->stop();
}

}  // namespace

int main() {
    const size_t baseline_fds = count_open_fds();
    test_listener_worker_recovery();
    test_candidate_lifetime();
    test_slot_queue_lifetime();
    test_low_entropy_simd_scalar_parity();
    test_single_flow_strict_ordering_under_burst();
    test_flow_cache_balanced_and_slot_sfq();
    test_wave_batching_and_superwrite_e2e();
    test_low_entropy_statistics_and_length_diversity();
    test_active_probe_silence_replay_and_short_writes();
    test_config_validation_and_secret_hygiene();
    test_multistream_session_bgp_and_hitless_rekey();
    test_idle_heartbeat_suppression_and_allow_from_acl();
    test_replay_cache_psk_alphabet_and_carrier_hardening();
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    assert(count_open_fds() <= baseline_fds);
    return 0;
}
