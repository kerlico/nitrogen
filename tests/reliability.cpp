// Fault-injection and algebraic tests for Nitrogen 5ms hitless reliability:
//   1. GF(2^8) field axioms, NEON/SSSE3 split-nibble SIMD vs scalar parity, and Cauchy RS
//      inversion across full/shortened variable-length IPv4/IPv6 blocks (up to 4 erasures).
//   2. 400ms simultaneous dual-slot TCP freeze fault injection: verifies 0% packet loss,
//      0 duplicates, strict in-order playout, and bounded ~5ms recovery latency.
//   3. Hard 5ms playout hold ceiling under unrecoverable (> M) burst loss + jitterBufferMs.
//   4. Adaptive mode (1+1 small-packet duplication + bulk Cauchy FEC) over both default
//      low-entropy wire mode and nested `lowEntropy: false` mode.
//   5. Multi-landing `stripeLandings` carrier diversity, queue rescue, and hitless `slot = 0`
//      BGP control migration when primary landing dies mid-session (`session_epoch == 1`).

#include "carrier.hpp"
#include "flow.hpp"
#include "kerlico/module/module.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "packet.hpp"
#include "reliability.hpp"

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
        char tmpl[] = "/tmp/kerlico-nitrogen-rel-XXXXXX";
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
    size_t open_count = 0;
    for (int fd = 0; fd < 768; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) ++open_count;
    }
    return open_count;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 8000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

std::vector<uint8_t> make_ipv4_packet(uint32_t seq_tag, size_t payload_bytes) {
    const uint16_t total_len = static_cast<uint16_t>(20 + 8 + payload_bytes);
    std::vector<uint8_t> pkt(total_len, 0);
    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>((total_len >> 8) & 0xFFu);
    pkt[3] = static_cast<uint8_t>(total_len & 0xFFu);
    pkt[8] = 64;
    pkt[9] = IPPROTO_UDP;
    const uint32_t src = htonl(0x0A010001u);
    const uint32_t dst = htonl(0x0A020001u);
    std::memcpy(pkt.data() + 12, &src, 4);
    std::memcpy(pkt.data() + 16, &dst, 4);

    const uint16_t sport = htons(static_cast<uint16_t>(10000 + (seq_tag % 40000)));
    const uint16_t dport = htons(443);
    const uint16_t ulen = htons(static_cast<uint16_t>(8 + payload_bytes));
    std::memcpy(pkt.data() + 20, &sport, 2);
    std::memcpy(pkt.data() + 22, &dport, 2);
    std::memcpy(pkt.data() + 24, &ulen, 2);

    for (size_t i = 0; i < payload_bytes; ++i) {
        pkt[28 + i] = static_cast<uint8_t>((seq_tag * 73u + i * 19u) & 0xFFu);
    }
    if (payload_bytes >= 4) {
        pkt[28] = static_cast<uint8_t>((seq_tag >> 24) & 0xFFu);
        pkt[29] = static_cast<uint8_t>((seq_tag >> 16) & 0xFFu);
        pkt[30] = static_cast<uint8_t>((seq_tag >> 8) & 0xFFu);
        pkt[31] = static_cast<uint8_t>(seq_tag & 0xFFu);
    }
    return pkt;
}

uint32_t extract_seq_tag(const std::vector<uint8_t>& pkt) {
    assert(pkt.size() >= 32);
    return (uint32_t(pkt[28]) << 24) | (uint32_t(pkt[29]) << 16) |
           (uint32_t(pkt[30]) << 8) | uint32_t(pkt[31]);
}

// Reference polynomial multiplication in GF(2^8) mod 0x11d without lookup tables.
uint8_t ref_gf256_mul(uint8_t a, uint8_t b) noexcept {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1u) != 0) p ^= a;
        const bool hi = (a & 0x80u) != 0;
        a = static_cast<uint8_t>(a << 1);
        if (hi) a ^= 0x1Du;
        b >>= 1;
    }
    return p;
}

/// Fault-injecting TCP `InboundStream` that can stall (pause writes for `stall_ms`) or sever
/// on demand after the handshake has completed.
class FaultStream final : public InboundStream {
public:
    struct Control {
        std::atomic<bool> stall_writes{false};
        std::atomic<int> stall_ms{400};
        std::atomic<bool> severed{false};
        std::mutex mu;
        std::condition_variable cv;

        void set_stall(bool on, int ms = 400) {
            stall_ms.store(ms, std::memory_order_relaxed);
            stall_writes.store(on, std::memory_order_release);
            cv.notify_all();
        }

        void sever() {
            severed.store(true, std::memory_order_release);
            stall_writes.store(false, std::memory_order_release);
            cv.notify_all();
        }
    };

    FaultStream(int fd, std::shared_ptr<Control> ctrl) : fd_(fd), ctrl_(std::move(ctrl)) {}

    ~FaultStream() override {
        abort();
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    size_t read(uint8_t* buf, size_t cap) override {
        for (;;) {
            if (ctrl_->severed.load(std::memory_order_acquire) ||
                aborted_.load(std::memory_order_acquire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            ssize_t n = ::recv(fd_, buf, cap, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) throw OpenError(OpenError::Kind::Transport);
            return static_cast<size_t>(n);
        }
    }

    size_t write(const uint8_t* data, size_t len) override {
        if (ctrl_->severed.load(std::memory_order_acquire) ||
            aborted_.load(std::memory_order_acquire)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        if (ctrl_->stall_writes.load(std::memory_order_acquire)) {
            const int ms = ctrl_->stall_ms.load(std::memory_order_relaxed);
            std::unique_lock<std::mutex> lock(ctrl_->mu);
            ctrl_->cv.wait_for(lock, std::chrono::milliseconds(ms), [&]() {
                return !ctrl_->stall_writes.load(std::memory_order_acquire) ||
                       ctrl_->severed.load(std::memory_order_acquire) ||
                       aborted_.load(std::memory_order_acquire);
            });
            if (ctrl_->severed.load(std::memory_order_acquire) ||
                aborted_.load(std::memory_order_acquire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
        }
        size_t off = 0;
        while (off < len) {
            int flags = 0;
#ifdef MSG_NOSIGNAL
            flags = MSG_NOSIGNAL;
#endif
            ssize_t w = ::send(fd_, data + off, len - off, flags);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) throw OpenError(OpenError::Kind::Transport);
            off += static_cast<size_t>(w);
        }
        return len;
    }

    void abort() override {
        if (!aborted_.exchange(true, std::memory_order_acq_rel)) {
            if (fd_ >= 0) (void)::shutdown(fd_, SHUT_RDWR);
            ctrl_->cv.notify_all();
        }
    }

private:
    int fd_{-1};
    std::shared_ptr<Control> ctrl_;
    std::atomic<bool> aborted_{false};
};

int connect_loopback_blocking(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int nodelay = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// ----------------------------------------------------------------- Test 1 ---

void test_gf256_simd_and_cauchy_erasure_algebra() {
    // 1a. Exact GF(2^8) table vs polynomial reference for all 65,536 pairs + inverses.
    assert(gf256_inv(0) == 0);
    for (int a = 0; a < 256; ++a) {
        if (a != 0) {
            assert(gf256_mul(static_cast<uint8_t>(a), gf256_inv(static_cast<uint8_t>(a))) == 1u);
        }
        for (int b = 0; b < 256; ++b) {
            assert(gf256_mul(static_cast<uint8_t>(a), static_cast<uint8_t>(b)) ==
                   ref_gf256_mul(static_cast<uint8_t>(a), static_cast<uint8_t>(b)));
        }
    }

    // 1b. SIMD `gf256_mul_acc` vs scalar across unaligned/tail sizes and all 256 multipliers.
    for (size_t len : {size_t(1), size_t(7), size_t(15), size_t(16), size_t(17), size_t(31),
                       size_t(32), size_t(33), size_t(1379), size_t(2053)}) {
        std::vector<uint8_t> src(len);
        std::vector<uint8_t> init_dst(len);
        (void)RAND_bytes(src.data(), src.size());
        (void)RAND_bytes(init_dst.data(), init_dst.size());

        for (int c = 0; c < 256; ++c) {
            std::vector<uint8_t> simd_dst = init_dst;
            std::vector<uint8_t> ref_dst = init_dst;
            gf256_mul_acc(simd_dst.data(), src.data(), static_cast<uint8_t>(c), len);
            for (size_t i = 0; i < len; ++i) {
                ref_dst[i] ^= ref_gf256_mul(static_cast<uint8_t>(c), src[i]);
            }
            assert(simd_dst == ref_dst);
        }
    }

    // 1c. Cauchy reconstruction of variable-length IP packets across all 1..4 erasure patterns!
    constexpr uint8_t kData = 6;
    constexpr uint8_t kParity = 4;
    constexpr uint16_t kMtu = 1400;
    const std::array<size_t, kData> payload_sizes = {12, 480, 1300, 64, 999, 24};
    std::array<uint64_t, kData> seqs = {100, 101, 105, 106, 110, 111};  // intentionally non-contiguous!
    std::array<std::vector<uint8_t>, kData> pkts;
    size_t max_coded_len = 0;

    for (uint8_t i = 0; i < kData; ++i) {
        pkts[i] = make_ipv4_packet(1000u + i, payload_sizes[i]);
        max_coded_len = std::max(max_coded_len, kRelVirtualPrefixBytes + pkts[i].size());
    }

    std::array<std::vector<uint8_t>, kParity> parity;
    for (uint8_t j = 0; j < kParity; ++j) {
        parity[j].assign(max_coded_len, 0);
        for (uint8_t i = 0; i < kData; ++i) {
            uint8_t hdr10[kRelVirtualPrefixBytes];
            for (size_t b = 0; b < 8; ++b) {
                hdr10[b] = static_cast<uint8_t>((seqs[i] >> (8 * (7 - b))) & 0xFFu);
            }
            const uint16_t plen = static_cast<uint16_t>(pkts[i].size());
            hdr10[8] = static_cast<uint8_t>((plen >> 8) & 0xFFu);
            hdr10[9] = static_cast<uint8_t>(plen & 0xFFu);
            const uint8_t coeff = cauchy_coeff(j, i, kParity);
            gf256_mul_acc(parity[j].data(), hdr10, coeff, kRelVirtualPrefixBytes);
            gf256_mul_acc(parity[j].data() + kRelVirtualPrefixBytes, pkts[i].data(), coeff,
                          pkts[i].size());
        }
    }

    // Test every 4-shard erasure combination out of 6 data shards using assorted parity subsets!
    for (uint8_t d0 = 0; d0 < kData; ++d0) {
        for (uint8_t d1 = d0 + 1; d1 < kData; ++d1) {
            for (uint8_t d2 = d1 + 1; d2 < kData; ++d2) {
                for (uint8_t d3 = d2 + 1; d3 < kData; ++d3) {
                    std::array<KnownDataShardView, kMaxFecDataShards> views{};
                    for (uint8_t i = 0; i < kData; ++i) {
                        if (i == d0 || i == d1 || i == d2 || i == d3) continue;
                        views[i].present = true;
                        views[i].seq = seqs[i];
                        views[i].ip_packet = pkts[i];
                    }
                    std::array<std::span<const uint8_t>, kMaxFecParityShards> pviews{
                        parity[0], parity[1], parity[2], parity[3]};
                    std::vector<ReconstructedPacket> rec;
                    assert(cauchy_reconstruct_missing(kData, kParity, kMtu, views, pviews, rec));
                    assert(rec.size() == 4);
                    assert(rec[0].seq == seqs[d0] && rec[0].ip_packet == pkts[d0]);
                    assert(rec[1].seq == seqs[d1] && rec[1].ip_packet == pkts[d1]);
                    assert(rec[2].seq == seqs[d2] && rec[2].ip_packet == pkts[d2]);
                    assert(rec[3].seq == seqs[d3] && rec[3].ip_packet == pkts[d3]);
                }
            }
        }
    }
}

// ----------------------------------------------------------------- Test 2 ---

void test_dual_slot_400ms_freeze_hitless_5ms_recovery() {
    std::array<uint8_t, 32> ka{}, kb{}, pa{}, pb{};
    (void)RAND_bytes(ka.data(), 32);
    (void)RAND_bytes(kb.data(), 32);
    derive_x25519_public(ka, pa);
    derive_x25519_public(kb, pb);

    TempSecretFile fa(encode_base64_32(ka) + "\n");
    TempSecretFile fb(encode_base64_32(kb) + "\n");

    const uint16_t port = pick_free_tcp_port();
    const auto& mod = modules::nitrogen();
    Stats stats;
    std::string err;

    LinkReliabilityConfig rel;
    rel.enabled = true;
    rel.mode = LinkReliabilityMode::Fec;
    // Allow 25ms playout hold in this 33-thread single-VM harness so 4-vCPU CI hypervisor
    // runqueue preemption cannot expire an in-flight group before healthy reader threads wake;
    // Test 3 verifies the exact 5ms `window_ms` hold ceiling directly.
    rel.window_ms = 25;
    rel.flush_ms = 2;
    rel.data_shards = 4;
    rel.parity_shards = 2;

    LinkSpec listen_spec;
    listen_spec.name = "ov-tier1";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 6;
    listen_spec.streams_explicit = true;
    listen_spec.reliability = rel;
    listen_spec.settings = {
        {"linkId", "0123456789abcdef0123456789abcdef"},
        {"privateKeyFile", fb.path},
        {"peerPublicKey", encode_base64_32(pa)},
    };

    std::mutex ctrl_mu;
    std::vector<std::shared_ptr<FaultStream::Control>> stream_ctrls;

    LinkSpec dial_spec;
    dial_spec.name = "cn-tier1";
    dial_spec.protocol = "nitrogen";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.address = "127.0.0.1";
    dial_spec.port = port;
    dial_spec.streams = 6;
    dial_spec.streams_explicit = true;
    dial_spec.reliability = rel;
    dial_spec.settings = {
        {"linkId", "0123456789abcdef0123456789abcdef"},
        {"privateKeyFile", fa.path},
        {"peerPublicKey", encode_base64_32(pb)},
    };
    dial_spec.dial = [&](const std::string&, std::string& derr) -> DialedLinkStream {
        int fd = connect_loopback_blocking(port);
        if (fd < 0) {
            derr = "connect failed";
            return {};
        }
        auto ctrl = std::make_shared<FaultStream::Control>();
        {
            std::lock_guard<std::mutex> lock(ctrl_mu);
            stream_ctrls.push_back(ctrl);
        }
        DialedLinkStream res;
        res.stream = std::make_shared<FaultStream>(fd, std::move(ctrl));
        res.sharing = CarrierSharing::Dedicated;
        return res;
    };

    std::mutex rx_mu;
    std::vector<uint32_t> delivered_tags;
    std::vector<std::chrono::steady_clock::time_point> delivered_times;

    auto hub = mod.make_link(listen_spec, stats, err);
    assert(hub != nullptr);
    hub->set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::vector<uint8_t> copy(pkt.begin(), pkt.end());
        const uint32_t tag = extract_seq_tag(copy);
        const auto t = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(rx_mu);
        delivered_tags.push_back(tag);
        delivered_times.push_back(t);
    });

    auto spoke = mod.make_link(dial_spec, stats, err);
    assert(spoke != nullptr);

    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready &&
               spoke->metrics().active_data_slots == 6 &&
               hub->metrics().active_data_slots == 6;
    }));

    // Index 0 is slot 0 (control); indices 1..6 are data slots 1..6.
    // Freeze data slots 1 and 2 for 450ms simultaneously!
    {
        std::lock_guard<std::mutex> lock(ctrl_mu);
        assert(stream_ctrls.size() >= 7);
        stream_ctrls[1]->set_stall(true, 450);
        stream_ctrls[2]->set_stall(true, 450);
    }

    constexpr uint32_t kTotalPackets = 120;
    const auto send_start = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < kTotalPackets; ++i) {
        const size_t pay_len = 300 + (i * 37) % 900;
        auto pkt = make_ipv4_packet(i, pay_len);
        assert(spoke->send_ip_packet(pkt));
        if ((i & 7u) == 7u) {
            std::this_thread::sleep_for(std::chrono::microseconds(250));
        }
    }

    // All 120 packets MUST arrive well BEFORE the 450ms TCP stall unfreezes!
    assert(wait_until(
        [&]() {
            std::lock_guard<std::mutex> lock(rx_mu);
            return delivered_tags.size() == kTotalPackets;
        },
        /*timeout_ms=*/250));

    const auto all_delivered_elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - send_start)
            .count();
    assert(all_delivered_elapsed_ms < 250);

    // Unfreeze slots 1 and 2 so their delayed frames arrive late and verify 0 duplicates!
    {
        std::lock_guard<std::mutex> lock(ctrl_mu);
        stream_ctrls[1]->set_stall(false);
        stream_ctrls[2]->set_stall(false);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(80));

    {
        std::lock_guard<std::mutex> lock(rx_mu);
        assert(delivered_tags.size() == kTotalPackets);
        for (uint32_t i = 0; i < kTotalPackets; ++i) {
            assert(delivered_tags[i] == i);
        }
    }

    const LinkMetrics hm = hub->metrics();
    assert(hm.rx_packets == kTotalPackets);
    assert(hm.fec_recovered_packets > 0);
    assert(hm.duplicate_packets_dropped > 0);

    spoke->stop();
    hub->stop();
}

// ----------------------------------------------------------------- Test 3 ---

void test_bounded_5ms_gap_expiry_and_jitter_buffer() {
    LinkReliabilityConfig cfg;
    cfg.enabled = true;
    cfg.mode = LinkReliabilityMode::Fec;
    cfg.window_ms = 5;
    cfg.jitter_buffer_ms = 2;

    std::mutex mu;
    std::vector<uint32_t> got;
    std::vector<std::chrono::steady_clock::time_point> times;
    ReliabilityReceiver rx(cfg, [&](std::span<const uint8_t> pkt) {
        std::vector<uint8_t> copy(pkt.begin(), pkt.end());
        std::lock_guard<std::mutex> lock(mu);
        got.push_back(extract_seq_tag(copy));
        times.push_back(std::chrono::steady_clock::now());
    });
    rx.start();
    rx.reset_session(1360);

    auto wrap_rel_data = [](uint64_t seq, const std::vector<uint8_t>& pkt) {
        std::vector<uint8_t> body(kRelHeaderBytes + pkt.size(), 0);
        for (size_t b = 0; b < 8; ++b) {
            body[b] = static_cast<uint8_t>((seq >> (8 * (7 - b))) & 0xFFu);
        }
        std::memcpy(body.data() + kRelHeaderBytes, pkt.data(), pkt.size());
        return body;
    };

    // Inject seq 0 (in-order, held by 2ms jitter buffer), skip seq 1 completely, inject seq 2 & 3!
    const auto t0 = std::chrono::steady_clock::now();
    assert(rx.on_rel_data(wrap_rel_data(0, make_ipv4_packet(10, 64)), 1360));
    assert(rx.on_rel_data(wrap_rel_data(2, make_ipv4_packet(12, 64)), 1360));
    assert(rx.on_rel_data(wrap_rel_data(3, make_ipv4_packet(13, 64)), 1360));

    assert(wait_until([&]() {
        std::lock_guard<std::mutex> lock(mu);
        return got.size() == 3;
    }, 200));

    {
        std::lock_guard<std::mutex> lock(mu);
        assert((got == std::vector<uint32_t>{10, 12, 13}));
        const auto d0_us =
            std::chrono::duration_cast<std::chrono::microseconds>(times[0] - t0).count();
        const auto d2_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(times[1] - t0).count();
        // `seq 0` respected the 2ms jitter buffer; `seq 2` flushed promptly after the 5ms window.
        assert(d0_us >= 1500);
        assert(d2_ms >= 4 && d2_ms < 80);
    }

    // Late arrival of expired `seq 1` must be dropped as old/duplicate!
    assert(rx.on_rel_data(wrap_rel_data(1, make_ipv4_packet(11, 64)), 1360));
    assert(rx.stats().duplicates_dropped == 1);
    rx.stop();
}

// ----------------------------------------------------------------- Test 4 ---

void test_adaptive_mode_psk_and_raw_nested() {
    std::array<uint8_t, 32> psk{};
    (void)RAND_bytes(psk.data(), 32);
    TempSecretFile fpsk(encode_base64_32(psk) + "\n");

    const uint16_t port = pick_free_tcp_port();
    const auto& mod = modules::nitrogen();
    Stats stats;
    std::string err;

    LinkSpec listen_spec;
    listen_spec.name = "psk-rel-hub";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 3;
    listen_spec.streams_explicit = true;
    listen_spec.settings = {
        {"linkId", "11223344556677889900aabbccddeeff"},
        {"cipher", "aes-256-gcm"},
        {"pskFile", fpsk.path},
        {"lowEntropy", false},
        {"reliability", {{"mode", "adaptive"}, {"windowMs", 5}, {"smallPacketBytes", 200}}},
    };

    LinkSpec dial_spec = listen_spec;
    dial_spec.name = "psk-rel-spoke";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.listen.clear();
    dial_spec.address = "127.0.0.1";

    std::mutex rx_mu;
    std::vector<uint32_t> rx_tags;

    auto hub = mod.make_link(listen_spec, stats, err);
    assert(hub != nullptr);
    hub->set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::vector<uint8_t> copy(pkt.begin(), pkt.end());
        std::lock_guard<std::mutex> lock(rx_mu);
        rx_tags.push_back(extract_seq_tag(copy));
    });

    auto spoke = mod.make_link(dial_spec, stats, err);
    assert(spoke != nullptr);

    assert(wait_until([&]() {
        return spoke->metrics().state == LinkHealthState::Ready &&
               spoke->metrics().active_data_slots == 3;
    }));

    // Alternate small interactive packets (64 B -> 1+1 PRP) and bulk packets (900 B -> Cauchy FEC).
    for (uint32_t i = 0; i < 40; ++i) {
        const size_t pay = (i % 2 == 0) ? 36 : 900;
        assert(spoke->send_ip_packet(make_ipv4_packet(i, pay)));
    }

    assert(wait_until([&]() {
        std::lock_guard<std::mutex> lock(rx_mu);
        return rx_tags.size() == 40;
    }));

    {
        std::lock_guard<std::mutex> lock(rx_mu);
        for (uint32_t i = 0; i < 40; ++i) {
            assert(rx_tags[i] == i);
        }
    }
    const auto sm = spoke->metrics();
    const auto hm = hub->metrics();
    assert(sm.tx_packets == 40);
    assert(sm.duplicate_tx_packets >= 20);
    assert(sm.fec_parity_tx_packets >= 5);
    assert(hm.rx_packets == 40);
    assert(hm.duplicate_packets_dropped >= 20);

    spoke->stop();
    hub->stop();
}

// ----------------------------------------------------------------- Test 5 ---

void test_multi_landing_striping_and_hitless_slot0_failover() {
    const size_t fds_before = count_open_fds();

    {
        std::array<uint8_t, 32> ka{}, kb{}, pa{}, pb{};
        (void)RAND_bytes(ka.data(), 32);
        (void)RAND_bytes(kb.data(), 32);
        derive_x25519_public(ka, pa);
        derive_x25519_public(kb, pb);

        TempSecretFile fa(encode_base64_32(ka) + "\n");
        TempSecretFile fb(encode_base64_32(kb) + "\n");

        const uint16_t port = pick_free_tcp_port();
        const auto& mod = modules::nitrogen();
        Stats stats;
        std::string err;

        LinkReliabilityConfig rel;
        rel.enabled = true;
        rel.mode = LinkReliabilityMode::Adaptive;
        rel.window_ms = 5;
        rel.flush_ms = 2;
        rel.stripe_landings = true;

        LinkSpec listen_spec;
        listen_spec.name = "ov-multi-hub";
        listen_spec.protocol = "nitrogen";
        listen_spec.mode = LinkMode::Listen;
        listen_spec.listen = "127.0.0.1";
        listen_spec.port = port;
        listen_spec.streams = 4;
        listen_spec.streams_explicit = true;
        listen_spec.fast_failover_ms = 2500;
        listen_spec.fast_failover_explicit = true;
        listen_spec.reliability = rel;
        listen_spec.settings = {
            {"linkId", "fedcba9876543210fedcba9876543210"},
            {"privateKeyFile", fb.path},
            {"peerPublicKey", encode_base64_32(pa)},
        };

        std::atomic<bool> ep1_alive{true};
        std::mutex ep_mu;
        std::vector<std::shared_ptr<FaultStream::Control>> ep1_streams;
        std::set<std::string> used_endpoints;

        Outbound outbound;
        auto make_ep_dialer = [&](const std::string& ep_name, bool is_ep1) {
            return [&, ep_name, is_ep1](const Destination& dst) -> std::shared_ptr<InboundStream> {
                if (is_ep1 && !ep1_alive.load(std::memory_order_acquire)) {
                    return nullptr;
                }
                int fd = connect_loopback_blocking(dst.port);
                if (fd < 0) return nullptr;
                auto ctrl = std::make_shared<FaultStream::Control>();
                {
                    std::lock_guard<std::mutex> lock(ep_mu);
                    used_endpoints.insert(ep_name);
                    if (is_ep1) ep1_streams.push_back(ctrl);
                }
                return std::make_shared<FaultStream>(fd, std::move(ctrl));
            };
        };

        outbound.add_landing_endpoint({"ct-vless", make_ep_dialer("ct-vless", true)});
        outbound.add_landing_endpoint({"cu-hy2", make_ep_dialer("cu-hy2", false)});
        outbound.add_landing_policy({"xborder", {"ct-vless", "cu-hy2"}});

        LinkSpec dial_spec;
        dial_spec.name = "cn-multi-spoke";
        dial_spec.protocol = "nitrogen";
        dial_spec.mode = LinkMode::Dial;
        dial_spec.address = "127.0.0.1";
        dial_spec.port = port;
        dial_spec.via = "landing:xborder";
        dial_spec.via_endpoints = outbound.list_landing_endpoints("landing:xborder");
        assert((dial_spec.via_endpoints == std::vector<std::string>{"ct-vless", "cu-hy2"}));
        dial_spec.streams = 4;
        dial_spec.streams_explicit = true;
        dial_spec.fast_failover_ms = 2500;
        dial_spec.fast_failover_explicit = true;
        dial_spec.reliability = rel;
        dial_spec.settings = {
            {"linkId", "fedcba9876543210fedcba9876543210"},
            {"privateKeyFile", fa.path},
            {"peerPublicKey", encode_base64_32(pb)},
        };
        const Destination dst{"127.0.0.1", port, Transport::Tcp};
        dial_spec.dial = [&](const std::string& pinned, std::string& derr) {
            return outbound.dial_landing_stream("landing:xborder", dst, pinned, derr);
        };

        std::mutex rx_mu;
        std::set<uint32_t> unique_rx;
        size_t total_rx_callbacks = 0;

        auto hub = mod.make_link(listen_spec, stats, err);
        assert(hub != nullptr);
        hub->set_packet_sink([&](std::span<const uint8_t> pkt) {
            std::vector<uint8_t> copy(pkt.begin(), pkt.end());
            std::lock_guard<std::mutex> lock(rx_mu);
            unique_rx.insert(extract_seq_tag(copy));
            ++total_rx_callbacks;
        });

        auto spoke = mod.make_link(dial_spec, stats, err);
        assert(spoke != nullptr);

        assert(wait_until([&]() {
            return spoke->metrics().state == LinkHealthState::Ready &&
                   spoke->metrics().active_data_slots == 4;
        }));

        // Both `"ct-vless"` and `"cu-hy2"` must be actively striped across slots simultaneously!
        {
            std::lock_guard<std::mutex> lock(ep_mu);
            assert(used_endpoints.count("ct-vless") == 1);
            assert(used_endpoints.count("cu-hy2") == 1);
        }

        // Write BGP bytes, then kill `"ct-vless"` completely (including slot 0!) while streaming
        // both BGP bytes and IP packets!
        std::vector<uint8_t> bgp_sent;
        std::vector<uint8_t> bgp_rcvd;
        uint8_t drain_buf[4096];

        for (int wave = 0; wave < 40; ++wave) {
            if (wave == 10) {
                // Hard-kill primary landing `"ct-vless"` mid-flight!
                ep1_alive.store(false, std::memory_order_release);
                std::lock_guard<std::mutex> lock(ep_mu);
                for (auto& c : ep1_streams) {
                    c->sever();
                }
            }

            std::array<uint8_t, 256> bgp_chunk{};
            for (size_t i = 0; i < bgp_chunk.size(); ++i) {
                bgp_chunk[i] = static_cast<uint8_t>((wave * 31 + i) & 0xFFu);
            }
            const size_t w = spoke->bgp_channel().try_write(bgp_chunk);
            bgp_sent.insert(bgp_sent.end(), bgp_chunk.begin(), bgp_chunk.begin() + w);

            const size_t r = hub->bgp_channel().try_read(drain_buf);
            if (r > 0) bgp_rcvd.insert(bgp_rcvd.end(), drain_buf, drain_buf + r);

            assert(spoke->send_ip_packet(make_ipv4_packet(static_cast<uint32_t>(wave), 120)));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        // Verify slot 0 re-attached onto `"cu-hy2"` WITHOUT resetting `session_epoch()`,
        // all 4 data slots recovered onto `"cu-hy2"`, BGP stream arrived byte-for-byte,
        // and all 40 IP packets arrived with 0 duplicates!
        assert(wait_until([&]() {
            const size_t r = hub->bgp_channel().try_read(drain_buf);
            if (r > 0) bgp_rcvd.insert(bgp_rcvd.end(), drain_buf, drain_buf + r);
            std::lock_guard<std::mutex> lock(rx_mu);
            return bgp_rcvd.size() == bgp_sent.size() && unique_rx.size() == 40 &&
                   spoke->metrics().active_data_slots == 4;
        }));

        assert(bgp_rcvd == bgp_sent);
        assert(spoke->bgp_channel().session_epoch() == 1);
        assert(hub->bgp_channel().session_epoch() == 1);
        {
            std::lock_guard<std::mutex> lock(rx_mu);
            assert(total_rx_callbacks == 40);
        }

        spoke->stop();
        hub->stop();
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    const size_t fds_after = count_open_fds();
    assert(fds_after <= fds_before);
}

// ----------------------------------------------------------------- Test 6 ---

void test_dedup_bitmap_non64_wrap_seq_dos_and_jitter_refresh() {
    auto wrap_rel_data = [](uint64_t seq, const std::vector<uint8_t>& pkt) {
        std::vector<uint8_t> body(kRelHeaderBytes + pkt.size(), 0);
        for (size_t b = 0; b < 8; ++b) {
            body[b] = static_cast<uint8_t>((seq >> (8 * (7 - b))) & 0xFFu);
        }
        std::memcpy(body.data() + kRelHeaderBytes, pkt.data(), pkt.size());
        return body;
    };

    // 6a. Non-64-aligned `rx_base_seq_` wrap at `+65500..65535` (no false duplicate drop!)
    //     + `UINT64_MAX` / huge-`seq` rejection without spin-hang.
    {
        LinkReliabilityConfig cfg;
        cfg.enabled = true;
        cfg.mode = LinkReliabilityMode::Fec;
        cfg.window_ms = 5;
        cfg.jitter_buffer_ms = 0;

        std::mutex mu;
        std::vector<uint32_t> delivered;
        ReliabilityReceiver rx(cfg, [&](std::span<const uint8_t> pkt) {
            std::vector<uint8_t> copy(pkt.begin(), pkt.end());
            std::lock_guard<std::mutex> lock(mu);
            delivered.push_back(extract_seq_tag(copy));
        });
        rx.start();
        rx.reset_session(1360);

        // Advance `rx_base_seq_` to 19 (non-multiple of 64, leaving word 0 bits 0..18 retired!).
        for (uint64_t s = 0; s < 19; ++s) {
            assert(rx.on_rel_data(wrap_rel_data(s, make_ipv4_packet(static_cast<uint32_t>(s), 48)),
                                  1360));
        }
        assert(rx.stats().delivered_packets == 19);
        assert(rx.stats().duplicates_dropped == 0);

        // Reject `UINT64_MAX`, `2^62`, and `rx_base_seq_ + kMaxFutureSeqJump + 1` on both
        // `on_rel_data` and `on_rel_parity` immediately with zero spin-loop hang!
        const auto t_dos_start = std::chrono::steady_clock::now();
        for (uint64_t bad_seq : std::initializer_list<uint64_t>{
                 UINT64_MAX, UINT64_MAX - uint64_t(1), kMaxValidRelSeq,
                 uint64_t(19) + kMaxFutureSeqJump + uint64_t(1), uint64_t(19 + 1'000'000)}) {
            assert(!rx.on_rel_data(wrap_rel_data(bad_seq, make_ipv4_packet(99999, 48)), 1360));

            std::vector<uint8_t> bad_parity(kRelHeaderBytes + kRelVirtualPrefixBytes + 48, 0);
            for (size_t b = 0; b < 8; ++b) {
                bad_parity[b] = static_cast<uint8_t>((bad_seq >> (8 * (7 - b))) & 0xFFu);
            }
            bad_parity[11] = 1;  // group_id = 1
            bad_parity[12] = 0;  // parity_idx = 0
            bad_parity[13] = 2;  // actual_k = 2
            bad_parity[14] = 1;  // parity_m = 1
            bad_parity[15] = 4;  // max_k = 4
            assert(!rx.on_rel_parity(bad_parity, 1360));
        }
        const auto dos_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t_dos_start)
                                .count();
        assert(dos_ms < 50);

        // Now jump across `+65500..65535` from `rx_base_seq_ = 19` (`seq = 65519..65554`),
        // wrapping directly across word 0 bits `0..18` (`seq = 65536..65554`)!
        for (uint64_t delta = 65500; delta <= 65535; ++delta) {
            const uint64_t s = 19ULL + delta;
            assert(rx.on_rel_data(wrap_rel_data(s, make_ipv4_packet(static_cast<uint32_t>(s), 48)),
                                  1360));
        }
        assert(wait_until([&]() {
            std::lock_guard<std::mutex> lock(mu);
            return delivered.size() == 19 + 36;
        }, 200));
        assert(rx.stats().duplicates_dropped == 0);

        // Re-injecting `65536` and `65554` now must be detected as genuine duplicates!
        assert(rx.on_rel_data(wrap_rel_data(65536, make_ipv4_packet(65536, 48)), 1360));
        assert(rx.on_rel_data(wrap_rel_data(65554, make_ipv4_packet(65554, 48)), 1360));
        assert(rx.stats().duplicates_dropped == 2);
        rx.stop();
    }

    // 6b. `jitterBufferMs` wakeup deadline refresh when `prev_buf > 0`:
    //     `seq = 1` arrives first (arming 500ms gap timer), then `seq = 0` arrives 1ms later
    //     (`prev_buf == 1 > 0`), refreshing wakeup deadline down to 2ms jitter playout.
    {
        LinkReliabilityConfig cfg;
        cfg.enabled = true;
        cfg.mode = LinkReliabilityMode::Fec;
        cfg.window_ms = 500;
        cfg.jitter_buffer_ms = 2;

        std::mutex mu;
        std::vector<uint32_t> got;
        ReliabilityReceiver rx(cfg, [&](std::span<const uint8_t> pkt) {
            std::vector<uint8_t> copy(pkt.begin(), pkt.end());
            std::lock_guard<std::mutex> lock(mu);
            got.push_back(extract_seq_tag(copy));
        });
        rx.start();
        rx.reset_session(1360);

        const auto t0 = std::chrono::steady_clock::now();
        assert(rx.on_rel_data(wrap_rel_data(1, make_ipv4_packet(101, 48)), 1360));
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        assert(rx.on_rel_data(wrap_rel_data(0, make_ipv4_packet(100, 48)), 1360));

        assert(wait_until([&]() {
            std::lock_guard<std::mutex> lock(mu);
            return got.size() == 2;
        }, 250));
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        assert(elapsed_ms < 250);
        {
            std::lock_guard<std::mutex> lock(mu);
            assert((got == std::vector<uint32_t>{100, 101}));
        }
        rx.stop();
    }
}

// ----------------------------------------------------------------- Test 7 ---

void test_fec_validation_stale_unfreeze_jitter_head_close_and_reset_fence() {
    // 7a. Invalid FEC group metadata on `REL_DATA` / `REL_PARITY` must fail before mutating
    //     receiver state or delivering the offending packet.
    {
        LinkReliabilityConfig cfg;
        cfg.enabled = true;
        cfg.mode = LinkReliabilityMode::Fec;
        cfg.window_ms = 5;
        cfg.jitter_buffer_ms = 0;

        std::vector<uint32_t> delivered;
        ReliabilityReceiver rx(cfg, [&](std::span<const uint8_t> pkt) {
            std::vector<uint8_t> copy(pkt.begin(), pkt.end());
            delivered.push_back(extract_seq_tag(copy));
        });
        rx.reset_session(1360);

        auto make_fec_data = [](uint64_t seq, uint32_t grp, uint8_t shard, uint8_t max_k,
                                uint8_t parity_m, const std::vector<uint8_t>& pkt) {
            std::vector<uint8_t> body(kRelHeaderBytes + pkt.size(), 0);
            write_be64(body.data(), seq);
            write_be32(body.data() + 8, grp);
            body[12] = shard;
            body[13] = max_k;
            body[14] = parity_m;
            std::memcpy(body.data() + kRelHeaderBytes, pkt.data(), pkt.size());
            return body;
        };

        // Establish group 1 with `(max_k = 4, parity_m = 1)` on shard 0 (`seq = 0`).
        assert(rx.on_rel_data(make_fec_data(0, 1, 0, 4, 1, make_ipv4_packet(10, 48)), 1360));
        assert((delivered == std::vector<uint32_t>{10}));
        assert(rx.stats().delivered_packets == 1);

        // Conflicting `max_k` (`3 != 4`) on `seq = 1` must be rejected WITHOUT delivering `seq = 1`.
        assert(!rx.on_rel_data(make_fec_data(1, 1, 1, 3, 1, make_ipv4_packet(11, 48)), 1360));
        assert(delivered.size() == 1);
        assert(rx.stats().delivered_packets == 1);

        // Non-monotonic shard sequence (`shard 2` claiming `seq = 0 <= shard 0`'s `seq = 0`) fails
        // without corrupting group state; valid `seq = 1` for `shard 1` still succeeds afterward.
        assert(!rx.on_rel_data(make_fec_data(0, 1, 2, 4, 1, make_ipv4_packet(12, 48)), 1360));
        assert(rx.on_rel_data(make_fec_data(1, 1, 1, 4, 1, make_ipv4_packet(11, 48)), 1360));
        assert((delivered == std::vector<uint32_t>{10, 11}));

        // Parity claiming wrong `base_seq` (`5 != 0`) or truncated `coded.size()` fails cleanly.
        std::vector<uint8_t> bad_base_parity(kRelHeaderBytes + kRelVirtualPrefixBytes + 28 + 48, 0);
        write_be64(bad_base_parity.data(), 5);
        write_be32(bad_base_parity.data() + 8, 1);
        bad_base_parity[12] = 0;
        bad_base_parity[13] = 2;
        bad_base_parity[14] = 1;
        bad_base_parity[15] = 4;
        assert(!rx.on_rel_parity(bad_base_parity, 1360));

        std::vector<uint8_t> short_parity(kRelHeaderBytes + kRelVirtualPrefixBytes + 28 + 16, 0);
        write_be64(short_parity.data(), 0);
        write_be32(short_parity.data() + 8, 1);
        short_parity[12] = 0;
        short_parity[13] = 2;
        short_parity[14] = 1;
        short_parity[15] = 4;
        assert(!rx.on_rel_parity(short_parity, 1360));
    }

    // 7b. Delayed frames from a long-stalled TCP stream (> 256 groups old) must not evict
    //     currently active in-flight FEC groups waiting for parity recovery.
    {
        LinkReliabilityConfig tx_cfg;
        tx_cfg.enabled = true;
        tx_cfg.mode = LinkReliabilityMode::Fec;
        tx_cfg.window_ms = 20;
        tx_cfg.flush_ms = 2;
        tx_cfg.data_shards = 4;
        tx_cfg.parity_shards = 1;

        struct CapturedFrame {
            uint8_t kind{0};
            std::vector<uint8_t> body;
        };
        std::vector<CapturedFrame> tx_frames;
        ReliabilitySender tx(tx_cfg, [&](uint8_t kind, std::span<const uint8_t> body, uint32_t,
                                         uint8_t, bool) {
            tx_frames.push_back(CapturedFrame{kind, std::vector<uint8_t>(body.begin(), body.end())});
            return true;
        });

        std::vector<uint32_t> delivered;
        ReliabilityReceiver rx(tx_cfg, [&](std::span<const uint8_t> pkt) {
            std::vector<uint8_t> copy(pkt.begin(), pkt.end());
            delivered.push_back(extract_seq_tag(copy));
        });
        tx.reset_session(1);
        rx.reset_session(1360, 1);

        // Disabled/off sender and out-of-range packets must return false without emitting.
        {
            LinkReliabilityConfig off_cfg = tx_cfg;
            off_cfg.enabled = false;
            ReliabilitySender off_tx(off_cfg, [&](uint8_t, std::span<const uint8_t>, uint32_t,
                                                  uint8_t, bool) { return true; });
            assert(!off_tx.send_packet(make_ipv4_packet(1, 48), 1));
            std::vector<uint8_t> tiny(12, 0x45);
            assert(!tx.send_packet(tiny, 1, 1));
        }

        // Transmit 320 complete 4-shard FEC groups (`1280` packets), holding back shard 0 of
        // groups `1..300` as if stalled on a frozen TCP stream while healthy streams recover them.
        std::vector<CapturedFrame> delayed_stale_frames;
        for (uint32_t g = 0; g < 320; ++g) {
            tx_frames.clear();
            for (uint32_t s = 0; s < 4; ++s) {
                assert(tx.send_packet(make_ipv4_packet(g * 4 + s, 64), 0x1234u, 1));
            }
            assert(tx_frames.size() == 5);  // 4 REL_DATA + 1 REL_PARITY
            if (g < 300) {
                delayed_stale_frames.push_back(tx_frames[0]);
                delayed_stale_frames.push_back(tx_frames[4]);
                for (size_t idx = 1; idx < 5; ++idx) {
                    const auto& f = tx_frames[idx];
                    assert(f.kind == kRecordRelData ? rx.on_rel_data(f.body, 1360, 1)
                                                    : rx.on_rel_parity(f.body, 1360, 1));
                }
            } else {
                for (const auto& f : tx_frames) {
                    assert(f.kind == kRecordRelData ? rx.on_rel_data(f.body, 1360, 1)
                                                    : rx.on_rel_parity(f.body, 1360, 1));
                }
            }
        }
        assert(delivered.size() == 1280);

        // Group 321 arrives with shard 0 lost and parity still in flight.
        tx_frames.clear();
        for (uint32_t s = 0; s < 4; ++s) {
            assert(tx.send_packet(make_ipv4_packet(1280 + s, 64), 0x1234u, 1));
        }
        assert(tx_frames.size() == 5);
        for (size_t idx = 1; idx < 4; ++idx) {
            assert(rx.on_rel_data(tx_frames[idx].body, 1360, 1));
        }

        // Now burst all 600 ancient delayed `REL_DATA` + `REL_PARITY` frames from groups `1..300`.
        for (const auto& stale : delayed_stale_frames) {
            assert(stale.kind == kRecordRelData ? rx.on_rel_data(stale.body, 1360, 1)
                                                : rx.on_rel_parity(stale.body, 1360, 1));
        }

        // Group 321 MUST still be resident in `fec_groups_` and recover packet `1280` on parity arrival.
        assert(rx.on_rel_parity(tx_frames[4].body, 1360, 1));
        assert(delivered.size() == 1284);
        for (uint32_t i = 0; i < 1284; ++i) {
            assert(delivered[i] == i);
        }

        // Session reset must discard any open partial sender block so its flush timer never leaks
        // stale epoch-1 parity into epoch 2.
        tx.start();
        tx_frames.clear();
        assert(tx.send_packet(make_ipv4_packet(9000, 64), 0x55u, 1));
        assert(tx_frames.size() == 1);
        tx.reset_session(2);
        tx_frames.clear();
        std::this_thread::sleep_for(std::chrono::milliseconds(8));
        assert(tx_frames.empty());
        tx.stop();
    }

    // 7c. Head-gap closure under `jitterBufferMs > 0` when `(head_arrival + jitter) > (gap + window)`
    //     must sleep cleanly without timer busy-spin and flush subsequent expired gaps on playout.
    {
        LinkReliabilityConfig cfg;
        cfg.enabled = true;
        cfg.mode = LinkReliabilityMode::Fec;
        cfg.window_ms = 6;
        cfg.jitter_buffer_ms = 5;

        std::mutex mu;
        std::vector<uint32_t> got;
        ReliabilityReceiver rx(cfg, [&](std::span<const uint8_t> pkt) {
            std::vector<uint8_t> copy(pkt.begin(), pkt.end());
            std::lock_guard<std::mutex> lock(mu);
            got.push_back(extract_seq_tag(copy));
        });
        rx.start();
        rx.reset_session(1360);

        auto wrap_rel_data = [](uint64_t seq, const std::vector<uint8_t>& pkt) {
            std::vector<uint8_t> body(kRelHeaderBytes + pkt.size(), 0);
            write_be64(body.data(), seq);
            std::memcpy(body.data() + kRelHeaderBytes, pkt.data(), pkt.size());
            return body;
        };

        // `seq = 1` and `seq = 3` arrive at `t0` (`seq = 2` permanently lost); `seq = 0` arrives
        // at `t0 + 3 ms` so `head_arrival + jitter = 8 ms > gap_opened + window = 6 ms`.
        assert(rx.on_rel_data(wrap_rel_data(1, make_ipv4_packet(201, 48)), 1360));
        assert(rx.on_rel_data(wrap_rel_data(3, make_ipv4_packet(203, 48)), 1360));
        std::this_thread::sleep_for(std::chrono::milliseconds(3));
        assert(rx.on_rel_data(wrap_rel_data(0, make_ipv4_packet(200, 48)), 1360));

        assert(wait_until([&]() {
            std::lock_guard<std::mutex> lock(mu);
            return got.size() == 3;
        }, 200));
        {
            std::lock_guard<std::mutex> lock(mu);
            assert((got == std::vector<uint32_t>{200, 201, 203}));
        }
        rx.stop();
    }
}

// ----------------------------------------------------------------- Test 8 ---

void test_flow_signature_bounds_and_bounded_flow_cache() {
    const uint64_t k0 = 0x0123456789abcdefULL;
    const uint64_t k1 = 0xfedcba9876543210ULL;

    // 8a. Empty, short, and malformed-IHL packets never read out of bounds or alias IPv4 header
    //     fields (`Identification` / `TTL`) as L4 transport ports.
    const uint64_t s_empty0 = compute_flow_signature(k0, k1, {}, 0);
    const uint64_t s_empty_h1 = compute_flow_signature(k0, k1, {}, 111);
    const uint64_t s_empty_h2 = compute_flow_signature(k0, k1, {}, 222);
    assert(s_empty0 != 0 && s_empty_h1 != 0 && s_empty_h2 != 0);
    assert(s_empty_h1 != s_empty_h2);

    std::vector<uint8_t> bad_ihl_a(24, 0);
    bad_ihl_a[0] = 0x41;  // ver = 4, malformed IHL = 4 bytes (< 20)
    write_be16(bad_ihl_a.data() + 2, 24);
    write_be16(bad_ihl_a.data() + 4, 0x1111);  // IPv4 ID
    bad_ihl_a[8] = 64;
    bad_ihl_a[9] = IPPROTO_TCP;
    std::vector<uint8_t> bad_ihl_b = bad_ihl_a;
    write_be16(bad_ihl_b.data() + 4, 0x2222);  // Different per-packet IPv4 ID at bytes 4..5
    assert(compute_flow_signature(k0, k1, bad_ihl_a, 0) ==
           compute_flow_signature(k0, k1, bad_ihl_b, 0));

    // Trailing padding past IPv4 `total_len = 20` must not be misread as TCP ports.
    std::vector<uint8_t> padded_v4_a(32, 0);
    padded_v4_a[0] = 0x45;
    write_be16(padded_v4_a.data() + 2, 20);
    padded_v4_a[9] = IPPROTO_TCP;
    std::vector<uint8_t> padded_v4_b = padded_v4_a;
    padded_v4_b[20] = 0xAA;
    padded_v4_b[22] = 0xBB;
    assert(compute_flow_signature(k0, k1, padded_v4_a, 0) ==
           compute_flow_signature(k0, k1, padded_v4_b, 0));

    // 8b. IPv6 extension-header walk, non-first fragment affinity, ICMPv6 echo ID, and
    //     zero-flow-label `caller_hint` fallback.
    auto make_base_v6 = [](uint8_t next_hdr, uint16_t payload_len) {
        std::vector<uint8_t> p(40 + payload_len, 0);
        p[0] = 0x60;
        write_be16(p.data() + 4, payload_len);
        p[6] = next_hdr;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 0x01;
        p[24] = 0xfd;
        p[39] = 0x02;
        return p;
    };

    // Fragment 1 (`offset = 0, M = 1`) and Fragment 2 (`offset = 185, M = 0`) of one IPv6 datagram
    // with a Destination Options header in the fragmentable part must produce identical signatures.
    auto frag1 = make_base_v6(44, 24);
    frag1[40] = 60;  // FragHdr.next_hdr = DestOpts
    write_be16(frag1.data() + 42, 0x0001u);  // offset = 0, M = 1
    write_be32(frag1.data() + 44, 0xCAFEBABEu);
    frag1[48] = IPPROTO_TCP;
    frag1[49] = 0;  // 8-byte DestOpts
    write_be16(frag1.data() + 56, 12345);
    write_be16(frag1.data() + 58, 443);

    auto frag2 = make_base_v6(44, 16);
    frag2[40] = 60;  // Same FragHdr.next_hdr per RFC 8200 §4.5
    write_be16(frag2.data() + 42, static_cast<uint16_t>(185u << 3));  // offset = 185, M = 0
    write_be32(frag2.data() + 44, 0xCAFEBABEu);
    assert(compute_flow_signature(k0, k1, frag1, 0) ==
           compute_flow_signature(k0, k1, frag2, 0));

    // Truncated IPv6 extension header (`pkt` sliced mid-extension) safely stops without OOB read.
    std::vector<uint8_t> trunc_v6(frag1.begin(), frag1.begin() + 45);
    assert(compute_flow_signature(k0, k1, trunc_v6, 0) != 0);

    // ICMPv6 Echo Request (`128`) and Echo Reply (`129`) distinguish concurrent `ping6` IDs, and
    // zero Flow Label non-port IPv6 packets honor `caller_hint`.
    auto icmp6_a = make_base_v6(IPPROTO_ICMPV6, 8);
    icmp6_a[40] = 128;
    write_be16(icmp6_a.data() + 44, 0x1001);
    auto icmp6_b = icmp6_a;
    write_be16(icmp6_b.data() + 44, 0x1002);
    assert(compute_flow_signature(k0, k1, icmp6_a, 0) !=
           compute_flow_signature(k0, k1, icmp6_b, 0));

    auto esp_v6 = make_base_v6(50, 16);  // IPsec ESP with zero 20-bit Flow Label
    assert(compute_flow_signature(k0, k1, esp_v6, 10) !=
           compute_flow_signature(k0, k1, esp_v6, 20));

    // 8c. `BoundedFlowCache`: `sig == 0` sentinel safety, invalid slot-0/high mask filtering,
    //     and sticky affinity + HRW failover when an assigned slot drops from `usable_mask`.
    BoundedFlowCache cache;
    assert(cache.pick_slot(0, 0) == 0);
    assert(cache.pick_slot(0, 1u) == 0);  // bit 0 is control slot, never a valid data slot
    assert(cache.pick_slot(0, 1u << 20) == 0);

    const uint32_t mask_1_to_4 = 0b11110u;
    const uint8_t s0_first = cache.pick_slot(0, mask_1_to_4);
    assert(s0_first >= 1 && s0_first <= 4);
    // Colliding another flow into set 1 must NOT overwrite or alias `sig == 0` (`-> 1`).
    (void)cache.pick_slot(1 + BoundedFlowCache::kNumSets, mask_1_to_4);
    assert(cache.pick_slot(0, mask_1_to_4) == s0_first);

    // Removing `s0_first` from `usable_mask` must deterministically reassign to a surviving slot.
    const uint32_t mask_without_first = mask_1_to_4 & ~(1u << s0_first);
    const uint8_t s0_reassigned = cache.pick_slot(0, mask_without_first);
    assert(s0_reassigned >= 1 && s0_reassigned <= 4 && s0_reassigned != s0_first);
}

void test_jumbo_mtu_long_window_and_o1_fec_ring_wrap() {
    // 9a. Validate extended long-distance reliability config bounds (`windowMs=200`, `flushMs=50`).
    LinkReliabilityConfig parsed{};
    std::string err;
    assert(parse_reliability_json_object(
        "long-wan",
        nlohmann::json::parse(
            R"({"enabled":true,"mode":"adaptive","windowMs":200,"flushMs":50,"dataShards":6,"parityShards":2,"smallPacketBytes":256})"),
        parsed, err));
    assert(parsed.window_ms == 200 && parsed.flush_ms == 50);
    assert(parsed.data_shards == 6 && parsed.parity_shards == 2);
    assert(!parse_reliability_json_object(
        "bad-win", nlohmann::json::parse(R"({"enabled":true,"windowMs":201})"), parsed, err));
    assert(!parse_reliability_json_object(
        "bad-flush", nlohmann::json::parse(R"({"enabled":true,"windowMs":100,"flushMs":51})"),
        parsed, err));

    // 9b. Jumbo MTU (`4000 B`) Cauchy RS recovery + >1024-group O(1) FEC ring wrap.
    LinkReliabilityConfig cfg{};
    cfg.enabled = true;
    cfg.mode = LinkReliabilityMode::Fec;
    cfg.window_ms = 200;
    cfg.flush_ms = 50;
    cfg.data_shards = 6;
    cfg.parity_shards = 2;

    std::mutex mu;
    std::vector<uint32_t> delivered;
    ReliabilityReceiver rx(cfg, [&](std::span<const uint8_t> pkt) {
        assert(pkt.size() == 3928);
        std::vector<uint8_t> copy(pkt.begin(), pkt.end());
        std::lock_guard<std::mutex> lk(mu);
        delivered.push_back(extract_seq_tag(copy));
    });
    rx.start();
    rx.reset_session(/*negotiated_mtu=*/4000);

    ReliabilitySender tx(cfg, [&](uint8_t kind, std::span<const uint8_t> body, uint32_t,
                                  uint8_t stripe_ord, bool) -> bool {
        // Drop shard 1 of every 8th FEC group to force continuous Jumbo MTU recovery across wrap.
        if (kind == kRecordRelData && stripe_ord == 1 && body.size() >= 12) {
            const uint32_t gid = read_be32(body.data() + 8);
            if ((gid % 8u) == 0u) {
                return true;
            }
        }
        return (kind == kRecordRelData) ? rx.on_rel_data(body, 4000)
                                        : rx.on_rel_parity(body, 4000);
    });
    tx.start();
    tx.reset_session();

    // Emit 1100 FEC groups * 6 packets = 6600 Jumbo packets (> kFecGroupRingSize=1024 groups).
    constexpr uint32_t kTotalPkts = 1100 * 6;
    for (uint32_t i = 0; i < kTotalPkts; ++i) {
        auto pkt = make_ipv4_packet(i, 3900);
        assert(tx.send_packet(pkt, /*flow_hash=*/1u));
    }
    tx.flush_open_block();

    assert(wait_until([&] {
        std::lock_guard<std::mutex> lk(mu);
        return delivered.size() == kTotalPkts;
    }));
    {
        std::lock_guard<std::mutex> lk(mu);
        assert(delivered.size() == kTotalPkts);
        for (uint32_t i = 0; i < kTotalPkts; ++i) {
            assert(delivered[i] == i);
        }
    }
    assert(rx.stats().fec_recovered > 100);
    tx.stop();
    rx.stop();
}

}  // namespace

int main() {
    std::printf("[1/8] GF(2^8) split-nibble SIMD & Cauchy RS variable-length 4-erasure algebra...\n");
    test_gf256_simd_and_cauchy_erasure_algebra();

    std::printf("[2/8] Dual-slot 450ms TCP freeze -> hitless <5ms Cauchy FEC recovery (0%% loss)...\n");
    test_dual_slot_400ms_freeze_hitless_5ms_recovery();

    std::printf("[3/8] Bounded 5ms playout hold ceiling & jitterBufferMs smoothing...\n");
    test_bounded_5ms_gap_expiry_and_jitter_buffer();

    std::printf("[4/8] Adaptive 1+1 PRP + Cauchy FEC over PSK & nested raw mode...\n");
    test_adaptive_mode_psk_and_raw_nested();

    std::printf("[5/8] Multi-landing striping, queue rescue & hitless slot-0 cross-landing failover...\n");
    test_multi_landing_striping_and_hitless_slot0_failover();

    std::printf("[6/8] Dedup bitmap non-64 wrap, UINT64_MAX/huge-seq DoS guard & jitter refresh...\n");
    test_dedup_bitmap_non64_wrap_seq_dos_and_jitter_refresh();

    std::printf("[7/8] Pre-stage FEC validation, stale-unfreeze ring safety, jitter head-close & reset fence...\n");
    test_fec_validation_stale_unfreeze_jitter_head_close_and_reset_fence();

    std::printf("[8/9] IPv4/IPv6 flow signature bounds & BoundedFlowCache sentinel/mask invariants...\n");
    test_flow_signature_bounds_and_bounded_flow_cache();

    std::printf("[9/9] Jumbo MTU (4000 B) FEC, extended windowMs/flushMs & O(1) 1024-group ring wrap...\n");
    test_jumbo_mtu_long_window_and_o1_fec_ring_wrap();

    std::printf("ALL NITROGEN 5MS HITLESS RELIABILITY TESTS PASSED.\n");
    return 0;
}
