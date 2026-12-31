#include "session.hpp"

#include "kerlico/core/domain.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace kerlico::nitrogen {

namespace {

constexpr int64_t kMsToNs = 1'000'000LL;
constexpr int64_t kSecToNs = 1'000'000'000LL;
constexpr int64_t kHandshakeDeadlineNs = 10LL * kSecToNs;
constexpr int64_t kOpeningDeadlineNs = 10LL * kSecToNs;
constexpr size_t kMaxSlotIpQueuePackets = 1024;
constexpr size_t kMaxSlotIpQueueBytes = 2 * 1024 * 1024;
constexpr size_t kMaxControlQueueFrames = 512;
constexpr size_t kReservedBgpAckControlFrames = 64;
constexpr size_t kMaxTxCoalesceRecords = 32;
constexpr int64_t kSlotWriteCongestedNs = 2LL * kMsToNs;
constexpr size_t kSlotQueueCongestedBytes = 64 * 1024;
constexpr int64_t kEndpointCooldownNs = 1500LL * kMsToNs;
constexpr int64_t kDefaultIdleProbeMinNs = 10LL * kSecToNs;
constexpr int64_t kDefaultIdleProbeMaxNs = 30LL * kSecToNs;
constexpr int64_t kActiveTelemetryMinNs = 8LL * kSecToNs;
constexpr int64_t kActiveTelemetryMaxNs = 18LL * kSecToNs;

int64_t now_ns() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}

uint32_t read_be32(const uint8_t* p) noexcept {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

uint64_t read_be64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        v = (v << 8) | uint64_t(p[i]);
    }
    return v;
}

void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

void write_be64(uint8_t* p, uint64_t v) noexcept {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * (7 - i))) & 0xFFu);
    }
}

uint64_t random_u64() noexcept {
    uint64_t v = 0;
    (void)RAND_bytes(reinterpret_cast<uint8_t*>(&v), sizeof(v));
    return v;
}

// Uniform random integer in [lo, hi] inclusive.
int64_t random_range_i64(int64_t lo, int64_t hi) noexcept {
    if (hi <= lo) return lo;
    const uint64_t span = static_cast<uint64_t>(hi - lo) + 1ULL;
    return lo + static_cast<int64_t>(random_u64() % span);
}

// Jitters `base_ns` uniformly by ±25% (`[0.75 * base_ns, 1.25 * base_ns]`).
int64_t jitter_25pct_ns(int64_t base_ns) noexcept {
    if (base_ns <= 4) return std::max<int64_t>(1, base_ns);
    const int64_t quarter = base_ns / 4;
    return std::max<int64_t>(1, random_range_i64(base_ns - quarter, base_ns + quarter));
}

// Idle-silence liveness cadence: uses a wide `10..30 s` uniform random walk per slot
// when `probeIntervalMs` is at its default, or ±25% around an explicit `probeIntervalMs`.
int64_t compute_idle_probe_delay_ns(const ValidatedNitrogenConfig& cfg) noexcept {
    if (cfg.probe_interval_explicit) {
        return jitter_25pct_ns(int64_t(cfg.probe_interval_ms) * kMsToNs);
    }
    return random_range_i64(kDefaultIdleProbeMinNs, kDefaultIdleProbeMaxNs);
}

// Soft rekey time budget: 90% of `rekey_seconds` with ±10% jitter (`[81%, 99%]`),
// strictly clamped below `hard_ns`.
int64_t compute_soft_rekey_offset_ns(uint32_t rekey_seconds) noexcept {
    const int64_t hard_ns = int64_t(rekey_seconds) * kSecToNs;
    const int64_t lo = (hard_ns * 81) / 100;
    const int64_t hi = (hard_ns * 99) / 100;
    int64_t soft = random_range_i64(std::max<int64_t>(1, lo), std::max<int64_t>(1, hi));
    if (soft >= hard_ns && hard_ns > 1) soft = hard_ns - 1;
    return soft;
}

int send_no_sigpipe_flags() noexcept {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

void apply_single_stream_lowat(int fd) noexcept {
    if (fd < 0) return;
#ifdef TCP_NOTSENT_LOWAT
    int lowat = 65536;  // 64 KiB
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
}

/// Owned direct TCP socket implementing `InboundStream` with instant cross-platform
/// `abort()` wakeup via `StopPipe` and race-free descriptor lifetime (closed only
/// in `~NitrogenSocketStream()` after worker threads join).
class NitrogenSocketStream final : public InboundStream {
public:
    NitrogenSocketStream(int fd, bool single_stream_lowat) noexcept : fd_(fd) {
        (void)abort_pipe_.open();
        tune_tcp_socket(fd_);
        if (single_stream_lowat) {
            apply_single_stream_lowat(fd_);
        }
        set_tcp_socket_timeouts(fd_, /*rcv_ms=*/0, /*snd_ms=*/250);
    }

    ~NitrogenSocketStream() override {
        abort();
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        abort_pipe_.reset();
    }

    NitrogenSocketStream(const NitrogenSocketStream&) = delete;
    NitrogenSocketStream& operator=(const NitrogenSocketStream&) = delete;

    size_t read(uint8_t* buffer, size_t capacity) override {
        if (capacity == 0) return 0;
        for (;;) {
            if (aborted_.load(std::memory_order_acquire)) return 0;
            const int wait_rc = abort_pipe_.wait_readable(fd_, -1);
            if (wait_rc <= 0) return 0;
            ssize_t n = ::recv(fd_, buffer, capacity, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            return static_cast<size_t>(n);
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (length == 0) return 0;
        for (;;) {
            if (aborted_.load(std::memory_order_acquire)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            ssize_t w = ::send(fd_, data, length, send_no_sigpipe_flags());
            if (w < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (aborted_.load(std::memory_order_acquire)) {
                        throw OpenError(OpenError::Kind::Transport);
                    }
                    continue;
                }
                throw OpenError(OpenError::Kind::Transport);
            }
            return static_cast<size_t>(w);
        }
    }

    void close_write() override {
        if (fd_ >= 0) {
            (void)::shutdown(fd_, SHUT_WR);
        }
    }

    void abort() override {
        if (!aborted_.exchange(true, std::memory_order_acq_rel)) {
            abort_pipe_.signal();
            if (fd_ >= 0) {
                (void)::shutdown(fd_, SHUT_RDWR);
            }
        }
    }

    int splice_read_fd() const override { return fd_; }
    int splice_write_fd() const override { return fd_; }

private:
    int fd_{-1};
    StopPipe abort_pipe_;
    std::atomic<bool> aborted_{false};
};

DialedLinkStream dial_fallback_direct_tcp(const std::string& host,
                                          uint16_t port,
                                          bool single_stream_lowat,
                                          const StopPipe& stop_pipe,
                                          std::string& error) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, host.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = a4;
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, host.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = a6;
        ss_len = sizeof(sockaddr_in6);
    } else if (host == "localhost") {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ss_len = sizeof(sockaddr_in);
    } else {
        error = "direct dial target is not a resolved IP literal";
        return {};
    }

    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        error = "socket() failed";
        return {};
    }
    int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) (void)::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);

    int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        ::close(fd);
        error = "fcntl(O_NONBLOCK) failed";
        return {};
    }

    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            ::close(fd);
            error = "connect() failed";
            return {};
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        for (;;) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                ::close(fd);
                error = "connect() timed out";
                return {};
            }
            int rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
            pollfd pfds[2] = {{fd, POLLOUT, 0}, {stop_pipe.fd(), POLLIN, 0}};
            int nfds = (stop_pipe.fd() >= 0) ? 2 : 1;
            int pr = ::poll(pfds, static_cast<nfds_t>(nfds), rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                ::close(fd);
                error = "poll() failed during connect";
                return {};
            }
            if (pr == 0) {
                ::close(fd);
                error = "connect() timed out";
                return {};
            }
            if (nfds == 2 && pfds[1].revents != 0) {
                ::close(fd);
                error = "dial cancelled";
                return {};
            }
            break;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            ::close(fd);
            error = "connect() rejected";
            return {};
        }
    }

    if (::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
        ::close(fd);
        error = "fcntl(blocking) failed";
        return {};
    }

    DialedLinkStream out;
    out.stream = std::make_shared<NitrogenSocketStream>(fd, single_stream_lowat);
    out.sharing = CarrierSharing::Dedicated;
    return out;
}

int bind_and_listen_tcp(const std::string& listen_ip, uint16_t port, std::string& error) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, listen_ip.c_str(), &a4) == 1) {
        family = AF_INET;
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = a4;
        ss_len = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, listen_ip.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = a6;
        ss_len = sizeof(sockaddr_in6);
    } else {
        error = "listener address must be an IPv4 or IPv6 literal";
        return -1;
    }

    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) {
        error = "listener socket() failed";
        return -1;
    }
    int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) (void)::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);

    int one = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (family == AF_INET6) {
        int v6only = (listen_ip == "::") ? 0 : 1;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }
#ifdef TCP_DEFER_ACCEPT
    int defer_sec = 5;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer_sec, sizeof(defer_sec));
#endif

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(fd, 64) < 0 || !prepare_listener(fd)) {
        ::close(fd);
        error = "listener bind/listen failed";
        return -1;
    }
    return fd;
}

}  // namespace

bool parse_allow_from_cidr(std::string_view text, AllowCidrRule& out) noexcept {
    if (text.empty()) return false;
    const auto slash = text.find('/');
    const std::string addr_str(
        (slash == std::string_view::npos) ? text : text.substr(0, slash));

    uint8_t raw_bytes[16]{};
    uint8_t fam = 0;
    in_addr a4{};
    in6_addr a6{};
    if (::inet_pton(AF_INET, addr_str.c_str(), &a4) == 1) {
        fam = 4;
        std::memcpy(raw_bytes, &a4, 4);
    } else if (::inet_pton(AF_INET6, addr_str.c_str(), &a6) == 1) {
        fam = 6;
        std::memcpy(raw_bytes, &a6, 16);
    } else {
        return false;
    }

    const uint32_t max_bits = (fam == 4) ? 32u : 128u;
    uint32_t pfx = max_bits;
    if (slash != std::string_view::npos) {
        const std::string_view pfx_part = text.substr(slash + 1);
        if (pfx_part.empty() || pfx_part.size() > 3) return false;
        pfx = 0;
        for (char c : pfx_part) {
            if (c < '0' || c > '9') return false;
            pfx = pfx * 10u + static_cast<uint32_t>(c - '0');
        }
        if (pfx > max_bits) return false;
    }

    // Normalize IPv4-mapped IPv6 rules (`::ffff:a.b.c.d` with prefix in `96..128`)
    // to canonical IPv4 so they match both native IPv4 and dual-stack `::ffff:` peers.
    static constexpr uint8_t kV4MappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (fam == 6 && pfx >= 96 && std::memcmp(raw_bytes, kV4MappedPrefix, 12) == 0) {
        fam = 4;
        pfx -= 96;
        std::memmove(raw_bytes, raw_bytes + 12, 4);
        std::memset(raw_bytes + 4, 0, 12);
    }

    out = AllowCidrRule{};
    out.family = fam;
    out.prefix = static_cast<uint8_t>(pfx);
    const size_t total_bytes = (fam == 4) ? 4 : 16;
    const size_t full_bytes = pfx / 8;
    const uint32_t rem_bits = pfx % 8;
    for (size_t i = 0; i < full_bytes; ++i) {
        out.mask[i] = 0xFFu;
        out.net[i] = raw_bytes[i];
    }
    if (full_bytes < total_bytes && rem_bits > 0) {
        const uint8_t m = static_cast<uint8_t>(0xFFu << (8u - rem_bits));
        out.mask[full_bytes] = m;
        out.net[full_bytes] = static_cast<uint8_t>(raw_bytes[full_bytes] & m);
    }
    return true;
}

namespace {

using PeerIpKey = std::array<uint8_t, 17>;

bool extract_peer_ip_key(int fd, PeerIpKey& out_key) noexcept {
    if (fd < 0) return false;
    sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    if (::getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &slen) != 0) {
        return false;
    }
    out_key.fill(0);
    if (ss.ss_family == AF_INET) {
        out_key[0] = 4;
        std::memcpy(out_key.data() + 1, &reinterpret_cast<const sockaddr_in*>(&ss)->sin_addr, 4);
        return true;
    }
    if (ss.ss_family == AF_INET6) {
        const uint8_t* b = reinterpret_cast<const uint8_t*>(
            &reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_addr);
        static constexpr uint8_t kV4MappedPrefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
        if (std::memcmp(b, kV4MappedPrefix, 12) == 0) {
            out_key[0] = 4;
            std::memcpy(out_key.data() + 1, b + 12, 4);
        } else {
            out_key[0] = 6;
            std::memcpy(out_key.data() + 1, b, 16);
        }
        return true;
    }
    return false;
}

bool peer_socket_matches_allow_from(int fd,
                                    const std::vector<AllowCidrRule>& allow_list) noexcept {
    if (allow_list.empty()) return true;
    PeerIpKey key{};
    if (!extract_peer_ip_key(fd, key)) {
        return false;
    }
    for (const auto& rule : allow_list) {
        if (rule.matches(key[0], key.data() + 1)) return true;
    }
    return false;
}

// Validates exact IPv4 or IPv6 packet framing and returns `0x40`, `0x60`, or `0` if invalid.
uint8_t validate_ip_packet(std::span<const uint8_t> pkt, uint16_t max_mtu) noexcept {
    if (pkt.size() < 20 || pkt.size() > max_mtu) return 0;
    const uint8_t ver = static_cast<uint8_t>(pkt[0] >> 4);
    if (ver == 4) {
        const size_t ihl = size_t(pkt[0] & 0x0Fu) * 4;
        if (ihl < 20 || ihl > pkt.size()) return 0;
        const uint16_t total_len = read_be16(pkt.data() + 2);
        if (total_len != pkt.size()) return 0;
        return kRecordIpv4;
    }
    if (ver == 6) {
        if (pkt.size() < 40) return 0;
        const uint16_t payload_len = read_be16(pkt.data() + 4);
        if (size_t(40) + size_t(payload_len) != pkt.size()) return 0;
        return kRecordIpv6;
    }
    return 0;
}

// Compact SipHash-2-4 for per-link keyed 5-tuple / fragment-ID hashing.
inline uint64_t rotl64(uint64_t x, int b) noexcept {
    return (x << b) | (x >> (64 - b));
}

#define NITROGEN_SIPROUND()      \
    do {                         \
        v0 += v1;                \
        v1 = rotl64(v1, 13);     \
        v1 ^= v0;                \
        v0 = rotl64(v0, 32);     \
        v2 += v3;                \
        v3 = rotl64(v3, 16);     \
        v3 ^= v2;                \
        v0 += v3;                \
        v3 = rotl64(v3, 21);     \
        v3 ^= v0;                \
        v2 += v1;                \
        v1 = rotl64(v1, 17);     \
        v1 ^= v2;                \
        v2 = rotl64(v2, 32);     \
    } while (0)

uint64_t siphash24(uint64_t k0, uint64_t k1, std::span<const uint8_t> in) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const size_t full = in.size() & ~size_t(7);
    for (size_t off = 0; off < full; off += 8) {
        uint64_t m = 0;
        for (size_t i = 0; i < 8; ++i) {
            m |= uint64_t(in[off + i]) << (8 * i);
        }
        v3 ^= m;
        NITROGEN_SIPROUND();
        NITROGEN_SIPROUND();
        v0 ^= m;
    }

    uint64_t b = uint64_t(in.size() & 0xFFu) << 56;
    const size_t rem = in.size() - full;
    for (size_t i = 0; i < rem; ++i) {
        b |= uint64_t(in[full + i]) << (8 * i);
    }
    v3 ^= b;
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    v0 ^= b;
    v2 ^= 0xFFULL;
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    NITROGEN_SIPROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

#undef NITROGEN_SIPROUND

uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

// Extracts 5-tuple or `(src, dst, proto, frag_id)` across IPv4 and bounded IPv6
// extension headers and hashes with the link's private SipHash-2-4 key.
uint64_t compute_flow_signature(uint64_t k0,
                                uint64_t k1,
                                std::span<const uint8_t> pkt,
                                uint32_t caller_hint) noexcept {
    uint8_t key_buf[48]{};
    size_t pos = 0;
    const uint8_t ver = static_cast<uint8_t>(pkt[0] >> 4);
    if (ver == 4 && pkt.size() >= 20) {
        const size_t ihl = size_t(pkt[0] & 0x0Fu) * 4;
        const uint8_t proto = pkt[9];
        const uint16_t frag_field = read_be16(pkt.data() + 6);
        const bool is_frag = (frag_field & 0x3FFFu) != 0;

        key_buf[pos++] = 4;
        key_buf[pos++] = proto;
        key_buf[pos++] = is_frag ? 1 : 0;
        std::memcpy(key_buf + pos, pkt.data() + 12, 8);  // src(4) + dst(4)
        pos += 8;

        if (is_frag) {
            // All fragments of one IPv4 datagram share `(src, dst, proto, frag_id)`.
            std::memcpy(key_buf + pos, pkt.data() + 4, 2);
            pos += 2;
        } else if ((proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == 132) &&
                   ihl + 4 <= pkt.size()) {
            std::memcpy(key_buf + pos, pkt.data() + ihl, 4);  // sport(2) + dport(2)
            pos += 4;
        } else if (proto == IPPROTO_ICMP && ihl + 8 <= pkt.size() &&
                   (pkt[ihl] == 8 || pkt[ihl] == 0)) {
            std::memcpy(key_buf + pos, pkt.data() + ihl + 4, 2);  // echo ID
            pos += 2;
        } else if (caller_hint != 0) {
            std::memcpy(key_buf + pos, &caller_hint, 4);
            pos += 4;
        }
    } else if (ver == 6 && pkt.size() >= 40) {
        uint8_t next_hdr = pkt[6];
        size_t off = 40;
        bool is_frag = false;
        uint32_t frag_id = 0;

        // Bounded IPv6 extension-header walk (at most 8 headers).
        for (size_t depth = 0; depth < 8; ++depth) {
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                if (off + 2 > pkt.size()) break;
                const size_t hlen = (size_t(pkt[off + 1]) + 1) * 8;
                if (hlen == 0 || off + hlen > pkt.size()) break;
                next_hdr = pkt[off];
                off += hlen;
            } else if (next_hdr == 51) {  // AH
                if (off + 2 > pkt.size()) break;
                const size_t hlen = (size_t(pkt[off + 1]) + 2) * 4;
                if (hlen == 0 || off + hlen > pkt.size()) break;
                next_hdr = pkt[off];
                off += hlen;
            } else if (next_hdr == 44) {  // IPv6 Fragment Header (8 bytes)
                if (off + 8 > pkt.size()) break;
                const uint8_t inner_nh = pkt[off];
                const uint16_t frag_off_m = read_be16(pkt.data() + off + 2);
                frag_id = read_be32(pkt.data() + off + 4);
                next_hdr = inner_nh;
                off += 8;
                if ((frag_off_m & 0xFFF9u) != 0) {
                    is_frag = true;
                    break;
                }
            } else {
                break;
            }
        }

        key_buf[pos++] = 6;
        key_buf[pos++] = next_hdr;
        key_buf[pos++] = is_frag ? 1 : 0;
        std::memcpy(key_buf + pos, pkt.data() + 8, 32);  // src(16) + dst(16)
        pos += 32;

        if (is_frag) {
            key_buf[pos++] = static_cast<uint8_t>((frag_id >> 24) & 0xFFu);
            key_buf[pos++] = static_cast<uint8_t>((frag_id >> 16) & 0xFFu);
            key_buf[pos++] = static_cast<uint8_t>((frag_id >> 8) & 0xFFu);
            key_buf[pos++] = static_cast<uint8_t>(frag_id & 0xFFu);
        } else if ((next_hdr == IPPROTO_TCP || next_hdr == IPPROTO_UDP || next_hdr == 132) &&
                   off + 4 <= pkt.size()) {
            std::memcpy(key_buf + pos, pkt.data() + off, 4);
            pos += 4;
        } else {
            // Fall back to 20-bit IPv6 Flow Label (or caller hint).
            key_buf[pos++] = static_cast<uint8_t>(pkt[1] & 0x0Fu);
            key_buf[pos++] = pkt[2];
            key_buf[pos++] = pkt[3];
        }
    }

    uint64_t sig = siphash24(k0, k1, std::span<const uint8_t>(key_buf, pos));
    if (sig == 0) sig = 1;  // reserve 0 for empty cache entry
    return sig;
}

/// Bounded 4-way set-associative flow-to-slot cache (`1024 * 4 = 4096` entries,
/// fixed allocation, zero dynamic growth).
class BoundedFlowCache {
public:
    static constexpr size_t kNumSets = 1024;
    static constexpr size_t kWays = 4;

    struct Entry {
        uint64_t sig{0};
        uint32_t tick{0};
        uint8_t slot{0};
    };

    BoundedFlowCache() : sets_(kNumSets) {}

    void clear() noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& s : sets_) {
            s = {};
        }
        tick_ = 0;
    }

    uint8_t pick_slot(uint64_t sig, uint32_t usable_mask) noexcept {
        if (usable_mask == 0) return 0;
        std::lock_guard<std::mutex> lock(mu_);
        const uint32_t now_tick = ++tick_;
        auto& set = sets_[sig & (kNumSets - 1)];

        for (auto& e : set) {
            if (e.sig == sig) {
                if (e.slot >= 1 && e.slot <= kMaxDataSlots &&
                    ((usable_mask & (1u << e.slot)) != 0)) {
                    e.tick = now_tick;
                    return e.slot;
                }
                // Assigned slot failed: reassign via rendezvous hashing.
                const uint8_t reassigned = rendezvous_select(sig, usable_mask);
                e.slot = reassigned;
                e.tick = now_tick;
                return reassigned;
            }
        }

        const uint8_t chosen = rendezvous_select(sig, usable_mask);
        size_t victim = 0;
        for (size_t i = 0; i < kWays; ++i) {
            if (set[i].sig == 0) {
                victim = i;
                break;
            }
            if (set[i].tick < set[victim].tick) {
                victim = i;
            }
        }
        set[victim] = Entry{sig, now_tick, chosen};
        return chosen;
    }

private:
    static uint8_t rendezvous_select(uint64_t sig, uint32_t usable_mask) noexcept {
        uint8_t best_slot = 0;
        uint64_t best_score = 0;
        for (uint8_t s = 1; s <= kMaxDataSlots; ++s) {
            if ((usable_mask & (1u << s)) == 0) continue;
            const uint64_t score = mix64(sig ^ (uint64_t(s) * 0x9e3779b97f4a7c15ULL));
            if (best_slot == 0 || score > best_score) {
                best_slot = s;
                best_score = score;
            }
        }
        return best_slot;
    }

    std::mutex mu_;
    std::vector<std::array<Entry, kWays>> sets_;
    uint32_t tick_{0};
};

struct QueuedControlFrame {
    uint8_t kind{0};
    std::vector<uint8_t> body;
};

struct QueuedDataRecord {
    uint8_t kind{0};
    std::vector<uint8_t> body;
};

struct CandidateWatch {
    uint64_t id{0};
    std::weak_ptr<InboundStream> io;
    int64_t deadline_ns{0};
};

/// One bound slot stream (`0..16`) owning its cipher state and TX queues.
struct SlotStream {
    uint8_t slot{0};
    uint64_t generation{0};
    uint64_t rel_epoch{0};
    bool single_stream_lowat{false};
    CarrierSharing sharing{CarrierSharing::Unknown};
    std::string endpoint_name;
    std::shared_ptr<InboundStream> io;
    std::unique_ptr<CarrierSession> carrier;

    int64_t activated_ns{0};
    int64_t soft_rekey_deadline_ns{0};
    int64_t hard_rekey_deadline_ns{0};

    // Liveness & RTT state (protected by link `mu_`).
    int64_t last_probe_check_rx_ns{0};
    uint64_t last_probe_check_payload_tx{0};
    int64_t next_probe_due_ns{0};
    int64_t idle_entered_ns{0};
    int64_t next_telemetry_due_ns{0};
    bool idle_cadence_active{false};
    bool probe_in_flight{false};
    uint64_t pending_probe_token{0};
    int64_t pending_probe_queued_ns{0};
    int64_t pending_probe_wire_start_ns{0};
    int64_t pending_probe_sent_ns{0};
    int64_t pending_probe_deadline_ns{0};
    int64_t pending_probe_rx_baseline_ns{0};
    uint64_t pending_probe_tx_baseline{0};
    uint32_t srtt_us{0};
    bool replace_sent{false};

    std::atomic<bool> closed{false};
    std::atomic<bool> draining{false};
    std::atomic<int64_t> active_write_since_ns{0};
    std::atomic<size_t> atomic_queued_bytes{0};
    std::atomic<uint64_t> payload_tx_records{0};
    std::atomic<int64_t> last_payload_enqueue_ns{0};

    std::mutex tx_mu;
    std::condition_variable tx_cv;
    std::deque<QueuedControlFrame> ctrl_queue;
    std::deque<QueuedDataRecord> ip_queue;
    size_t ip_queue_bytes{0};
    bool bgp_data_ready{false};

    bool is_congested(int64_t now) const noexcept {
        if (closed.load(std::memory_order_relaxed) ||
            draining.load(std::memory_order_relaxed)) {
            return true;
        }
        if (atomic_queued_bytes.load(std::memory_order_relaxed) >= kSlotQueueCongestedBytes) {
            return true;
        }
        const int64_t ws = active_write_since_ns.load(std::memory_order_relaxed);
        return ws > 0 && (now - ws) >= kSlotWriteCongestedNs;
    }

    int64_t last_rx_authenticated_ns() const noexcept {
        if (carrier) {
            return carrier->last_rx_authenticated_ns();
        }
        return activated_ns;
    }

    void request_close() noexcept {
        bool was_open = false;
        {
            std::lock_guard<std::mutex> lock(tx_mu);
            was_open = !closed.exchange(true, std::memory_order_acq_rel);
        }
        if (was_open) {
            if (io) io->abort();
            tx_cv.notify_all();
        }
    }

    bool enqueue_control(uint8_t kind, std::span<const uint8_t> body) {
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed)) return false;
        if (kind == kRecordBgpAck && body.size() == 8) {
            const uint64_t new_ack = read_be64(body.data());
            for (auto& existing : ctrl_queue) {
                if (existing.kind == kRecordBgpAck && existing.body.size() == 8) {
                    if (new_ack > read_be64(existing.body.data())) {
                        write_be64(existing.body.data(), new_ack);
                    }
                    tx_cv.notify_one();
                    return true;
                }
            }
            if (ctrl_queue.size() >= kMaxControlQueueFrames + kReservedBgpAckControlFrames) {
                return false;
            }
        } else if (ctrl_queue.size() >= kMaxControlQueueFrames) {
            return false;
        }
        QueuedControlFrame f;
        f.kind = kind;
        f.body.assign(body.begin(), body.end());
        ctrl_queue.push_back(std::move(f));
        tx_cv.notify_one();
        return true;
    }

    void notify_bgp_tx() noexcept {
        last_payload_enqueue_ns.store(now_ns(), std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed)) return;
        bgp_data_ready = true;
        tx_cv.notify_one();
    }

    bool enqueue_data_record(uint8_t kind, std::span<const uint8_t> body) {
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed) ||
            draining.load(std::memory_order_relaxed)) {
            return false;
        }
        if (ip_queue.size() >= kMaxSlotIpQueuePackets ||
            ip_queue_bytes + body.size() > kMaxSlotIpQueueBytes) {
            return false;
        }
        QueuedDataRecord rec;
        rec.kind = kind;
        rec.body.assign(body.begin(), body.end());
        ip_queue.push_back(std::move(rec));
        ip_queue_bytes += body.size();
        atomic_queued_bytes.store(ip_queue_bytes, std::memory_order_relaxed);
        last_payload_enqueue_ns.store(now_ns(), std::memory_order_relaxed);
        tx_cv.notify_one();
        return true;
    }

    bool enqueue_ip(std::span<const uint8_t> pkt) {
        const uint8_t ip_kind =
            (!pkt.empty() && static_cast<uint8_t>(pkt[0] >> 4) == 4) ? kRecordIpv4 : kRecordIpv6;
        return enqueue_data_record(ip_kind, pkt);
    }

    std::deque<QueuedDataRecord> take_leftover_data_records() noexcept {
        std::lock_guard<std::mutex> lock(tx_mu);
        std::deque<QueuedDataRecord> out;
        out.swap(ip_queue);
        ip_queue_bytes = 0;
        atomic_queued_bytes.store(0, std::memory_order_relaxed);
        return out;
    }

    size_t discard_leftover_ip() noexcept {
        return take_leftover_data_records().size();
    }
};

struct WorkerTask {
    std::atomic<bool> finished{false};
    CompactThread thread;
};

class NitrogenPeerLink final : public PeerLink, public BgpByteChannel {
public:
    NitrogenPeerLink(const LinkSpec& spec, const ValidatedNitrogenConfig& cfg, Stats& stats)
        : spec_(spec),
          cfg_(cfg),
          uplink_bytes_counter_(stats.counter_handle("link>>>" + spec.name + ">>>traffic>>>uplink")),
          downlink_bytes_counter_(
              stats.counter_handle("link>>>" + spec.name + ">>>traffic>>>downlink")) {
        uint64_t keys[2]{};
        (void)RAND_bytes(reinterpret_cast<uint8_t*>(keys), sizeof(keys));
        hash_k0_ = keys[0];
        hash_k1_ = keys[1];
        OPENSSL_cleanse(keys, sizeof(keys));
        bgp_tx_ring_.resize(kBgpTxRingCapacity, 0);
        bgp_rx_ring_.resize(kBgpRxQueueCapacity, 0);

        LinkReliabilityConfig rx_rel_cfg = cfg_.reliability;
        if (!rx_rel_cfg.enabled) {
            rx_rel_cfg.window_ms = 5;
            rx_rel_cfg.jitter_buffer_ms = 0;
        }
        rel_sender_ = std::make_unique<ReliabilitySender>(
            cfg_.reliability,
            [this](uint8_t kind, std::span<const uint8_t> body, uint32_t fh,
                   uint8_t stripe_ord, bool prefer_diverse) {
                return enqueue_reliable_record(kind, body, fh, stripe_ord, prefer_diverse);
            });
        rel_receiver_ = std::make_unique<ReliabilityReceiver>(
            rx_rel_cfg, [this](std::span<const uint8_t> pkt) {
                rx_packets_.fetch_add(1, std::memory_order_relaxed);
                fire_packet_sink(pkt);
            });
    }

    ~NitrogenPeerLink() override {
        stop();
    }

    bool start(std::string& error) {
        if (!stop_pipe_.open()) {
            error = "link " + spec_.name + ": failed to open StopPipe";
            return false;
        }

        if (spec_.mode == LinkMode::Listen) {
            if (spec_.p2p_enabled && !spec_.accept) {
                error = "link " + spec_.name + ": p2p listener requires accept callback";
                stop_pipe_.reset();
                return false;
            }
            if (!spec_.accept) {
                listener_fd_ = bind_and_listen_tcp(spec_.listen, spec_.port, error);
                if (listener_fd_ < 0) {
                    error = "link " + spec_.name + ": " + error;
                    stop_pipe_.reset();
                    return false;
                }
            }
        }

        if (rel_receiver_) rel_receiver_->start();
        if (rel_sender_ && cfg_.reliability.enabled) rel_sender_->start();

        maint_thread_ = CompactThread([this]() { maintenance_loop(); });
        if (spec_.mode == LinkMode::Listen) {
            acceptor_thread_ = CompactThread([this]() { acceptor_loop(); });
        } else {
            dialer_thread_ = CompactThread([this]() { dialer_loop(); });
        }
        return true;
    }

    // ----------------------------------------------------------- PeerLink ---

    bool send_ip_packet(std::span<const uint8_t> ip_packet, uint32_t flow_hash) override {
        if (stopped_.load(std::memory_order_acquire)) return false;

        bool use_rel_tx = false;
        uint64_t cur_rel_epoch = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || !metrics_.data_ready) return false;
            if (validate_ip_packet(ip_packet, negotiated_mtu_) == 0) return false;
            use_rel_tx = negotiated_reliability_ && cfg_.reliability.enabled;
            cur_rel_epoch = active_rel_epoch_;
        }

        if (use_rel_tx && rel_sender_) {
            const uint64_t sig = compute_flow_signature(hash_k0_, hash_k1_, ip_packet, flow_hash);
            const uint32_t sig32 = static_cast<uint32_t>(sig ^ (sig >> 32)) | 1u;
            return rel_sender_->send_packet(ip_packet, sig32, cur_rel_epoch);
        }

        const uint64_t sig = compute_flow_signature(hash_k0_, hash_k1_, ip_packet, flow_hash);
        auto target = select_target_slot(sig, /*stripe_ordinal=*/0,
                                         /*prefer_diverse_carrier=*/false);
        if (!target) return false;
        if (!target->enqueue_ip(ip_packet)) {
            tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        return true;
    }

    uint16_t effective_mtu() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return has_session_ ? negotiated_mtu_ : cfg_.mtu;
    }

    void set_packet_sink(PacketSinkFn sink) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        packet_sink_ = std::move(sink);
    }

    void set_state_callback(StateCallbackFn on_state) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        state_callback_ = std::move(on_state);
    }

    BgpByteChannel& bgp_channel() override { return *this; }

    LinkMetrics metrics() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return snapshot_metrics_locked();
    }

    void set_telemetry_enabled(bool enabled) override {
        telemetry_enabled_.store(enabled, std::memory_order_relaxed);
    }

    void stop() override {
        if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
        stop_pipe_.signal();
        if (spec_.cancel_io) {
            spec_.cancel_io();
        }

        std::vector<std::shared_ptr<SlotStream>> active_streams;
        std::vector<std::shared_ptr<InboundStream>> pending_ios;
        {
            std::lock_guard<std::mutex> lock(mu_);
            stopping_ = true;
            for (auto& s : slots_) {
                if (s) {
                    active_streams.push_back(s);
                    s.reset();
                }
            }
            for (auto& w : candidates_) {
                if (auto io = w.io.lock()) {
                    pending_ios.push_back(std::move(io));
                }
            }
            candidates_.clear();
            has_session_ = false;
            negotiated_count_ = 0;
            session_open_.store(false, std::memory_order_release);
            metrics_.state = LinkHealthState::Down;
            metrics_.control_up = false;
            metrics_.data_ready = false;
            metrics_.active_data_slots = 0;
            pinned_endpoint_.clear();
        }

        for (auto& s : active_streams) {
            s->request_close();
        }
        for (auto& io : pending_ios) {
            io->abort();
        }

        {
            std::lock_guard<std::mutex> dlock(dialer_wait_mu_);
        }
        dialer_cv_.notify_all();
        {
            std::lock_guard<std::mutex> mlock(maint_wait_mu_);
        }
        maint_cv_.notify_all();

        if (acceptor_thread_.joinable() && !acceptor_thread_.is_current_thread()) {
            acceptor_thread_.join();
        }
        if (dialer_thread_.joinable() && !dialer_thread_.is_current_thread()) {
            dialer_thread_.join();
        }
        if (maint_thread_.joinable() && !maint_thread_.is_current_thread()) {
            maint_thread_.join();
        }

        join_all_workers();

        if (rel_sender_) rel_sender_->stop();
        if (rel_receiver_) rel_receiver_->stop();

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!bgp_tx_ring_.empty()) {
                OPENSSL_cleanse(bgp_tx_ring_.data(), bgp_tx_ring_.size());
            }
            if (!bgp_rx_ring_.empty()) {
                OPENSSL_cleanse(bgp_rx_ring_.data(), bgp_rx_ring_.size());
            }
            tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
            rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
            pending_handshakes_ = 0;
            pending_handshakes_by_ip_.clear();
        }
        OPENSSL_cleanse(&hash_k0_, sizeof(hash_k0_));
        OPENSSL_cleanse(&hash_k1_, sizeof(hash_k1_));

        if (listener_fd_ >= 0) {
            ::close(listener_fd_);
            listener_fd_ = -1;
        }
        stop_pipe_.reset();
    }

    // ----------------------------------------------------- BgpByteChannel ---

    size_t try_write(std::span<const uint8_t> bytes) override {
        if (bytes.empty() || stopped_.load(std::memory_order_acquire)) return 0;

        std::shared_ptr<SlotStream> s0;
        size_t accepted = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!session_open_.load(std::memory_order_relaxed)) return 0;
            const uint64_t credit_anchor = std::min(tx_base_, tx_acked_);
            const uint64_t in_flight = tx_next_ - credit_anchor;
            if (in_flight >= kBgpTxRingCapacity) return 0;
            accepted =
                std::min(bytes.size(), static_cast<size_t>(kBgpTxRingCapacity - in_flight));
            for (size_t i = 0; i < accepted; ++i) {
                bgp_tx_ring_[(tx_next_ + i) & (kBgpTxRingCapacity - 1)] = bytes[i];
            }
            tx_next_ += accepted;
            s0 = slots_[0];
        }
        if (s0) {
            s0->notify_bgp_tx();
        }
        return accepted;
    }

    size_t try_read(std::span<uint8_t> out) override {
        if (out.empty()) return 0;

        size_t drained = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            const size_t avail = static_cast<size_t>(rx_next_ - rx_read_offset_);
            if (avail == 0) return 0;
            drained = std::min(out.size(), avail);
            for (size_t i = 0; i < drained; ++i) {
                const size_t idx = (rx_read_offset_ + i) & (kBgpRxQueueCapacity - 1);
                out[i] = bgp_rx_ring_[idx];
                bgp_rx_ring_[idx] = 0;
            }
            rx_read_offset_ += drained;
            maybe_enqueue_bgp_ack_locked(slots_[0], /*force_current=*/false);
        }
        return drained;
    }

    bool session_open() const override {
        return session_open_.load(std::memory_order_acquire);
    }

    uint64_t session_epoch() const override {
        return session_epoch_.load(std::memory_order_acquire);
    }

    void reset_session() override {
        if (stopped_.load(std::memory_order_acquire)) return;

        std::vector<std::shared_ptr<SlotStream>> to_close;
        std::optional<LinkMetrics> state_snap;
        bool was_open = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            was_open = has_session_ || session_open_.load(std::memory_order_relaxed);
            tear_down_session_locked(to_close, state_snap);
        }

        for (auto& s : to_close) {
            s->request_close();
        }
        dialer_cv_.notify_all();
        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (was_open) {
            fire_bgp_event();
        }
    }

    void set_event_callback(std::function<void()> on_event) override {
        std::lock_guard<std::mutex> lock(cb_mu_);
        bgp_event_callback_ = std::move(on_event);
    }

private:
    // --------------------------------------------------- Callback helpers ---

    void fire_packet_sink(std::span<const uint8_t> pkt) {
        if (stopped_.load(std::memory_order_acquire)) return;
        PacketSinkFn fn;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            fn = packet_sink_;
        }
        if (fn) fn(pkt);
    }

    void fire_state_callback(const LinkMetrics& snap) {
        if (stopped_.load(std::memory_order_acquire)) return;
        StateCallbackFn fn;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            fn = state_callback_;
        }
        if (fn) fn(snap);
    }

    void fire_bgp_event() {
        if (stopped_.load(std::memory_order_acquire)) return;
        std::function<void()> fn;
        {
            std::lock_guard<std::mutex> lock(cb_mu_);
            fn = bgp_event_callback_;
        }
        if (fn) fn();
    }

    // --------------------------------------------------- Worker lifecycle ---

    void spawn_worker(std::function<void()> fn) {
        reap_finished_workers();
        auto task = std::make_shared<WorkerTask>();
        WorkerTask* raw = task.get();
        task->thread = CompactThread([raw, f = std::move(fn)]() {
            f();
            raw->finished.store(true, std::memory_order_release);
        });
        std::lock_guard<std::mutex> lock(workers_mu_);
        workers_.push_back(std::move(task));
    }

    void reap_finished_workers() {
        std::vector<std::shared_ptr<WorkerTask>> done;
        {
            std::lock_guard<std::mutex> lock(workers_mu_);
            for (auto it = workers_.begin(); it != workers_.end();) {
                if ((*it)->finished.load(std::memory_order_acquire) &&
                    !(*it)->thread.is_current_thread()) {
                    done.push_back(std::move(*it));
                    it = workers_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (auto& w : done) {
            if (w->thread.joinable()) w->thread.join();
        }
    }

    void join_all_workers() {
        for (;;) {
            std::vector<std::shared_ptr<WorkerTask>> batch;
            {
                std::lock_guard<std::mutex> lock(workers_mu_);
                for (auto it = workers_.begin(); it != workers_.end();) {
                    if (!(*it)->thread.is_current_thread()) {
                        batch.push_back(std::move(*it));
                        it = workers_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            if (batch.empty()) break;
            for (auto& w : batch) {
                if (w->thread.joinable()) w->thread.join();
            }
        }
    }

    uint64_t register_candidate_watch(const std::shared_ptr<InboundStream>& io,
                                      int64_t deadline_ns) {
        bool abort_now = false;
        uint64_t id = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_acquire)) {
                abort_now = true;
            } else {
                id = ++next_candidate_id_;
                candidates_.push_back(CandidateWatch{id, io, deadline_ns});
            }
        }
        if (abort_now && io) {
            io->abort();
        }
        return id;
    }

    void unregister_candidate_watch(uint64_t id) {
        if (id == 0) return;
        std::lock_guard<std::mutex> lock(mu_);
        candidates_.erase(
            std::remove_if(candidates_.begin(), candidates_.end(),
                           [id](const CandidateWatch& w) { return w.id == id; }),
            candidates_.end());
    }

    bool try_acquire_pending_handshake(int fd, std::optional<PeerIpKey>& ip_key_out) {
        ip_key_out.reset();
        PeerIpKey key{};
        const bool has_ip = extract_peer_ip_key(fd, key);

        std::lock_guard<std::mutex> lock(mu_);
        if (stopping_ || stopped_.load(std::memory_order_relaxed) ||
            pending_handshakes_ >= kMaxPendingHandshakes) {
            return false;
        }
        if (has_ip) {
            auto& cnt = pending_handshakes_by_ip_[key];
            if (cnt >= kMaxPendingHandshakesPerIp) {
                if (cnt == 0) pending_handshakes_by_ip_.erase(key);
                return false;
            }
            ++cnt;
            ip_key_out = key;
        }
        ++pending_handshakes_;
        return true;
    }

    void release_pending_handshake(const std::optional<PeerIpKey>& ip_key) noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        if (pending_handshakes_ > 0) {
            --pending_handshakes_;
        }
        if (ip_key.has_value()) {
            const auto it = pending_handshakes_by_ip_.find(*ip_key);
            if (it != pending_handshakes_by_ip_.end()) {
                if (it->second <= 1) {
                    pending_handshakes_by_ip_.erase(it);
                } else {
                    --it->second;
                }
            }
        }
    }

    void maybe_enqueue_bgp_ack_locked(const std::shared_ptr<SlotStream>& s0,
                                      bool force_current = false) {
        if (!s0 || s0->closed.load(std::memory_order_relaxed)) return;
        const uint64_t max_adv =
            rx_read_offset_ + (kBgpRxQueueCapacity - kBgpTxRingCapacity);
        const uint64_t target_ack = std::min(rx_next_, max_adv);
        if (target_ack > last_acked_rx_ || (force_current && target_ack > 0)) {
            uint8_t ack_body[8];
            write_be64(ack_body, target_ack);
            if (s0->enqueue_control(kRecordBgpAck, ack_body)) {
                if (target_ack > last_acked_rx_) {
                    last_acked_rx_ = target_ack;
                }
            }
        }
    }

    // ------------------------------------------- Metrics & State machine ---

    uint32_t usable_data_slot_mask_locked() const noexcept {
        uint32_t mask = 0;
        if (!has_session_ || negotiated_count_ == 0) return 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed) &&
                !slots_[s]->draining.load(std::memory_order_relaxed)) {
                mask |= (1u << s);
            }
        }
        // Fallback: if the only live data slot is currently marked draining during
        // candidate handshake, keep using it until the replacement cuts over.
        if (mask == 0) {
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                    mask |= (1u << s);
                }
            }
        }
        return mask;
    }

    uint32_t uncongested_data_slot_mask_locked(int64_t now) const noexcept {
        uint32_t mask = 0;
        if (!has_session_ || negotiated_count_ == 0) return 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->is_congested(now)) {
                mask |= (1u << s);
            }
        }
        return mask;
    }

    bool compute_all_data_congested_locked(int64_t now) const noexcept {
        if (!has_session_ || !metrics_.data_ready) return false;
        if (negotiated_count_ == 0) {
            return slots_[0] ? slots_[0]->is_congested(now) : true;
        }
        bool any_live = false;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                any_live = true;
                if (!slots_[s]->is_congested(now)) {
                    return false;
                }
            }
        }
        return any_live;
    }

    std::shared_ptr<SlotStream> select_target_slot(uint64_t flow_sig,
                                                   uint8_t stripe_ordinal,
                                                   bool prefer_diverse_carrier,
                                                   uint64_t disjoint_group_key = 0) {
        const int64_t now = now_ns();
        uint8_t cur_count = 0;
        uint32_t usable_mask = 0;
        uint32_t uncongested_mask = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || !metrics_.data_ready) return nullptr;
            cur_count = negotiated_count_;
            if (cur_count == 0) {
                return (slots_[0] && !slots_[0]->closed.load(std::memory_order_relaxed))
                           ? slots_[0]
                           : nullptr;
            }
            usable_mask = usable_data_slot_mask_locked();
            uncongested_mask = uncongested_data_slot_mask_locked(now) & usable_mask;
        }

        if (usable_mask == 0) return nullptr;
        const uint32_t primary_mask = (uncongested_mask != 0) ? uncongested_mask : usable_mask;
        const uint8_t primary_idx = flow_cache_.pick_slot(flow_sig, primary_mask);
        if (primary_idx < 1 || primary_idx > kMaxDataSlots) return nullptr;

        std::lock_guard<std::mutex> lock(mu_);
        if (!has_session_ || primary_idx > negotiated_count_) return nullptr;

        auto is_usable = [&](uint8_t idx) noexcept -> bool {
            return idx >= 1 && idx <= negotiated_count_ && ((usable_mask & (1u << idx)) != 0) &&
                   slots_[idx] && !slots_[idx]->closed.load(std::memory_order_relaxed);
        };

        // Per-FEC-group / per-1+1-pair slot disjointness: prevent multiple shards of the same
        // group from colliding onto one slot even when `uncongested_mask` changes mid-group.
        if (disjoint_group_key != 0 && negotiated_count_ >= 2 && std::popcount(usable_mask) >= 2) {
            DisjointSlotGroup* tracker = nullptr;
            for (auto& entry : disjoint_slot_groups_) {
                if (entry.key == disjoint_group_key) {
                    tracker = &entry;
                    break;
                }
            }
            if (tracker == nullptr) {
                tracker = &disjoint_slot_groups_[disjoint_slot_cursor_];
                disjoint_slot_cursor_ =
                    (disjoint_slot_cursor_ + 1) & (disjoint_slot_groups_.size() - 1);
                tracker->key = disjoint_group_key;
                tracker->used_mask = 0;
                tracker->primary_slot = 0;
            }

            uint32_t cand_mask = 0;
            if (uncongested_mask != 0) {
                cand_mask = uncongested_mask & ~tracker->used_mask;
                if (cand_mask == 0) {
                    if (stripe_ordinal == 1 && std::popcount(uncongested_mask) < 2) {
                        // Only 1 uncongested slot exists and copy 0 already took it; place copy 1
                        // on a distinct usable slot so 1+1 duplication stays slot-diverse.
                        cand_mask = usable_mask & ~tracker->used_mask;
                    }
                    if (cand_mask == 0) {
                        tracker->used_mask = 0;
                        cand_mask = uncongested_mask;
                    }
                }
            } else {
                cand_mask = usable_mask & ~tracker->used_mask;
                if (cand_mask == 0) {
                    tracker->used_mask = 0;
                    cand_mask = usable_mask;
                }
            }

            std::array<uint8_t, kMaxDataSlots> cand_ring{};
            size_t cand_n = 0;
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (((cand_mask & (1u << s)) != 0) && is_usable(s)) {
                    cand_ring[cand_n++] = s;
                }
            }
            if (cand_n > 0) {
                uint8_t chosen = cand_ring[0];
                if (stripe_ordinal == 0 && ((cand_mask & (1u << primary_idx)) != 0) &&
                    is_usable(primary_idx)) {
                    chosen = primary_idx;
                } else {
                    size_t anchor = 0;
                    for (size_t i = 0; i < cand_n; ++i) {
                        if (cand_ring[i] >= primary_idx) {
                            anchor = i;
                            break;
                        }
                    }
                    chosen = cand_ring[(anchor + stripe_ordinal) % cand_n];
                    if (prefer_diverse_carrier && tracker->primary_slot >= 1 &&
                        tracker->primary_slot <= negotiated_count_ &&
                        slots_[tracker->primary_slot]) {
                        const std::string& p_ep = slots_[tracker->primary_slot]->endpoint_name;
                        if (!p_ep.empty() && slots_[chosen]->endpoint_name == p_ep) {
                            for (size_t off = 0; off < cand_n; ++off) {
                                const uint8_t alt = cand_ring[(anchor + stripe_ordinal + off) % cand_n];
                                if (!slots_[alt]->endpoint_name.empty() &&
                                    slots_[alt]->endpoint_name != p_ep) {
                                    chosen = alt;
                                    break;
                                }
                            }
                        }
                    }
                }
                if (tracker->primary_slot == 0) {
                    tracker->primary_slot = chosen;
                }
                tracker->used_mask |= (1u << chosen);
                return slots_[chosen];
            }
        }

        // Build the active rotation ring (`uncongested` slots first; fall back to `usable` slots
        // only when every slot is congested, or when `stripe_ordinal >= 1` needs >= 2 distinct
        // slots and only 1 slot is uncongested).
        uint32_t ring_mask = (uncongested_mask != 0) ? uncongested_mask : usable_mask;
        if (stripe_ordinal > 0 && std::popcount(ring_mask) < 2 && std::popcount(usable_mask) >= 2) {
            ring_mask = usable_mask;
        }

        std::array<uint8_t, kMaxDataSlots> ring{};
        size_t ring_n = 0;
        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
            if (((ring_mask & (1u << s)) != 0) && is_usable(s)) {
                ring[ring_n++] = s;
            }
        }
        if (ring_n == 0) {
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (is_usable(s)) ring[ring_n++] = s;
            }
        }
        if (ring_n == 0) return nullptr;

        size_t base_pos = 0;
        for (size_t i = 0; i < ring_n; ++i) {
            if (ring[i] == primary_idx) {
                base_pos = i;
                break;
            }
        }

        if (stripe_ordinal == 0 || ring_n == 1) {
            return slots_[ring[base_pos]];
        }

        const uint8_t target_idx = ring[(base_pos + stripe_ordinal) % ring_n];
        if (!prefer_diverse_carrier || target_idx != ring[base_pos]) {
            const std::string primary_ep = slots_[ring[base_pos]]->endpoint_name;
            if (!prefer_diverse_carrier || primary_ep.empty() ||
                slots_[target_idx]->endpoint_name != primary_ep) {
                return slots_[target_idx];
            }
            // If `stripe_ordinal == 1` (`1+1` duplicate) landed on the same carrier endpoint
            // while another slot in `ring` rides a different endpoint, prefer carrier diversity!
            if (stripe_ordinal == 1) {
                for (size_t off = 1; off < ring_n; ++off) {
                    const uint8_t alt = ring[(base_pos + off) % ring_n];
                    if (!slots_[alt]->endpoint_name.empty() &&
                        slots_[alt]->endpoint_name != primary_ep) {
                        return slots_[alt];
                    }
                }
            }
        }
        return slots_[target_idx];
    }

    bool enqueue_reliable_record(uint8_t record_kind,
                                 std::span<const uint8_t> body,
                                 uint32_t flow_hash,
                                 uint8_t stripe_ordinal,
                                 bool prefer_diverse_carrier) {
        if (stopped_.load(std::memory_order_acquire)) return false;
        uint64_t disjoint_key = 0;
        if ((record_kind == kRecordRelData || record_kind == kRecordRelParity) &&
            body.size() >= 12) {
            const uint32_t fec_grp = read_be32(body.data() + 8);
            if (fec_grp != 0) {
                disjoint_key = (1ULL << 62) | uint64_t(fec_grp);
            } else if (record_kind == kRecordRelData) {
                const uint64_t seq = read_be64(body.data());
                disjoint_key = (2ULL << 62) | (seq & ((1ULL << 62) - 1ULL));
            }
        }
        const uint64_t sig = mix64(uint64_t(flow_hash == 0 ? 1u : flow_hash) ^ hash_k0_);
        auto target = select_target_slot(sig, stripe_ordinal, prefer_diverse_carrier, disjoint_key);
        if (!target) return false;
        if (target->enqueue_data_record(record_kind, body)) {
            return true;
        }
        // Selected slot's queue filled up: try any other uncongested/usable slot before dropping!
        std::shared_ptr<SlotStream> fallback;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (has_session_ && negotiated_count_ >= 2) {
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && slots_[s] != target &&
                        !slots_[s]->closed.load(std::memory_order_relaxed) &&
                        !slots_[s]->draining.load(std::memory_order_relaxed)) {
                        fallback = slots_[s];
                        break;
                    }
                }
            }
        }
        if (fallback && fallback->enqueue_data_record(record_kind, body)) {
            return true;
        }
        if (stripe_ordinal == 0 && record_kind == kRecordRelData) {
            tx_queue_drops_.fetch_add(1, std::memory_order_relaxed);
        }
        return false;
    }

    // Rescues unsent queued data records from a retiring/failed slot onto surviving live data
    // carriers when available; counts unrescuable records toward `tx_queue_drops_`.
    void rescue_or_drop_leftover_locked(const std::shared_ptr<SlotStream>& retiring_slot) noexcept {
        if (!retiring_slot) return;
        std::deque<QueuedDataRecord> leftover = retiring_slot->take_leftover_data_records();
        if (leftover.empty()) return;

        std::vector<std::shared_ptr<SlotStream>> survivors;
        if (has_session_) {
            if (negotiated_count_ == 0) {
                if (slots_[0] && slots_[0] != retiring_slot &&
                    !slots_[0]->closed.load(std::memory_order_relaxed)) {
                    survivors.push_back(slots_[0]);
                }
            } else {
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && slots_[s] != retiring_slot &&
                        !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        survivors.push_back(slots_[s]);
                    }
                }
            }
        }

        if (survivors.empty()) {
            tx_queue_drops_.fetch_add(leftover.size(), std::memory_order_relaxed);
            return;
        }

        size_t rr = 0;
        size_t rescued = 0;
        size_t dropped = 0;
        for (auto& rec : leftover) {
            bool placed = false;
            for (size_t tries = 0; tries < survivors.size(); ++tries) {
                auto& dst = survivors[(rr + tries) % survivors.size()];
                if (dst->enqueue_data_record(rec.kind, rec.body)) {
                    placed = true;
                    rr = (rr + tries + 1) % survivors.size();
                    break;
                }
            }
            if (placed) {
                ++rescued;
            } else {
                ++dropped;
            }
        }
        if (rescued > 0) {
            rescued_queue_packets_.fetch_add(rescued, std::memory_order_relaxed);
        }
        if (dropped > 0) {
            tx_queue_drops_.fetch_add(dropped, std::memory_order_relaxed);
        }
    }

    LinkMetrics snapshot_metrics_locked() const noexcept {
        LinkMetrics m = metrics_;
        m.congested = compute_all_data_congested_locked(now_ns());
        m.tx_packets = tx_packets_.load(std::memory_order_relaxed);
        m.rx_packets = rx_packets_.load(std::memory_order_relaxed);
        m.tx_queue_drops = tx_queue_drops_.load(std::memory_order_relaxed);
        m.slot_stalls = slot_stalls_.load(std::memory_order_relaxed);
        m.slot_rebinds = slot_rebinds_.load(std::memory_order_relaxed);
        m.rescued_queue_packets = rescued_queue_packets_.load(std::memory_order_relaxed);
        if (rel_sender_) {
            const auto ts = rel_sender_->stats();
            m.fec_parity_tx_packets = ts.fec_parity_tx;
            m.duplicate_tx_packets = ts.duplicate_tx;
        }
        if (rel_receiver_) {
            const auto rs = rel_receiver_->stats();
            m.fec_recovered_packets = rs.fec_recovered;
            m.duplicate_packets_dropped = rs.duplicates_dropped;
            m.reorder_flushes = rs.reorder_flushes;
        }
        return m;
    }

    void recompute_sharing_and_rtt_locked() noexcept {
        bool any_stream = false;
        bool all_dedicated = true;
        bool any_shared = false;
        for (uint8_t s = 0; s <= negotiated_count_; ++s) {
            if (!slots_[s] || slots_[s]->closed.load(std::memory_order_relaxed)) continue;
            any_stream = true;
            if (slots_[s]->sharing == CarrierSharing::Shared) any_shared = true;
            if (slots_[s]->sharing != CarrierSharing::Dedicated) all_dedicated = false;
        }
        if (!any_stream) {
            metrics_.carrier_sharing = CarrierSharing::Unknown;
        } else if (any_shared) {
            metrics_.carrier_sharing = CarrierSharing::Shared;
        } else if (all_dedicated) {
            metrics_.carrier_sharing = CarrierSharing::Dedicated;
        } else {
            metrics_.carrier_sharing = CarrierSharing::Unknown;
        }

        if (slots_[0] && slots_[0]->srtt_us > 0) {
            metrics_.control_rtt_us = slots_[0]->srtt_us;
        }
        if (negotiated_count_ == 0) {
            if (slots_[0] && slots_[0]->srtt_us > 0) {
                metrics_.data_rtt_us = slots_[0]->srtt_us;
            }
        } else {
            // Compute data RTT strictly across usable data slots 1..count (never slot 0).
            uint64_t sum = 0;
            uint32_t cnt = 0;
            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed) &&
                    slots_[s]->srtt_us > 0) {
                    sum += slots_[s]->srtt_us;
                    ++cnt;
                }
            }
            if (cnt > 0) {
                metrics_.data_rtt_us = static_cast<uint32_t>(sum / cnt);
            }
        }
    }

    // Recomputes `LinkHealthState`, `control_up`, `data_ready`, and `active_data_slots`.
    // Populates `changed_snap` if state/capacity flags changed.
    void update_health_state_locked(std::optional<LinkMetrics>& changed_snap) noexcept {
        const LinkHealthState prev_state = metrics_.state;
        const bool prev_ctrl = metrics_.control_up;
        const bool prev_data = metrics_.data_ready;
        const uint16_t prev_slots = metrics_.active_data_slots;

        if (!has_session_) {
            metrics_.state = LinkHealthState::Down;
            metrics_.control_up = false;
            metrics_.data_ready = false;
            metrics_.active_data_slots = 0;
            metrics_.carrier_sharing = CarrierSharing::Unknown;
        } else {
            const bool ctrl_alive =
                (slots_[0] != nullptr && !slots_[0]->closed.load(std::memory_order_relaxed));
            uint16_t data_cnt = 0;
            if (negotiated_count_ == 0) {
                data_cnt = ctrl_alive ? 1 : 0;
            } else {
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        ++data_cnt;
                    }
                }
            }

            metrics_.control_up = ctrl_alive;
            metrics_.active_data_slots = data_cnt;
            metrics_.data_ready = (data_cnt > 0);

            if (ctrl_alive) {
                if (negotiated_count_ == 0) {
                    metrics_.state = LinkHealthState::Ready;
                } else if (ever_had_data_slot_) {
                    metrics_.state =
                        (data_cnt > 0) ? LinkHealthState::Ready : LinkHealthState::NoData;
                } else {
                    metrics_.state =
                        (data_cnt > 0) ? LinkHealthState::Ready : LinkHealthState::Binding;
                    if (data_cnt > 0) {
                        ever_had_data_slot_ = true;
                        opening_deadline_ns_ = 0;
                    }
                }
            } else {
                // Control slot 0 is down while session is still within recovery grace.
                metrics_.state = LinkHealthState::Recovering;
            }
            recompute_sharing_and_rtt_locked();
        }

        if (metrics_.state != prev_state || metrics_.control_up != prev_ctrl ||
            metrics_.data_ready != prev_data || metrics_.active_data_slots != prev_slots) {
            changed_snap = snapshot_metrics_locked();
        }
    }

    void tear_down_session_locked(std::vector<std::shared_ptr<SlotStream>>& to_close,
                                  std::optional<LinkMetrics>& changed_snap) noexcept {
        for (size_t s = 0; s <= kMaxDataSlots; ++s) {
            if (slots_[s]) {
                const size_t dropped = slots_[s]->discard_leftover_ip();
                if (dropped > 0) {
                    tx_queue_drops_.fetch_add(dropped, std::memory_order_relaxed);
                }
                to_close.push_back(std::move(slots_[s]));
            }
            slot_replace_requested_[s] = false;
            slot_highest_gen_[s] = 0;
            slot_had_bound_[s] = false;
        }
        has_session_ = false;
        negotiated_reliability_ = false;
        negotiated_count_ = 0;
        ever_had_data_slot_ = false;
        opening_deadline_ns_ = 0;
        recovering_deadline_ns_ = 0;
        active_sid_.fill(0);
        pinned_endpoint_.clear();
        endpoint_cooldown_until_ns_.clear();
        flow_cache_.clear();
        disjoint_slot_groups_.fill({});
        disjoint_slot_cursor_ = 0;

        session_open_.store(false, std::memory_order_release);
        if (!bgp_tx_ring_.empty()) {
            OPENSSL_cleanse(bgp_tx_ring_.data(), bgp_tx_ring_.size());
        }
        if (!bgp_rx_ring_.empty()) {
            OPENSSL_cleanse(bgp_rx_ring_.data(), bgp_rx_ring_.size());
        }
        tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
        rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
        metrics_.data_rtt_us = 0;
        metrics_.control_rtt_us = 0;

        update_health_state_locked(changed_snap);
    }

    std::shared_ptr<SlotStream> make_bound_slot_stream(
        uint8_t slot,
        uint64_t generation,
        uint64_t rel_epoch,
        bool single_stream_lowat,
        CarrierSharing sharing,
        std::string endpoint_name,
        std::shared_ptr<InboundStream> io,
        std::unique_ptr<CarrierSession> carrier_sess) {
        auto st = std::make_shared<SlotStream>();
        st->slot = slot;
        st->generation = generation;
        st->rel_epoch = rel_epoch;
        st->single_stream_lowat = single_stream_lowat;
        st->sharing = sharing;
        st->endpoint_name = std::move(endpoint_name);
        st->io = std::move(io);
        st->carrier = std::move(carrier_sess);

        const int64_t now = now_ns();
        st->activated_ns = now;
        st->hard_rekey_deadline_ns = now + int64_t(cfg_.rekey_seconds()) * kSecToNs;
        st->soft_rekey_deadline_ns = now + compute_soft_rekey_offset_ns(cfg_.rekey_seconds());
        st->last_probe_check_rx_ns = st->last_rx_authenticated_ns();
        st->last_probe_check_payload_tx = 0;
        if (cfg_.probe_interval_explicit) {
            st->idle_cadence_active = false;
            st->next_probe_due_ns = now + jitter_25pct_ns(int64_t(cfg_.probe_interval_ms) * kMsToNs);
        } else {
            st->idle_cadence_active = true;
            st->idle_entered_ns = now;
            st->next_probe_due_ns = now + compute_idle_probe_delay_ns(cfg_);
        }
        return st;
    }

    // ----------------------------------- Handshake & Binding I/O helpers ---

    bool send_raw_control_record(InboundStream& io,
                                 CarrierSession& carrier,
                                 uint8_t kind,
                                 std::span<const uint8_t> body,
                                 std::string& error) {
        bool consumed = false;
        for (;;) {
            size_t wire_bytes = 0;
            const CarrierWriteStatus st =
                consumed
                    ? carrier.flush_pending_tx(io, error, &wire_bytes)
                    : carrier.send_record(io, kind, body, &wire_bytes, error, &consumed);
            if (wire_bytes > 0) {
                uplink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
            }
            if (st == CarrierWriteStatus::Ok && consumed) {
                return true;
            }
            if (st == CarrierWriteStatus::Error || stopped_.load(std::memory_order_acquire)) {
                return false;
            }
            int wfd = io.splice_write_fd();
            if (wfd >= 0) {
                pollfd pfd{wfd, POLLOUT, 0};
                (void)::poll(&pfd, 1, 10);
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
    }

    bool receive_raw_logical_record(InboundStream& io,
                                    CarrierSession& carrier,
                                    uint8_t& kind_out,
                                    std::vector<uint8_t>& body_out,
                                    std::string& error) {
        size_t wire_bytes = 0;
        if (!carrier.receive_record(io, kind_out, body_out, &wire_bytes, error)) return false;
        if (wire_bytes > 0) {
            downlink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
        }
        return true;
    }

    // --------------------------------------------------- Steady-state I/O ---

    void run_slot_stream(std::shared_ptr<SlotStream> st) {
        if (st->single_stream_lowat && st->io) {
            apply_single_stream_lowat(st->io->splice_write_fd());
        }

        CompactThread tx_thread([this, st]() { run_slot_tx(st); });
        run_slot_rx(st);

        st->request_close();
        if (tx_thread.joinable()) {
            tx_thread.join();
        }
        on_slot_stream_exited(st);
    }

    void run_slot_tx(const std::shared_ptr<SlotStream>& st) {
        struct ScopedWriteTracker {
            std::atomic<int64_t>& ts;
            explicit ScopedWriteTracker(std::atomic<int64_t>& t) noexcept : ts(t) {
                ts.store(now_ns(), std::memory_order_relaxed);
            }
            ~ScopedWriteTracker() { ts.store(0, std::memory_order_relaxed); }
        };

        std::string err;
        std::vector<uint8_t> bgp_chunk_buf;
        std::vector<QueuedDataRecord> data_batch;
        std::vector<LogicalRecordView> batch_views;
        data_batch.reserve(kMaxTxCoalesceRecords);
        batch_views.reserve(kMaxTxCoalesceRecords);
        const int64_t probe_timeout_ns = int64_t(cfg_.probe_timeout_ms) * kMsToNs;
        uint64_t pending_ping_tok = 0;

        auto stamp_ping_sent = [&](uint64_t tok) {
            if (tok == 0) return;
            const int64_t sent_ts = now_ns();
            std::lock_guard<std::mutex> mlock(mu_);
            if (st->probe_in_flight && st->pending_probe_token == tok &&
                st->pending_probe_sent_ns == 0) {
                st->pending_probe_sent_ns = sent_ts;
                st->pending_probe_deadline_ns = sent_ts + probe_timeout_ns;
            }
        };

        for (;;) {
            if (stopped_.load(std::memory_order_acquire) ||
                st->closed.load(std::memory_order_acquire)) {
                break;
            }

            if (st->carrier && st->carrier->has_pending_tx()) {
                CarrierWriteStatus ws = CarrierWriteStatus::Ok;
                size_t flushed_bytes = 0;
                {
                    ScopedWriteTracker wt(st->active_write_since_ns);
                    ws = st->carrier->flush_pending_tx(*st->io, err, &flushed_bytes);
                }
                if (flushed_bytes > 0) {
                    uplink_bytes_counter_->fetch_add(flushed_bytes, std::memory_order_relaxed);
                }
                if (ws == CarrierWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                if (ws == CarrierWriteStatus::Again) {
                    ScopedWriteTracker wt(st->active_write_since_ns);
                    int wfd = st->io->splice_write_fd();
                    if (wfd >= 0) {
                        pollfd pfd{wfd, POLLOUT, 0};
                        (void)::poll(&pfd, 1, 10);
                    } else {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                    continue;
                }
                if (pending_ping_tok != 0) {
                    stamp_ping_sent(pending_ping_tok);
                    pending_ping_tok = 0;
                }
            }

            std::optional<QueuedControlFrame> ctrl;
            bool check_bgp = false;
            data_batch.clear();

            {
                std::unique_lock<std::mutex> lock(st->tx_mu);
                st->tx_cv.wait(lock, [&]() {
                    return st->closed.load(std::memory_order_relaxed) ||
                           stopped_.load(std::memory_order_relaxed) || !st->ctrl_queue.empty() ||
                           (st->slot == 0 && st->bgp_data_ready) || !st->ip_queue.empty();
                });

                if (st->closed.load(std::memory_order_relaxed) ||
                    stopped_.load(std::memory_order_relaxed)) {
                    break;
                }

                // Strict priority 1: control frames (ACK, PING, PONG, REPLACE).
                if (!st->ctrl_queue.empty()) {
                    ctrl = std::move(st->ctrl_queue.front());
                    st->ctrl_queue.pop_front();
                } else if (st->slot == 0 && st->bgp_data_ready) {
                    // Strict priority 2: slot-0 BGP byte stream.
                    check_bgp = true;
                } else if (!st->ip_queue.empty()) {
                    // Priority 3: coalesce up to 32 ready IP/FEC records (<= 16,432 B) into
                    // one AEAD batch frame (0 us hold when 1 packet is queued).
                    size_t batch_bytes = 0;
                    while (!st->ip_queue.empty() && data_batch.size() < kMaxTxCoalesceRecords) {
                        const size_t next_need = 3 + st->ip_queue.front().body.size();
                        if (!data_batch.empty() &&
                            batch_bytes + next_need > kCarrierMaxPlaintextBytes) {
                            break;
                        }
                        QueuedDataRecord rec = std::move(st->ip_queue.front());
                        st->ip_queue.pop_front();
                        st->ip_queue_bytes -= rec.body.size();
                        if (!rec.body.empty()) {
                            batch_bytes += 3 + rec.body.size();
                            data_batch.push_back(std::move(rec));
                        }
                    }
                    st->atomic_queued_bytes.store(st->ip_queue_bytes, std::memory_order_relaxed);
                }
            }

            if (ctrl.has_value()) {
                uint64_t ping_tok = 0;
                if (ctrl->kind == kRecordPing && ctrl->body.size() == 8) {
                    ping_tok = read_be64(ctrl->body.data());
                    const int64_t wire_start = now_ns();
                    std::lock_guard<std::mutex> mlock(mu_);
                    if (st->probe_in_flight && st->pending_probe_token == ping_tok) {
                        st->pending_probe_wire_start_ns = wire_start;
                    }
                }

                size_t wire_bytes = 0;
                bool consumed = false;
                ScopedWriteTracker wt(st->active_write_since_ns);
                const CarrierWriteStatus ws = st->carrier->send_record(
                    *st->io, ctrl->kind, ctrl->body, &wire_bytes, err, &consumed);
                if (ws == CarrierWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                if (ws == CarrierWriteStatus::Ok && ping_tok != 0) {
                    stamp_ping_sent(ping_tok);
                } else if (ws == CarrierWriteStatus::Again && consumed && ping_tok != 0) {
                    pending_ping_tok = ping_tok;
                }
                if (ctrl->kind == kRecordBgpAck) {
                    st->payload_tx_records.fetch_add(1, std::memory_order_relaxed);
                }
                uplink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
                continue;
            }

            if (check_bgp) {
                uint64_t send_offset = 0;
                size_t chunk_len = 0;
                {
                    std::lock_guard<std::mutex> mlock(mu_);
                    std::lock_guard<std::mutex> tlock(st->tx_mu);
                    if (slots_[0] == st && tx_sent_ < tx_next_) {
                        send_offset = tx_sent_;
                        chunk_len = std::min<size_t>(static_cast<size_t>(tx_next_ - tx_sent_),
                                                     kMaxBgpRecordPayload);
                        bgp_chunk_buf.resize(8 + chunk_len);
                        write_be64(bgp_chunk_buf.data(), send_offset);
                        for (size_t i = 0; i < chunk_len; ++i) {
                            bgp_chunk_buf[8 + i] =
                                bgp_tx_ring_[(send_offset + i) & (kBgpTxRingCapacity - 1)];
                        }
                        tx_sent_ += chunk_len;
                        st->bgp_data_ready = (tx_sent_ < tx_next_);
                    } else {
                        st->bgp_data_ready = false;
                    }
                }

                if (chunk_len == 0) {
                    continue;
                }

                size_t wire_bytes = 0;
                bool consumed = false;
                ScopedWriteTracker wt(st->active_write_since_ns);
                const CarrierWriteStatus ws = st->carrier->send_record(
                    *st->io, kRecordBgpData, bgp_chunk_buf, &wire_bytes, err, &consumed);
                OPENSSL_cleanse(bgp_chunk_buf.data(), bgp_chunk_buf.size());
                if (ws == CarrierWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                st->payload_tx_records.fetch_add(1, std::memory_order_relaxed);
                uplink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
                continue;
            }

            if (!data_batch.empty()) {
                batch_views.clear();
                uint64_t logical_ip_pkts = 0;
                for (const auto& rec : data_batch) {
                    batch_views.push_back(LogicalRecordView{rec.kind, rec.body});
                    if (rec.kind == kRecordIpv4 || rec.kind == kRecordIpv6 ||
                        (rec.kind == kRecordRelData && rec.body.size() >= kRelHeaderBytes &&
                         (rec.body[15] & kRelFlagDuplicateCopy) == 0)) {
                        ++logical_ip_pkts;
                    }
                }

                size_t wire_bytes = 0;
                size_t consumed_n = 0;
                {
                    ScopedWriteTracker wt(st->active_write_since_ns);
                    const CarrierWriteStatus ws = st->carrier->send_batch(
                        *st->io, batch_views, &wire_bytes, err, &consumed_n);
                    if (ws == CarrierWriteStatus::Error) {
                        st->request_close();
                        break;
                    }
                }
                st->payload_tx_records.fetch_add(data_batch.size(), std::memory_order_relaxed);
                uplink_bytes_counter_->fetch_add(wire_bytes, std::memory_order_relaxed);
                if (logical_ip_pkts > 0) {
                    tx_packets_.fetch_add(logical_ip_pkts, std::memory_order_relaxed);
                }

                if (st->carrier) {
                    if (st->carrier->hard_frame_limit_reached()) {
                        st->request_close();
                        break;
                    }
                    if (st->carrier->soft_frame_limit_reached()) {
                        trigger_soft_rekey(st);
                    }
                }
            }
        }
    }

    void run_slot_rx(const std::shared_ptr<SlotStream>& st) {
        std::string err;
        uint8_t kind = 0;
        std::vector<uint8_t> body;

        while (!stopped_.load(std::memory_order_acquire) &&
               !st->closed.load(std::memory_order_acquire)) {
            if (!receive_raw_logical_record(*st->io, *st->carrier, kind, body, err)) {
                break;
            }

            if (!dispatch_inbound_record(st, kind, body)) {
                break;
            }

            if (st->carrier) {
                if (st->carrier->hard_frame_limit_reached()) {
                    break;
                }
                if (st->carrier->soft_frame_limit_reached()) {
                    trigger_soft_rekey(st);
                }
            }
        }
    }

    void trigger_soft_rekey(const std::shared_ptr<SlotStream>& st) {
        bool send_replace = false;
        bool wake_dialer = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (slots_[st->slot] != st) return;
            if (spec_.mode == LinkMode::Dial) {
                if (!slot_replace_requested_[st->slot]) {
                    slot_replace_requested_[st->slot] = true;
                    wake_dialer = true;
                }
            } else {
                if (!st->replace_sent) {
                    st->replace_sent = true;
                    send_replace = true;
                }
            }
        }
        if (send_replace) {
            (void)st->enqueue_control(kRecordReplace, {});
        }
        if (wake_dialer) {
            dialer_cv_.notify_all();
        }
    }

    bool dispatch_inbound_record(const std::shared_ptr<SlotStream>& st,
                                 uint8_t kind,
                                 const std::vector<uint8_t>& body) {
        switch (kind) {
            case kRecordPing: {
                if (body.size() != 8) return false;
                // Echo PONG on the exact same stream and generation.
                (void)st->enqueue_control(kRecordPong, body);
                return true;
            }
            case kRecordPong: {
                if (body.size() != 8) return false;
                const uint64_t tok = read_be64(body.data());
                const int64_t now = now_ns();
                std::lock_guard<std::mutex> lock(mu_);
                if (slots_[st->slot] != st) return true;
                if (st->probe_in_flight && st->pending_probe_token == tok) {
                    const int64_t ref_sent =
                        (st->pending_probe_sent_ns > 0)
                            ? st->pending_probe_sent_ns
                            : ((st->pending_probe_wire_start_ns > 0)
                                   ? st->pending_probe_wire_start_ns
                                   : st->pending_probe_queued_ns);
                    const uint32_t sample_us = static_cast<uint32_t>(
                        std::max<int64_t>(1, (now - ref_sent) / 1000));
                    st->probe_in_flight = false;
                    // Account for our own probe's PONG so idle cadence does not mistake
                    // the PONG reply for fresh inbound user traffic.
                    st->last_probe_check_rx_ns = st->last_rx_authenticated_ns();
                    st->srtt_us =
                        (st->srtt_us == 0) ? sample_us : ((st->srtt_us * 7 + sample_us) / 8);
                    recompute_sharing_and_rtt_locked();
                }
                return true;
            }
            case kRecordReplace: {
                if (!body.empty()) return false;
                if (spec_.mode == LinkMode::Dial) {
                    bool wake = false;
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        if (slots_[st->slot] == st && !slot_replace_requested_[st->slot]) {
                            slot_replace_requested_[st->slot] = true;
                            wake = true;
                        }
                    }
                    if (wake) dialer_cv_.notify_all();
                }
                return true;
            }
            case kRecordBgpData: {
                if (st->slot != 0) return false;
                if (body.size() < 9 || body.size() > 8 + kMaxBgpRecordPayload) return false;
                const uint64_t offset = read_be64(body.data());
                const size_t nbytes = body.size() - 8;

                bool accepted = false;
                bool retired = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (slots_[0] != st) {
                        retired = true;
                    } else {
                        const size_t queued = static_cast<size_t>(rx_next_ - rx_read_offset_);
                        if (offset != rx_next_ || queued + nbytes > kBgpRxQueueCapacity) {
                            accepted = false;
                        } else {
                            for (size_t i = 0; i < nbytes; ++i) {
                                bgp_rx_ring_[(rx_next_ + i) & (kBgpRxQueueCapacity - 1)] =
                                    body[8 + i];
                            }
                            rx_next_ += nbytes;
                            accepted = true;
                            maybe_enqueue_bgp_ack_locked(st, /*force_current=*/false);
                        }
                    }
                }
                if (retired) return false;
                if (!accepted) return false;

                fire_bgp_event();
                return true;
            }
            case kRecordBgpAck: {
                if (st->slot != 0 || body.size() != 8) return false;
                const uint64_t ack_off = read_be64(body.data());
                bool valid = false;
                bool freed_space = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (slots_[0] != st) return false;
                    // Reject acknowledgements outside `[tx_acked_, tx_sent_]`.
                    if (ack_off >= tx_acked_ && ack_off <= tx_sent_) {
                        valid = true;
                        if (ack_off > tx_base_) {
                            for (uint64_t p = tx_base_; p < ack_off; ++p) {
                                bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                            }
                            tx_base_ = ack_off;
                        }
                        if (ack_off > tx_acked_) {
                            tx_acked_ = ack_off;
                            freed_space = true;
                        }
                    }
                }
                if (!valid) return false;
                if (freed_space) fire_bgp_event();
                return true;
            }
            case kRecordIpv4:
            case kRecordIpv6: {
                uint16_t cur_mtu = 0;
                bool allowed_slot = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (!has_session_) return false;
                    // Delayed frames from a retired generation are ignored cleanly.
                    if (slots_[st->slot] != st) return false;
                    cur_mtu = negotiated_mtu_;
                    allowed_slot = (negotiated_count_ == 0)
                                       ? (st->slot == 0)
                                       : (st->slot >= 1 && st->slot <= negotiated_count_);
                }
                if (!allowed_slot) return false;
                if (validate_ip_packet(body, cur_mtu) != kind) return false;
                rx_packets_.fetch_add(1, std::memory_order_relaxed);
                fire_packet_sink(body);
                return true;
            }
            case kRecordRelData:
            case kRecordRelParity: {
                uint16_t cur_mtu = 0;
                bool allowed_slot = false;
                bool rel_active = false;
                uint64_t slot_rel_epoch = 0;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (!has_session_) return false;
                    if (slots_[st->slot] != st || st->rel_epoch != active_rel_epoch_) return false;
                    rel_active = negotiated_reliability_;
                    cur_mtu = negotiated_mtu_;
                    slot_rel_epoch = st->rel_epoch;
                    allowed_slot = (negotiated_count_ == 0)
                                       ? (st->slot == 0)
                                       : (st->slot >= 1 && st->slot <= negotiated_count_);
                }
                if (!rel_active || !allowed_slot || !rel_receiver_) return false;
                return (kind == kRecordRelData)
                           ? rel_receiver_->on_rel_data(body, cur_mtu, slot_rel_epoch)
                           : rel_receiver_->on_rel_parity(body, cur_mtu, slot_rel_epoch);
            }
            default:
                // Repeated OPEN/ATTACH or unknown record kind after binding terminates stream.
                return false;
        }
    }

    void on_slot_stream_exited(const std::shared_ptr<SlotStream>& st) {
        if (stopped_.load(std::memory_order_acquire)) return;

        std::vector<std::shared_ptr<SlotStream>> extra_to_close;
        std::optional<LinkMetrics> state_snap;
        bool bgp_closed_event = false;
        bool wake_dialer = false;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (slots_[st->slot] != st) {
                // Already superseded by a newer generation; ignore retired callback.
                return;
            }

            slots_[st->slot].reset();
            slot_replace_requested_[st->slot] = false;
            rescue_or_drop_leftover_locked(st);

            if (!has_session_) return;

            if (st->slot == 0) {
                // Control slot 0 closed!
                // 1) If still in Binding (`count > 0`, never attached any data slot),
                //    expire the unconfirmed opening immediately (`Binding -> Down`).
                // 2) If `count > 0` and zero data slots remain (`NoData`), transition to `Down`.
                // 3) If `fast_failover_ms == 0`, grace is 0 -> transition immediately to `Down`.
                uint16_t live_data = 0;
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        ++live_data;
                    }
                }
                const bool unconfirmed_opening = (negotiated_count_ > 0 && !ever_had_data_slot_);
                const bool multi_no_data = (negotiated_count_ > 0 && live_data == 0);

                if (unconfirmed_opening || multi_no_data || cfg_.fast_failover_ms == 0) {
                    tear_down_session_locked(extra_to_close, state_snap);
                    bgp_closed_event = true;
                } else {
                    // Enter `Recovering`: deadline starts on the first failure and retries never extend it.
                    if (recovering_deadline_ns_ == 0) {
                        recovering_deadline_ns_ =
                            now_ns() + int64_t(cfg_.fast_failover_ms) * kMsToNs;
                    }
                    update_health_state_locked(state_snap);
                }
                wake_dialer = true;
            } else {
                // Dedicated data slot `1..count` closed.
                uint16_t live_data = 0;
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (slots_[s] && !slots_[s]->closed.load(std::memory_order_relaxed)) {
                        ++live_data;
                    }
                }
                const bool ctrl_alive =
                    (slots_[0] != nullptr && !slots_[0]->closed.load(std::memory_order_relaxed));
                if (!ctrl_alive && live_data == 0) {
                    // `Recovering --> Down : grace expires or no data remains`.
                    tear_down_session_locked(extra_to_close, state_snap);
                    bgp_closed_event = true;
                } else {
                    update_health_state_locked(state_snap);
                }
                wake_dialer = true;
            }
        }

        for (auto& s : extra_to_close) {
            s->request_close();
        }
        if (wake_dialer) {
            dialer_cv_.notify_all();
        }
        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (bgp_closed_event) {
            fire_bgp_event();
        }
    }

    // --------------------------------------------------------- Listener ---

    void acceptor_loop() {
        while (!stopped_.load(std::memory_order_acquire)) {
            if (spec_.accept) {
                std::string aerr;
                std::shared_ptr<InboundStream> io = spec_.accept(aerr);
                if (!io) {
                    if (stopped_.load(std::memory_order_acquire)) break;
                    continue;
                }
                const int pfd = io->splice_read_fd();
                if (!cfg_.allow_from_cidrs.empty() &&
                    (pfd < 0 || !peer_socket_matches_allow_from(pfd, cfg_.allow_from_cidrs))) {
                    if (pfd >= 0) {
                        linger lg{1, 0};
                        (void)::setsockopt(pfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                    }
                    io->abort();
                    continue;
                }
                std::optional<PeerIpKey> peer_ip_key;
                if (!try_acquire_pending_handshake(pfd, peer_ip_key)) {
                    io->abort();
                    continue;
                }
                if (cfg_.effective_streams == 0) {
                    apply_single_stream_lowat(io->splice_write_fd());
                }
                const uint64_t watch_id =
                    register_candidate_watch(io, now_ns() + kHandshakeDeadlineNs);
                spawn_worker([this, io = std::move(io), watch_id, peer_ip_key]() {
                    handle_listener_candidate(io, watch_id, peer_ip_key);
                });
                continue;
            }

            int client_fd = accept_client(listener_fd_, stop_pipe_);
            if (client_fd < 0) break;

            if (!cfg_.allow_from_cidrs.empty() &&
                !peer_socket_matches_allow_from(client_fd, cfg_.allow_from_cidrs)) {
                linger lg{1, 0};
                (void)::setsockopt(client_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
                ::close(client_fd);
                continue;
            }

            std::optional<PeerIpKey> peer_ip_key;
            if (!try_acquire_pending_handshake(client_fd, peer_ip_key)) {
                ::close(client_fd);
                continue;
            }

            const bool lowat = (cfg_.effective_streams == 0);
            auto io = std::make_shared<NitrogenSocketStream>(client_fd, lowat);
            const uint64_t watch_id = register_candidate_watch(io, now_ns() + kHandshakeDeadlineNs);

            spawn_worker([this, io = std::move(io), watch_id, peer_ip_key]() {
                handle_listener_candidate(io, watch_id, peer_ip_key);
            });
        }
    }

    void handle_listener_candidate(const std::shared_ptr<InboundStream>& io,
                                   uint64_t watch_id,
                                   const std::optional<PeerIpKey>& peer_ip_key) {
        struct PendingGuard {
            NitrogenPeerLink* self;
            uint64_t wid;
            std::optional<PeerIpKey> ip_key;
            bool active{true};
            void release() noexcept {
                if (active) {
                    active = false;
                    self->unregister_candidate_watch(wid);
                    self->release_pending_handshake(ip_key);
                }
            }
            ~PendingGuard() { release(); }
        } guard{this, watch_id, peer_ip_key};

        std::string err;
        auto carrier_sess = std::make_unique<CarrierSession>();
        if (!carrier_server_handshake(cfg_.carrier, *io, *carrier_sess, err)) {
            io->abort();
            return;
        }

        // First authenticated record must be `01 OPEN` or `03 ATTACH`.
        uint8_t first_kind = 0;
        std::vector<uint8_t> first_body;
        if (!receive_raw_logical_record(*io, *carrier_sess, first_kind, first_body, err)) {
            io->abort();
            return;
        }

        std::shared_ptr<SlotStream> bound_stream;
        std::vector<std::shared_ptr<SlotStream>> to_retire;
        std::optional<LinkMetrics> state_snap;
        bool fire_bgp = false;

        // Serialize admission/cutover across concurrent candidates.
        {
            std::lock_guard<std::mutex> adm_lock(admission_mu_);
            if (stopped_.load(std::memory_order_acquire)) {
                io->abort();
                return;
            }

            if (first_kind == kRecordOpen) {
                if (first_body.size() != 3 && first_body.size() != 4) {
                    io->abort();
                    return;
                }
                const uint8_t dialer_count = first_body[0];
                const uint16_t dialer_mtu = read_be16(first_body.data() + 1);
                const bool extended_open = (first_body.size() == 4);
                const uint8_t dialer_flags = extended_open ? first_body[3] : 0;
                const uint8_t ack_flags =
                    static_cast<uint8_t>(dialer_flags & kOpenFlagReliabilityV1);
                if (dialer_count > kMaxDataSlots || dialer_mtu < kMinLinkMtu ||
                    dialer_mtu > kMaxLinkMtu) {
                    io->abort();
                    return;
                }

                std::array<uint8_t, 16> new_sid{};
                (void)RAND_bytes(new_sid.data(), new_sid.size());
                const uint8_t neg_count = std::min(dialer_count, cfg_.effective_streams);
                const uint16_t neg_mtu = std::min(dialer_mtu, cfg_.mtu);

                {
                    std::lock_guard<std::mutex> lock(mu_);
                    // A new OPEN cannot displace an active session whose control stream is live.
                    if (has_session_ && slots_[0] != nullptr &&
                        !slots_[0]->closed.load(std::memory_order_relaxed)) {
                        io->abort();
                        return;
                    }
                }

                uint8_t ok_body[20];
                std::memcpy(ok_body, new_sid.data(), 16);
                ok_body[16] = neg_count;
                write_be16(ok_body + 17, neg_mtu);
                ok_body[19] = ack_flags;
                const size_t ok_len = extended_open ? 20 : 19;
                if (!send_raw_control_record(*io, *carrier_sess, kRecordOpenOk,
                                             std::span<const uint8_t>(ok_body, ok_len), err)) {
                    io->abort();
                    return;
                }

                const bool rel_negotiated = (ack_flags & kOpenFlagReliabilityV1) != 0;
                uint64_t new_rel_epoch = 0;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) ||
                        (has_session_ && slots_[0] != nullptr &&
                         !slots_[0]->closed.load(std::memory_order_relaxed))) {
                        io->abort();
                        return;
                    }
                    if (has_session_) {
                        // Peer restarted while we were in `Recovering`: tear down old session
                        // slots BEFORE resetting the reliability engine so old slot readers
                        // cannot inject high-`seq` packets into the freshly reset receiver.
                        tear_down_session_locked(to_retire, state_snap);
                    }
                    new_rel_epoch = ++active_rel_epoch_;
                }
                for (auto& old_s : to_retire) {
                    old_s->request_close();
                }
                to_retire.clear();

                if (rel_sender_) rel_sender_->reset_session(new_rel_epoch);
                if (rel_receiver_) rel_receiver_->reset_session(neg_mtu, new_rel_epoch);

                bound_stream =
                    make_bound_slot_stream(0, 0, new_rel_epoch, /*single_stream_lowat=*/(neg_count == 0),
                                           CarrierSharing::Dedicated, std::string(), io,
                                           std::move(carrier_sess));
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed)) {
                        io->abort();
                        return;
                    }
                    has_session_ = true;
                    negotiated_reliability_ = rel_negotiated;
                    active_sid_ = new_sid;
                    negotiated_count_ = neg_count;
                    negotiated_mtu_ = neg_mtu;
                    ever_had_data_slot_ = (neg_count == 0);
                    opening_deadline_ns_ = (neg_count > 0) ? (now_ns() + kOpeningDeadlineNs) : 0;
                    recovering_deadline_ns_ = 0;

                    slot_highest_gen_.fill(0);
                    slot_had_bound_.fill(false);
                    slot_had_bound_[0] = true;
                    slots_[0] = bound_stream;

                    tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
                    rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
                    session_epoch_.fetch_add(1, std::memory_order_acq_rel);
                    session_open_.store(true, std::memory_order_release);
                    update_health_state_locked(state_snap);
                    fire_bgp = true;
                }
            } else if (first_kind == kRecordAttach) {
                if (first_body.size() != 33) {
                    io->abort();
                    return;
                }
                const uint8_t* req_sid = first_body.data();
                const uint8_t slot = first_body[16];
                const uint64_t gen = read_be64(first_body.data() + 17);
                const uint64_t peer_rx_next = read_be64(first_body.data() + 25);

                if (slot > 0 && peer_rx_next != 0) {
                    io->abort();
                    return;
                }

                uint64_t local_rx_snapshot = 0;
                uint64_t cur_rel_epoch = 0;
                bool single_lowat = false;
                bool impossible_offset = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                        CRYPTO_memcmp(req_sid, active_sid_.data(), 16) != 0) {
                        io->abort();
                        return;
                    }
                    if (slot > 0 && (negotiated_count_ == 0 || slot > negotiated_count_)) {
                        io->abort();
                        return;
                    }
                    if (gen == 0 || gen <= slot_highest_gen_[slot]) {
                        io->abort();
                        return;
                    }
                    cur_rel_epoch = active_rel_epoch_;
                    single_lowat = (negotiated_count_ == 0);

                    if (slot == 0) {
                        // Fence old slot 0 before validating and snapshotting offsets.
                        if (slots_[0]) {
                            to_retire.push_back(std::move(slots_[0]));
                        }
                        if (peer_rx_next < tx_base_ || peer_rx_next < tx_acked_ ||
                            peer_rx_next > tx_next_) {
                            impossible_offset = true;
                            tear_down_session_locked(to_retire, state_snap);
                            fire_bgp = true;
                        } else {
                            for (uint64_t p = tx_base_; p < peer_rx_next; ++p) {
                                bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                            }
                            tx_base_ = peer_rx_next;
                            tx_sent_ = peer_rx_next;
                            local_rx_snapshot = rx_next_;
                        }
                    }
                }

                for (auto& old_s : to_retire) {
                    old_s->request_close();
                }
                to_retire.clear();

                if (impossible_offset) {
                    io->abort();
                    if (state_snap.has_value()) fire_state_callback(*state_snap);
                    if (fire_bgp) fire_bgp_event();
                    return;
                }

                uint8_t ok_body[33];
                std::memcpy(ok_body, req_sid, 16);
                ok_body[16] = slot;
                write_be64(ok_body + 17, gen);
                write_be64(ok_body + 25, (slot == 0) ? local_rx_snapshot : 0ULL);
                if (!send_raw_control_record(*io, *carrier_sess, kRecordAttachOk, ok_body, err)) {
                    io->abort();
                    // If we fenced slot 0 and ATTACH_OK write failed, start recovery grace.
                    if (slot == 0) {
                        std::lock_guard<std::mutex> lock(mu_);
                        if (has_session_ && !slots_[0]) {
                            if (cfg_.fast_failover_ms == 0) {
                                tear_down_session_locked(to_retire, state_snap);
                                fire_bgp = true;
                            } else {
                                if (recovering_deadline_ns_ == 0) {
                                    recovering_deadline_ns_ =
                                        now_ns() + int64_t(cfg_.fast_failover_ms) * kMsToNs;
                                }
                                update_health_state_locked(state_snap);
                            }
                        }
                    }
                    for (auto& old_s : to_retire) old_s->request_close();
                    if (state_snap.has_value()) fire_state_callback(*state_snap);
                    if (fire_bgp) fire_bgp_event();
                    return;
                }

                bound_stream = make_bound_slot_stream(slot, gen, cur_rel_epoch, single_lowat,
                                                      CarrierSharing::Dedicated, std::string(), io,
                                                      std::move(carrier_sess));
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (stopping_ || stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                        CRYPTO_memcmp(req_sid, active_sid_.data(), 16) != 0) {
                        io->abort();
                        return;
                    }
                    std::shared_ptr<SlotStream> prev_slot = std::move(slots_[slot]);
                    if (slot_had_bound_[slot]) {
                        slot_rebinds_.fetch_add(1, std::memory_order_relaxed);
                    }
                    slot_had_bound_[slot] = true;
                    slot_highest_gen_[slot] = gen;
                    slots_[slot] = bound_stream;
                    if (prev_slot) {
                        rescue_or_drop_leftover_locked(prev_slot);
                        to_retire.push_back(std::move(prev_slot));
                    }
                    if (slot == 0) {
                        recovering_deadline_ns_ = 0;
                        maybe_enqueue_bgp_ack_locked(bound_stream, /*force_current=*/true);
                        if (tx_sent_ < tx_next_) {
                            bound_stream->notify_bgp_tx();
                        }
                    }
                    update_health_state_locked(state_snap);
                }
            } else {
                io->abort();
                return;
            }
        }

        guard.release();

        for (auto& old_s : to_retire) {
            old_s->request_close();
        }
        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (fire_bgp) {
            fire_bgp_event();
        }

        if (bound_stream) {
            run_slot_stream(std::move(bound_stream));
        }
    }

    // ----------------------------------------------------------- Dialer ---

    DialedLinkStream dial_stream_once(const std::string& pinned_ep, std::string& error) {
        if (spec_.dial) {
            DialedLinkStream d = spec_.dial(pinned_ep, error);
            if (d.stream && cfg_.effective_streams == 0) {
                apply_single_stream_lowat(d.stream->splice_write_fd());
            }
            return d;
        }
        return dial_fallback_direct_tcp(spec_.address, spec_.port,
                                        /*single_stream_lowat=*/(cfg_.effective_streams == 0),
                                        stop_pipe_, error);
    }

    void sleep_dialer_ms(int64_t ms) {
        if (ms <= 0 || stopped_.load(std::memory_order_acquire)) return;
        std::unique_lock<std::mutex> lock(dialer_wait_mu_);
        dialer_cv_.wait_for(lock, std::chrono::milliseconds(ms),
                            [this]() { return stopped_.load(std::memory_order_relaxed); });
    }

    void dialer_loop() {
        int64_t backoff_ms = 50;

        while (!stopped_.load(std::memory_order_acquire)) {
            bool session_exists = false;
            bool need_slot0 = false;
            uint8_t target_data_slot = 0;
            std::string pinned_ep;

            {
                std::lock_guard<std::mutex> lock(mu_);
                session_exists = has_session_;
                pinned_ep = pinned_endpoint_;
                if (session_exists) {
                    if (!slots_[0] || slots_[0]->closed.load(std::memory_order_relaxed) ||
                        slot_replace_requested_[0]) {
                        need_slot0 = true;
                    } else if (negotiated_count_ > 0) {
                        for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                            if (!slots_[s] || slots_[s]->closed.load(std::memory_order_relaxed) ||
                                slot_replace_requested_[s]) {
                                target_data_slot = s;
                                break;
                            }
                        }
                    }
                }
            }

            if (!session_exists) {
                if (dial_and_open_new_session()) {
                    backoff_ms = 50;
                    continue;
                }
                const int64_t wait_ns = jitter_25pct_ns(backoff_ms * kMsToNs);
                sleep_dialer_ms(std::max<int64_t>(5, wait_ns / kMsToNs));
                backoff_ms = std::min<int64_t>(5000, backoff_ms * 2);
                continue;
            }

            if (need_slot0) {
                if (dial_and_attach_slot(0, pinned_ep)) {
                    backoff_ms = 50;
                    continue;
                }
                // Keep recovery retries brisk inside `fast_failover_ms`.
                int64_t cap_ms = backoff_ms;
                if (cfg_.fast_failover_ms > 0) {
                    cap_ms = std::min<int64_t>(
                        backoff_ms, std::max<int64_t>(20, cfg_.fast_failover_ms / 6));
                }
                sleep_dialer_ms(cap_ms);
                backoff_ms = std::min<int64_t>(5000, backoff_ms * 2);
                continue;
            }

            if (target_data_slot >= 1) {
                if (dial_and_attach_slot(target_data_slot, pinned_ep)) {
                    backoff_ms = 50;
                    continue;
                }
                sleep_dialer_ms(std::min<int64_t>(1000, backoff_ms));
                backoff_ms = std::min<int64_t>(5000, backoff_ms * 2);
                continue;
            }

            // All configured slots are bound and healthy; wait for work.
            backoff_ms = 50;
            std::unique_lock<std::mutex> wlock(dialer_wait_mu_);
            dialer_cv_.wait_for(wlock, std::chrono::milliseconds(100), [this]() {
                if (stopped_.load(std::memory_order_relaxed)) return true;
                std::lock_guard<std::mutex> lock(mu_);
                if (!has_session_) return true;
                if (!slots_[0] || slots_[0]->closed.load(std::memory_order_relaxed) ||
                    slot_replace_requested_[0]) {
                    return true;
                }
                for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                    if (!slots_[s] || slots_[s]->closed.load(std::memory_order_relaxed) ||
                        slot_replace_requested_[s]) {
                        return true;
                    }
                }
                return false;
            });
        }
    }

    DialedLinkStream dial_slot_with_policy(uint8_t slot,
                                           const std::string& session_pinned_ep,
                                           std::string& error) {
        const bool stripe_active =
            cfg_.reliability.enabled && cfg_.reliability.stripe_landings &&
            spec_.via_endpoints.size() >= 2;
        if (!stripe_active) {
            return dial_stream_once(session_pinned_ep, error);
        }

        const int64_t now = now_ns();
        std::vector<std::string> healthy_order;
        std::vector<std::string> cooled_order;
        const size_t n = spec_.via_endpoints.size();
        healthy_order.reserve(n);
        cooled_order.reserve(n);

        {
            std::lock_guard<std::mutex> lock(mu_);
            auto push_ep = [&](const std::string& ep) {
                if (ep.empty()) return;
                if (std::find(healthy_order.begin(), healthy_order.end(), ep) !=
                        healthy_order.end() ||
                    std::find(cooled_order.begin(), cooled_order.end(), ep) !=
                        cooled_order.end()) {
                    return;
                }
                const auto it = endpoint_cooldown_until_ns_.find(ep);
                if (it != endpoint_cooldown_until_ns_.end() && now < it->second) {
                    cooled_order.push_back(ep);
                } else {
                    healthy_order.push_back(ep);
                }
            };

            if (slot == 0 && !session_pinned_ep.empty()) {
                push_ep(session_pinned_ep);
            }
            const size_t start_idx = (slot >= 1) ? (size_t(slot - 1) % n) : 0;
            for (size_t i = 0; i < n; ++i) {
                push_ep(spec_.via_endpoints[(start_idx + i) % n]);
            }
        }

        auto try_list = [&](const std::vector<std::string>& list) -> DialedLinkStream {
            for (const auto& ep : list) {
                DialedLinkStream d = dial_stream_once(ep, error);
                if (d.stream) {
                    if (d.endpoint_name.empty()) d.endpoint_name = ep;
                    std::lock_guard<std::mutex> lock(mu_);
                    endpoint_cooldown_until_ns_.erase(ep);
                    return d;
                }
                std::lock_guard<std::mutex> lock(mu_);
                endpoint_cooldown_until_ns_[ep] = now_ns() + kEndpointCooldownNs;
            }
            return {};
        };

        if (DialedLinkStream ok = try_list(healthy_order); ok.stream) {
            return ok;
        }
        return try_list(cooled_order);
    }

    bool dial_and_open_new_session() {
        std::string err;
        DialedLinkStream dialed = dial_slot_with_policy(0, /*session_pinned_ep=*/"", err);
        if (!dialed.stream) return false;

        const uint64_t watch_id =
            register_candidate_watch(dialed.stream, now_ns() + kHandshakeDeadlineNs);
        struct WatchGuard {
            NitrogenPeerLink* self;
            uint64_t id;
            bool active{true};
            void release() noexcept {
                if (active) {
                    active = false;
                    self->unregister_candidate_watch(id);
                }
            }
            ~WatchGuard() { release(); }
        } guard{this, watch_id};

        auto carrier_sess = std::make_unique<CarrierSession>();
        if (!carrier_client_handshake(cfg_.carrier, *dialed.stream, *carrier_sess, err)) {
            dialed.stream->abort();
            return false;
        }

        uint8_t open_body[4];
        open_body[0] = cfg_.effective_streams;
        write_be16(open_body + 1, cfg_.mtu);
        open_body[3] = kOpenFlagReliabilityV1;
        const size_t open_len = cfg_.reliability.enabled ? 4 : 3;
        if (!send_raw_control_record(*dialed.stream, *carrier_sess, kRecordOpen,
                                     std::span<const uint8_t>(open_body, open_len), err)) {
            dialed.stream->abort();
            return false;
        }

        uint8_t resp_kind = 0;
        std::vector<uint8_t> resp_body;
        if (!receive_raw_logical_record(*dialed.stream, *carrier_sess, resp_kind, resp_body, err) ||
            resp_kind != kRecordOpenOk ||
            (resp_body.size() != 19 && resp_body.size() != 20) ||
            (!cfg_.reliability.enabled && resp_body.size() != 19)) {
            dialed.stream->abort();
            return false;
        }

        std::array<uint8_t, 16> sid{};
        std::memcpy(sid.data(), resp_body.data(), 16);
        const uint8_t neg_count = resp_body[16];
        const uint16_t neg_mtu = read_be16(resp_body.data() + 17);
        const uint8_t ack_flags = (resp_body.size() == 20) ? resp_body[19] : 0;
        if (neg_count > cfg_.effective_streams ||
            (cfg_.effective_streams == 0 && neg_count != 0) || neg_mtu < kMinLinkMtu ||
            neg_mtu > cfg_.mtu) {
            dialed.stream->abort();
            return false;
        }

        const bool rel_negotiated =
            cfg_.reliability.enabled && ((ack_flags & kOpenFlagReliabilityV1) != 0);
        uint64_t new_rel_epoch = 0;
        std::vector<std::shared_ptr<SlotStream>> stale_to_close;
        std::optional<LinkMetrics> state_snap;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed)) {
                dialed.stream->abort();
                return false;
            }
            if (has_session_) {
                tear_down_session_locked(stale_to_close, state_snap);
            }
            new_rel_epoch = ++active_rel_epoch_;
        }
        for (auto& s : stale_to_close) {
            s->request_close();
        }
        stale_to_close.clear();

        if (rel_sender_) rel_sender_->reset_session(new_rel_epoch);
        if (rel_receiver_) rel_receiver_->reset_session(neg_mtu, new_rel_epoch);

        auto bound_stream = make_bound_slot_stream(
            0, 0, new_rel_epoch, /*single_stream_lowat=*/(neg_count == 0), dialed.sharing,
            dialed.endpoint_name, dialed.stream, std::move(carrier_sess));
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed)) {
                dialed.stream->abort();
                return false;
            }
            has_session_ = true;
            negotiated_reliability_ = rel_negotiated;
            active_sid_ = sid;
            pinned_endpoint_ = dialed.endpoint_name;
            negotiated_count_ = neg_count;
            negotiated_mtu_ = neg_mtu;
            ever_had_data_slot_ = (neg_count == 0);
            opening_deadline_ns_ = (neg_count > 0) ? (now_ns() + kOpeningDeadlineNs) : 0;
            recovering_deadline_ns_ = 0;

            slot_highest_gen_.fill(0);
            slot_next_dial_gen_.fill(0);
            slot_had_bound_.fill(false);
            slot_replace_requested_.fill(false);
            slot_had_bound_[0] = true;
            slots_[0] = bound_stream;

            tx_acked_ = tx_base_ = tx_next_ = tx_sent_ = 0;
            rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
            session_epoch_.fetch_add(1, std::memory_order_acq_rel);
            session_open_.store(true, std::memory_order_release);
            update_health_state_locked(state_snap);
        }

        guard.release();
        spawn_worker([this, bs = std::move(bound_stream)]() mutable {
            run_slot_stream(std::move(bs));
        });

        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        fire_bgp_event();
        return true;
    }

    bool dial_and_attach_slot(uint8_t slot, const std::string& pinned_ep) {
        std::array<uint8_t, 16> sid{};
        uint64_t gen = 0;
        std::shared_ptr<SlotStream> draining_incumbent;
        std::vector<std::shared_ptr<SlotStream>> exhausted_to_close;
        std::optional<LinkMetrics> exhausted_snap;
        bool gen_exhausted = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_) return false;
            if (slot > 0 && (negotiated_count_ == 0 || slot > negotiated_count_)) return false;
            if (slot_next_dial_gen_[slot] == UINT64_MAX) {
                // Generation counter exhaustion ends the session; never wrap.
                tear_down_session_locked(exhausted_to_close, exhausted_snap);
                gen_exhausted = true;
            } else {
                gen = ++slot_next_dial_gen_[slot];
                sid = active_sid_;

                // During planned data-slot replacement, stop assigning new flows to the old
                // writer while the candidate completes its handshake so queued packets drain.
                if (slot >= 1 && slots_[slot] &&
                    !slots_[slot]->closed.load(std::memory_order_relaxed)) {
                    draining_incumbent = slots_[slot];
                    draining_incumbent->draining.store(true, std::memory_order_relaxed);
                }
            }
        }
        if (gen_exhausted) {
            for (auto& s : exhausted_to_close) s->request_close();
            if (exhausted_snap.has_value()) fire_state_callback(*exhausted_snap);
            fire_bgp_event();
            return false;
        }

        auto restore_draining = [&]() noexcept {
            if (draining_incumbent) {
                draining_incumbent->draining.store(false, std::memory_order_relaxed);
            }
        };

        std::string err;
        DialedLinkStream dialed = dial_slot_with_policy(slot, pinned_ep, err);
        if (!dialed.stream) {
            restore_draining();
            return false;
        }

        const uint64_t watch_id =
            register_candidate_watch(dialed.stream, now_ns() + kHandshakeDeadlineNs);
        struct WatchGuard {
            NitrogenPeerLink* self;
            uint64_t id;
            bool active{true};
            void release() noexcept {
                if (active) {
                    active = false;
                    self->unregister_candidate_watch(id);
                }
            }
            ~WatchGuard() { release(); }
        } guard{this, watch_id};

        auto carrier_sess = std::make_unique<CarrierSession>();
        if (!carrier_client_handshake(cfg_.carrier, *dialed.stream, *carrier_sess, err)) {
            restore_draining();
            dialed.stream->abort();
            return false;
        }

        // For slot 0 replacement, fence the old slot-0 stream at a record boundary
        // before snapshotting `rx_next_`.
        uint64_t my_rx_snapshot = 0;
        std::shared_ptr<SlotStream> old_slot0;
        if (slot == 0) {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) {
                dialed.stream->abort();
                return false;
            }
            if (slots_[0]) {
                old_slot0 = std::move(slots_[0]);
            }
            my_rx_snapshot = rx_next_;
        }
        if (old_slot0) {
            old_slot0->request_close();
        }

        uint8_t attach_body[33];
        std::memcpy(attach_body, sid.data(), 16);
        attach_body[16] = slot;
        write_be64(attach_body + 17, gen);
        write_be64(attach_body + 25, (slot == 0) ? my_rx_snapshot : 0ULL);

        if (!send_raw_control_record(*dialed.stream, *carrier_sess, kRecordAttach, attach_body,
                                     err)) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid);
            return false;
        }

        uint8_t resp_kind = 0;
        std::vector<uint8_t> resp_body;
        if (!receive_raw_logical_record(*dialed.stream, *carrier_sess, resp_kind, resp_body, err) ||
            resp_kind != kRecordAttachOk || resp_body.size() != 33) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid);
            return false;
        }

        const uint8_t r_slot = resp_body[16];
        const uint64_t r_gen = read_be64(resp_body.data() + 17);
        const uint64_t peer_rx_next = read_be64(resp_body.data() + 25);
        if (CRYPTO_memcmp(resp_body.data(), sid.data(), 16) != 0 || r_slot != slot ||
            r_gen != gen || (slot > 0 && peer_rx_next != 0)) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid);
            return false;
        }

        uint64_t cur_rel_epoch = 0;
        bool single_lowat = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cur_rel_epoch = active_rel_epoch_;
            single_lowat = (negotiated_count_ == 0);
        }
        auto bound_stream = make_bound_slot_stream(slot, gen, cur_rel_epoch, single_lowat,
                                                   dialed.sharing, dialed.endpoint_name,
                                                   dialed.stream, std::move(carrier_sess));

        std::vector<std::shared_ptr<SlotStream>> to_retire;
        std::optional<LinkMetrics> state_snap;
        bool fire_bgp = false;
        bool impossible_offset = false;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopping_ || stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) {
                dialed.stream->abort();
                return false;
            }

            if (slot == 0) {
                if (peer_rx_next < tx_base_ || peer_rx_next < tx_acked_ ||
                    peer_rx_next > tx_next_) {
                    impossible_offset = true;
                    tear_down_session_locked(to_retire, state_snap);
                    fire_bgp = true;
                } else {
                    for (uint64_t p = tx_base_; p < peer_rx_next; ++p) {
                        bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                    }
                    tx_base_ = peer_rx_next;
                    tx_sent_ = peer_rx_next;
                    recovering_deadline_ns_ = 0;
                    if (!dialed.endpoint_name.empty()) {
                        pinned_endpoint_ = dialed.endpoint_name;
                    }
                }
            }

            if (!impossible_offset) {
                bound_stream->rel_epoch = active_rel_epoch_;
                bound_stream->single_stream_lowat = (negotiated_count_ == 0);
                std::shared_ptr<SlotStream> prev_slot = std::move(slots_[slot]);
                if (slot_had_bound_[slot]) {
                    slot_rebinds_.fetch_add(1, std::memory_order_relaxed);
                }
                slot_had_bound_[slot] = true;
                slot_highest_gen_[slot] = gen;
                slot_replace_requested_[slot] = false;
                slots_[slot] = bound_stream;
                if (prev_slot) {
                    rescue_or_drop_leftover_locked(prev_slot);
                    to_retire.push_back(std::move(prev_slot));
                }
                if (slot == 0) {
                    maybe_enqueue_bgp_ack_locked(bound_stream, /*force_current=*/true);
                    if (tx_sent_ < tx_next_) {
                        bound_stream->notify_bgp_tx();
                    }
                }
                update_health_state_locked(state_snap);
            }
        }

        for (auto& old_s : to_retire) {
            old_s->request_close();
        }
        if (impossible_offset) {
            dialed.stream->abort();
            if (state_snap.has_value()) fire_state_callback(*state_snap);
            if (fire_bgp) fire_bgp_event();
            return false;
        }

        guard.release();
        spawn_worker([this, bs = std::move(bound_stream)]() mutable {
            run_slot_stream(std::move(bs));
        });

        if (state_snap.has_value()) {
            fire_state_callback(*state_snap);
        }
        if (fire_bgp) {
            fire_bgp_event();
        }
        return true;
    }

    void handle_failed_slot0_cutover_if_needed(uint8_t slot,
                                               const std::array<uint8_t, 16>& sid) {
        if (slot != 0) return;
        std::vector<std::shared_ptr<SlotStream>> to_close;
        std::optional<LinkMetrics> state_snap;
        bool bgp_closed = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) return;
            if (!slots_[0]) {
                if (cfg_.fast_failover_ms == 0) {
                    tear_down_session_locked(to_close, state_snap);
                    bgp_closed = true;
                } else {
                    if (recovering_deadline_ns_ == 0) {
                        recovering_deadline_ns_ =
                            now_ns() + int64_t(cfg_.fast_failover_ms) * kMsToNs;
                    }
                    update_health_state_locked(state_snap);
                }
            }
        }
        for (auto& s : to_close) s->request_close();
        if (state_snap.has_value()) fire_state_callback(*state_snap);
        if (bgp_closed) fire_bgp_event();
    }

    // ----------------------------------------- Liveness & Maintenance ---

    void maintenance_loop() {
        const int64_t probe_timeout_ns = int64_t(cfg_.probe_timeout_ms) * kMsToNs;
        const int64_t probe_interval_ns = int64_t(cfg_.probe_interval_ms) * kMsToNs;

        while (!stopped_.load(std::memory_order_acquire)) {
            {
                std::unique_lock<std::mutex> wlock(maint_wait_mu_);
                maint_cv_.wait_for(wlock, std::chrono::milliseconds(40),
                                   [this]() { return stopped_.load(std::memory_order_relaxed); });
            }
            if (stopped_.load(std::memory_order_acquire)) break;

            reap_finished_workers();
            const int64_t now = now_ns();
            const bool telemetry = telemetry_enabled_.load(std::memory_order_relaxed);

            std::vector<std::shared_ptr<InboundStream>> timed_out_candidates;
            std::vector<std::shared_ptr<SlotStream>> streams_to_close;
            std::vector<std::pair<std::shared_ptr<SlotStream>, uint64_t>> pings_to_send;
            std::vector<std::shared_ptr<SlotStream>> replaces_to_send;
            std::optional<LinkMetrics> state_snap;
            bool bgp_closed_event = false;
            bool wake_dialer = false;

            {
                std::lock_guard<std::mutex> lock(mu_);

                // 1. Enforce 10-second handshake + binding deadline on pending candidates.
                for (auto it = candidates_.begin(); it != candidates_.end();) {
                    auto io = it->io.lock();
                    if (!io) {
                        it = candidates_.erase(it);
                    } else if (now >= it->deadline_ns) {
                        timed_out_candidates.push_back(std::move(io));
                        it = candidates_.erase(it);
                    } else {
                        ++it;
                    }
                }

                // 2. Enforce 10-second opening timeout (`OPEN_OK` -> first data attachment)
                //    and `fastFailoverMs` control recovery deadline.
                if (has_session_) {
                    if (opening_deadline_ns_ > 0 && !ever_had_data_slot_ &&
                        now >= opening_deadline_ns_) {
                        tear_down_session_locked(streams_to_close, state_snap);
                        bgp_closed_event = true;
                        wake_dialer = true;
                    } else if (recovering_deadline_ns_ > 0 && !slots_[0] &&
                               now >= recovering_deadline_ns_) {
                        tear_down_session_locked(streams_to_close, state_snap);
                        bgp_closed_event = true;
                        wake_dialer = true;
                    }
                }

                // 3. Per-slot key budgets, liveness probes, and probe deadlines.
                if (has_session_) {
                    for (uint8_t s = 0; s <= negotiated_count_; ++s) {
                        auto st = slots_[s];
                        if (!st || st->closed.load(std::memory_order_relaxed)) continue;

                        // Hard key time / frame bound.
                        if (now >= st->hard_rekey_deadline_ns ||
                            (st->carrier && st->carrier->hard_frame_limit_reached())) {
                            streams_to_close.push_back(st);
                            continue;
                        }
                        // Soft key time / frame bound.
                        if (now >= st->soft_rekey_deadline_ns ||
                            (st->carrier && st->carrier->soft_frame_limit_reached())) {
                            if (spec_.mode == LinkMode::Dial) {
                                if (!slot_replace_requested_[s]) {
                                    slot_replace_requested_[s] = true;
                                    wake_dialer = true;
                                }
                            } else if (!st->replace_sent) {
                                st->replace_sent = true;
                                replaces_to_send.push_back(st);
                            }
                        }

                        // Enforce response deadline on any pending Nitrogen PING:
                        // - Advancing authenticated RX on this slot proves liveness even under
                        //   upload bufferbloat, refreshing the probe deadline.
                        // - `pending_probe_deadline_ns` is stamped only once `run_slot_tx`
                        //   actually writes the `PING` frame out onto the socket.
                        if (st->probe_in_flight) {
                            const int64_t cur_rx = st->last_rx_authenticated_ns();
                            if (cur_rx > st->pending_probe_rx_baseline_ns) {
                                st->pending_probe_rx_baseline_ns = cur_rx;
                                if (st->pending_probe_sent_ns > 0) {
                                    st->pending_probe_deadline_ns = now + probe_timeout_ns;
                                } else {
                                    st->pending_probe_queued_ns = now;
                                }
                            } else if (st->pending_probe_sent_ns > 0) {
                                if (now >= st->pending_probe_deadline_ns) {
                                    slot_stalls_.fetch_add(1, std::memory_order_relaxed);
                                    streams_to_close.push_back(st);
                                    continue;
                                }
                            } else {
                                const uint64_t cur_tx_bytes =
                                    uplink_bytes_counter_->load(std::memory_order_relaxed);
                                if (cur_tx_bytes > st->pending_probe_tx_baseline) {
                                    st->pending_probe_tx_baseline = cur_tx_bytes;
                                    st->pending_probe_queued_ns = now;
                                } else {
                                    const int64_t wedged_limit_ns =
                                        std::max<int64_t>(4 * probe_timeout_ns, 12LL * kSecToNs);
                                    if (now - st->pending_probe_queued_ns >= wedged_limit_ns) {
                                        slot_stalls_.fetch_add(1, std::memory_order_relaxed);
                                        streams_to_close.push_back(st);
                                        continue;
                                    }
                                }
                            }
                        }

                        const bool is_data_carrier =
                            (negotiated_count_ == 0) ? (s == 0) : (s >= 1);
                        const bool need_bootstrap_rtt =
                            telemetry && is_data_carrier && (st->srtt_us == 0) &&
                            !st->probe_in_flight;

                        // Wake out of wide `10..30 s` idle cadence immediately when outbound
                        // payload traffic is queued or initial RTT telemetry is requested.
                        if (st->idle_cadence_active) {
                            const int64_t last_enq =
                                st->last_payload_enqueue_ns.load(std::memory_order_relaxed);
                            if (last_enq > st->idle_entered_ns || need_bootstrap_rtt) {
                                st->idle_cadence_active = false;
                                const int64_t active_due =
                                    need_bootstrap_rtt
                                        ? (now + random_range_i64(50 * kMsToNs, 250 * kMsToNs))
                                        : (now + jitter_25pct_ns(probe_interval_ns));
                                if (active_due < st->next_probe_due_ns) {
                                    st->next_probe_due_ns = active_due;
                                }
                            }
                        }

                        if (now >= st->next_probe_due_ns) {
                            const int64_t cur_rx = st->last_rx_authenticated_ns();
                            const bool rx_advanced = (cur_rx > st->last_probe_check_rx_ns);
                            st->last_probe_check_rx_ns = cur_rx;

                            const uint64_t cur_tx_payload =
                                st->payload_tx_records.load(std::memory_order_relaxed);
                            const bool tx_advanced =
                                (cur_tx_payload > st->last_probe_check_payload_tx) ||
                                (st->atomic_queued_bytes.load(std::memory_order_relaxed) > 0);
                            st->last_probe_check_payload_tx = cur_tx_payload;

                            bool want_ping = false;
                            if (rx_advanced) {
                                // Peer traffic is actively arriving: suppress redundant heartbeats,
                                // sampling RTT only occasionally when telemetryRouting is active.
                                st->idle_cadence_active = false;
                                st->next_probe_due_ns = now + jitter_25pct_ns(probe_interval_ns);
                                if (telemetry && is_data_carrier &&
                                    (st->srtt_us == 0 ||
                                     (tx_advanced && now >= st->next_telemetry_due_ns))) {
                                    want_ping = true;
                                    st->next_telemetry_due_ns = now + random_range_i64(
                                                                          kActiveTelemetryMinNs,
                                                                          kActiveTelemetryMaxNs);
                                }
                            } else if (tx_advanced || need_bootstrap_rtt ||
                                       cfg_.probe_interval_explicit) {
                                // Outbound traffic was sent without a peer reply (or explicit
                                // probeIntervalMs / initial RTT bootstrap): probe immediately.
                                st->idle_cadence_active = false;
                                st->next_probe_due_ns = now + jitter_25pct_ns(probe_interval_ns);
                                want_ping = true;
                            } else if (!st->idle_cadence_active) {
                                // Transitioning from active traffic into idle silence: enter
                                // wide `10..30 s` random-walk idle cadence without an extra ping.
                                st->idle_cadence_active = true;
                                st->idle_entered_ns = now;
                                st->next_probe_due_ns = now + compute_idle_probe_delay_ns(cfg_);
                            } else {
                                // Long-lived idle silence: emit one wide-jitter keepalive ping
                                // and arm the next `10..30 s` random-walk interval.
                                st->idle_entered_ns = now;
                                st->next_probe_due_ns = now + compute_idle_probe_delay_ns(cfg_);
                                want_ping = true;
                            }

                            if (want_ping && !st->probe_in_flight) {
                                const uint64_t tok = ++next_probe_token_;
                                st->probe_in_flight = true;
                                st->pending_probe_token = tok;
                                st->pending_probe_queued_ns = now;
                                st->pending_probe_wire_start_ns = 0;
                                st->pending_probe_sent_ns = 0;
                                st->pending_probe_deadline_ns = 0;
                                st->pending_probe_rx_baseline_ns = cur_rx;
                                st->pending_probe_tx_baseline =
                                    uplink_bytes_counter_->load(std::memory_order_relaxed);
                                pings_to_send.emplace_back(st, tok);
                            }
                        }
                    }
                }
            }

            for (auto& io : timed_out_candidates) {
                io->abort();
            }
            for (auto& st : streams_to_close) {
                st->request_close();
            }
            for (auto& [st, tok] : pings_to_send) {
                uint8_t body[8];
                write_be64(body, tok);
                (void)st->enqueue_control(kRecordPing, body);
            }
            for (auto& st : replaces_to_send) {
                (void)st->enqueue_control(kRecordReplace, {});
            }

            if (wake_dialer) {
                dialer_cv_.notify_all();
            }
            if (state_snap.has_value()) {
                fire_state_callback(*state_snap);
            }
            if (bgp_closed_event) {
                fire_bgp_event();
            }
        }
    }

    LinkSpec spec_;
    ValidatedNitrogenConfig cfg_;
    std::shared_ptr<std::atomic<uint64_t>> uplink_bytes_counter_;
    std::shared_ptr<std::atomic<uint64_t>> downlink_bytes_counter_;

    uint64_t hash_k0_{0};
    uint64_t hash_k1_{0};
    BoundedFlowCache flow_cache_;

    StopPipe stop_pipe_;
    int listener_fd_{-1};
    std::atomic<bool> stopped_{false};
    std::atomic<bool> telemetry_enabled_{false};

    std::mutex admission_mu_;
    mutable std::mutex mu_;
    bool stopping_{false};
    size_t pending_handshakes_{0};
    std::map<PeerIpKey, size_t> pending_handshakes_by_ip_;
    bool has_session_{false};
    bool negotiated_reliability_{false};
    bool ever_had_data_slot_{false};
    uint64_t active_rel_epoch_{0};
    std::array<uint8_t, 16> active_sid_{};
    std::string pinned_endpoint_;
    std::map<std::string, int64_t> endpoint_cooldown_until_ns_;
    uint8_t negotiated_count_{0};
    uint16_t negotiated_mtu_{kDefaultLinkMtu};
    int64_t opening_deadline_ns_{0};
    int64_t recovering_deadline_ns_{0};
    uint64_t next_probe_token_{0};
    uint64_t next_candidate_id_{0};
    std::vector<CandidateWatch> candidates_;

    struct DisjointSlotGroup {
        uint64_t key{0};
        uint32_t used_mask{0};
        uint8_t primary_slot{0};
    };
    std::array<DisjointSlotGroup, 64> disjoint_slot_groups_{};
    size_t disjoint_slot_cursor_{0};

    std::array<std::shared_ptr<SlotStream>, kMaxDataSlots + 1> slots_{};
    std::array<uint64_t, kMaxDataSlots + 1> slot_highest_gen_{};
    std::array<uint64_t, kMaxDataSlots + 1> slot_next_dial_gen_{};
    std::array<bool, kMaxDataSlots + 1> slot_had_bound_{};
    std::array<bool, kMaxDataSlots + 1> slot_replace_requested_{};

    // 64 KiB continuous BGP control rings (`slot = 0`).
    std::vector<uint8_t> bgp_tx_ring_;
    std::vector<uint8_t> bgp_rx_ring_;
    uint64_t tx_acked_{0};
    uint64_t tx_base_{0};
    uint64_t tx_next_{0};
    uint64_t tx_sent_{0};
    uint64_t rx_next_{0};
    uint64_t rx_read_offset_{0};
    uint64_t last_acked_rx_{0};
    std::atomic<bool> session_open_{false};
    std::atomic<uint64_t> session_epoch_{0};

    LinkMetrics metrics_{};
    std::atomic<uint64_t> tx_packets_{0};
    std::atomic<uint64_t> rx_packets_{0};
    std::atomic<uint64_t> tx_queue_drops_{0};
    std::atomic<uint64_t> slot_stalls_{0};
    std::atomic<uint64_t> slot_rebinds_{0};
    std::atomic<uint64_t> rescued_queue_packets_{0};

    std::unique_ptr<ReliabilitySender> rel_sender_;
    std::unique_ptr<ReliabilityReceiver> rel_receiver_;

    std::mutex cb_mu_;
    PacketSinkFn packet_sink_;
    StateCallbackFn state_callback_;
    std::function<void()> bgp_event_callback_;

    std::mutex dialer_wait_mu_;
    std::condition_variable dialer_cv_;
    std::mutex maint_wait_mu_;
    std::condition_variable maint_cv_;

    CompactThread acceptor_thread_;
    CompactThread dialer_thread_;
    CompactThread maint_thread_;

    std::mutex workers_mu_;
    std::vector<std::shared_ptr<WorkerTask>> workers_;
};

}  // namespace

bool validate_nitrogen_link_spec(const LinkSpec& spec,
                                 LinkDefaults* defaults_out,
                                 ValidatedNitrogenConfig* parsed_out,
                                 std::string& error) {
    const std::string prefix = "link " + spec.name + ": ";
    if (!spec.settings.is_object()) {
        error = prefix + "settings must be a JSON object";
        return false;
    }

    LinkDefaults defs{};
    defs.streams = 4;
    defs.probe_interval_ms = 1000;
    defs.probe_timeout_ms = 3000;
    defs.fast_failover_ms = 1500;
    const uint8_t pre_streams = spec.streams_explicit ? spec.streams : defs.streams;
    if (pre_streams >= 1) {
        defs.bgp_keepalive_sec = 30;
        defs.bgp_hold_time_sec = 90;
    } else {
        defs.bgp_keepalive_sec = 60;
        defs.bgp_hold_time_sec = 180;
    }
    if (defaults_out != nullptr) {
        *defaults_out = defs;
    }

    if (!spec.p2p_enabled && spec.port == 0) {
        error = prefix + "port must be in 1..65535";
        return false;
    }
    if (spec.mode == LinkMode::Dial) {
        if (!spec.p2p_enabled && spec.address.empty()) {
            error = prefix + "dialer requires address";
            return false;
        }
        if (spec.p2p_enabled && spec.via.has_value()) {
            error = prefix + "p2p dialer rejects via";
            return false;
        }
        if (spec.via.has_value()) {
            const std::string& v = *spec.via;
            const bool ok_via = (v == "landing") || (v.rfind("landing:", 0) == 0 && v.size() > 8);
            if (!ok_via) {
                error = prefix + "via must be 'landing' or 'landing:<name>'";
                return false;
            }
        }
    } else {
        if (spec.via.has_value()) {
            error = prefix + "listener rejects via";
            return false;
        }
        if ((!spec.p2p_enabled || !spec.listen.empty()) &&
            dns_wire::ip_literal_family(spec.listen) == 0) {
            error = prefix + "listener requires a literal IPv4 or IPv6 listen address";
            return false;
        }
    }

    const uint8_t eff_streams = spec.streams_explicit ? spec.streams : defs.streams;
    if (eff_streams > kMaxDataSlots) {
        error = prefix + "streams out of range (0..16)";
        return false;
    }

    const uint16_t eff_mtu = (spec.mtu == 0) ? kDefaultLinkMtu : spec.mtu;
    if (eff_mtu < kMinLinkMtu || eff_mtu > kMaxLinkMtu) {
        error = prefix + "mtu out of range (1280..9000)";
        return false;
    }

    const uint32_t eff_probe_interval =
        (spec.probe_interval_ms != 0) ? spec.probe_interval_ms : defs.probe_interval_ms;
    const uint32_t eff_probe_timeout =
        (spec.probe_timeout_ms != 0) ? spec.probe_timeout_ms : defs.probe_timeout_ms;
    if (eff_probe_interval == 0 || eff_probe_timeout <= eff_probe_interval) {
        error = prefix + "probeTimeoutMs must be strictly greater than positive probeIntervalMs";
        return false;
    }
    const uint32_t eff_failover =
        (spec.fast_failover_explicit || spec.fast_failover_ms != 0)
            ? spec.fast_failover_ms
            : defs.fast_failover_ms;

    LinkReliabilityConfig rel_cfg{};
    if (spec.reliability.has_value()) {
        if (spec.settings.contains("reliability")) {
            error = prefix + "cannot specify both top-level reliability and settings.reliability";
            return false;
        }
        rel_cfg = *spec.reliability;
        if (rel_cfg.mode == LinkReliabilityMode::Off && rel_cfg.enabled) {
            error = prefix + "reliability cannot enable mode 'off'";
            return false;
        }
        if (rel_cfg.window_ms < 1 || rel_cfg.window_ms > 50 ||
            rel_cfg.flush_ms < 1 || rel_cfg.flush_ms > 25 ||
            rel_cfg.flush_ms > rel_cfg.window_ms ||
            rel_cfg.jitter_buffer_ms > 20 ||
            rel_cfg.jitter_buffer_ms > rel_cfg.window_ms ||
            rel_cfg.data_shards < 2 || rel_cfg.data_shards > kMaxFecDataShards ||
            rel_cfg.parity_shards < 1 || rel_cfg.parity_shards > kMaxFecParityShards ||
            rel_cfg.small_packet_bytes > 1500) {
            error = prefix + "reliability parameters out of range";
            return false;
        }
    } else if (spec.settings.contains("reliability")) {
        if (!parse_reliability_json_object(spec.name, spec.settings["reliability"], rel_cfg,
                                           error)) {
            return false;
        }
    }

    std::vector<AllowCidrRule> allow_cidrs;
    const bool has_top_allow = !spec.allow_from.empty();
    const bool has_set_allow = spec.settings.contains("allowFrom");
    if (has_top_allow && has_set_allow) {
        error = prefix + "cannot specify both top-level allowFrom and settings.allowFrom";
        return false;
    }
    if ((has_top_allow || has_set_allow) && spec.mode != LinkMode::Listen) {
        error = prefix + "allowFrom is only valid on listen links";
        return false;
    }
    if (has_top_allow) {
        for (const auto& s : spec.allow_from) {
            AllowCidrRule c{};
            if (!parse_allow_from_cidr(s, c)) {
                error = prefix + "invalid allowFrom entry '" + s + "'";
                return false;
            }
            allow_cidrs.push_back(c);
        }
    } else if (has_set_allow) {
        const auto& ja = spec.settings["allowFrom"];
        if (!ja.is_array() || ja.empty()) {
            error = prefix + "allowFrom must be a non-empty array of IP/CIDR strings";
            return false;
        }
        for (const auto& item : ja) {
            if (!item.is_string()) {
                error = prefix + "allowFrom entry must be a string";
                return false;
            }
            AllowCidrRule c{};
            if (!parse_allow_from_cidr(item.get<std::string>(), c)) {
                error = prefix + "invalid allowFrom entry '" + item.get<std::string>() + "'";
                return false;
            }
            allow_cidrs.push_back(c);
        }
    }

    ValidatedNitrogenConfig local_cfg;
    ValidatedNitrogenConfig& dst = (parsed_out != nullptr) ? *parsed_out : local_cfg;
    dst.defaults = defs;
    dst.effective_streams = eff_streams;
    dst.mtu = eff_mtu;
    dst.probe_interval_ms = eff_probe_interval;
    dst.probe_interval_explicit = (spec.probe_interval_ms != 0);
    dst.probe_timeout_ms = eff_probe_timeout;
    dst.fast_failover_ms = eff_failover;
    dst.allow_from_cidrs = std::move(allow_cidrs);
    dst.reliability = rel_cfg;

    const bool load_files = (parsed_out != nullptr);
    if (!parse_and_validate_carrier_settings(spec.name, spec.via.has_value(), spec.settings,
                                             dst.carrier, error, load_files)) {
        return false;
    }
    return true;
}

std::unique_ptr<PeerLink> create_nitrogen_peer_link(const LinkSpec& spec,
                                                    Stats& stats,
                                                    std::string& error) {
    ValidatedNitrogenConfig cfg;
    if (!validate_nitrogen_link_spec(spec, nullptr, &cfg, error)) {
        return nullptr;
    }
    auto link = std::make_unique<NitrogenPeerLink>(spec, cfg, stats);
    if (!link->start(error)) {
        return nullptr;
    }
    return link;
}

}  // namespace kerlico::nitrogen
