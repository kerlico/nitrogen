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
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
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
constexpr int64_t kIpsecMaintenanceIntervalNs = 250LL * kMsToNs;
constexpr size_t kMaxSlotIpQueuePackets = 1024;
constexpr size_t kMaxSlotIpQueueBytes = 2 * 1024 * 1024;
constexpr size_t kMaxControlQueueFrames = 512;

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

// Soft Noise time budget: 90% of `rekey_seconds` with ±10% jitter (`[81%, 99%]`),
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

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(fd, 64) < 0 || !prepare_listener(fd)) {
        ::close(fd);
        error = "listener bind/listen failed";
        return -1;
    }
    return fd;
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

struct CandidateWatch {
    uint64_t id{0};
    std::weak_ptr<InboundStream> io;
    int64_t deadline_ns{0};
};

/// One bound slot stream (`0..16`) owning its cipher state and TX queues.
struct SlotStream {
    uint8_t slot{0};
    uint64_t generation{0};
    FramingKind framing{FramingKind::Noise};
    CarrierSharing sharing{CarrierSharing::Unknown};
    std::shared_ptr<InboundStream> io;
    std::unique_ptr<NoiseTransportSession> noise;
    std::unique_ptr<IpsecTcpSession> ipsec;

    int64_t activated_ns{0};
    int64_t soft_rekey_deadline_ns{0};
    int64_t hard_rekey_deadline_ns{0};
    int64_t next_ipsec_maint_ns{0};

    // Liveness & RTT state (protected by link `mu_`).
    int64_t last_probe_check_rx_ns{0};
    int64_t next_probe_due_ns{0};
    bool probe_in_flight{false};
    uint64_t pending_probe_token{0};
    int64_t pending_probe_sent_ns{0};
    int64_t pending_probe_deadline_ns{0};
    uint32_t srtt_us{0};
    bool replace_sent{false};

    std::atomic<bool> closed{false};
    std::atomic<bool> draining{false};

    std::mutex tx_mu;
    std::condition_variable tx_cv;
    std::deque<QueuedControlFrame> ctrl_queue;
    std::deque<std::vector<uint8_t>> ip_queue;
    size_t ip_queue_bytes{0};
    bool bgp_data_ready{false};
    bool dpd_requested{false};
    bool ipsec_maint_requested{false};

    int64_t last_rx_authenticated_ns() const noexcept {
        if (framing == FramingKind::Noise && noise) {
            return noise->last_rx_authenticated_ns();
        }
        if (ipsec) {
            return ipsec->last_rx_authenticated_ns();
        }
        return activated_ns;
    }

    void request_close() noexcept {
        if (!closed.exchange(true, std::memory_order_acq_rel)) {
            if (io) io->abort();
            tx_cv.notify_all();
        }
    }

    bool enqueue_control(uint8_t kind, std::span<const uint8_t> body) {
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed)) return false;
        if (ctrl_queue.size() >= kMaxControlQueueFrames) return false;
        QueuedControlFrame f;
        f.kind = kind;
        f.body.assign(body.begin(), body.end());
        ctrl_queue.push_back(std::move(f));
        tx_cv.notify_one();
        return true;
    }

    void notify_bgp_tx() noexcept {
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed)) return;
        bgp_data_ready = true;
        tx_cv.notify_one();
    }

    void request_dpd_and_maint(bool want_dpd, bool want_maint) noexcept {
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed)) return;
        if (want_dpd) dpd_requested = true;
        if (want_maint) ipsec_maint_requested = true;
        tx_cv.notify_one();
    }

    bool enqueue_ip(std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lock(tx_mu);
        if (closed.load(std::memory_order_relaxed) ||
            draining.load(std::memory_order_relaxed)) {
            return false;
        }
        if (ip_queue.size() >= kMaxSlotIpQueuePackets ||
            ip_queue_bytes + pkt.size() > kMaxSlotIpQueueBytes) {
            return false;
        }
        ip_queue.emplace_back(pkt.begin(), pkt.end());
        ip_queue_bytes += pkt.size();
        tx_cv.notify_one();
        return true;
    }

    size_t discard_leftover_ip() noexcept {
        std::lock_guard<std::mutex> lock(tx_mu);
        const size_t dropped = ip_queue.size();
        ip_queue.clear();
        ip_queue_bytes = 0;
        return dropped;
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
        bgp_tx_ring_.resize(kBgpTxRingCapacity, 0);
        bgp_rx_ring_.resize(kBgpRxQueueCapacity, 0);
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

        std::shared_ptr<SlotStream> target;
        uint16_t cur_mtu = 0;
        uint8_t cur_count = 0;
        uint32_t usable_mask = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!has_session_ || !metrics_.data_ready) return false;
            cur_mtu = negotiated_mtu_;
            cur_count = negotiated_count_;
            if (validate_ip_packet(ip_packet, cur_mtu) == 0) return false;
            if (cur_count == 0) {
                if (slots_[0] && !slots_[0]->closed.load(std::memory_order_relaxed)) {
                    target = slots_[0];
                }
            } else {
                usable_mask = usable_data_slot_mask_locked();
            }
        }

        if (cur_count > 0) {
            if (usable_mask == 0) return false;
            const uint64_t sig = compute_flow_signature(hash_k0_, hash_k1_, ip_packet, flow_hash);
            const uint8_t chosen = flow_cache_.pick_slot(sig, usable_mask);
            if (chosen >= 1 && chosen <= kMaxDataSlots) {
                std::lock_guard<std::mutex> lock(mu_);
                if (has_session_ && chosen <= negotiated_count_ && slots_[chosen] &&
                    !slots_[chosen]->closed.load(std::memory_order_relaxed)) {
                    target = slots_[chosen];
                }
            }
        }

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

        dialer_cv_.notify_all();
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

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!bgp_tx_ring_.empty()) {
                OPENSSL_cleanse(bgp_tx_ring_.data(), bgp_tx_ring_.size());
            }
            if (!bgp_rx_ring_.empty()) {
                OPENSSL_cleanse(bgp_rx_ring_.data(), bgp_rx_ring_.size());
            }
            tx_base_ = tx_next_ = tx_sent_ = 0;
            rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
        }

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
            const size_t in_flight = static_cast<size_t>(tx_next_ - tx_base_);
            if (in_flight >= kBgpTxRingCapacity) return 0;
            accepted = std::min(bytes.size(), kBgpTxRingCapacity - in_flight);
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

        std::shared_ptr<SlotStream> s0;
        bool emit_window_ack = false;
        uint64_t ack_val = 0;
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

            const uint64_t max_advertised =
                rx_read_offset_ + (kBgpRxQueueCapacity - kBgpTxRingCapacity);
            const uint64_t target_ack = std::min(rx_next_, max_advertised);
            if (target_ack > last_acked_rx_ && slots_[0] &&
                !slots_[0]->closed.load(std::memory_order_relaxed)) {
                last_acked_rx_ = target_ack;
                ack_val = target_ack;
                emit_window_ack = true;
                s0 = slots_[0];
            }
        }

        if (emit_window_ack && s0) {
            uint8_t body[8];
            write_be64(body, ack_val);
            (void)s0->enqueue_control(kRecordBgpAck, body);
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
        std::lock_guard<std::mutex> lock(mu_);
        const uint64_t id = ++next_candidate_id_;
        candidates_.push_back(CandidateWatch{id, io, deadline_ns});
        return id;
    }

    void unregister_candidate_watch(uint64_t id) {
        std::lock_guard<std::mutex> lock(mu_);
        candidates_.erase(
            std::remove_if(candidates_.begin(), candidates_.end(),
                           [id](const CandidateWatch& w) { return w.id == id; }),
            candidates_.end());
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

    LinkMetrics snapshot_metrics_locked() const noexcept {
        LinkMetrics m = metrics_;
        m.tx_packets = tx_packets_.load(std::memory_order_relaxed);
        m.rx_packets = rx_packets_.load(std::memory_order_relaxed);
        m.tx_queue_drops = tx_queue_drops_.load(std::memory_order_relaxed);
        m.slot_stalls = slot_stalls_.load(std::memory_order_relaxed);
        m.slot_rebinds = slot_rebinds_.load(std::memory_order_relaxed);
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
        ever_had_data_slot_ = false;
        opening_deadline_ns_ = 0;
        recovering_deadline_ns_ = 0;
        active_sid_.fill(0);
        pinned_endpoint_.clear();
        flow_cache_.clear();

        session_open_.store(false, std::memory_order_release);
        if (!bgp_tx_ring_.empty()) {
            OPENSSL_cleanse(bgp_tx_ring_.data(), bgp_tx_ring_.size());
        }
        if (!bgp_rx_ring_.empty()) {
            OPENSSL_cleanse(bgp_rx_ring_.data(), bgp_rx_ring_.size());
        }
        tx_base_ = tx_next_ = tx_sent_ = 0;
        rx_next_ = rx_read_offset_ = last_acked_rx_ = 0;
        metrics_.data_rtt_us = 0;
        metrics_.control_rtt_us = 0;

        update_health_state_locked(changed_snap);
    }

    std::shared_ptr<SlotStream> make_bound_slot_stream(
        uint8_t slot,
        uint64_t generation,
        CarrierSharing sharing,
        std::shared_ptr<InboundStream> io,
        std::unique_ptr<NoiseTransportSession> noise_sess,
        std::unique_ptr<IpsecTcpSession> ipsec_sess) {
        auto st = std::make_shared<SlotStream>();
        st->slot = slot;
        st->generation = generation;
        st->framing = cfg_.framing;
        st->sharing = sharing;
        st->io = std::move(io);
        st->noise = std::move(noise_sess);
        st->ipsec = std::move(ipsec_sess);

        const int64_t now = now_ns();
        st->activated_ns = now;
        st->hard_rekey_deadline_ns = now + int64_t(cfg_.rekey_seconds()) * kSecToNs;
        st->soft_rekey_deadline_ns = now + compute_soft_rekey_offset_ns(cfg_.rekey_seconds());
        st->next_ipsec_maint_ns = now + kIpsecMaintenanceIntervalNs;
        st->last_probe_check_rx_ns = st->last_rx_authenticated_ns();
        st->next_probe_due_ns = now + jitter_25pct_ns(int64_t(cfg_.probe_interval_ms) * kMsToNs);
        return st;
    }

    // ----------------------------------- Handshake & Binding I/O helpers ---

    bool send_raw_control_record(FramingKind framing,
                                 InboundStream& io,
                                 NoiseTransportSession* noise,
                                 IpsecTcpSession* ipsec,
                                 uint8_t kind,
                                 std::span<const uint8_t> body,
                                 bool include_ipsec_link_id,
                                 std::string& error) {
        if (framing == FramingKind::Noise) {
            for (;;) {
                const NoiseWriteStatus st = noise->send_record(io, kind, body, error);
                if (st == NoiseWriteStatus::Ok) {
                    uplink_bytes_counter_->fetch_add(2 + 1 + body.size() + kNoiseTagBytes,
                                                     std::memory_order_relaxed);
                    return true;
                }
                if (st == NoiseWriteStatus::Error || stopped_.load(std::memory_order_acquire)) {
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

        const auto lid = cfg_.link_id();
        std::vector<uint8_t> frame;
        frame.reserve(1 + (include_ipsec_link_id ? 16 : 0) + body.size());
        frame.push_back(kind);
        if (include_ipsec_link_id) {
            frame.insert(frame.end(), lid.begin(), lid.end());
        }
        frame.insert(frame.end(), body.begin(), body.end());
        if (!ipsec->send_control_record(io, frame, error)) return false;
        uplink_bytes_counter_->fetch_add(frame.size(), std::memory_order_relaxed);
        return true;
    }

    bool receive_raw_logical_record(FramingKind framing,
                                    InboundStream& io,
                                    NoiseTransportSession* noise,
                                    IpsecTcpSession* ipsec,
                                    uint8_t& kind_out,
                                    std::vector<uint8_t>& body_out,
                                    std::string& error) {
        if (framing == FramingKind::Noise) {
            if (!noise->receive_record(io, kind_out, body_out, error)) return false;
            downlink_bytes_counter_->fetch_add(2 + 1 + body_out.size() + kNoiseTagBytes,
                                               std::memory_order_relaxed);
            return true;
        }

        IpsecDecodedFrame frame;
        for (;;) {
            if (!ipsec->receive_frame(io, frame, error)) return false;
            if (frame.kind == IpsecRxKind::IkeControl) {
                continue;
            }
            if (frame.kind == IpsecRxKind::Ipv4Packet) {
                kind_out = kRecordIpv4;
                body_out = std::move(frame.payload);
                downlink_bytes_counter_->fetch_add(body_out.size(), std::memory_order_relaxed);
                return true;
            }
            if (frame.kind == IpsecRxKind::Ipv6Packet) {
                kind_out = kRecordIpv6;
                body_out = std::move(frame.payload);
                downlink_bytes_counter_->fetch_add(body_out.size(), std::memory_order_relaxed);
                return true;
            }
            // ESP Next Header = 253 (Nitrogen control record 0x01..0x21).
            if (frame.payload.empty()) {
                error = "empty ipsec control record";
                return false;
            }
            const uint8_t k = frame.payload[0];
            if (k >= kRecordOpen && k <= kRecordAttachOk) {
                if (frame.payload.size() < 1 + 16) {
                    error = "truncated ipsec binding record";
                    return false;
                }
                const auto lid = cfg_.link_id();
                if (CRYPTO_memcmp(frame.payload.data() + 1, lid.data(), 16) != 0) {
                    error = "ipsec linkId mismatch";
                    return false;
                }
                kind_out = k;
                body_out.assign(frame.payload.begin() + 17, frame.payload.end());
                downlink_bytes_counter_->fetch_add(frame.payload.size(), std::memory_order_relaxed);
                return true;
            }
            if (k == kRecordBgpData || k == kRecordBgpAck || k == kRecordPing || k == kRecordPong) {
                kind_out = k;
                body_out.assign(frame.payload.begin() + 1, frame.payload.end());
                downlink_bytes_counter_->fetch_add(frame.payload.size(), std::memory_order_relaxed);
                return true;
            }
            error = "illegal record kind inside ipsec NextHdr=253";
            return false;
        }
    }

    // --------------------------------------------------- Steady-state I/O ---

    void run_slot_stream(std::shared_ptr<SlotStream> st) {
        if (negotiated_count_ == 0 && st->io) {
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
        std::string err;
        std::vector<uint8_t> bgp_chunk_buf;
        for (;;) {
            if (stopped_.load(std::memory_order_acquire) ||
                st->closed.load(std::memory_order_acquire)) {
                break;
            }

            if (st->framing == FramingKind::Noise && st->noise && st->noise->has_pending_tx()) {
                const NoiseWriteStatus ws = st->noise->flush_pending_tx(*st->io, err);
                if (ws == NoiseWriteStatus::Error) {
                    st->request_close();
                    break;
                }
                if (ws == NoiseWriteStatus::Again) {
                    int wfd = st->io->splice_write_fd();
                    if (wfd >= 0) {
                        pollfd pfd{wfd, POLLOUT, 0};
                        (void)::poll(&pfd, 1, 10);
                    } else {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                    continue;
                }
            }

            bool do_dpd = false;
            bool do_maint = false;
            std::optional<QueuedControlFrame> ctrl;
            bool check_bgp = false;
            std::vector<uint8_t> ip_pkt;

            {
                std::unique_lock<std::mutex> lock(st->tx_mu);
                st->tx_cv.wait(lock, [&]() {
                    return st->closed.load(std::memory_order_relaxed) ||
                           stopped_.load(std::memory_order_relaxed) || st->dpd_requested ||
                           st->ipsec_maint_requested || !st->ctrl_queue.empty() ||
                           (st->slot == 0 && st->bgp_data_ready) || !st->ip_queue.empty();
                });

                if (st->closed.load(std::memory_order_relaxed) ||
                    stopped_.load(std::memory_order_relaxed)) {
                    break;
                }

                // Strict priority 1: IKE DPD / maintenance and control frames (ACK, PING, PONG).
                if (st->dpd_requested) {
                    do_dpd = true;
                    st->dpd_requested = false;
                } else if (st->ipsec_maint_requested) {
                    do_maint = true;
                    st->ipsec_maint_requested = false;
                } else if (!st->ctrl_queue.empty()) {
                    ctrl = std::move(st->ctrl_queue.front());
                    st->ctrl_queue.pop_front();
                } else if (st->slot == 0 && st->bgp_data_ready) {
                    // Strict priority 2: slot-0 BGP byte stream.
                    check_bgp = true;
                } else if (!st->ip_queue.empty()) {
                    // Priority 3: forwarded IPv4/IPv6 packets.
                    ip_pkt = std::move(st->ip_queue.front());
                    st->ip_queue.pop_front();
                    st->ip_queue_bytes -= ip_pkt.size();
                }
            }

            if (do_dpd && st->ipsec) {
                if (!st->ipsec->send_dpd_probe(*st->io, err)) {
                    st->request_close();
                    break;
                }
                continue;
            }
            if (do_maint && st->ipsec) {
                if (!st->ipsec->poll_maintenance(*st->io, err)) {
                    st->request_close();
                    break;
                }
                continue;
            }
            if (ctrl.has_value()) {
                if (st->framing == FramingKind::Noise) {
                    const NoiseWriteStatus ws =
                        st->noise->send_record(*st->io, ctrl->kind, ctrl->body, err);
                    if (ws == NoiseWriteStatus::Error) {
                        st->request_close();
                        break;
                    }
                    uplink_bytes_counter_->fetch_add(2 + 1 + ctrl->body.size() + kNoiseTagBytes,
                                                     std::memory_order_relaxed);
                } else {
                    if (!send_raw_control_record(st->framing, *st->io, nullptr, st->ipsec.get(),
                                                 ctrl->kind, ctrl->body,
                                                 /*include_ipsec_link_id=*/false, err)) {
                        st->request_close();
                        break;
                    }
                }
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

                if (st->framing == FramingKind::Noise) {
                    const NoiseWriteStatus ws =
                        st->noise->send_record(*st->io, kRecordBgpData, bgp_chunk_buf, err);
                    OPENSSL_cleanse(bgp_chunk_buf.data(), bgp_chunk_buf.size());
                    if (ws == NoiseWriteStatus::Error) {
                        st->request_close();
                        break;
                    }
                    uplink_bytes_counter_->fetch_add(2 + 1 + bgp_chunk_buf.size() + kNoiseTagBytes,
                                                     std::memory_order_relaxed);
                } else {
                    const bool ok = send_raw_control_record(
                        st->framing, *st->io, nullptr, st->ipsec.get(), kRecordBgpData,
                        bgp_chunk_buf, /*include_ipsec_link_id=*/false, err);
                    OPENSSL_cleanse(bgp_chunk_buf.data(), bgp_chunk_buf.size());
                    if (!ok) {
                        st->request_close();
                        break;
                    }
                }
                continue;
            }

            if (!ip_pkt.empty()) {
                const uint8_t ip_kind = static_cast<uint8_t>(ip_pkt[0] >> 4) == 4
                                            ? kRecordIpv4
                                            : kRecordIpv6;
                if (st->framing == FramingKind::Noise) {
                    const NoiseWriteStatus ws =
                        st->noise->send_record(*st->io, ip_kind, ip_pkt, err);
                    if (ws == NoiseWriteStatus::Error) {
                        st->request_close();
                        break;
                    }
                    uplink_bytes_counter_->fetch_add(2 + 1 + ip_pkt.size() + kNoiseTagBytes,
                                                     std::memory_order_relaxed);
                } else {
                    if (!st->ipsec->send_ip_packet(*st->io, ip_pkt, err)) {
                        st->request_close();
                        break;
                    }
                    uplink_bytes_counter_->fetch_add(ip_pkt.size(), std::memory_order_relaxed);
                }
                tx_packets_.fetch_add(1, std::memory_order_relaxed);

                if (st->framing == FramingKind::Noise && st->noise) {
                    if (st->noise->hard_record_limit_reached()) {
                        st->request_close();
                        break;
                    }
                    if (st->noise->soft_record_limit_reached()) {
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
            if (!receive_raw_logical_record(st->framing, *st->io, st->noise.get(), st->ipsec.get(),
                                            kind, body, err)) {
                break;
            }

            if (!dispatch_inbound_record(st, kind, body)) {
                break;
            }

            if (st->framing == FramingKind::Noise && st->noise) {
                if (st->noise->hard_record_limit_reached()) {
                    break;
                }
                if (st->noise->soft_record_limit_reached()) {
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
                    const uint32_t sample_us = static_cast<uint32_t>(
                        std::max<int64_t>(1, (now - st->pending_probe_sent_ns) / 1000));
                    st->probe_in_flight = false;
                    st->srtt_us =
                        (st->srtt_us == 0) ? sample_us : ((st->srtt_us * 7 + sample_us) / 8);
                    recompute_sharing_and_rtt_locked();
                }
                return true;
            }
            case kRecordReplace: {
                if (st->framing != FramingKind::Noise || !body.empty()) return false;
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
                bool send_ack = false;
                uint64_t ack_val = 0;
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

                            const uint64_t max_adv =
                                rx_read_offset_ + (kBgpRxQueueCapacity - kBgpTxRingCapacity);
                            const uint64_t target_ack = std::min(rx_next_, max_adv);
                            if (target_ack > last_acked_rx_) {
                                last_acked_rx_ = target_ack;
                                ack_val = target_ack;
                                send_ack = true;
                            }
                        }
                    }
                }
                if (retired) return false;
                if (!accepted) return false;

                if (send_ack) {
                    uint8_t ack_body[8];
                    write_be64(ack_body, ack_val);
                    (void)st->enqueue_control(kRecordBgpAck, ack_body);
                }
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
                    // Reject acknowledgements outside `[tx_base_, tx_sent_]`.
                    if (ack_off >= tx_base_ && ack_off <= tx_sent_) {
                        valid = true;
                        if (ack_off > tx_base_) {
                            for (uint64_t p = tx_base_; p < ack_off; ++p) {
                                bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                            }
                            tx_base_ = ack_off;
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

            const size_t dropped = st->discard_leftover_ip();
            if (dropped > 0) {
                tx_queue_drops_.fetch_add(dropped, std::memory_order_relaxed);
            }
            slots_[st->slot].reset();
            slot_replace_requested_[st->slot] = false;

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
                if (pending_handshakes_.load(std::memory_order_relaxed) >= kMaxPendingHandshakes) {
                    io->abort();
                    continue;
                }
                pending_handshakes_.fetch_add(1, std::memory_order_acq_rel);
                if (cfg_.effective_streams == 0) {
                    apply_single_stream_lowat(io->splice_write_fd());
                }
                const uint64_t watch_id =
                    register_candidate_watch(io, now_ns() + kHandshakeDeadlineNs);
                spawn_worker([this, io = std::move(io), watch_id]() {
                    handle_listener_candidate(io, watch_id);
                });
                continue;
            }

            int client_fd = accept_client(listener_fd_, stop_pipe_);
            if (client_fd < 0) break;

            if (pending_handshakes_.load(std::memory_order_relaxed) >= kMaxPendingHandshakes) {
                ::close(client_fd);
                continue;
            }
            pending_handshakes_.fetch_add(1, std::memory_order_acq_rel);

            const bool lowat = (cfg_.effective_streams == 0);
            auto io = std::make_shared<NitrogenSocketStream>(client_fd, lowat);
            const uint64_t watch_id = register_candidate_watch(io, now_ns() + kHandshakeDeadlineNs);

            spawn_worker([this, io = std::move(io), watch_id]() {
                handle_listener_candidate(io, watch_id);
            });
        }
    }

    void handle_listener_candidate(const std::shared_ptr<InboundStream>& io, uint64_t watch_id) {
        struct PendingGuard {
            NitrogenPeerLink* self;
            uint64_t wid;
            bool active{true};
            void release() noexcept {
                if (active) {
                    active = false;
                    self->unregister_candidate_watch(wid);
                    self->pending_handshakes_.fetch_sub(1, std::memory_order_acq_rel);
                }
            }
            ~PendingGuard() { release(); }
        } guard{this, watch_id};

        std::string err;
        std::unique_ptr<NoiseTransportSession> noise_sess;
        std::unique_ptr<IpsecTcpSession> ipsec_sess;

        if (cfg_.framing == FramingKind::Noise) {
            noise_sess = std::make_unique<NoiseTransportSession>();
            if (!noise_server_handshake(cfg_.noise, *io, *noise_sess, err)) {
                io->abort();
                return;
            }
        } else {
            ipsec_sess = IpsecTcpSession::create_listener(cfg_.ipsec);
            if (!ipsec_sess || !ipsec_sess->handshake(*io, err)) {
                io->abort();
                return;
            }
        }

        // First authenticated record must be `01 OPEN` or `03 ATTACH`.
        uint8_t first_kind = 0;
        std::vector<uint8_t> first_body;
        if (!receive_raw_logical_record(cfg_.framing, *io, noise_sess.get(), ipsec_sess.get(),
                                        first_kind, first_body, err)) {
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
                if (first_body.size() != 3) {
                    io->abort();
                    return;
                }
                const uint8_t dialer_count = first_body[0];
                const uint16_t dialer_mtu = read_be16(first_body.data() + 1);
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

                uint8_t ok_body[19];
                std::memcpy(ok_body, new_sid.data(), 16);
                ok_body[16] = neg_count;
                write_be16(ok_body + 17, neg_mtu);
                if (!send_raw_control_record(cfg_.framing, *io, noise_sess.get(), ipsec_sess.get(),
                                             kRecordOpenOk, ok_body,
                                             /*include_ipsec_link_id=*/true, err)) {
                    io->abort();
                    return;
                }

                bound_stream = make_bound_slot_stream(0, 0, CarrierSharing::Dedicated, io,
                                                      std::move(noise_sess), std::move(ipsec_sess));
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (has_session_) {
                        // Peer restarted while we were in `Recovering`: discard old session first.
                        tear_down_session_locked(to_retire, state_snap);
                    }
                    has_session_ = true;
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

                    tx_base_ = tx_next_ = tx_sent_ = 0;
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
                bool impossible_offset = false;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (!has_session_ ||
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

                    if (slot == 0) {
                        // Fence old slot 0 before validating and snapshotting offsets.
                        if (slots_[0]) {
                            to_retire.push_back(std::move(slots_[0]));
                        }
                        if (peer_rx_next < tx_base_ || peer_rx_next > tx_next_) {
                            impossible_offset = true;
                            tear_down_session_locked(to_retire, state_snap);
                            fire_bgp = true;
                        } else {
                            for (uint64_t p = tx_base_; p < peer_rx_next; ++p) {
                                bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                            }
                            if (peer_rx_next > tx_base_) {
                                fire_bgp = true;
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
                if (!send_raw_control_record(cfg_.framing, *io, noise_sess.get(), ipsec_sess.get(),
                                             kRecordAttachOk, ok_body,
                                             /*include_ipsec_link_id=*/true, err)) {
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

                bound_stream = make_bound_slot_stream(slot, gen, CarrierSharing::Dedicated, io,
                                                      std::move(noise_sess), std::move(ipsec_sess));
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (!has_session_ ||
                        CRYPTO_memcmp(req_sid, active_sid_.data(), 16) != 0) {
                        io->abort();
                        return;
                    }
                    if (slots_[slot]) {
                        const size_t dropped = slots_[slot]->discard_leftover_ip();
                        if (dropped > 0) {
                            tx_queue_drops_.fetch_add(dropped, std::memory_order_relaxed);
                        }
                        to_retire.push_back(std::move(slots_[slot]));
                    }
                    if (slot_had_bound_[slot]) {
                        slot_rebinds_.fetch_add(1, std::memory_order_relaxed);
                    }
                    slot_had_bound_[slot] = true;
                    slot_highest_gen_[slot] = gen;
                    slots_[slot] = bound_stream;
                    if (slot == 0) {
                        recovering_deadline_ns_ = 0;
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
                    // On `ipsec-tcp` and `gm-ipsec-tcp`, pace consecutive data-slot dials
                    // by uniform random `50..250 ms`.
                    if (cfg_.framing != FramingKind::Noise) {
                        bool more_data_slots_pending = false;
                        {
                            std::lock_guard<std::mutex> lock(mu_);
                            for (uint8_t s = 1; s <= negotiated_count_; ++s) {
                                if (!slots_[s] ||
                                    slots_[s]->closed.load(std::memory_order_relaxed) ||
                                    slot_replace_requested_[s]) {
                                    more_data_slots_pending = true;
                                    break;
                                }
                            }
                        }
                        if (more_data_slots_pending) {
                            sleep_dialer_ms(random_range_i64(50, 250));
                        }
                    }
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

    bool dial_and_open_new_session() {
        std::string err;
        DialedLinkStream dialed = dial_stream_once(/*pinned_ep=*/"", err);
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

        std::unique_ptr<NoiseTransportSession> noise_sess;
        std::unique_ptr<IpsecTcpSession> ipsec_sess;
        if (cfg_.framing == FramingKind::Noise) {
            noise_sess = std::make_unique<NoiseTransportSession>();
            if (!noise_client_handshake(cfg_.noise, *dialed.stream, *noise_sess, err)) {
                dialed.stream->abort();
                return false;
            }
        } else {
            ipsec_sess = IpsecTcpSession::create_dialer(cfg_.ipsec);
            if (!ipsec_sess || !ipsec_sess->handshake(*dialed.stream, err)) {
                dialed.stream->abort();
                return false;
            }
        }

        uint8_t open_body[3];
        open_body[0] = cfg_.effective_streams;
        write_be16(open_body + 1, cfg_.mtu);
        if (!send_raw_control_record(cfg_.framing, *dialed.stream, noise_sess.get(),
                                     ipsec_sess.get(), kRecordOpen, open_body,
                                     /*include_ipsec_link_id=*/true, err)) {
            dialed.stream->abort();
            return false;
        }

        uint8_t resp_kind = 0;
        std::vector<uint8_t> resp_body;
        if (!receive_raw_logical_record(cfg_.framing, *dialed.stream, noise_sess.get(),
                                        ipsec_sess.get(), resp_kind, resp_body, err) ||
            resp_kind != kRecordOpenOk || resp_body.size() != 19) {
            dialed.stream->abort();
            return false;
        }

        std::array<uint8_t, 16> sid{};
        std::memcpy(sid.data(), resp_body.data(), 16);
        const uint8_t neg_count = resp_body[16];
        const uint16_t neg_mtu = read_be16(resp_body.data() + 17);
        if (neg_count > cfg_.effective_streams ||
            (cfg_.effective_streams == 0 && neg_count != 0) || neg_mtu < kMinLinkMtu ||
            neg_mtu > cfg_.mtu) {
            dialed.stream->abort();
            return false;
        }

        auto bound_stream = make_bound_slot_stream(0, 0, dialed.sharing, dialed.stream,
                                                   std::move(noise_sess), std::move(ipsec_sess));
        std::optional<LinkMetrics> state_snap;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopped_.load(std::memory_order_relaxed)) {
                dialed.stream->abort();
                return false;
            }
            has_session_ = true;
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

            tx_base_ = tx_next_ = tx_sent_ = 0;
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
        DialedLinkStream dialed = dial_stream_once(pinned_ep, err);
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

        std::unique_ptr<NoiseTransportSession> noise_sess;
        std::unique_ptr<IpsecTcpSession> ipsec_sess;
        if (cfg_.framing == FramingKind::Noise) {
            noise_sess = std::make_unique<NoiseTransportSession>();
            if (!noise_client_handshake(cfg_.noise, *dialed.stream, *noise_sess, err)) {
                restore_draining();
                dialed.stream->abort();
                return false;
            }
        } else {
            ipsec_sess = IpsecTcpSession::create_dialer(cfg_.ipsec);
            if (!ipsec_sess || !ipsec_sess->handshake(*dialed.stream, err)) {
                restore_draining();
                dialed.stream->abort();
                return false;
            }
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

        if (!send_raw_control_record(cfg_.framing, *dialed.stream, noise_sess.get(),
                                     ipsec_sess.get(), kRecordAttach, attach_body,
                                     /*include_ipsec_link_id=*/true, err)) {
            restore_draining();
            dialed.stream->abort();
            handle_failed_slot0_cutover_if_needed(slot, sid);
            return false;
        }

        uint8_t resp_kind = 0;
        std::vector<uint8_t> resp_body;
        if (!receive_raw_logical_record(cfg_.framing, *dialed.stream, noise_sess.get(),
                                        ipsec_sess.get(), resp_kind, resp_body, err) ||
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

        auto bound_stream = make_bound_slot_stream(slot, gen, dialed.sharing, dialed.stream,
                                                   std::move(noise_sess), std::move(ipsec_sess));

        std::vector<std::shared_ptr<SlotStream>> to_retire;
        std::optional<LinkMetrics> state_snap;
        bool fire_bgp = false;
        bool impossible_offset = false;

        {
            std::lock_guard<std::mutex> lock(mu_);
            if (stopped_.load(std::memory_order_relaxed) || !has_session_ ||
                CRYPTO_memcmp(sid.data(), active_sid_.data(), 16) != 0) {
                dialed.stream->abort();
                return false;
            }

            if (slot == 0) {
                if (peer_rx_next < tx_base_ || peer_rx_next > tx_next_) {
                    impossible_offset = true;
                    tear_down_session_locked(to_retire, state_snap);
                    fire_bgp = true;
                } else {
                    for (uint64_t p = tx_base_; p < peer_rx_next; ++p) {
                        bgp_tx_ring_[p & (kBgpTxRingCapacity - 1)] = 0;
                    }
                    if (peer_rx_next > tx_base_) {
                        fire_bgp = true;
                    }
                    tx_base_ = peer_rx_next;
                    tx_sent_ = peer_rx_next;
                    recovering_deadline_ns_ = 0;
                }
            }

            if (!impossible_offset) {
                if (slots_[slot]) {
                    const size_t dropped = slots_[slot]->discard_leftover_ip();
                    if (dropped > 0) {
                        tx_queue_drops_.fetch_add(dropped, std::memory_order_relaxed);
                    }
                    to_retire.push_back(std::move(slots_[slot]));
                }
                if (slot_had_bound_[slot]) {
                    slot_rebinds_.fetch_add(1, std::memory_order_relaxed);
                }
                slot_had_bound_[slot] = true;
                slot_highest_gen_[slot] = gen;
                slot_replace_requested_[slot] = false;
                slots_[slot] = bound_stream;
                if (slot == 0 && tx_sent_ < tx_next_) {
                    bound_stream->notify_bgp_tx();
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
            std::vector<std::pair<std::shared_ptr<SlotStream>, std::pair<bool, bool>>> ipsec_ops;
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

                        if (st->framing == FramingKind::Noise) {
                            // Hard key time / record bound.
                            if (now >= st->hard_rekey_deadline_ns ||
                                (st->noise && st->noise->hard_record_limit_reached())) {
                                streams_to_close.push_back(st);
                                continue;
                            }
                            // Soft key time / record bound.
                            if (now >= st->soft_rekey_deadline_ns ||
                                (st->noise && st->noise->soft_record_limit_reached())) {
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
                        } else if (st->ipsec) {
                            // Sync DPD RTT when no telemetry PING sample exists yet.
                            const uint32_t dpd_rtt = st->ipsec->last_dpd_rtt_us();
                            if (dpd_rtt > 0 && !telemetry && st->srtt_us != dpd_rtt) {
                                st->srtt_us = dpd_rtt;
                                recompute_sharing_and_rtt_locked();
                            }
                            // Enforce absolute DPD timeout.
                            if (st->ipsec->has_pending_dpd() &&
                                (now - st->ipsec->pending_dpd_sent_ns()) >= probe_timeout_ns) {
                                slot_stalls_.fetch_add(1, std::memory_order_relaxed);
                                streams_to_close.push_back(st);
                                continue;
                            }
                        }

                        // Enforce absolute response deadline on any pending Nitrogen PING.
                        if (st->probe_in_flight && now >= st->pending_probe_deadline_ns) {
                            slot_stalls_.fetch_add(1, std::memory_order_relaxed);
                            streams_to_close.push_back(st);
                            continue;
                        }

                        bool want_dpd = false;
                        bool want_maint = false;
                        if (st->framing != FramingKind::Noise && now >= st->next_ipsec_maint_ns) {
                            st->next_ipsec_maint_ns = now + kIpsecMaintenanceIntervalNs;
                            want_maint = true;
                        }

                        if (now >= st->next_probe_due_ns) {
                            st->next_probe_due_ns = now + jitter_25pct_ns(probe_interval_ns);
                            const int64_t cur_rx = st->last_rx_authenticated_ns();
                            const bool rx_advanced = (cur_rx > st->last_probe_check_rx_ns);
                            st->last_probe_check_rx_ns = cur_rx;

                            const bool is_data_carrier =
                                (negotiated_count_ == 0) ? (s == 0) : (s >= 1);

                            if (telemetry && is_data_carrier) {
                                // Telemetry mode samples data-carrier RTT via 20 PING / 21 PONG.
                                if (!st->probe_in_flight) {
                                    const uint64_t tok = ++next_probe_token_;
                                    st->probe_in_flight = true;
                                    st->pending_probe_token = tok;
                                    st->pending_probe_sent_ns = now;
                                    st->pending_probe_deadline_ns = now + probe_timeout_ns;
                                    pings_to_send.emplace_back(st, tok);
                                }
                            } else if (!rx_advanced) {
                                // Activity-suppressed liveness check.
                                if (st->framing == FramingKind::Noise) {
                                    if (!st->probe_in_flight) {
                                        const uint64_t tok = ++next_probe_token_;
                                        st->probe_in_flight = true;
                                        st->pending_probe_token = tok;
                                        st->pending_probe_sent_ns = now;
                                        st->pending_probe_deadline_ns = now + probe_timeout_ns;
                                        pings_to_send.emplace_back(st, tok);
                                    }
                                } else if (st->ipsec && !st->ipsec->has_pending_dpd()) {
                                    want_dpd = true;
                                }
                            }
                        }

                        if (want_dpd || want_maint) {
                            ipsec_ops.emplace_back(st, std::make_pair(want_dpd, want_maint));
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
            for (auto& [st, flags] : ipsec_ops) {
                st->request_dpd_and_maint(flags.first, flags.second);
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
    std::atomic<size_t> pending_handshakes_{0};

    std::mutex admission_mu_;
    mutable std::mutex mu_;
    bool has_session_{false};
    bool ever_had_data_slot_{false};
    std::array<uint8_t, 16> active_sid_{};
    std::string pinned_endpoint_;
    uint8_t negotiated_count_{0};
    uint16_t negotiated_mtu_{kDefaultLinkMtu};
    int64_t opening_deadline_ns_{0};
    int64_t recovering_deadline_ns_{0};
    uint64_t next_probe_token_{0};
    uint64_t next_candidate_id_{0};
    std::vector<CandidateWatch> candidates_;

    std::array<std::shared_ptr<SlotStream>, kMaxDataSlots + 1> slots_{};
    std::array<uint64_t, kMaxDataSlots + 1> slot_highest_gen_{};
    std::array<uint64_t, kMaxDataSlots + 1> slot_next_dial_gen_{};
    std::array<bool, kMaxDataSlots + 1> slot_had_bound_{};
    std::array<bool, kMaxDataSlots + 1> slot_replace_requested_{};

    // 64 KiB continuous BGP control rings (`slot = 0`).
    std::vector<uint8_t> bgp_tx_ring_;
    std::vector<uint8_t> bgp_rx_ring_;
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

    std::string framing_str = "noise";
    if (spec.settings.contains("framing")) {
        if (!spec.settings["framing"].is_string()) {
            error = prefix + "framing must be a string";
            return false;
        }
        framing_str = spec.settings["framing"].get<std::string>();
    }

    FramingKind framing = FramingKind::Noise;
    if (framing_str == "noise") {
        framing = FramingKind::Noise;
    } else if (framing_str == "ipsec-tcp") {
        framing = FramingKind::IpsecTcp;
    } else if (framing_str == "gm-ipsec-tcp") {
        framing = FramingKind::GmIpsecTcp;
    } else if (framing_str == "plain") {
        error = prefix + "cleartext 'plain' framing is forbidden";
        return false;
    } else {
        error = prefix + "unknown framing '" + framing_str + "'";
        return false;
    }

    LinkDefaults defs{};
    if (framing == FramingKind::Noise) {
        defs.streams = 4;
        defs.probe_interval_ms = 1000;
        defs.probe_timeout_ms = 3000;
        defs.fast_failover_ms = 1500;
        const uint8_t eff_streams = spec.streams_explicit ? spec.streams : defs.streams;
        if (eff_streams >= 1) {
            defs.bgp_keepalive_sec = 3;
            defs.bgp_hold_time_sec = 9;
        } else {
            defs.bgp_keepalive_sec = 60;
            defs.bgp_hold_time_sec = 180;
        }
    } else {
        defs.streams = 0;
        defs.probe_interval_ms = 30000;
        defs.probe_timeout_ms = 90000;
        defs.fast_failover_ms = 5000;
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

    ValidatedNitrogenConfig local_cfg;
    ValidatedNitrogenConfig& dst = (parsed_out != nullptr) ? *parsed_out : local_cfg;
    dst.framing = framing;
    dst.defaults = defs;
    dst.effective_streams = eff_streams;
    dst.mtu = eff_mtu;
    dst.probe_interval_ms = eff_probe_interval;
    dst.probe_timeout_ms = eff_probe_timeout;
    dst.fast_failover_ms = eff_failover;

    const bool load_files = (parsed_out != nullptr);
    if (framing == FramingKind::Noise) {
        if (!parse_and_validate_noise_settings(spec.name, spec.settings, dst.noise, error,
                                               load_files)) {
            return false;
        }
    } else {
        if (!parse_and_validate_ipsec_settings(spec.name, spec.settings, dst.ipsec, error,
                                               load_files)) {
            return false;
        }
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
