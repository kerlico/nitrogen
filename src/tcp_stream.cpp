#include "tcp_stream.hpp"

#include "kerlico/core/socket_tune.hpp"
#include "session.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace kerlico::nitrogen {

static int send_no_sigpipe_flags() noexcept {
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

void apply_multi_stream_lowat(int fd) noexcept {
    if (fd < 0) return;
#ifdef TCP_NOTSENT_LOWAT
    // Multi-stream data carriers need enough unsent runway to keep high-BDP BBR
    // pipelines fed across scheduler wakeups without going app_limited (even when
    // host sysctl net.ipv4.tcp_notsent_lowat is tiny, e.g. 16 KiB).
    int lowat = 1048576;  // 1 MiB
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
}

namespace {

// Abort interrupts I/O without closing the descriptor. The last stream
// reference releases it after the reader and writer have stopped using it.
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
            int recv_flags = 0;
#ifdef MSG_DONTWAIT
            recv_flags |= MSG_DONTWAIT;
#endif
            ssize_t n = ::recv(fd_, buffer, capacity, recv_flags);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    const int wait_rc = abort_pipe_.wait_readable(fd_, -1);
                    if (wait_rc <= 0) return 0;
                    continue;
                }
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

}  // namespace

std::shared_ptr<InboundStream> adopt_tcp_stream(int fd, bool single_stream_lowat) {
    return std::make_shared<NitrogenSocketStream>(fd, single_stream_lowat);
}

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
    try {
        out.stream = adopt_tcp_stream(fd, single_stream_lowat);
    } catch (...) {
        ::close(fd);
        throw;
    }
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

bool parse_allow_from_cidr(std::string_view text, AllowCidrRule& out) noexcept {
    if (text.empty() || text.find('\0') != std::string_view::npos) return false;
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
        if (pfx_part.size() > 1 && pfx_part.front() == '0') return false;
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
    if (fam == 6 && std::memcmp(raw_bytes, kV4MappedPrefix, 12) == 0) {
        if (pfx < 96) return false;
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

}  // namespace kerlico::nitrogen
