#include "gm_crypto.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/module/module.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <openssl/base64.h>
#include <openssl/rand.h>

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdio>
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

std::string b64_encode(std::span<const uint8_t> raw) {
    size_t out_cap = 0;
    int ok = EVP_EncodedLength(&out_cap, raw.size());
    assert(ok == 1 && out_cap > 0);
    std::string out(out_cap, '\0');
    size_t n = EVP_EncodeBlock(reinterpret_cast<uint8_t*>(out.data()), raw.data(), raw.size());
    out.resize(n);
    return out;
}

std::string write_secret_file(const std::string& path, const std::string& content) {
    ::unlink(path.c_str());
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    assert(::fchmod(fd, 0600) == 0);
    size_t off = 0;
    while (off < content.size()) {
        ssize_t w = ::write(fd, content.data() + off, content.size() - off);
        assert(w > 0);
        off += static_cast<size_t>(w);
    }
    ::close(fd);
    return path;
}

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
    uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    assert(port != 0);
    return port;
}

size_t count_open_fds() {
    size_t count = 0;
    for (int fd = 0; fd < 512; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) ++count;
    }
    return count;
}

bool wait_until(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

void verify_bidirectional_bgp_and_ip(PeerLink& a, PeerLink& b) {
    assert(wait_until([&] {
        return a.metrics().state == LinkHealthState::Ready &&
               b.metrics().state == LinkHealthState::Ready &&
               a.bgp_channel().session_open() && b.bgp_channel().session_open();
    }));

    // Exchange BGP messages in both directions over BgpByteChannel.
    std::string bgp_a_to_b(4096, '\0');
    std::string bgp_b_to_a(4096, '\0');
    for (size_t i = 0; i < bgp_a_to_b.size(); ++i) {
        bgp_a_to_b[i] = static_cast<char>('A' + (i % 23));
        bgp_b_to_a[i] = static_cast<char>('a' + (i % 19));
    }

    size_t wa = a.bgp_channel().try_write(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(bgp_a_to_b.data()), bgp_a_to_b.size()));
    size_t wb = b.bgp_channel().try_write(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(bgp_b_to_a.data()), bgp_b_to_a.size()));
    assert(wa == bgp_a_to_b.size());
    assert(wb == bgp_b_to_a.size());

    std::string rx_at_b;
    std::string rx_at_a;
    assert(wait_until([&] {
        uint8_t buf[1024];
        while (size_t n = b.bgp_channel().try_read(buf)) {
            rx_at_b.append(reinterpret_cast<const char*>(buf), n);
        }
        while (size_t n = a.bgp_channel().try_read(buf)) {
            rx_at_a.append(reinterpret_cast<const char*>(buf), n);
        }
        return rx_at_b.size() == bgp_a_to_b.size() && rx_at_a.size() == bgp_b_to_a.size();
    }));
    assert(rx_at_b == bgp_a_to_b);
    assert(rx_at_a == bgp_b_to_a);

    // Exchange raw IPv4 and IPv6 packets in both directions.
    std::mutex pkt_mu;
    std::vector<std::vector<uint8_t>> a_rx_pkts;
    std::vector<std::vector<uint8_t>> b_rx_pkts;
    a.set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lk(pkt_mu);
        a_rx_pkts.emplace_back(pkt.begin(), pkt.end());
    });
    b.set_packet_sink([&](std::span<const uint8_t> pkt) {
        std::lock_guard<std::mutex> lk(pkt_mu);
        b_rx_pkts.emplace_back(pkt.begin(), pkt.end());
    });

    auto v4_a = *ip_stack::IpAddr::parse("10.1.0.10");
    auto v4_b = *ip_stack::IpAddr::parse("10.2.0.20");
    auto v6_a = *ip_stack::IpAddr::parse("fd00:1::10");
    auto v6_b = *ip_stack::IpAddr::parse("fd00:2::20");

    const std::string p1(900, 'X');
    const std::string p2(700, 'Y');
    auto pkt_v4 = ip_stack::build_udp_ip_packet(
        v4_a, 12000, v4_b, 9000, reinterpret_cast<const uint8_t*>(p1.data()), p1.size(), 42);
    auto pkt_v6 = ip_stack::build_udp_ip_packet(
        v6_b, 9000, v6_a, 12000, reinterpret_cast<const uint8_t*>(p2.data()), p2.size(), 43);

    assert(a.send_ip_packet(pkt_v4, 0x12345678u));
    assert(b.send_ip_packet(pkt_v6, 0x87654321u));

    assert(wait_until([&] {
        std::lock_guard<std::mutex> lk(pkt_mu);
        return !b_rx_pkts.empty() && !a_rx_pkts.empty();
    }));
    {
        std::lock_guard<std::mutex> lk(pkt_mu);
        assert(b_rx_pkts[0] == pkt_v4);
        assert(a_rx_pkts[0] == pkt_v6);
    }
}

void test_ipsec_tcp_single_stream_peer_link() {
    const uint16_t port = pick_free_tcp_port();
    std::array<uint8_t, 32> psk{};
    RAND_bytes(psk.data(), psk.size());
    const std::string psk_path =
        write_secret_file("/tmp/n2_e2e_ipsec.psk", b64_encode(psk) + "\n");

    Outbound ob;
    ob.set_dns(std::make_shared<DnsResolver>(DnsConfig{}));
    Stats stats_a;
    Stats stats_b;
    const auto& mod = modules::nitrogen();

    LinkSpec listen_spec;
    listen_spec.name = "shanghai-listen";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.settings = {
        {"framing", "ipsec-tcp"},
        {"linkId", "11223344556677889900aabbccddeeff"},
        {"cipher", "aes-256-gcm"},
        {"pskFile", psk_path},
        {"localId", "10.2.0.1"},
        {"peerId", "10.1.0.1"},
    };

    LinkDefaults defs{};
    std::string err;
    assert(mod.validate_link(listen_spec, &defs, err));
    assert(defs.streams == 0);
    assert(defs.probe_interval_ms == 30000);
    assert(defs.bgp_keepalive_sec == 60);
    assert(defs.bgp_hold_time_sec == 180);

    LinkSpec dial_spec = listen_spec;
    dial_spec.name = "beijing-dial";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.listen.clear();
    dial_spec.address = "127.0.0.1";
    dial_spec.settings["localId"] = "10.1.0.1";
    dial_spec.settings["peerId"] = "10.2.0.1";
    dial_spec.dial = [&](const std::string&, std::string& derr) {
        return ob.dial_direct_tcp_stream("127.0.0.1", port, /*low_notsent_lowat=*/true, derr);
    };
    assert(mod.validate_link(dial_spec, nullptr, err));

    auto listener = mod.make_link(listen_spec, stats_b, err);
    assert(listener != nullptr);
    auto dialer = mod.make_link(dial_spec, stats_a, err);
    assert(dialer != nullptr);

    verify_bidirectional_bgp_and_ip(*dialer, *listener);

    dialer->stop();
    listener->stop();
    ::unlink(psk_path.c_str());
}

void test_gm_ipsec_tcp_dual_key_and_ca_peer_links() {
    std::array<uint8_t, 32> a_sign{}, a_enc{}, b_sign{}, b_enc{};
    for (size_t i = 0; i < 32; ++i) {
        a_sign[i] = static_cast<uint8_t>(0x11 + i);
        a_enc[i] = static_cast<uint8_t>(0x31 + i);
        b_sign[i] = static_cast<uint8_t>(0x51 + i);
        b_enc[i] = static_cast<uint8_t>(0x71 + i);
    }
    std::array<uint8_t, 65> a_sign_pub{}, a_enc_pub{}, b_sign_pub{}, b_enc_pub{};
    assert(nitrogen::gm::sm2_derive_public_uncompressed(a_sign, a_sign_pub));
    assert(nitrogen::gm::sm2_derive_public_uncompressed(a_enc, a_enc_pub));
    assert(nitrogen::gm::sm2_derive_public_uncompressed(b_sign, b_sign_pub));
    assert(nitrogen::gm::sm2_derive_public_uncompressed(b_enc, b_enc_pub));

    std::array<uint8_t, 33> a_sign_comp{}, b_sign_comp{};
    assert(nitrogen::gm::sm2_compress_public(a_sign_pub, a_sign_comp));
    assert(nitrogen::gm::sm2_compress_public(b_sign_pub, b_sign_comp));

    const std::string f_as =
        write_secret_file("/tmp/n2_e2e_gm_as.key", b64_encode(a_sign) + "\n");
    const std::string f_ae =
        write_secret_file("/tmp/n2_e2e_gm_ae.key", b64_encode(a_enc) + "\n");
    const std::string f_bs =
        write_secret_file("/tmp/n2_e2e_gm_bs.key", b64_encode(b_sign) + "\n");
    const std::string f_be =
        write_secret_file("/tmp/n2_e2e_gm_be.key", b64_encode(b_enc) + "\n");

    const uint16_t port = pick_free_tcp_port();
    Outbound ob;
    ob.set_dns(std::make_shared<DnsResolver>(DnsConfig{}));
    Stats stats_a;
    Stats stats_b;
    const auto& mod = modules::nitrogen();

    LinkSpec listen_spec;
    listen_spec.name = "gm-listen";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 2;
    listen_spec.streams_explicit = true;
    listen_spec.settings = {
        {"framing", "gm-ipsec-tcp"},
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"cipher", "sm4-gcm"},
        {"localId", "10.2.0.1"},
        {"peerId", "10.1.0.1"},
        {"signKeyFile", f_bs},
        {"encKeyFile", f_be},
        {"peerSignPublicKey", b64_encode(a_sign_comp)},
        {"peerEncPublicKey", b64_encode(a_enc_pub)},
    };

    LinkSpec dial_spec;
    dial_spec.name = "gm-dial";
    dial_spec.protocol = "nitrogen";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.address = "127.0.0.1";
    dial_spec.port = port;
    dial_spec.streams = 2;
    dial_spec.streams_explicit = true;
    dial_spec.settings = {
        {"framing", "gm-ipsec-tcp"},
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"cipher", "sm4-gcm"},
        {"localId", "10.1.0.1"},
        {"peerId", "10.2.0.1"},
        {"signKeyFile", f_as},
        {"encKeyFile", f_ae},
        {"peerSignPublicKey", b64_encode(b_sign_comp)},
        {"peerEncPublicKey", b64_encode(b_enc_pub)},
    };
    dial_spec.dial = [&](const std::string&, std::string& derr) {
        return ob.dial_direct_tcp_stream("127.0.0.1", port, /*low_notsent_lowat=*/false, derr);
    };

    std::string err;
    assert(mod.validate_link(listen_spec, nullptr, err));
    assert(mod.validate_link(dial_spec, nullptr, err));

    auto listener = mod.make_link(listen_spec, stats_b, err);
    assert(listener != nullptr);
    auto dialer = mod.make_link(dial_spec, stats_a, err);
    assert(dialer != nullptr);

    verify_bidirectional_bgp_and_ip(*dialer, *listener);
    assert(wait_until([&] {
        return dialer->metrics().active_data_slots == 2 &&
               listener->metrics().active_data_slots == 2;
    }));

    dialer->stop();
    listener->stop();
    ::unlink(f_as.c_str());
    ::unlink(f_ae.c_str());
    ::unlink(f_bs.c_str());
    ::unlink(f_be.c_str());
}

}  // namespace

int main() {
    const size_t baseline_fds = count_open_fds();
    test_ipsec_tcp_single_stream_peer_link();
    test_gm_ipsec_tcp_dual_key_and_ca_peer_links();
    assert(count_open_fds() == baseline_fds);
    return 0;
}
