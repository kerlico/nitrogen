#include "kerlico/bgp/bgp.hpp"
#include "kerlico/ip_stack/ip_stack.hpp"
#include "kerlico/module/module.hpp"
#include "kerlico/outbound/outbound.hpp"
#include "kerlico/outbound/p2p_assist.hpp"
#include "kerlico/server/server.hpp"

#include <openssl/base64.h>
#include <openssl/curve25519.h>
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

uint16_t pick_free_udp_port() {
    for (;;) {
        int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(ufd >= 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        assert(::bind(ufd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
        socklen_t len = sizeof(sin);
        assert(::getsockname(ufd, reinterpret_cast<sockaddr*>(&sin), &len) == 0);
        const uint16_t port = ntohs(sin.sin_port);
        ::close(ufd);
        assert(port != 0);

        int tfd = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(tfd >= 0);
        const int rc = ::bind(tfd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin));
        ::close(tfd);
        if (rc == 0) {
            return port;
        }
    }
}

size_t count_open_fds() {
    size_t count = 0;
    for (int fd = 0; fd < 512; ++fd) {
        if (::fcntl(fd, F_GETFD) != -1) ++count;
    }
    return count;
}

size_t count_open_ip_sockets() {
    size_t count = 0;
    for (int fd = 3; fd < 512; ++fd) {
        if (::fcntl(fd, F_GETFD) == -1) continue;
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
            if (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) {
                ++count;
            }
        }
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

void test_psk_single_stream_peer_link() {
    const uint16_t port = pick_free_tcp_port();
    std::array<uint8_t, 32> psk{};
    RAND_bytes(psk.data(), psk.size());
    const std::string psk_path =
        write_secret_file("/tmp/n2_e2e_psk_" + std::to_string(::getpid()) + ".key",
                          b64_encode(psk) + "\n");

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
    listen_spec.streams = 0;
    listen_spec.streams_explicit = true;
    listen_spec.settings = {
        {"linkId", "11223344556677889900aabbccddeeff"},
        {"cipher", "aes-256-gcm"},
        {"pskFile", psk_path},
    };

    LinkDefaults defs{};
    std::string err;
    assert(mod.validate_link(listen_spec, &defs, err));
    assert(defs.bgp_keepalive_sec == 60);
    assert(defs.bgp_hold_time_sec == 180);

    LinkSpec dial_spec = listen_spec;
    dial_spec.name = "beijing-dial";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.listen.clear();
    dial_spec.address = "127.0.0.1";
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

void test_hybrid_x25519_psk_multistream_peer_link() {
    std::array<uint8_t, 32> a_priv{}, a_pub{}, b_priv{}, b_pub{}, psk{};
    X25519_keypair(a_pub.data(), a_priv.data());
    X25519_keypair(b_pub.data(), b_priv.data());
    RAND_bytes(psk.data(), psk.size());

    const std::string pid = std::to_string(::getpid());
    const std::string fa =
        write_secret_file("/tmp/n2_e2e_hyb_a_" + pid + ".key", b64_encode(a_priv) + "\n");
    const std::string fb =
        write_secret_file("/tmp/n2_e2e_hyb_b_" + pid + ".key", b64_encode(b_priv) + "\n");
    const std::string fp =
        write_secret_file("/tmp/n2_e2e_hyb_p_" + pid + ".psk", b64_encode(psk) + "\n");

    const uint16_t port = pick_free_tcp_port();
    Outbound ob;
    ob.set_dns(std::make_shared<DnsResolver>(DnsConfig{}));
    Stats stats_a;
    Stats stats_b;
    const auto& mod = modules::nitrogen();

    LinkSpec listen_spec;
    listen_spec.name = "hyb-listen";
    listen_spec.protocol = "nitrogen";
    listen_spec.mode = LinkMode::Listen;
    listen_spec.listen = "127.0.0.1";
    listen_spec.port = port;
    listen_spec.streams = 2;
    listen_spec.streams_explicit = true;
    listen_spec.settings = {
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"cipher", "chacha20-poly1305"},
        {"privateKeyFile", fb},
        {"peerPublicKey", b64_encode(a_pub)},
        {"pskFile", fp},
    };

    LinkSpec dial_spec;
    dial_spec.name = "hyb-dial";
    dial_spec.protocol = "nitrogen";
    dial_spec.mode = LinkMode::Dial;
    dial_spec.address = "127.0.0.1";
    dial_spec.port = port;
    dial_spec.streams = 2;
    dial_spec.streams_explicit = true;
    dial_spec.settings = {
        {"linkId", "fedcba98765432100123456789abcdef"},
        {"cipher", "chacha20-poly1305"},
        {"privateKeyFile", fa},
        {"peerPublicKey", b64_encode(b_pub)},
        {"pskFile", fp},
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
    ::unlink(fa.c_str());
    ::unlink(fb.c_str());
    ::unlink(fp.c_str());
}

void test_upstream_assisted_nat1_p2p_lateral_bgp_peering() {
    auto gen_x25519 = [](std::string& priv_path_out, std::string& pub_b64_out,
                         const char* suffix) {
        std::array<uint8_t, 32> priv{}, pub{};
        X25519_keypair(pub.data(), priv.data());
        const std::string p =
            std::string("/tmp/n2_p2p_") + suffix + "_" + std::to_string(::getpid()) + ".key";
        priv_path_out = write_secret_file(p, b64_encode(priv) + "\n");
        pub_b64_out = b64_encode(pub);
    };

    std::string fk_u, pk_u, fk_a, pk_a, fk_b, pk_b;
    gen_x25519(fk_u, pk_u, "u");
    gen_x25519(fk_a, pk_a, "a");
    gen_x25519(fk_b, pk_b, "b");

    std::array<uint8_t, 32> assist_secret{};
    RAND_bytes(assist_secret.data(), assist_secret.size());
    const std::string f_assist = write_secret_file(
        "/tmp/n2_p2p_assist_" + std::to_string(::getpid()) + ".key",
        b64_encode(assist_secret) + "\n");

    const uint16_t u_port_for_a = pick_free_tcp_port();
    uint16_t u_port_for_b = pick_free_tcp_port();
    while (u_port_for_b == u_port_for_a) u_port_for_b = pick_free_tcp_port();
    uint16_t u_assist_port = pick_free_udp_port();
    while (u_assist_port == u_port_for_a || u_assist_port == u_port_for_b) {
        u_assist_port = pick_free_udp_port();
    }

    ModuleRegistry reg;
    reg.add(modules::nitrogen());

    auto tun_u = std::make_shared<bgp::MemoryTunDevice>("tun-u", 1360);
    auto tun_a = std::make_shared<bgp::MemoryTunDevice>("tun-a", 1360);
    auto tun_b = std::make_shared<bgp::MemoryTunDevice>("tun-b", 1360);

    Server srv_u(reg);
    Server srv_a(reg);
    Server srv_b(reg);

    bgp::OverlayRouter::Options opt_u, opt_a, opt_b;
    opt_u.custom_tun = tun_u;
    opt_a.custom_tun = tun_a;
    opt_b.custom_tun = tun_b;
    srv_u.set_overlay_options(opt_u);
    srv_a.set_overlay_options(opt_a);
    srv_b.set_overlay_options(opt_b);

    const nlohmann::json cfg_u = {
        {"inbounds", nlohmann::json::array()},
        {"p2pAssist", {
            {"enabled", true},
            {"listen", "127.0.0.1"},
            {"port", u_assist_port},
            {"secretFile", f_assist},
        }},
        {"links", {
            {"from-a", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", u_port_for_a},
                {"streams", 1},
                {"settings", {
                    {"linkId", "11111111111111111111111111111111"},
                    {"privateKeyFile", fk_u},
                    {"peerPublicKey", pk_a},
                }},
            }},
            {"from-b", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"listen", "127.0.0.1"},
                {"port", u_port_for_b},
                {"streams", 1},
                {"settings", {
                    {"linkId", "22222222222222222222222222222222"},
                    {"privateKeyFile", fk_u},
                    {"peerPublicKey", pk_b},
                }},
            }},
        }},
        {"bgp", {
            {"asn", 65100},
            {"routerId", "10.100.0.1"},
            {"tun", {{"enabled", true}, {"addresses", {"10.100.0.1/24"}}}},
            {"networks", {"10.100.0.0/24"}},
            {"neighbors", {
                {
                    {"link", "from-a"},
                    {"remoteAsn", 65201},
                    {"localRole", "provider"},
                    {"strictRole", true},
                    {"allowInPrefixes", {"10.88.1.0/24"}},
                    {"allowOutPrefixes", {"10.100.0.0/24", "10.88.2.0/24"}},
                },
                {
                    {"link", "from-b"},
                    {"remoteAsn", 65202},
                    {"localRole", "provider"},
                    {"strictRole", true},
                    {"allowInPrefixes", {"10.88.2.0/24"}},
                    {"allowOutPrefixes", {"10.100.0.0/24", "10.88.1.0/24"}},
                },
            }},
        }},
    };

    const nlohmann::json cfg_a = {
        {"inbounds", nlohmann::json::array()},
        {"dns", {
            {"hosts", {
                {"assist.ddns.kerlico.test", {"127.0.0.1"}},
                {"peer-b.ddns.kerlico.test", {"::1", "127.0.0.1"}},
            }},
        }},
        {"links", {
            {"to-upstream", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", u_port_for_a},
                {"streams", 1},
                {"settings", {
                    {"linkId", "11111111111111111111111111111111"},
                    {"privateKeyFile", fk_a},
                    {"peerPublicKey", pk_u},
                }},
            }},
            {"p2p-peer-b", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"streams", 2},
                {"settings", {
                    {"linkId", "33333333333333333333333333333333"},
                    {"privateKeyFile", fk_a},
                    {"peerPublicKey", pk_b},
                }},
                {"p2p", {
                    {"assistAddress", "assist.ddns.kerlico.test"},
                    {"assistPort", u_assist_port},
                    {"secretFile", f_assist},
                    {"bindAddress", "127.0.0.1"},
                    {"enableIpv6", true},
                }},
            }},
        }},
        {"bgp", {
            {"asn", 65201},
            {"routerId", "10.88.1.1"},
            {"tun", {{"enabled", true}, {"addresses", {"10.88.1.1/24", "fd88:1::1/64"}}}},
            {"networks", {"10.88.1.0/24", "fd88:1::/64"}},
            {"neighbors", {
                {
                    {"link", "to-upstream"},
                    {"remoteAsn", 65100},
                    {"localRole", "customer"},
                    {"strictRole", true},
                    {"allowInPrefixes", {"10.100.0.0/24", "10.88.2.0/24"}},
                    {"allowOutPrefixes", {"10.88.1.0/24"}},
                },
                {
                    {"link", "p2p-peer-b"},
                    {"remoteAsn", 65202},
                    {"localRole", "peer"},
                    {"strictRole", true},
                    {"allowInPrefixes", {"10.88.2.0/24", "fd88:2::/64"}},
                    {"allowOutPrefixes", {"10.88.1.0/24", "fd88:1::/64"}},
                },
            }},
        }},
    };

    const uint16_t b_p2p_port = pick_free_tcp_port();
    const nlohmann::json cfg_b = {
        {"inbounds", nlohmann::json::array()},
        {"dns", {
            {"hosts", {
                {"assist.ddns.kerlico.test", {"127.0.0.1"}},
            }},
        }},
        {"links", {
            {"to-upstream", {
                {"protocol", "nitrogen"},
                {"mode", "dial"},
                {"address", "127.0.0.1"},
                {"port", u_port_for_b},
                {"streams", 1},
                {"settings", {
                    {"linkId", "22222222222222222222222222222222"},
                    {"privateKeyFile", fk_b},
                    {"peerPublicKey", pk_u},
                }},
            }},
            {"p2p-peer-a", {
                {"protocol", "nitrogen"},
                {"mode", "listen"},
                {"streams", 2},
                {"settings", {
                    {"linkId", "33333333333333333333333333333333"},
                    {"privateKeyFile", fk_b},
                    {"peerPublicKey", pk_a},
                }},
                {"p2p", {
                    {"assistAddress", "assist.ddns.kerlico.test"},
                    {"assistPort", u_assist_port},
                    {"secretFile", f_assist},
                    {"bindAddress", "127.0.0.1"},
                    {"bindPort", b_p2p_port},
                    {"enableIpv6", true},
                    {"mappedEndpoints", {"peer-b.ddns.kerlico.test:" + std::to_string(b_p2p_port)}},
                }},
            }},
        }},
        {"bgp", {
            {"asn", 65202},
            {"routerId", "10.88.2.1"},
            {"tun", {{"enabled", true}, {"addresses", {"10.88.2.1/24", "fd88:2::1/64"}}}},
            {"networks", {"10.88.2.0/24", "fd88:2::/64"}},
            {"neighbors", {
                {
                    {"link", "to-upstream"},
                    {"remoteAsn", 65100},
                    {"localRole", "customer"},
                    {"strictRole", true},
                    {"allowInPrefixes", {"10.100.0.0/24", "10.88.1.0/24"}},
                    {"allowOutPrefixes", {"10.88.2.0/24"}},
                },
                {
                    {"link", "p2p-peer-a"},
                    {"remoteAsn", 65201},
                    {"localRole", "peer"},
                    {"strictRole", true},
                    {"allowInPrefixes", {"10.88.1.0/24", "fd88:1::/64"}},
                    {"allowOutPrefixes", {"10.88.2.0/24", "fd88:2::/64"}},
                },
            }},
        }},
    };

    std::string err;
    assert(srv_u.run(cfg_u.dump(), err));
    assert(srv_b.run(cfg_b.dump(), err));
    assert(srv_a.run(cfg_a.dump(), err));

    const auto target_b_v4 = *ip_stack::IpCidr::parse("10.88.2.0/24");
    const auto target_a_v6 = *ip_stack::IpCidr::parse("fd88:1::/64");
    assert(wait_until([&]() {
        auto link_ab = srv_a.peer_link("p2p-peer-b");
        if (!link_ab || link_ab->metrics().state != LinkHealthState::Ready ||
            link_ab->metrics().active_data_slots != 2) {
            return false;
        }
        bool a_direct = false;
        for (const auto& e : srv_a.overlay_router()->engine()->loc_rib_snapshot()) {
            if (e.prefix == target_b_v4 && e.egress_link == "p2p-peer-b" &&
                e.local_pref == 100) {
                a_direct = true;
            }
        }
        bool b_direct = false;
        for (const auto& e : srv_b.overlay_router()->engine()->loc_rib_snapshot()) {
            if (e.prefix == target_a_v6 && e.egress_link == "p2p-peer-a" &&
                e.local_pref == 100) {
                b_direct = true;
            }
        }
        return a_direct && b_direct;
    }, 8000));

    assert(srv_u.p2p_assist_server()->stats().pairs_matched >= 3);
    {
        int probe_v6 = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (probe_v6 >= 0) {
            ::close(probe_v6);
            assert(srv_a.p2p_coordinator("p2p-peer-b")->stats().ipv6_succeeded >= 3);
            assert(srv_b.p2p_coordinator("p2p-peer-a")->stats().ipv6_succeeded >= 3);
        }
    }
    const uint64_t u_forwarded_before = srv_u.overlay_router()->fib_router().stats().forwarded_to_peer;

    const std::string payload = "direct-nat1-p2p-nitrogen-overlay-payload";
    auto pkt_a_to_b = ip_stack::build_udp_ip_packet(
        *ip_stack::IpAddr::parse("10.88.1.10"), 5000,
        *ip_stack::IpAddr::parse("10.88.2.20"), 6000,
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), 101);
    auto pkt_b_to_a_v6 = ip_stack::build_udp_ip_packet(
        *ip_stack::IpAddr::parse("fd88:2::20"), 6000,
        *ip_stack::IpAddr::parse("fd88:1::10"), 5000,
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), 102);

    tun_a->inject_from_host(pkt_a_to_b);
    tun_b->inject_from_host(pkt_b_to_a_v6);

    std::optional<std::vector<uint8_t>> rx_on_b;
    std::optional<std::vector<uint8_t>> rx_on_a;
    assert(wait_until([&]() {
        if (!rx_on_b.has_value()) rx_on_b = tun_b->pop_to_host();
        if (!rx_on_a.has_value()) rx_on_a = tun_a->pop_to_host();
        return rx_on_b.has_value() && rx_on_a.has_value();
    }));
    assert(srv_u.overlay_router()->fib_router().stats().forwarded_to_peer == u_forwarded_before);

    srv_a.stop();
    srv_b.stop();
    srv_u.stop();

    ::unlink(fk_u.c_str());
    ::unlink(fk_a.c_str());
    ::unlink(fk_b.c_str());
    ::unlink(f_assist.c_str());
}

void test_p2p_listener_allow_from_enforcement() {
    std::array<uint8_t, 32> psk{}, assist_secret{};
    RAND_bytes(psk.data(), psk.size());
    RAND_bytes(assist_secret.data(), assist_secret.size());
    const std::string pid = std::to_string(::getpid());
    const std::string f_psk =
        write_secret_file("/tmp/n2_p2p_acl_psk_" + pid + ".key", b64_encode(psk) + "\n");
    const std::string f_assist = write_secret_file(
        "/tmp/n2_p2p_acl_assist_" + pid + ".key", b64_encode(assist_secret) + "\n");

    P2pAssistConfig acfg;
    acfg.enabled = true;
    acfg.listen = "127.0.0.1";
    acfg.port = pick_free_udp_port();
    acfg.secret_file = f_assist;
    P2pAssistServer assist(acfg);
    std::string err;
    assert(assist.start(err));
    const uint16_t assist_port = assist.bound_port();
    assert(assist_port != 0);

    const auto& mod = modules::nitrogen();

    // 1. Non-matching `allowFrom` on a P2P listener (`spec.accept`) must immediately
    //    reject the hole-punched socket before establishing a Nitrogen session.
    {
        const uint16_t b_bind_port = pick_free_tcp_port();
        LinkP2pConfig p2p_b;
        p2p_b.enabled = true;
        p2p_b.assist_address = "127.0.0.1";
        p2p_b.assist_port = assist_port;
        p2p_b.secret_file = f_assist;
        p2p_b.rendezvous_id_hex = "44444444444444444444444444444444";
        p2p_b.bind_address = "127.0.0.1";
        p2p_b.bind_port = b_bind_port;
        p2p_b.enable_ipv6 = false;
        p2p_b.mapped_endpoints = {"127.0.0.1:" + std::to_string(b_bind_port)};
        p2p_b.punch_timeout_ms = 800;

        LinkP2pConfig p2p_a = p2p_b;
        p2p_a.bind_port = 0;
        p2p_a.mapped_endpoints.clear();

        P2pPunchCoordinator coord_b(p2p_b, P2pPunchRole::Listen);
        P2pPunchCoordinator coord_a(p2p_a, P2pPunchRole::Dial);
        assert(coord_b.init(err));
        assert(coord_a.init(err));

        Stats stats_a, stats_b;
        LinkSpec listen_spec;
        listen_spec.name = "p2p-acl-deny-listen";
        listen_spec.protocol = "nitrogen";
        listen_spec.mode = LinkMode::Listen;
        listen_spec.p2p_enabled = true;
        listen_spec.streams = 0;
        listen_spec.streams_explicit = true;
        listen_spec.allow_from = {"192.0.2.0/24"};
        listen_spec.settings = {
            {"linkId", "44444444444444444444444444444444"},
            {"pskFile", f_psk},
        };
        listen_spec.accept = [&](std::string& aerr) { return coord_b.accept_stream(aerr); };
        listen_spec.cancel_io = [&]() { coord_b.stop(); };

        LinkSpec dial_spec;
        dial_spec.name = "p2p-acl-deny-dial";
        dial_spec.protocol = "nitrogen";
        dial_spec.mode = LinkMode::Dial;
        dial_spec.p2p_enabled = true;
        dial_spec.streams = 0;
        dial_spec.streams_explicit = true;
        dial_spec.settings = listen_spec.settings;
        dial_spec.dial = [&](const std::string&, std::string& derr) {
            return coord_a.dial_stream(derr);
        };
        dial_spec.cancel_io = [&]() { coord_a.stop(); };

        auto listener = mod.make_link(listen_spec, stats_b, err);
        assert(listener != nullptr);
        auto dialer = mod.make_link(dial_spec, stats_a, err);
        assert(dialer != nullptr);

        // Wait until at least one P2P TCP hole-punch pair succeeds and is handed to `spec.accept`.
        assert(wait_until([&] {
            return assist.stats().pairs_matched >= 1 && coord_b.stats().succeeded >= 1;
        }, 4000));
        std::this_thread::sleep_for(std::chrono::milliseconds(150));

        // Nitrogen's P2P `allowFrom` enforcement must reject `127.0.0.1` before session open!
        assert(!listener->bgp_channel().session_open());
        assert(listener->metrics().state == LinkHealthState::Down);

        dialer->stop();
        listener->stop();
        coord_a.stop();
        coord_b.stop();
    }

    // 2. Whitelisted IPv4-mapped IPv6 CIDR (`::ffff:127.0.0.0/104`) on a P2P listener
    //    admits the `127.0.0.1` hole-punched peer and passes BGP + IP traffic.
    {
        const uint16_t b_bind_port = pick_free_tcp_port();
        LinkP2pConfig p2p_b;
        p2p_b.enabled = true;
        p2p_b.assist_address = "127.0.0.1";
        p2p_b.assist_port = assist_port;
        p2p_b.secret_file = f_assist;
        p2p_b.rendezvous_id_hex = "55555555555555555555555555555555";
        p2p_b.bind_address = "127.0.0.1";
        p2p_b.bind_port = b_bind_port;
        p2p_b.enable_ipv6 = false;
        p2p_b.mapped_endpoints = {"127.0.0.1:" + std::to_string(b_bind_port)};
        p2p_b.punch_timeout_ms = 1500;

        LinkP2pConfig p2p_a = p2p_b;
        p2p_a.bind_port = 0;
        p2p_a.mapped_endpoints.clear();

        P2pPunchCoordinator coord_b(p2p_b, P2pPunchRole::Listen);
        P2pPunchCoordinator coord_a(p2p_a, P2pPunchRole::Dial);
        assert(coord_b.init(err));
        assert(coord_a.init(err));

        Stats stats_a, stats_b;
        LinkSpec listen_spec;
        listen_spec.name = "p2p-acl-allow-listen";
        listen_spec.protocol = "nitrogen";
        listen_spec.mode = LinkMode::Listen;
        listen_spec.p2p_enabled = true;
        listen_spec.streams = 0;
        listen_spec.streams_explicit = true;
        listen_spec.allow_from = {"::ffff:127.0.0.0/104"};
        listen_spec.settings = {
            {"linkId", "55555555555555555555555555555555"},
            {"pskFile", f_psk},
        };
        listen_spec.accept = [&](std::string& aerr) { return coord_b.accept_stream(aerr); };
        listen_spec.cancel_io = [&]() { coord_b.stop(); };

        LinkSpec dial_spec;
        dial_spec.name = "p2p-acl-allow-dial";
        dial_spec.protocol = "nitrogen";
        dial_spec.mode = LinkMode::Dial;
        dial_spec.p2p_enabled = true;
        dial_spec.streams = 0;
        dial_spec.streams_explicit = true;
        dial_spec.settings = listen_spec.settings;
        dial_spec.dial = [&](const std::string&, std::string& derr) {
            return coord_a.dial_stream(derr);
        };
        dial_spec.cancel_io = [&]() { coord_a.stop(); };

        auto listener = mod.make_link(listen_spec, stats_b, err);
        assert(listener != nullptr);
        auto dialer = mod.make_link(dial_spec, stats_a, err);
        assert(dialer != nullptr);

        verify_bidirectional_bgp_and_ip(*dialer, *listener);

        dialer->stop();
        listener->stop();
        coord_a.stop();
        coord_b.stop();
    }

    assist.stop();
    ::unlink(f_psk.c_str());
    ::unlink(f_assist.c_str());
}

void test_both_mode_static_key_collision_resolution() {
    const uint16_t port_a = pick_free_tcp_port();
    uint16_t port_b = pick_free_tcp_port();
    while (port_b == port_a) port_b = pick_free_tcp_port();

    uint8_t priv_a[32]{}, pub_a[32]{};
    uint8_t priv_b[32]{}, pub_b[32]{};
    X25519_keypair(pub_a, priv_a);
    X25519_keypair(pub_b, priv_b);

    // Ensure `a` has the lexicographically higher public key so the expected
    // deterministic collision winner is predictable.
    if (std::memcmp(pub_a, pub_b, 32) < 0) {
        std::swap_ranges(priv_a, priv_a + 32, priv_b);
        std::swap_ranges(pub_a, pub_a + 32, pub_b);
    }
    assert(std::memcmp(pub_a, pub_b, 32) > 0);

    const std::string f_priv_a =
        write_secret_file("/tmp/n2_both_static_a_" + std::to_string(::getpid()) + ".key",
                          b64_encode(priv_a) + "\n");
    const std::string f_priv_b =
        write_secret_file("/tmp/n2_both_static_b_" + std::to_string(::getpid()) + ".key",
                          b64_encode(priv_b) + "\n");

    const auto& mod = modules::nitrogen();
    Stats stats_a, stats_b;

    LinkSpec spec_a;
    spec_a.name = "both-static-a";
    spec_a.protocol = "nitrogen";
    spec_a.mode = LinkMode::Both;
    spec_a.listen = "127.0.0.1";
    spec_a.listen_port = port_a;
    spec_a.address = "127.0.0.1";
    spec_a.port = port_b;
    spec_a.streams = 2;
    spec_a.streams_explicit = true;
    spec_a.settings = {
        {"linkId", "66666666666666666666666666666666"},
        {"privateKeyFile", f_priv_a},
        {"peerPublicKey", b64_encode(pub_b)},
    };

    LinkSpec spec_b;
    spec_b.name = "both-static-b";
    spec_b.protocol = "nitrogen";
    spec_b.mode = LinkMode::Both;
    spec_b.listen = "127.0.0.1";
    spec_b.listen_port = port_b;
    spec_b.address = "127.0.0.1";
    spec_b.port = port_a;
    spec_b.streams = 2;
    spec_b.streams_explicit = true;
    spec_b.settings = {
        {"linkId", "66666666666666666666666666666666"},
        {"privateKeyFile", f_priv_b},
        {"peerPublicKey", b64_encode(pub_a)},
    };

    std::string err_a, err_b;
    assert(mod.validate_link(spec_a, nullptr, err_a));
    assert(mod.validate_link(spec_b, nullptr, err_b));

    // Launch both sides simultaneously to force OPEN collision.
    std::atomic<bool> go{false};
    std::unique_ptr<PeerLink> link_a;
    std::unique_ptr<PeerLink> link_b;
    std::thread ta([&]() {
        while (!go.load(std::memory_order_acquire)) {}
        link_a = mod.make_link(spec_a, stats_a, err_a);
    });
    std::thread tb([&]() {
        while (!go.load(std::memory_order_acquire)) {}
        link_b = mod.make_link(spec_b, stats_b, err_b);
    });
    go.store(true, std::memory_order_release);
    ta.join();
    tb.join();
    assert(link_a != nullptr && link_b != nullptr);

    verify_bidirectional_bgp_and_ip(*link_a, *link_b);

    // Roles must be strictly complementary (one Dialer, one Listener) and stable.
    const auto ma = link_a->metrics();
    const auto mb = link_b->metrics();
    assert((ma.active_role == LinkActiveRole::Dialer && mb.active_role == LinkActiveRole::Listener) ||
           (ma.active_role == LinkActiveRole::Listener && mb.active_role == LinkActiveRole::Dialer));
    assert(ma.active_data_slots == 2 && mb.active_data_slots == 2);

    link_a->stop();
    link_b->stop();

    // Deterministic simultaneous collision: synchronize both outbound connects at a
    // barrier so both sides enter `dial_opening_` together; higher static public key
    // (`a`) must deterministically win the Dialer role without double-teardown.
    {
        const uint16_t p_a = pick_free_tcp_port();
        uint16_t p_b = pick_free_tcp_port();
        while (p_b == p_a) p_b = pick_free_tcp_port();

        Outbound ob;
        ob.set_dns(std::make_shared<DnsResolver>(DnsConfig{}));
        std::atomic<int> ready_dials{0};
        std::atomic<bool> release_dials{false};
        auto barrier_dial = [&](uint16_t target_port, std::string& derr) -> DialedLinkStream {
            auto d = ob.dial_direct_tcp_stream("127.0.0.1", target_port, false, derr);
            if (d.stream && !release_dials.load(std::memory_order_acquire)) {
                if (ready_dials.fetch_add(1, std::memory_order_acq_rel) + 1 >= 2) {
                    release_dials.store(true, std::memory_order_release);
                } else {
                    const auto until =
                        std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
                    while (!release_dials.load(std::memory_order_acquire) &&
                           std::chrono::steady_clock::now() < until) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                }
            }
            return d;
        };

        LinkSpec sa = spec_a;
        sa.listen_port = p_a;
        sa.port = p_b;
        sa.dial = [&](const std::string&, std::string& derr) { return barrier_dial(p_b, derr); };
        LinkSpec sb = spec_b;
        sb.listen_port = p_b;
        sb.port = p_a;
        sb.dial = [&](const std::string&, std::string& derr) { return barrier_dial(p_a, derr); };

        Stats s1, s2;
        std::string e1, e2;
        auto la = mod.make_link(sa, s1, e1);
        auto lb = mod.make_link(sb, s2, e2);
        assert(la != nullptr && lb != nullptr);

        verify_bidirectional_bgp_and_ip(*la, *lb);
        assert(ready_dials.load(std::memory_order_acquire) >= 2);
        assert(la->metrics().active_role == LinkActiveRole::Dialer);
        assert(lb->metrics().active_role == LinkActiveRole::Listener);
        assert(la->bgp_channel().session_epoch() == 1);
        assert(lb->bgp_channel().session_epoch() == 1);

        la->stop();
        lb->stop();
    }

    ::unlink(f_priv_a.c_str());
    ::unlink(f_priv_b.c_str());
}

void test_both_mode_psk_collision_and_reverse_recovery() {
    std::array<uint8_t, 32> psk{};
    assert(RAND_bytes(psk.data(), psk.size()) == 1);
    const std::string f_psk =
        write_secret_file("/tmp/n2_both_psk_" + std::to_string(::getpid()) + ".key",
                          b64_encode(psk) + "\n");

    const auto& mod = modules::nitrogen();

    // 1. Multiple simultaneous PSK-only `Both` launches must always converge cleanly.
    for (int round = 0; round < 6; ++round) {
        const uint16_t port_a = pick_free_tcp_port();
        uint16_t port_b = pick_free_tcp_port();
        while (port_b == port_a) port_b = pick_free_tcp_port();

        Stats stats_a, stats_b;
        LinkSpec spec_a;
        spec_a.name = "both-psk-a";
        spec_a.protocol = "nitrogen";
        spec_a.mode = LinkMode::Both;
        spec_a.listen = "127.0.0.1";
        spec_a.listen_port = port_a;
        spec_a.address = "127.0.0.1";
        spec_a.port = port_b;
        spec_a.streams = 2;
        spec_a.streams_explicit = true;
        spec_a.settings = {
            {"linkId", "77777777777777777777777777777777"},
            {"pskFile", f_psk},
        };

        LinkSpec spec_b = spec_a;
        spec_b.name = "both-psk-b";
        spec_b.listen_port = port_b;
        spec_b.port = port_a;

        std::atomic<bool> go{false};
        std::unique_ptr<PeerLink> link_a, link_b;
        std::string err_a, err_b;
        std::thread ta([&]() {
            while (!go.load(std::memory_order_acquire)) {}
            link_a = mod.make_link(spec_a, stats_a, err_a);
        });
        std::thread tb([&]() {
            while (!go.load(std::memory_order_acquire)) {}
            link_b = mod.make_link(spec_b, stats_b, err_b);
        });
        go.store(true, std::memory_order_release);
        ta.join();
        tb.join();
        assert(link_a != nullptr && link_b != nullptr);

        verify_bidirectional_bgp_and_ip(*link_a, *link_b);
        const auto ma = link_a->metrics();
        const auto mb = link_b->metrics();
        assert((ma.active_role == LinkActiveRole::Dialer && mb.active_role == LinkActiveRole::Listener) ||
               (ma.active_role == LinkActiveRole::Listener && mb.active_role == LinkActiveRole::Dialer));

        link_a->stop();
        link_b->stop();
    }

    // 2. Asymmetric reachability: A cannot dial B (dead target port), so B establishes
    //    the link in the reverse direction; after `reset_session()`, the link self-heals.
    {
        const uint16_t port_a = pick_free_tcp_port();
        uint16_t port_b = pick_free_tcp_port();
        while (port_b == port_a) port_b = pick_free_tcp_port();
        uint16_t dead_port = pick_free_tcp_port();
        while (dead_port == port_a || dead_port == port_b) dead_port = pick_free_tcp_port();

        Stats stats_a, stats_b;
        LinkSpec spec_a;
        spec_a.name = "both-asym-a";
        spec_a.protocol = "nitrogen";
        spec_a.mode = LinkMode::Both;
        spec_a.listen = "127.0.0.1";
        spec_a.listen_port = port_a;
        spec_a.address = "127.0.0.1";
        spec_a.port = dead_port;  // unreachable outbound
        spec_a.streams = 1;
        spec_a.streams_explicit = true;
        spec_a.settings = {
            {"linkId", "88888888888888888888888888888888"},
            {"pskFile", f_psk},
        };

        LinkSpec spec_b = spec_a;
        spec_b.name = "both-asym-b";
        spec_b.listen_port = port_b;
        spec_b.port = port_a;  // reaches A

        std::string err;
        auto link_a = mod.make_link(spec_a, stats_a, err);
        assert(link_a != nullptr);
        auto link_b = mod.make_link(spec_b, stats_b, err);
        assert(link_b != nullptr);

        verify_bidirectional_bgp_and_ip(*link_a, *link_b);
        assert(link_a->metrics().active_role == LinkActiveRole::Listener);
        assert(link_b->metrics().active_role == LinkActiveRole::Dialer);

        const uint64_t ep_a = link_a->bgp_channel().session_epoch();
        const uint64_t ep_b = link_b->bgp_channel().session_epoch();
        link_a->bgp_channel().reset_session();
        assert(wait_until([&] {
            return link_a->bgp_channel().session_epoch() > ep_a &&
                   link_b->bgp_channel().session_epoch() > ep_b &&
                   link_a->metrics().state == LinkHealthState::Ready &&
                   link_b->metrics().state == LinkHealthState::Ready;
        }, 5000));
        verify_bidirectional_bgp_and_ip(*link_a, *link_b);

        link_a->stop();
        link_b->stop();
    }

    ::unlink(f_psk.c_str());
}

void test_both_mode_interop_allow_from_and_rekey() {
    std::array<uint8_t, 32> psk{};
    assert(RAND_bytes(psk.data(), psk.size()) == 1);
    const std::string f_psk =
        write_secret_file("/tmp/n2_both_interop_" + std::to_string(::getpid()) + ".key",
                          b64_encode(psk) + "\n");

    const auto& mod = modules::nitrogen();

    // 1. `Both` (with restrictive inbound `allowFrom`) interoperating with pure `Listen`:
    //    inbound ACL applies only to the listening side; outbound dial still succeeds.
    {
        const uint16_t port_both = pick_free_tcp_port();
        uint16_t port_listen = pick_free_tcp_port();
        while (port_listen == port_both) port_listen = pick_free_tcp_port();

        Stats stats_a, stats_b;
        LinkSpec spec_listen;
        spec_listen.name = "pure-listen";
        spec_listen.protocol = "nitrogen";
        spec_listen.mode = LinkMode::Listen;
        spec_listen.listen = "127.0.0.1";
        spec_listen.port = port_listen;
        spec_listen.streams = 1;
        spec_listen.streams_explicit = true;
        spec_listen.settings = {
            {"linkId", "99999999999999999999999999999999"},
            {"pskFile", f_psk},
            {"rekeySeconds", 2},
        };

        LinkSpec spec_both = spec_listen;
        spec_both.name = "both-with-acl";
        spec_both.mode = LinkMode::Both;
        spec_both.listen = "127.0.0.1";
        spec_both.listen_port = port_both;
        spec_both.address = "127.0.0.1";
        spec_both.port = port_listen;
        spec_both.allow_from = {"192.0.2.0/24"};

        std::string err;
        auto listener = mod.make_link(spec_listen, stats_b, err);
        assert(listener != nullptr);
        auto both = mod.make_link(spec_both, stats_a, err);
        assert(both != nullptr);

        verify_bidirectional_bgp_and_ip(*both, *listener);
        assert(both->metrics().active_role == LinkActiveRole::Dialer);
        assert(listener->metrics().active_role == LinkActiveRole::Listener);

        // Wait for at least one soft rekey (`rekeySeconds: 2`) to complete hitlessly.
        const uint64_t ep_both = both->bgp_channel().session_epoch();
        const uint64_t ep_listen = listener->bgp_channel().session_epoch();
        assert(wait_until([&] {
            return both->metrics().slot_rebinds >= 1 && listener->metrics().slot_rebinds >= 1;
        }, 5000));
        assert(both->bgp_channel().session_epoch() == ep_both);
        assert(listener->bgp_channel().session_epoch() == ep_listen);
        verify_bidirectional_bgp_and_ip(*both, *listener);

        both->stop();
        listener->stop();
    }

    // 2. Pure `Dial` rejected by `Both` when `allowFrom` excludes `127.0.0.1`.
    {
        const uint16_t port_both = pick_free_tcp_port();
        uint16_t dead_port = pick_free_tcp_port();
        while (dead_port == port_both) dead_port = pick_free_tcp_port();

        Stats stats_a, stats_b;
        LinkSpec spec_both;
        spec_both.name = "both-acl-reject";
        spec_both.protocol = "nitrogen";
        spec_both.mode = LinkMode::Both;
        spec_both.listen = "127.0.0.1";
        spec_both.listen_port = port_both;
        spec_both.address = "127.0.0.1";
        spec_both.port = dead_port;
        spec_both.streams = 0;
        spec_both.streams_explicit = true;
        spec_both.allow_from = {"192.0.2.0/24"};
        spec_both.settings = {
            {"linkId", "abababababababababababababababab"},
            {"pskFile", f_psk},
        };

        LinkSpec spec_dial;
        spec_dial.name = "dial-blocked";
        spec_dial.protocol = "nitrogen";
        spec_dial.mode = LinkMode::Dial;
        spec_dial.address = "127.0.0.1";
        spec_dial.port = port_both;
        spec_dial.streams = 0;
        spec_dial.streams_explicit = true;
        spec_dial.settings = spec_both.settings;

        std::string err;
        auto both = mod.make_link(spec_both, stats_a, err);
        assert(both != nullptr);
        auto dialer = mod.make_link(spec_dial, stats_b, err);
        assert(dialer != nullptr);

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        assert(!both->bgp_channel().session_open());
        assert(both->metrics().state == LinkHealthState::Down);

        dialer->stop();
        both->stop();
    }

    ::unlink(f_psk.c_str());
}

}  // namespace

int main() {
    const size_t baseline_ip_socks = count_open_ip_sockets();
    test_psk_single_stream_peer_link();
    test_hybrid_x25519_psk_multistream_peer_link();
    test_upstream_assisted_nat1_p2p_lateral_bgp_peering();
    test_p2p_listener_allow_from_enforcement();
    test_both_mode_static_key_collision_resolution();
    test_both_mode_psk_collision_and_reverse_recovery();
    test_both_mode_interop_allow_from_and_rekey();
    assert(wait_until([&]() { return count_open_ip_sockets() == baseline_ip_socks; }, 2000));

    // Re-run P2P + ACL link lifecycle after one-time OS/libc lazy initialization and
    // verify zero total descriptor growth (sockets, pipes, files, or pollers).
    const size_t steady_fds = count_open_fds();
    test_p2p_listener_allow_from_enforcement();
    test_both_mode_static_key_collision_resolution();
    assert(wait_until([&]() {
        return count_open_ip_sockets() == baseline_ip_socks &&
               count_open_fds() == steady_fds;
    }, 2000));
    return 0;
}
