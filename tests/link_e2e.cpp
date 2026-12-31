#include "gm_crypto.hpp"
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

/// Full 3-Server E2E scenario:
/// - Public Upstream Server `U` (AS 65100) runs `p2pAssist` (`enabled: true`) and listens for
///   outbound `nitrogen` connections from two NAT1 servers `A` (AS 65201) and `B` (AS 65202).
/// - Both `A` and `B` treat `U` as their BGP Upstream Provider (`localRole: "customer"`, LP=50).
/// - `A` (`mode: "dial"`, zero static peer address/port) and `B` (`mode: "listen"`, ephemeral
///   port `0`) also configure an opt-in P2P lateral BGP Peer link (`localRole: "peer"`, LP=100)
///   assisted by `U`!
/// - Verifies that `A` and `B` punch a direct multi-stream (`streams: 2`) `nitrogen` session,
///   establish MP-BGP lateral peering (`LP 100 > Provider LP 50`), and forward IPv4/IPv6 overlay
///   packets directly `A <-> B` without traversing `U`!
void test_upstream_assisted_nat1_p2p_lateral_bgp_peering() {
    auto gen_x25519 = [](std::string& priv_path_out, std::string& pub_b64_out,
                         const char* suffix) {
        std::array<uint8_t, 32> priv{}, pub{};
        uint8_t pub_raw[32]{}, priv_raw[32]{};
        X25519_keypair(pub_raw, priv_raw);
        std::memcpy(priv.data(), priv_raw, 32);
        std::memcpy(pub.data(), pub_raw, 32);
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
    uint16_t u_assist_port = pick_free_tcp_port();
    while (u_assist_port == u_port_for_a || u_assist_port == u_port_for_b) {
        u_assist_port = pick_free_tcp_port();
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

    const json cfg_u = {
        {"inbounds", json::array()},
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
                    {"framing", "noise"},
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
                    {"framing", "noise"},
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

    const json cfg_a = {
        {"inbounds", json::array()},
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
                    {"framing", "noise"},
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
                    {"framing", "noise"},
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
    const json cfg_b = {
        {"inbounds", json::array()},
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
                    {"framing", "noise"},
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
                    {"framing", "noise"},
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

    // Wait for A and B to punch all 3 TCP streams (`slot 0` + 2 data slots), establish lateral
    // Peer BGP (`localPref = 100 > Provider 50`), and select `p2p-peer-b` / `p2p-peer-a`!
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

    // Verify `U`'s IPv4-only P2P broker paired all 3 streams (`slot 0` + 2 data slots), native
    // IPv6 (`[::1]`) + DDNS `mappedEndpoints` won Happy-Eyeballs selection when IPv6 loopback is
    // available, AND `U`'s transit router carries ZERO packets when `A` and `B` exchange IPv4 &
    // IPv6 overlay packets directly!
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

}  // namespace

int main() {
    const size_t baseline_fds = count_open_fds();
    test_ipsec_tcp_single_stream_peer_link();
    test_gm_ipsec_tcp_dual_key_and_ca_peer_links();
    test_upstream_assisted_nat1_p2p_lateral_bgp_peering();
    assert(count_open_fds() == baseline_fds);
    return 0;
}
