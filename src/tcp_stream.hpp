#pragma once

#include "kerlico/core/listener.hpp"
#include "kerlico/module/module.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace kerlico::nitrogen {

struct AllowCidrRule;
using PeerIpKey = std::array<uint8_t, 17>;

// The caller owns a successful listener fd. adopt_tcp_stream takes ownership
// of a connected fd. The remaining helpers borrow any supplied descriptor.
int bind_and_listen_tcp(const std::string& listen_ip, uint16_t port, std::string& error);
std::shared_ptr<InboundStream> adopt_tcp_stream(int fd, bool single_stream_lowat);
DialedLinkStream dial_fallback_direct_tcp(const std::string& host, uint16_t port,
                                          bool single_stream_lowat, const StopPipe& stop_pipe,
                                          std::string& error);
void apply_single_stream_lowat(int fd) noexcept;
void apply_multi_stream_lowat(int fd) noexcept;

// IPv4 and its IPv4-mapped IPv6 form share an admission counter and ACL.
bool extract_peer_ip_key(int fd, PeerIpKey& out_key) noexcept;
bool peer_socket_matches_allow_from(int fd, const std::vector<AllowCidrRule>& allow_list) noexcept;

}  // namespace kerlico::nitrogen
