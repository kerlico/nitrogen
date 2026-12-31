// Nitrogen module entry point: authenticated low-entropy polymorphic TCP peer
// links for MP-BGP and IPv4/IPv6 routing. See docs/design.md.

#include "kerlico/module/module.hpp"
#include "session.hpp"

namespace kerlico::modules {

namespace {

bool validate_link(const LinkSpec& spec, LinkDefaults* defaults_out, std::string& error) {
    return nitrogen::validate_nitrogen_link_spec(spec, defaults_out, nullptr, error);
}

std::unique_ptr<PeerLink> make_link(const LinkSpec& spec, Stats& stats, std::string& error) {
    return nitrogen::create_nitrogen_peer_link(spec, stats, error);
}

}  // namespace

const ProtocolModule& nitrogen() {
    static const ProtocolModule module{
        "nitrogen",
        {"nitrogen"},
        /*make_inbound=*/{},
        /*make_landing=*/{},
        validate_link,
        make_link,
    };
    return module;
}

}  // namespace kerlico::modules
