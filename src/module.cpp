// Module registration and all Nitrogen JSON parsing. Validation does not
// require local secret files. Only link construction loads their contents.

#include "kerlico/module/module.hpp"
#include "kerlico/dns/dns.hpp"
#include "carrier_config.hpp"
#include "session.hpp"

#include <cmath>
#include <set>

namespace kerlico::nitrogen {

namespace {

bool read_strict_u64_json(const nlohmann::json& val, uint64_t& out) noexcept {
    if (val.is_number_unsigned()) {
        out = val.get<uint64_t>();
        return true;
    }
    if (val.is_number_integer()) {
        const int64_t v = val.get<int64_t>();
        if (v < 0) return false;
        out = static_cast<uint64_t>(v);
        return true;
    }
    return false;
}

}  // namespace

bool parse_reliability_json_object(const std::string& link_name,
                                   const nlohmann::json& jr,
                                   LinkReliabilityConfig& out,
                                   std::string& error) {
    const std::string prefix = "link " + link_name + ": ";
    if (!jr.is_object()) {
        error = prefix + "reliability must be a JSON object";
        return false;
    }
    static const std::set<std::string> kAllowedKeys = {
        "enabled", "mode", "windowMs", "flushMs", "jitterBufferMs",
        "dataShards", "parityShards", "smallPacketBytes", "stripeLandings",
    };
    for (auto it = jr.begin(); it != jr.end(); ++it) {
        if (kAllowedKeys.count(it.key()) == 0) {
            error = prefix + "unknown reliability option '" + it.key() + "'";
            return false;
        }
    }

    LinkReliabilityConfig rcfg;
    rcfg.enabled = true;
    bool explicit_enabled = false;
    if (jr.contains("enabled")) {
        if (!jr["enabled"].is_boolean()) {
            error = prefix + "reliability enabled must be boolean";
            return false;
        }
        rcfg.enabled = jr["enabled"].get<bool>();
        explicit_enabled = true;
    }
    if (jr.contains("mode")) {
        if (!jr["mode"].is_string()) {
            error = prefix + "reliability mode must be string";
            return false;
        }
        const std::string m = jr["mode"].get<std::string>();
        if (m == "off") {
            rcfg.mode = LinkReliabilityMode::Off;
            if (!explicit_enabled) {
                rcfg.enabled = false;
            } else if (rcfg.enabled) {
                error = prefix + "reliability cannot enable mode 'off'";
                return false;
            }
        } else if (m == "adaptive") {
            rcfg.mode = LinkReliabilityMode::Adaptive;
        } else if (m == "fec") {
            rcfg.mode = LinkReliabilityMode::Fec;
        } else if (m == "duplicate") {
            rcfg.mode = LinkReliabilityMode::Duplicate;
        } else {
            error = prefix + "unknown reliability mode '" + m + "'";
            return false;
        }
    }
    if (jr.contains("windowMs")) {
        uint64_t wm = 0;
        if (!read_strict_u64_json(jr["windowMs"], wm) || wm < 1 || wm > 200) {
            error = prefix + "reliability windowMs must be in 1..200";
            return false;
        }
        rcfg.window_ms = static_cast<uint32_t>(wm);
    }
    if (jr.contains("flushMs")) {
        uint64_t fm = 0;
        if (!read_strict_u64_json(jr["flushMs"], fm) || fm < 1 || fm > 50) {
            error = prefix + "reliability flushMs must be in 1..50";
            return false;
        }
        rcfg.flush_ms = static_cast<uint32_t>(fm);
    } else if (rcfg.flush_ms > rcfg.window_ms) {
        rcfg.flush_ms = rcfg.window_ms;
    }
    if (rcfg.flush_ms > rcfg.window_ms) {
        error = prefix + "reliability flushMs cannot exceed windowMs";
        return false;
    }
    if (jr.contains("jitterBufferMs")) {
        uint64_t jm = 0;
        if (!read_strict_u64_json(jr["jitterBufferMs"], jm) || jm > 20) {
            error = prefix + "reliability jitterBufferMs must be in 0..20";
            return false;
        }
        rcfg.jitter_buffer_ms = static_cast<uint32_t>(jm);
    }
    if (rcfg.jitter_buffer_ms > rcfg.window_ms) {
        error = prefix + "reliability jitterBufferMs cannot exceed windowMs";
        return false;
    }
    if (jr.contains("dataShards")) {
        uint64_t ds = 0;
        if (!read_strict_u64_json(jr["dataShards"], ds) || ds < 2 || ds > kMaxFecDataShards) {
            error = prefix + "reliability dataShards must be in 2..16";
            return false;
        }
        rcfg.data_shards = static_cast<uint8_t>(ds);
    }
    if (jr.contains("parityShards")) {
        uint64_t ps = 0;
        if (!read_strict_u64_json(jr["parityShards"], ps) || ps < 1 || ps > kMaxFecParityShards) {
            error = prefix + "reliability parityShards must be in 1..4";
            return false;
        }
        rcfg.parity_shards = static_cast<uint8_t>(ps);
    }
    if (jr.contains("smallPacketBytes")) {
        uint64_t sb = 0;
        if (!read_strict_u64_json(jr["smallPacketBytes"], sb) || sb > 1500) {
            error = prefix + "reliability smallPacketBytes must be in 0..1500";
            return false;
        }
        rcfg.small_packet_bytes = static_cast<uint16_t>(sb);
    }
    if (jr.contains("stripeLandings")) {
        if (!jr["stripeLandings"].is_boolean()) {
            error = prefix + "reliability stripeLandings must be boolean";
            return false;
        }
        rcfg.stripe_landings = jr["stripeLandings"].get<bool>();
    }
    out = rcfg;
    return true;
}

bool parse_and_validate_carrier_settings(const std::string& link_name,
                                         bool has_via,
                                         const nlohmann::json& settings,
                                         CarrierLinkConfig& out,
                                         std::string& error,
                                         bool load_files) {
    const std::string prefix = "link " + link_name + ": ";
    if (!settings.is_object()) {
        error = prefix + "settings must be a JSON object";
        return false;
    }

    for (auto it = settings.begin(); it != settings.end(); ++it) {
        const std::string& k = it.key();
        if (k != "linkId" && k != "privateKeyFile" && k != "peerPublicKey" && k != "pskFile" &&
            k != "cipher" && k != "rekeySeconds" && k != "lowEntropy" && k != "paddingMax" &&
            k != "reliability" && k != "allowFrom") {
            error = prefix + "unknown or forbidden setting '" + k + "'";
            return false;
        }
    }

    out = CarrierLinkConfig{};
    out.padding_max = has_via ? 16 : 64;

    if (!settings.contains("linkId") || !settings["linkId"].is_string() ||
        !parse_link_id_hex(settings["linkId"].get<std::string>(), out.link_id)) {
        error = prefix + "linkId must be a 32-digit hexadecimal string";
        return false;
    }

    const bool has_priv = settings.contains("privateKeyFile");
    const bool has_pub = settings.contains("peerPublicKey");
    if (has_priv != has_pub) {
        error = prefix + "privateKeyFile and peerPublicKey must be specified together";
        return false;
    }
    out.has_static_keys = has_priv && has_pub;

    std::string priv_path;
    if (out.has_static_keys) {
        if (!settings["privateKeyFile"].is_string() ||
            settings["privateKeyFile"].get<std::string>().empty()) {
            error = prefix + "privateKeyFile must be a non-empty file path";
            return false;
        }
        priv_path = settings["privateKeyFile"].get<std::string>();

        if (!settings["peerPublicKey"].is_string() ||
            !decode_canonical_base64_32(settings["peerPublicKey"].get<std::string>(),
                                        out.peer_static_public) ||
            is_all_zero_32(out.peer_static_public)) {
            error =
                prefix + "peerPublicKey must be a canonical non-zero 44-character Base64 32-byte key";
            return false;
        }
    }

    std::string psk_path;
    if (settings.contains("pskFile")) {
        if (!settings["pskFile"].is_string() || settings["pskFile"].get<std::string>().empty()) {
            error = prefix + "pskFile must be a non-empty file path";
            return false;
        }
        psk_path = settings["pskFile"].get<std::string>();
        out.has_psk = true;
    }

    if (!out.has_static_keys && !out.has_psk) {
        error = prefix + "requires pskFile and/or privateKeyFile + peerPublicKey";
        return false;
    }

    if (settings.contains("cipher")) {
        if (!settings["cipher"].is_string()) {
            error = prefix + "cipher must be a string";
            return false;
        }
        const std::string c = settings["cipher"].get<std::string>();
        if (c == "aes-256-gcm") {
            out.cipher = CarrierCipher::Aes256Gcm;
        } else if (c == "chacha20-poly1305") {
            out.cipher = CarrierCipher::ChaCha20Poly1305;
        } else {
            error = prefix + "cipher must be 'aes-256-gcm' or 'chacha20-poly1305'";
            return false;
        }
    }

    if (settings.contains("lowEntropy")) {
        if (!settings["lowEntropy"].is_boolean()) {
            error = prefix + "lowEntropy must be a boolean";
            return false;
        }
        out.low_entropy = settings["lowEntropy"].get<bool>();
    }

    if (settings.contains("paddingMax")) {
        const auto& pm = settings["paddingMax"];
        uint64_t val = 0;
        const bool valid_int = read_strict_u64_json(pm, val);
        if (!valid_int || val > 255) {
            error = prefix + "paddingMax must be an integer in 0..255";
            return false;
        }
        out.padding_max = static_cast<uint8_t>(val);
    }

    // Unlike other integer fields, rekeySeconds also accepts integral JSON
    // floating-point values within the configured range.
    if (settings.contains("rekeySeconds")) {
        const auto& rs = settings["rekeySeconds"];
        uint64_t val = 0;
        bool valid_int = false;
        if (rs.is_number_unsigned()) {
            val = rs.get<uint64_t>();
            valid_int = true;
        } else if (rs.is_number_integer()) {
            const int64_t s = rs.get<int64_t>();
            if (s > 0) {
                val = static_cast<uint64_t>(s);
                valid_int = true;
            }
        } else if (rs.is_number_float()) {
            const double d = rs.get<double>();
            if (std::isfinite(d) && d >= 1.0 && d <= 604800.0 && std::floor(d) == d) {
                val = static_cast<uint64_t>(d);
                valid_int = true;
            }
        }
        if (!valid_int || val < 1 || val > 604800) {
            error = prefix + "rekeySeconds must be an integer in 1..604800";
            return false;
        }
        out.rekey_seconds = static_cast<uint32_t>(val);
    }

    if (load_files) {
        return load_carrier_secrets(link_name, priv_path, psk_path, out, error);
    }

    return true;
}

namespace {

bool validate_endpoint(const LinkSpec& spec, const std::string& prefix,
                       std::string& error) {
    const uint16_t eff_listen_port = (spec.listen_port != 0) ? spec.listen_port : spec.port;
    if (spec.mode == LinkMode::Dial) {
        if (!spec.p2p_enabled && spec.port == 0) {
            error = prefix + "port must be in 1..65535";
            return false;
        }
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
    } else if (spec.mode == LinkMode::Listen) {
        if (!spec.p2p_enabled && eff_listen_port == 0) {
            error = prefix + "port must be in 1..65535";
            return false;
        }
        if (spec.via.has_value()) {
            error = prefix + "listener rejects via";
            return false;
        }
        if ((!spec.p2p_enabled || !spec.listen.empty()) &&
            dns_wire::ip_literal_family(spec.listen) == 0) {
            error = prefix + "listener requires a literal IPv4 or IPv6 listen address";
            return false;
        }
    } else {
        if (spec.p2p_enabled) {
            error = prefix + "p2p link requires mode 'dial' or 'listen'";
            return false;
        }
        if (spec.port == 0 || eff_listen_port == 0) {
            error = prefix + "port and listenPort must be in 1..65535";
            return false;
        }
        if (spec.address.empty()) {
            error = prefix + "both mode requires address";
            return false;
        }
        if (dns_wire::ip_literal_family(spec.listen) == 0) {
            error = prefix + "both mode requires a literal IPv4 or IPv6 listen address";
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
    }
    return true;
}

bool link_reliability(const LinkSpec& spec, const std::string& prefix,
                      LinkReliabilityConfig& rel_cfg, std::string& error) {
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
        if (rel_cfg.window_ms < 1 || rel_cfg.window_ms > 200 ||
            rel_cfg.flush_ms < 1 || rel_cfg.flush_ms > 50 ||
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
    return true;
}

bool link_allow_from(const LinkSpec& spec, const std::string& prefix,
                     std::vector<AllowCidrRule>& allow_cidrs, std::string& error) {
    const bool has_top_allow = !spec.allow_from.empty();
    const bool has_set_allow = spec.settings.contains("allowFrom");
    if (has_top_allow && has_set_allow) {
        error = prefix + "cannot specify both top-level allowFrom and settings.allowFrom";
        return false;
    }
    if ((has_top_allow || has_set_allow) && spec.mode == LinkMode::Dial) {
        error = prefix + "allowFrom is only valid on listen or both links";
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
    return true;
}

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

    if (!validate_endpoint(spec, prefix, error)) return false;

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
    if (!link_reliability(spec, prefix, rel_cfg, error)) return false;

    std::vector<AllowCidrRule> allow_cidrs;
    if (!link_allow_from(spec, prefix, allow_cidrs, error)) return false;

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

}  // namespace kerlico::nitrogen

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
