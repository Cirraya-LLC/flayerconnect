#include "reader.hpp"

#include <algorithm>
#include <cmath>

namespace flayer {
using config_detail::Error;
using config_detail::number;
std::string_view role_name(Role role) {
    switch (role) {
    case Role::entry:
        return "entry";
    case Role::exit:
        return "exit";
    case Role::relay:
        return "relay";
    case Role::forward:
        return "forward";
    case Role::transit:
        return "transit";
    case Role::rendezvous:
        return "rendezvous";
    case Role::network:
        return "network";
    }
    throw std::logic_error("unknown role");
}

std::string_view cipher_name(Cipher cipher) {
    switch (cipher) {
    case Cipher::xchacha20:
        return "xchacha20-poly1305";
    case Cipher::xsalsa20:
        return "xsalsa20-poly1305";
    case Cipher::aes256gcm:
        return "aes-256-gcm";
    case Cipher::none:
        return "none";
    }
    throw Error("invalid cipher");
}

Cipher parse_cipher(std::string_view text) {
    for (auto c : {Cipher::xchacha20, Cipher::xsalsa20, Cipher::aes256gcm, Cipher::none})
        if (text == cipher_name(c))
            return c;
    throw Error("cipher must be xchacha20-poly1305, xsalsa20-poly1305, aes-256-gcm or none");
}

Address parse_ip(std::string_view text) {
    const auto ip = asio::ip::make_address(text);
    if (ip.is_unspecified() || ip.is_multicast() || (ip.is_v6() && ip.to_v6().is_v4_mapped()) ||
        (ip.is_v4() && ip.to_v4() == asio::ip::address_v4::broadcast()))
        throw Error("expected a specific unicast IP address");
    return ip;
}

Endpoint parse_endpoint(std::string_view text) {
    auto colon = text.rfind(':');
    if (colon == std::string_view::npos)
        throw Error("expected IP:port or [IPv6]:port");
    const auto host = text.substr(0, colon);
    const bool brackets = host.starts_with('[') && host.ends_with(']');
    const auto ip = asio::ip::make_address(brackets ? host.substr(1, host.size() - 2) : host);
    if (ip.is_v6() != brackets || ip.is_multicast() || (ip.is_v6() && ip.to_v6().is_v4_mapped()) ||
        (ip.is_v4() && ip.to_v4() == asio::ip::address_v4::broadcast()))
        throw Error("expected a unicast IP with brackets for IPv6");
    // A numeric zone on e.g. ::1 can compare unequal in Asio but resolve to
    // the very same listener in the kernel, bypassing loop detection.
    if (brackets && host.contains('%') && (!ip.to_v6().is_link_local() || !ip.to_v6().scope_id()))
        throw Error("an IPv6 zone requires a link-local address and a valid interface scope");
    return {ip, static_cast<unsigned short>(number(text.substr(colon + 1), 0, 65535))};
}

Source parse_source(const std::string& network) {
    if (network.find(':') != std::string::npos)
        return {asio::ip::make_network_v6(network).canonical()};
    return {asio::ip::make_network_v4(network).canonical()};
}

Millis parse_idle_interval(std::string_view value) {
    return Millis{number(value, 50, 60000)};
}

Mode mode_for(std::string_view mode) {
    for (const auto m : {Mode::best, Mode::duplicate, Mode::adaptive, Mode::stripe, Mode::economy,
                         Mode::automatic, Mode::game, Mode::bandwidth, Mode::stable, Mode::cost})
        if (mode == mode_name(m))
            return m;
    throw Error("rule mode must be auto, game, bandwidth, stable, cost, best, economy, duplicate, "
                "adaptive or stripe");
}

PortRange parse_range(std::string_view text) {
    const auto colon = text.rfind(':');
    const auto dash = colon == text.npos ? text.npos : text.find('-', colon + 1);
    const auto start = parse_endpoint(text.substr(0, dash));
    const unsigned end = dash == text.npos ? start.port : number(text.substr(dash + 1), 1, 65535);
    if (end < start.port || end - start.port >= 256)
        throw Error("map ranges must be ascending and contain at most 256 ports");
    return {start, end};
}

bool Config::overlaps_service(const Endpoint& base, unsigned slots) const {
    if (!base.port)
        return false;
    const auto matches = [&](const Endpoint& target) {
        return target.address == base.address && target.port >= base.port &&
               target.port <= base.port + slots;
    };
    for (const auto& [id, primary] : services)
        if (matches(primary) || std::ranges::any_of(backups_for(id), matches))
            return true;
    return false;
}

Mask parse_paths(std::string_view list) {
    Mask allowed = 0;
    for (;;) {
        const auto comma = list.find(',');
        const auto mask = bit(static_cast<PathId>(number(list.substr(0, comma), 1, max_paths)));
        if (allowed & mask)
            throw Error("repeated path");
        allowed |= mask;
        if (comma == std::string_view::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    return allowed;
}

bool Source::matches(const Address& ip) const {
    if (const auto* net = std::get_if<asio::ip::network_v4>(&network)) {
        return ip.is_v4() &&
               asio::ip::network_v4(ip.to_v4(), net->prefix_length()).network() == net->network();
    }
    const auto& net = std::get<asio::ip::network_v6>(network);
    return ip.is_v6() &&
           asio::ip::network_v6(ip.to_v6(), net.prefix_length()).network() == net.network();
}

std::optional<Policy> Config::policy_for(const Address& source, ServiceId service) const {
    if (!services.contains(service))
        return {};
    for (const auto& rule : rules) {
        if ((rule.policy.service && rule.policy.service != service) || !rule.source.matches(source))
            continue;
        Policy p{rule.policy.mode, rule.policy.allowed, service};
        // Classify only after matching the source ACL. A zero intersection
        // cannot fall through to a later, broader source rule.
        if (!carriers.empty()) {
            const auto match = carriers.find(carrier_for(source));
            if (match != carriers.end()) {
                p.allowed &= match->second.allowed;
                p.mode = match->second.mode;
                if (!p.allowed)
                    return {};
            }
        }
        return p;
    }
    return {};
}

Mask Config::mask() const {
    Mask result = 0;
    for (const auto& link : links)
        result |= bit(link.path.id);
    return result;
}

} // namespace flayer
