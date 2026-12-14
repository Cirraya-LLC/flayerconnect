#pragma once

#include "carrier.hpp"
#include "routing.hpp"

#include <asio/ip/address.hpp>
#include <asio/ip/network_v4.hpp>
#include <asio/ip/network_v6.hpp>

#include <filesystem>
#include <istream>
#include <map>
#include <memory>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

namespace flayer {
struct Endpoint {
    Address address;
    unsigned short port{};
    bool operator==(const Endpoint&) const = default;
    bool operator<(const Endpoint& other) const {
        return std::tie(address, port) < std::tie(other.address, other.port);
    }
};

enum class Role { entry, exit, relay, forward };
enum class Protocol : std::uint8_t { udp = 1, tcp = 2 };
struct Link {
    Path path;
    Endpoint bind;
    Endpoint peer;
    std::optional<std::uint64_t> tx_limit = std::nullopt;
};
struct Source {
    std::variant<asio::ip::network_v4, asio::ip::network_v6> network;
    bool matches(const Address& address) const;
};
struct Rule {
    Source source;
    Policy policy;
};
using PortKey = std::pair<Protocol, Endpoint>;
struct Mapping {
    Endpoint target;
    std::vector<Source> sources;
    bool allows(const Address& address) const;
};
struct DirectConfig {
    std::map<PortKey, Mapping> mappings;
    Millis connect_timeout{10000};
    Millis udp_idle{60000};
    std::size_t max_flows = 512;
};
struct PermitFile {
    std::string issuer;
    std::filesystem::path file;
    std::filesystem::path state;
    bool operator==(const PermitFile&) const = default;
};
struct Config {
    Role role{};
    Protocol protocol{};
    DirectConfig direct;
    // Service 0 is reserved for the original, unnumbered single-port format.
    std::map<ServiceId, Endpoint> services;
    std::filesystem::path key;
    std::optional<PermitFile> permit;
    Millis interval{250};
    Millis idle_interval{};
    std::vector<Link> links;
    std::vector<Rule> rules;
    std::vector<std::filesystem::path> carrier_files;
    std::map<std::string, Policy> carriers;
    std::shared_ptr<const CarrierMap> prefixes;
    unsigned client_rtt_ms = 0;
    std::string carrier_for(const Address& source) const {
        return prefixes ? prefixes->lookup(source) : "unknown";
    }
    Endpoint listen{}, left{}, right{};
    std::optional<Policy> policy_for(const Address& source, ServiceId service = 0) const;
    bool numbered() const { return !services.empty() && !services.contains(0); }
    Mask mask() const;
};

Config read_config(std::istream& input);
Config load_config(const std::filesystem::path& path);
Config single_mapping(std::string_view protocol, std::string_view local, std::string_view target,
                      std::string_view cidrs = {});
Mask parse_paths(std::string_view list);
} // namespace flayer
