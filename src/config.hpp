#pragma once

#include "routing.hpp"

#include <asio/ip/address.hpp>
#include <asio/ip/network_v4.hpp>
#include <asio/ip/network_v6.hpp>

#include <filesystem>
#include <istream>
#include <map>
#include <string_view>
#include <tuple>
#include <variant>
#include <vector>

namespace flayer {
using Address = asio::ip::address;
struct Endpoint {
    Address address;
    unsigned short port{};
    bool operator==(const Endpoint&) const = default;
    bool operator<(const Endpoint& other) const {
        return std::tie(address, port) < std::tie(other.address, other.port);
    }
};

enum class Role { entry, exit, relay };
enum class Protocol : std::uint8_t { udp = 1, tcp = 2 };
struct Link {
    Path path;
    Endpoint bind;
    Endpoint peer;
    std::optional<std::uint64_t> tx_limit = std::nullopt;
};
struct Rule {
    std::variant<asio::ip::network_v4, asio::ip::network_v6> source;
    Policy policy;
    bool matches(const Address& address) const;
};
struct PermitFile {
    std::string issuer;
    std::filesystem::path file;
    std::filesystem::path state;
};
struct Config {
    Role role{};
    Protocol protocol{};
    // Service 0 is reserved for the original, unnumbered single-port format.
    std::map<ServiceId, Endpoint> services;
    std::filesystem::path key;
    std::optional<PermitFile> permit;
    Millis interval{250};
    Millis idle_interval{};
    std::vector<Link> links;
    std::vector<Rule> rules;
    Endpoint listen{}, left{}, right{};
    std::optional<Policy> policy_for(const Address& source, ServiceId service = 0) const;
    bool numbered() const { return !services.empty() && !services.contains(0); }
    Mask mask() const;
};

Config read_config(std::istream& input);
Config load_config(const std::filesystem::path& path);
Mask parse_paths(std::string_view list);
} // namespace flayer
