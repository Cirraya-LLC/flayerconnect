#pragma once

#include "config/config.hpp"

#include <asio/io_context.hpp>

#include <functional>
#include <span>
#include <unordered_map>

namespace flayer {
inline constexpr std::size_t max_dns_clients = 32;

struct NetworkDnsSettings {
    Endpoint listen;
    std::string zone = "flayer.internal";
    bool operator==(const NetworkDnsSettings&) const = default;
};

std::string normalize_network_zone(std::string_view);
void validate_network_dns(const NetworkDnsSettings&);

class NetworkDns {
public:
    virtual ~NetworkDns() = default;
};

// Build once per immutable roster. The directory borrows its address spans
// from that roster and never caches the result of an authorization check.
class NetworkDnsDirectory {
public:
    struct Host {
        std::string name;
        std::span<const Address> addresses;
        std::size_t slot; // zero is the local node
    };
    explicit NetworkDnsDirectory(const Overlay&);
    const Host* find(const std::string& name) const;

private:
    std::vector<Host> hosts_;
    std::unordered_map<std::string, std::size_t> index_;
};

struct NetworkDnsResult {
    bool active{};
    const NetworkDnsDirectory::Host* host{};
};
using NetworkDnsLookup = std::function<NetworkDnsResult(const std::string&)>;
std::unique_ptr<NetworkDns> start_network_dns(asio::io_context&, const NetworkDnsSettings&,
                                              NetworkDnsLookup);
} // namespace flayer
