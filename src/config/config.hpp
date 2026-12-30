#pragma once

#include "routing/carrier.hpp"
#include "routing/quota.hpp"
#include "routing/routing.hpp"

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

struct PortRange {
    Endpoint first;
    unsigned last;
    unsigned size() const { return last - first.port + 1; }
    Endpoint at(unsigned offset) const {
        return {first.address, static_cast<unsigned short>(first.port + offset)};
    }
};

enum class Role : std::uint8_t { entry, exit, relay, forward, transit, rendezvous, network };
std::string_view role_name(Role role);
enum class KernelMode : std::uint8_t { off, automatic, required };
enum class Protocol : std::uint8_t { udp = 1, tcp = 2 };
// The values below are part of the wire key derivation. They are never
// selected by a received packet or negotiated down to a weaker mode.
enum class Cipher : std::uint8_t { xchacha20 = 1, xsalsa20 = 2, aes256gcm = 3, none = 4 };
std::string_view cipher_name(Cipher cipher);
Cipher parse_cipher(std::string_view text);
struct Link {
    Path path;
    Endpoint bind;
    Endpoint peer;
    std::optional<std::uint64_t> tx_limit = std::nullopt;
    bool available = true;
    std::string device{};
    bool reverse = false;
    bool dials_tcp(Role role) const { return (role == Role::entry) != reverse; }
};
struct Uplink {
    std::string device;
    Address source;
    bool operator==(const Uplink&) const = default;
};
struct Mesh;
struct Source {
    std::variant<asio::ip::network_v4, asio::ip::network_v6> network;
    bool matches(const Address& address) const;
};
struct Rule {
    Source source;
    Policy policy;
    bool all = false;
};
using PortKey = std::pair<Protocol, Endpoint>;
struct Mapping {
    Endpoint target;
    std::vector<Source> sources;
    std::vector<Endpoint> backups{};
    bool allows(const Address& address) const;
};
using UdpPoolKey = std::variant<ServiceId, Endpoint>;
struct UdpPool {
    std::filesystem::path file;
    std::vector<std::pair<std::string, Endpoint>> targets;
    bool operator==(const UdpPool&) const = default;
};
using UdpPools = std::map<UdpPoolKey, UdpPool>;
struct DirectConfig {
    std::map<PortKey, Mapping> mappings;
    UdpPools udp_pools;
    Millis connect_timeout{10000};
    Millis backend_cooldown{5000};
    Millis udp_idle{60000};
    std::size_t max_flows = 512;
};
struct PermitFile {
    std::string issuer;
    std::filesystem::path file;
    std::filesystem::path state;
    bool operator==(const PermitFile&) const = default;
};
struct PoolTrust {
    std::string group;
    std::string issuer;
    std::vector<std::string> sources;
    unsigned interval = 300;
    std::filesystem::path ca{};
    bool operator==(const PoolTrust&) const = default;
};
struct PunchConfig {
    std::filesystem::path key;
    std::string scope;
    Millis refresh{10000};
    std::string key_id{};
    bool relayed() const { return scope.empty(); }
    bool operator==(const PunchConfig&) const = default;
};
struct ServiceRate {
    unsigned upload{}, download{}, per_source{};
};
struct Overlay;
struct ManagedGate;
struct Config {
    Role role{};
    std::shared_ptr<const Overlay> overlay;
    std::shared_ptr<const ManagedGate> managed_gate;
    // IP peers use the datagram engine, with their own authenticated context.
    std::optional<Policy> ip_policy;
    std::string ip_context;
    // A learned NAT endpoint must not feed its own encrypted packets back
    // into a host or subnet route installed by this network.
    std::vector<Source> underlay_exclusions;
    KernelMode kernel = KernelMode::off;
    KernelMode xdp = KernelMode::off;
    Protocol protocol{};
    Cipher cipher = Cipher::xchacha20;
    std::optional<Protocol> transport;
    PathId pinned_ip = 0;
    Mask kernel_headers = 0;
    Mask relay_paths = 0;
    std::string xdp_device;
    // Endpoint-local transmit limits. The reliable-stream window is in
    // records. The path MTU includes outer IP and UDP headers.
    static constexpr std::size_t min_path_mtu = 576;
    std::size_t tcp_window = 1024;
    std::size_t path_mtu = 1280;
    std::optional<Address> target_source;
    std::optional<Mask> ip_pool;
    std::map<PathId, PunchConfig> punches;
    std::optional<std::uint64_t> relay_limit;
    Protocol outer() const { return transport.value_or(protocol); }
    std::filesystem::path mesh_file, identity;
    std::optional<PoolTrust> pool;
    std::map<PathId, Uplink> uplinks;
    std::optional<Address> access_bind;
    std::filesystem::path measure_key;
    std::filesystem::path access_key;
    std::string access_key_id;
    Millis measure_interval{2000};
    std::string self;
    std::shared_ptr<const Mesh> mesh;
    Mask standby_mask = 0;
    unsigned rekey_seconds = 3600;
    DirectConfig direct;
    // Service 0 is reserved for the original, unnumbered single-port format.
    std::map<ServiceId, Endpoint> services;
    std::map<ServiceId, ServiceRate> rates;
    std::map<ServiceId, std::vector<Endpoint>> backups;
    UdpPools udp_pools;
    Millis connect_timeout{30000};
    Millis backend_cooldown{5000};
    std::span<const Endpoint> backups_for(ServiceId id) const {
        const auto it = backups.find(id);
        if (it == backups.end())
            return {};
        return it->second;
    }
    template <class Visitor> void visit_services(Visitor visit) const {
        for (const auto& [id, primary] : services) {
            visit(id, primary);
            for (const auto& backup : backups_for(id))
                visit(id, backup);
        }
    }
    bool overlaps_service(const Endpoint& base, unsigned slots) const;
    std::filesystem::path key;
    std::filesystem::path device_key;
    std::string peer_key;
    bool device_mode() const { return !device_key.empty(); }
    bool device_revoked() const { return device_mode() && peer_key == "revoked"; }
    std::optional<PermitFile> permit;
    static constexpr Millis default_interval{250};
    Millis interval{default_interval};
    Millis idle_interval{};
    std::vector<Link> links;
    std::vector<QuotaBinding> quotas;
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
    Mask eligible() const {
        if (ip_policy)
            return ip_policy->allowed;
        return pinned_ip ? bit(pinned_ip) : ip_pool.value_or(mask());
    }
};

Millis parse_idle_interval(std::string_view value);
Mode mode_for(std::string_view mode);
Address parse_ip(std::string_view text);
Endpoint parse_endpoint(std::string_view text);
PortRange parse_range(std::string_view text);
Source parse_source(const std::string& network);
Config read_config(std::istream& input, const std::filesystem::path& root = {});
Config load_config(const std::filesystem::path& path);
Config single_mapping(std::string_view protocol, std::string_view local, std::string_view target,
                      std::string_view cidrs = {});
Mask parse_paths(std::string_view list);

// Validate endpoint credentials without installing a permit. Return the paths
// permitted by local selection and the signed grant before checking interfaces.
Mask validate_config(const Config& cfg);
} // namespace flayer
