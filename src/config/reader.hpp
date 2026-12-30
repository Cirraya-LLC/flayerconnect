#pragma once

#include "config.hpp"

#include <charconv>
#include <set>
#include <span>
#include <stdexcept>
#include <type_traits>

namespace flayer::config_detail {
using Error = std::runtime_error;

template <class UInt = unsigned>
UInt number(std::string_view text, std::type_identity_t<UInt> low,
            std::type_identity_t<UInt> high) {
    UInt n = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
    if (ec != std::errc{} || end != text.data() + text.size() || n < low || n > high)
        throw Error("integer missing or out of range");
    return n;
}

// Only the reader retains unresolved directives. Forwarders receive a
// complete Config after cross-field and role-specific validation.
class Draft {
public:
    explicit Draft(Config& result) : c(result) {}
    void parse(const std::string& key, const std::vector<std::string>& args,
               const std::filesystem::path& root);
    void finish(const std::filesystem::path& root);

private:
    void bind_services();
    void check_transport(const std::filesystem::path& root);
    void bind_paths();
    void check_role();

    Config& c;
    bool ip = false;
    std::map<Endpoint, std::vector<Endpoint>> map_backups;
    UdpPools udp_pools;
    Mask standby = 0;
    std::map<PathId, unsigned> weights, capacities, costs;
    std::map<PathId, std::uint64_t> limits;
    PoolTrust pool;
    std::set<std::string> fields;
};

void add_map(DirectConfig&, std::string_view protocol, std::string_view local,
             std::string_view target, std::string_view cidrs);
void add_backup(std::vector<Endpoint>&, const Endpoint& target);
void parse_udp_pool(UdpPools&, const std::filesystem::path& root,
                    std::span<const std::string> args);
void check_udp_pools(Config&, UdpPools);
void check_maps(const DirectConfig&);
} // namespace flayer::config_detail
