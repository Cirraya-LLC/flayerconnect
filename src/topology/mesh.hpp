#pragma once

#include "config/config.hpp"

#include <array>
#include <set>

namespace flayer {
using NodeKey = std::array<unsigned char, 32>;
struct Node {
    Endpoint base{};
    std::string domain;
    std::optional<Source> allowed;
    NodeKey key{};
    bool standby = false;
};

struct Circuit {
    Path path;
    std::vector<std::string> nodes;
};

using Locations = std::map<std::string, Endpoint>;
struct Mesh {
    bool roaming{};
    std::set<std::string> ingress;
    unsigned slots = 8;
    std::vector<unsigned> layers;
    std::map<PathId, Address> sources;
    unsigned max_relays = 3;
    Millis discovery_interval{2000};
    std::map<std::string, Node> nodes;
    std::vector<Circuit> routes;
    std::array<unsigned char, 16> digest{};
    std::uint64_t revision = 0, expires = 0;
    std::string signature;
    std::set<std::string> adjacent(const std::string& self) const;
};

struct Leg {
    Endpoint left{}, right{};
    bool active = false;
};

void ingress_key(std::span<const unsigned char, 32> master, const Endpoint& base,
                 std::span<unsigned char, 32> derived);
Mesh read_mesh(const std::filesystem::path&);
Mesh parse_mesh(std::istream&);
void apply_mesh(Config&, std::shared_ptr<const Mesh>, const std::filesystem::path& root);
void configure_mesh(Config&, const std::filesystem::path& root);
void locate_links(Config&, const Locations&);
std::vector<Leg> transit_legs(const Config&, const Locations&);
Endpoint slot(Endpoint base, PathId id);
bool conflicts(const Mesh&, const Endpoint& base);
} // namespace flayer
