#include "mesh.hpp"
#include "keys.hpp"
#include "pool.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <queue>
#include <sstream>
#include <stdexcept>

namespace flayer {
namespace {
using Error = std::runtime_error;
using Edges = std::map<std::pair<std::string, std::string>, unsigned>;
unsigned decimal(const std::string& s, unsigned low, unsigned high) {
    unsigned value{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || end != s.data() + s.size() || value < low || value > high)
        throw Error("mesh integer out of range");
    return value;
}

bool overlaps(const Endpoint& a, const Endpoint& b, unsigned slots) {
    return a.port && b.port && a.address == b.address && a.port <= b.port + slots &&
           b.port <= a.port + slots;
}

void parse_node(Mesh& m, const std::vector<std::string>& v) {
    const auto& kind = v[0];
    const bool endpoint = kind == "entry" || kind == "client" || kind == "exit";
    const bool dynamic = kind == "discover";
    Node node;
    std::string name;
    if (endpoint && v.size() == 2) {
        name = kind == "client" ? "entry" : kind;
        node.base = parse_endpoint(v[1]);
        if (kind == "client") {
            if (!node.base.address.is_unspecified())
                throw Error("client requires a wildcard local base");
            m.roaming = true;
        }
    } else if (dynamic || kind == "node") {
        const std::size_t size = dynamic ? 5 : 4;
        if (v.size() != size && (v.size() != size + 1 || v.back() != "standby"))
            throw Error("invalid relay declaration");
        name = v[1];
        node.domain = v[3];
        node.standby = v.size() > size;
        if (!valid_label(name) || name == "entry" || name == "exit" || !valid_label(node.domain) ||
            node.domain == "direct")
            throw Error("invalid node name or failure domain");
        if (dynamic) {
            node.allowed = parse_source(v[2]);
            const auto& hex = v[4];
            if (hex.size() != node.key.size() * 2 ||
                sodium_hex2bin(node.key.data(), node.key.size(), hex.data(), hex.size(), nullptr,
                               nullptr, nullptr) ||
                !crypto_core_ed25519_is_valid_point(node.key.data()))
                throw Error("invalid discovery key");
        } else
            node.base = parse_endpoint(v[2]);
    } else
        throw Error("invalid mesh directive");
    if (!m.nodes.emplace(name, std::move(node)).second || m.nodes.size() > 64)
        throw Error("duplicate node or more than 64 nodes");
}

void validate(Mesh& m, Edges& edges) {
    if (!m.nodes.contains("entry") || !m.nodes.contains("exit"))
        throw Error("mesh needs entry and exit");
    if (m.roaming && (m.layers.empty() || !m.sources.empty()))
        throw Error("client requires layers and no fixed client-source");
    const bool ipv4 = m.nodes.at("entry").base.address.is_v4();
    std::set<NodeKey> keys;
    for (const auto& [name, node] : m.nodes) {
        if (node.allowed) {
            if (std::holds_alternative<asio::ip::network_v4>(node.allowed->network) != ipv4 ||
                !keys.insert(node.key).second)
                throw Error("discovery address family mismatch or repeated public key");
        } else if (!node.base.port ||
                   (node.base.address.is_unspecified() && !(m.roaming && name == "entry")) ||
                   node.base.address.is_v4() != ipv4 || node.base.port + m.slots > 65535)
            throw Error(
                "mesh needs specific addresses of one family and space above each base port");
        for (const auto& [other, peer] : m.nodes)
            if (name != other && overlaps(node.base, peer.base, m.slots))
                throw Error("node port ranges overlap");
    }
    // Edges are directional for setup, with replies following the reverse chain.
    // Two roaming peers cannot bootstrap one another without a fixed contact.
    auto legal = [&](const std::string& a, const std::string& b) {
        return a != b && a != "exit" && b != "entry" && m.nodes.contains(a) &&
               m.nodes.contains(b) && !(m.nodes.at(a).allowed && m.nodes.at(b).allowed);
    };
    for (const auto& [id, source] : m.sources)
        if (!id || id > m.slots || source.is_v4() != ipv4 || source.is_unspecified() ||
            source.is_multicast())
            throw Error("invalid first-hop source address");
    if (!m.layers.empty()) {
        if (!edges.empty())
            throw Error("layers cannot be mixed with edges");
        return;
    }
    if (edges.empty()) {
        for (const auto& [a, src] : m.nodes)
            for (const auto& [b, dst] : m.nodes)
                if (legal(a, b))
                    edges[{a, b}] = 1;
    } else {
        for (const auto& [ends, cost] : edges)
            if (!legal(ends.first, ends.second))
                throw Error("invalid edge, unknown node or adjacent discovery nodes");
    }
}

Circuit circuit(const Mesh& m, std::vector<std::string> names, unsigned cost) {
    Path path{static_cast<PathId>(m.routes.size() + 1), "direct", cost};
    for (const auto& name : names) {
        if (!path.chain.empty())
            path.chain += '>';
        path.chain += name;
        const auto& node = m.nodes.at(name);
        if (!node.domain.empty()) {
            path.domains.push_back(node.domain);
            path.standby |= node.standby;
        }
    }
    if (!path.domains.empty())
        path.domain = path.domains.front();
    else
        path.domains.push_back("direct");
    return {std::move(path), std::move(names)};
}

struct Member {
    std::string name;
    unsigned cost{};
};
using Positions = std::map<std::pair<unsigned, unsigned>, Member>;
// A slot is a tuple of pool positions. Never compact empty positions or
// renumber another chain on replacement, cost updates or maintenance.
void combine(Mesh& m, const Positions& members, bool explicit_slots) {
    unsigned count = 1;
    for (auto width : m.layers) {
        count *= width;
        if (count > max_paths)
            throw Error("layer product exceeds 32 slots");
    }
    if (explicit_slots && m.slots != count)
        throw Error("slots must equal layer product");
    m.slots = count;
    if (m.nodes.size() != members.size() + 2)
        throw Error("layers accept only positioned members");
    for (const auto& [position, member] : members) {
        const auto [level, index] = position;
        if (level == 1)
            m.ingress.insert(member.name);
        if (level > m.layers.size() || index > m.layers[level - 1])
            throw Error("member outside declared layer");
    }
    for (unsigned slot = 0; slot < count; ++slot) {
        std::vector<std::string> names{"entry"};
        unsigned stride = count, cost = 0;
        for (unsigned j = 0; j < m.layers.size(); ++j) {
            stride /= m.layers[j];
            const auto it = members.find({j + 1, (slot / stride) % m.layers[j] + 1});
            if (it == members.end())
                break;
            cost += it->second.cost;
            names.push_back(it->second.name);
        }
        if (names.size() != m.layers.size() + 1)
            continue;
        names.push_back("exit");
        auto r = circuit(m, std::move(names), cost);
        r.path.id = static_cast<PathId>(slot + 1);
        m.routes.push_back(std::move(r));
    }
    if (m.routes.empty())
        throw Error("each layer needs an active member");
}

// Bounded K shortest simple paths. The minimum remaining cost with a hop
// limit is an admissible lower bound, even when some nodes are already used.
void plan(Mesh& m, const Edges& edges) {
    const auto limit = m.max_relays + 1;
    using Distances = std::map<std::string, unsigned>;
    std::vector<Distances> distance(limit + 1);
    distance[0]["exit"] = 0;
    const auto better = [](Distances& d, const std::string& name, unsigned cost) {
        auto [it, new_node] = d.try_emplace(name, cost);
        if (!new_node)
            it->second = std::min(it->second, cost);
    };
    std::map<std::string, Distances> outgoing;
    for (const auto& [edge, cost] : edges)
        outgoing[edge.first][edge.second] = cost;
    for (unsigned i = 1; i <= limit; ++i) {
        distance[i] = distance[i - 1];
        for (const auto& [ends, cost] : edges)
            if (auto it = distance[i - 1].find(ends.second); it != distance[i - 1].end())
                better(distance[i], ends.first, cost + it->second);
    }
    if (!distance[limit].contains("entry"))
        throw Error("no route within the relay limit");
    struct State {
        unsigned estimate, cost;
        std::vector<std::string> names;
    };
    auto later = [](const State& a, const State& b) {
        if (a.estimate != b.estimate)
            return a.estimate > b.estimate;
        if (a.names.size() != b.names.size())
            return a.names.size() > b.names.size();
        return a.names > b.names;
    };
    std::priority_queue<State, std::vector<State>, decltype(later)> next(later);
    next.push({distance[limit]["entry"], 0, {"entry"}});
    std::size_t expansions = 0;
    while (!next.empty() && m.routes.size() < m.slots) {
        auto current = next.top();
        next.pop();
        if (current.names.back() == "exit") {
            m.routes.push_back(circuit(m, std::move(current.names), current.cost));
            continue;
        }
        if (current.names.size() > limit)
            continue;
        const auto& suffix = distance[limit - current.names.size()];
        for (const auto& [name, edge] : outgoing[current.names.back()]) {
            auto it = suffix.find(name);
            if (it == suffix.end() || std::ranges::find(current.names, name) != current.names.end())
                continue;
            if (++expansions > 65536)
                throw Error("too many route candidates, constrain edges or max-relays");
            auto names = current.names;
            names.push_back(name);
            const auto cost = current.cost + edge;
            next.push({cost + it->second, cost, std::move(names)});
        }
    }
    if (m.routes.empty())
        throw Error("no simple route");
}
} // namespace

Mesh read_mesh(const std::filesystem::path& path) {
    std::ifstream file(path);
    if (!file)
        throw Error("cannot open mesh file");
    return parse_mesh(file);
}

Mesh parse_mesh(std::istream& file) {
    Mesh m;
    Edges edges;
    Positions members;
    std::set<std::string> options;
    crypto_generichash_state hash{};
    crypto_generichash_init(&hash, nullptr, 0, m.digest.size());
    unsigned n = 0;
    for (std::string line; std::getline(file, line);) {
        if (++n > 8192 || line.size() > 1024)
            throw Error("mesh file too large");
        std::istringstream parts(line.substr(0, line.find('#')));
        std::vector<std::string> words;
        for (std::string s; parts >> s;) {
            crypto_generichash_update(&hash, reinterpret_cast<const unsigned char*>(s.c_str()),
                                      s.size() + 1);
            words.push_back(s);
        }
        if (words.empty())
            continue;
        try {
            auto& k = words.front();
            if (k == "layers" && words.size() >= 2 && words.size() <= max_relay_hops + 1) {
                if (!m.layers.empty())
                    throw Error("duplicate layer definition");
                for (std::size_t i = 1; i < words.size(); ++i)
                    m.layers.push_back(decimal(words[i], 1, max_paths));
            } else if (k == "member" && words.size() >= 6 && words.size() <= 8) {
                const auto level = decimal(words[1], 1, max_relay_hops);
                const auto position = decimal(words[2], 1, max_paths);
                const bool standby = words.back() == "standby";
                if (words.size() == 8 && !standby)
                    throw Error("invalid member option");
                const unsigned cost = words.size() - standby == 7 ? decimal(words[6], 0, 60000) : 0;
                if (!members.emplace(std::pair{level, position}, Member{words[3], cost}).second)
                    throw Error("duplicate pool position");
                std::vector<std::string> node{"node", words[3], words[4], words[5]};
                if (standby)
                    node.emplace_back("standby");
                parse_node(m, node);
            } else if (k == "client-source" && words.size() == 3) {
                const auto paths = parse_paths(words[1]);
                const auto source = parse_ip(words[2]);
                for (PathId i = 1; i <= max_paths; ++i)
                    if ((paths & bit(i)) && !m.sources.emplace(i, source).second)
                        throw Error("duplicate client source");
            } else if (k == "edge" && words.size() == 4) {
                if (!edges.emplace(std::make_pair(words[1], words[2]), decimal(words[3], 0, 60000))
                         .second)
                    throw Error("duplicate edge");
            } else if ((k == "slots" || k == "max-relays" || k == "discovery-ms") &&
                       words.size() == 2) {
                if (!options.insert(k).second)
                    throw Error("duplicate option");
                if (k == "slots")
                    m.slots = decimal(words[1], 1, max_paths);
                if (k == "max-relays")
                    m.max_relays = decimal(words[1], 0, max_relay_hops);
                if (k == "discovery-ms")
                    m.discovery_interval = Millis{decimal(words[1], 250, 60000)};
            } else
                parse_node(m, words);
        } catch (const std::exception& e) {
            throw Error("mesh line " + std::to_string(n) + ": " + e.what());
        }
    }
    if (file.bad())
        throw Error("cannot read mesh file");
    crypto_generichash_final(&hash, m.digest.data(), m.digest.size());
    if (!m.layers.empty()) {
        if (options.contains("max-relays"))
            throw Error("layers set their own relay count");
        combine(m, members, options.contains("slots"));
    } else if (!members.empty())
        throw Error("members require layers");
    validate(m, edges);
    if (m.layers.empty())
        plan(m, edges);
    return m;
}

void ingress_key(std::span<const unsigned char, 32> master, const Endpoint& base,
                 std::span<unsigned char, 32> derived) {
    const auto name =
        "flayer-access-v1/[" + base.address.to_string() + "]:" + std::to_string(base.port);
    crypto_generichash(derived.data(), derived.size(),
                       reinterpret_cast<const unsigned char*>(name.data()), name.size(),
                       master.data(), master.size());
}
Endpoint slot(Endpoint base, PathId id) {
    if (!base.port || static_cast<unsigned>(base.port) + id > 65535)
        throw Error("bad base port");
    base.port = static_cast<unsigned short>(base.port + id);
    return base;
}

bool conflicts(const Mesh& mesh, const Endpoint& base) {
    if (!base.port || base.port + mesh.slots > 65535)
        return true;
    for (const auto& [name, node] : mesh.nodes)
        if (overlaps(node.base, base, mesh.slots))
            return true;
    return false;
}

std::set<std::string> Mesh::adjacent(const std::string& self) const {
    std::set<std::string> neighbors;
    for (const auto& route : routes) {
        auto it = std::ranges::find(route.nodes, self);
        if (it == route.nodes.end())
            continue;
        if (it != route.nodes.begin())
            neighbors.insert(*std::prev(it));
        if (std::next(it) != route.nodes.end())
            neighbors.insert(*std::next(it));
    }
    return neighbors;
}

namespace {
std::optional<Endpoint> address(const Config& cfg, const Locations& locations,
                                const std::string& name, PathId id) {
    const auto& node = cfg.mesh->nodes.at(name);
    if (name == "entry" && cfg.mesh->sources.contains(id)) {
        auto result = slot(node.base, id);
        result.address = cfg.mesh->sources.at(id);
        return result;
    }
    if (!node.allowed)
        return slot(node.base, id);
    auto it = locations.find(name);
    if (it == locations.end())
        return {};
    return slot(it->second, id);
}
} // namespace

void locate_links(Config& cfg, const Locations& locations) {
    const auto& mesh = *cfg.mesh;
    const bool entry = cfg.role == Role::entry;
    for (const auto& route : mesh.routes) {
        auto& link = cfg.links.at(route.path.id - 1);
        const auto& name = route.nodes.at(entry ? 1 : route.nodes.size() - 2);
        auto peer = address(cfg, locations, name, route.path.id);
        link.available = peer.has_value();
        if (peer) {
            link.peer = *peer;
            if (!entry && cfg.outer() == Protocol::tcp)
                link.peer.port = 0;
        }
    }
}

std::vector<Leg> transit_legs(const Config& cfg, const Locations& locations) {
    std::vector<Leg> legs(cfg.mesh->slots);
    for (const auto& route : cfg.mesh->routes) {
        auto it = std::ranges::find(route.nodes, cfg.self);
        if (it == route.nodes.end() || it == route.nodes.begin() ||
            std::next(it) == route.nodes.end())
            continue;
        auto left = address(cfg, locations, *std::prev(it), route.path.id);
        auto right = address(cfg, locations, *std::next(it), route.path.id);
        if (!left || !right)
            continue;
        if (cfg.outer() == Protocol::tcp)
            left->port = 0;
        legs.at(route.path.id - 1) = {*left, *right, true};
    }
    return legs;
}

void configure_mesh(Config& cfg, const std::filesystem::path& root) {
    if (cfg.mesh_file.is_relative())
        cfg.mesh_file = root / cfg.mesh_file;
    apply_mesh(cfg, cfg.pool ? load_pool(cfg) : std::make_shared<Mesh>(read_mesh(cfg.mesh_file)),
               root);
}

void apply_mesh(Config& cfg, std::shared_ptr<const Mesh> topology,
                const std::filesystem::path& root) {
    cfg.mesh = std::move(topology);
    const auto& mesh = *cfg.mesh;
    const bool needs_access =
        mesh.roaming &&
        (cfg.role == Role::entry || (cfg.role == Role::transit && mesh.ingress.contains(cfg.self)));
    if (needs_access != !cfg.access_key.empty())
        throw Error("only a roaming client and its first hop require access-key");
    if (mesh.roaming)
        cfg.transport = Protocol::udp;
    if (cfg.role == Role::transit) {
        if (cfg.self == "entry" || cfg.self == "exit" || !mesh.nodes.contains(cfg.self))
            throw Error("unknown transit node");
        const auto& local = mesh.nodes.at(cfg.self);
        if (local.allowed) {
            if (cfg.identity.empty() || !local.allowed->matches(cfg.listen.address) ||
                cfg.listen.address.is_unspecified() || conflicts(mesh, cfg.listen))
                throw Error("discovery node requires an allowed listen address and identity-file");
            if (cfg.identity.is_relative())
                cfg.identity = root / cfg.identity;
            Secret<crypto_sign_SECRETKEYBYTES> secret, derived;
            read_key(cfg.identity, secret.bytes);
            NodeKey pub{};
            if (crypto_sign_seed_keypair(pub.data(), derived.bytes.data(), secret.bytes.data()) ||
                sodium_memcmp(secret.bytes.data(), derived.bytes.data(), secret.bytes.size()) ||
                pub != local.key)
                throw Error("wrong discovery identity");
        } else {
            if (!cfg.identity.empty() || cfg.listen != Endpoint{})
                throw Error("fixed nodes use their configured base");
            cfg.listen = local.base;
        }
        return;
    }
    const bool entry = cfg.role == Role::entry;
    cfg.self = entry ? "entry" : "exit";
    const auto& local = mesh.nodes.at(cfg.self).base;
    for (const auto& [sid, service] : cfg.services) {
        for (const auto& [name, node] : mesh.nodes)
            if (service.address == node.base.address && node.base.port &&
                service.port >= node.base.port && service.port <= node.base.port + mesh.slots)
                throw Error("service overlaps mesh port range");
    }
    for (unsigned i = 0; i < mesh.slots; ++i) {
        const auto id = static_cast<PathId>(i + 1);
        const auto route = std::ranges::find_if(
            mesh.routes, [id](const Circuit& candidate) { return candidate.path.id == id; });
        const auto path = route != mesh.routes.end() ? route->path : Path{id, "unused", 0};
        auto bind = slot(local, id);
        if (entry && cfg.access_bind) {
            if (cfg.access_bind->is_v4() != local.address.is_v4())
                throw Error("access-bind address family mismatch");
            bind.address = *cfg.access_bind;
        }
        if (entry && cfg.outer() == Protocol::tcp)
            bind.port = 0;
        if (cfg.uplinks.contains(id))
            bind.address = cfg.uplinks.at(id).source;
        cfg.links.push_back({path, bind, {}, std::nullopt, false});
        if (cfg.uplinks.contains(id))
            cfg.links.back().device = cfg.uplinks.at(id).device;
    }
    locate_links(cfg, {});
}
} // namespace flayer
