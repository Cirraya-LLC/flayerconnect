#include "dns.hpp"
#include "platform/addresses.hpp"
#include "security/permit.hpp"
#include "transport/health_snapshot.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace flayer {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;
using snapshot::max_line;
using snapshot::max_rate;
using snapshot::number;
using snapshot::rows;
using snapshot::Words;
constexpr unsigned zone_id = 1;

std::string canonical(std::string name) {
    if (name.ends_with('.'))
        name.pop_back();
    for (auto& c : name)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    return name;
}

std::string hostname(const std::string& text) {
    auto name = canonical(text);
    if (name.empty() || name.size() > 253 || name.ends_with('.') ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-.") != std::string::npos)
        throw Error("invalid DNS name");
    std::istringstream labels(name);
    for (std::string part; std::getline(labels, part, '.');)
        if (part.empty() || part.size() > 63 || part.front() == '-' || part.back() == '-')
            throw Error("invalid DNS label");
    return name;
}

struct Prefix {
    std::array<unsigned char, 16> address{};
    unsigned bits;
    bool v4;
    auto operator<=>(const Prefix&) const = default;
};

Prefix source(std::string_view text, bool hint = false) {
    const auto slash = text.find('/');
    auto host = text.substr(0, slash);
    if (const auto scope = host.find('%'); scope != host.npos) {
        if (hint || !host.contains(':') || !valid_label(host.substr(scope + 1)))
            throw Error("invalid address scope");
        host = host.substr(0, scope);
    }
    const auto ip = asio::ip::make_address(host);
    const unsigned width = ip.is_v4() ? 32 : 128;
    const auto length = slash == text.npos ? width : number(text.substr(slash + 1), width);
    if (hint && (!length || slash == text.npos))
        throw Error("hint requires a nonzero prefix");
    Prefix p{{}, length, ip.is_v4()};
    if (p.v4)
        std::ranges::copy(ip.to_v4().to_bytes(), p.address.begin());
    else
        p.address = ip.to_v6().to_bytes();
    for (unsigned i = length; i < width; ++i)
        if ((p.address[i / 8] & (128u >> (i % 8))) != 0)
            throw Error("nonzero host bits in DNS prefix");
    return p;
}

struct Site {
    Address ip;
    unsigned latency, capacity, cost;
    std::map<Prefix, unsigned> hints{};
};
struct Record {
    std::string policy;
    Words ids;
};

// Group names by suffix so even misses in a deep zone take a tree lookup.
struct BySuffix {
    bool operator()(const std::string& a, const std::string& b) const {
        return std::lexicographical_compare(a.rbegin(), a.rend(), b.rbegin(), b.rend());
    }
};

struct Zone {
    std::string name;
    Words servers;
    fs::path health;
    unsigned serial = 1, ttl = 30;
    std::map<std::string, Site> sites;
    std::map<std::string, Record, BySuffix> records;

    bool owns(const std::string& owner) const {
        return owner == name || owner.ends_with("." + name);
    }

    bool has_children(const std::string& owner) const {
        const auto suffix = "." + owner;
        const auto child = records.lower_bound(suffix);
        return child != records.end() && child->first.ends_with(suffix);
    }
};

Zone parse_zone(std::string text) {
    Zone z;
    std::set<std::string> settings;
    unsigned hints = 0;
    rows(std::move(text), "DNS config", [&](const Words& w) {
        const auto& key = w[0];
        if (key == "endpoint" && w.size() == 6) {
            if (!valid_health_id(w[1]) || w[2].contains('%') || z.sites.size() >= 256)
                throw Error("invalid or excessive DNS endpoint");
            const auto ip = asio::ip::make_address(w[2]);
            if (!usable_pool_ip(ip) || std::ranges::any_of(z.sites, [&](const auto& pair) {
                    return pair.second.ip == ip;
                }))
                throw Error("invalid or duplicate DNS endpoint address");
            Site site{ip, number(w[3], 60000u), number(w[4], max_rate, 1u), number(w[5], 1000000u)};
            if (!z.sites.emplace(w[1], std::move(site)).second)
                throw Error("duplicate endpoint ID");
        } else if (key == "hint" && w.size() == 4) {
            auto it = z.sites.find(w[2]);
            if (it == z.sites.end() || ++hints > 4096 ||
                !it->second.hints.emplace(source(w[1], true), number(w[3], 60000u)).second)
                throw Error("hint needs a defined endpoint and unique prefix");
        } else if (key == "name" && w.size() == 4) {
            const auto& mode = w[2];
            if (mode != "auto" && mode != "game" && mode != "bandwidth" && mode != "stable" &&
                mode != "cost")
                throw Error("invalid DNS policy");
            Record record{mode, {}};
            if (w[3] != "all") {
                std::istringstream ids(w[3]);
                std::set<std::string> seen;
                for (std::string id; std::getline(ids, id, ',');) {
                    if (id.empty() || !seen.insert(id).second)
                        throw Error("invalid endpoint list");
                    record.ids.push_back(id);
                }
                if (w[3].ends_with(','))
                    throw Error("incomplete endpoint list");
            }
            if (z.records.size() >= 1024 ||
                !z.records.emplace(hostname(w[1]), std::move(record)).second)
                throw Error("duplicate or excessive DNS name");
        } else if (key == "ns" && w.size() == 2) {
            auto name = hostname(w[1]);
            if (z.servers.size() >= 8 || std::ranges::find(z.servers, name) != z.servers.end())
                throw Error("duplicate or excessive name server");
            z.servers.push_back(std::move(name));
        } else if (w.size() != 2 || !settings.insert(key).second)
            throw Error("invalid or duplicate DNS setting");
        else if (key == "zone")
            z.name = hostname(w[1]);
        else if (key == "health")
            z.health = w[1];
        else if (key == "serial")
            z.serial = number(w[1], UINT32_MAX, 1u);
        else if (key == "ttl")
            z.ttl = number(w[1], 300u, 1u);
        else
            throw Error("unknown DNS setting");
    });
    if (z.name.empty() || z.name.size() > 242 || z.servers.empty() || z.health.empty() ||
        z.sites.empty() || z.records.empty())
        throw Error("expected zone, ns, health, endpoint and name");
    for (const auto& server : z.servers)
        if (z.owns(server))
            throw Error("ns must have independent addresses outside the dedicated zone");
    for (auto& [owner, record] : z.records) {
        if (!z.owns(owner))
            throw Error("DNS name outside zone");
        if (record.ids.empty())
            for (const auto& site : z.sites)
                record.ids.push_back(site.first);
        for (const auto& id : record.ids)
            if (!z.sites.contains(id))
                throw Error("unknown DNS endpoint");
    }
    return z;
}

// Each site's most specific known prefix overrides its default RTT. Scope
// also covers losing candidates, including disjoint and nested exceptions.
unsigned latency(const Site& site, const Prefix& client, unsigned& scope) {
    unsigned best = 0, result = site.latency;
    for (const auto& [net, ms] : site.hints) {
        if (net.v4 != client.v4)
            continue;
        const unsigned bits = std::min(client.bits, net.bits);
        unsigned common = 0;
        while (common < bits) {
            const auto delta =
                static_cast<unsigned char>(client.address[common / 8] ^ net.address[common / 8]);
            common += static_cast<unsigned>(std::countl_zero(delta));
            if (delta)
                break;
        }
        common = std::min(common, bits);
        // If ECS is too coarse for a nested hint, advertise the necessary
        // length (RFC 7871 §7.2.1) without guessing the missing address bits.
        scope = std::max(scope, common == bits ? net.bits : common + 1);
        if (common == net.bits && common > best) {
            result = ms;
            best = common;
        }
    }
    return result;
}

struct Answer {
    std::string type, content, id;
    unsigned ttl;
};
struct Response {
    std::vector<Answer> answers;
    unsigned scope = 0;
};

// The automatic score models the time for 128 KiB plus load and cost
// penalties. Other policies use it as a secondary key for deterministic ties.
auto rank(const Site& site, const HealthState& state, std::string_view policy, unsigned ms) {
    const auto rate = std::min<std::uint64_t>(
        state.available,
        std::max<std::uint64_t>(1, std::uint64_t(site.capacity) * (100 - state.load) / 100));
    const auto score = ms + site.cost + state.load + (1'048'576 + rate - 1) / rate;
    auto priority = score;
    if (policy == "game")
        priority = ms;
    else if (policy == "bandwidth")
        priority = max_rate - rate;
    else if (policy == "cost")
        priority = site.cost;
    else if (policy == "stable")
        priority = state.load;
    return std::pair{priority, score};
}

class Backend {
    fs::path file_;
    snapshot::File<Zone> zone_;
    snapshot::File<HealthTable> status_;

public:
    explicit Backend(fs::path file) : file_(std::move(file)) {}

    const Zone& settings() {
        return zone_.read_snapshot(file_, [&](std::string text) {
            status_ = {};
            return parse_zone(std::move(text));
        });
    }

    const HealthTable& health(const Zone& zone) {
        return status_.read_snapshot(file_.parent_path() / zone.health, [&](std::string text) {
            return snapshot::parse_health(
                std::move(text), [&](const std::string& id) { return zone.sites.contains(id); });
        });
    }

    Response lookup(const std::string& owner, std::string_view type, const Prefix& client) {
        const auto& zone = settings();
        Response reply;
        const auto want = [type](std::string_view rr) { return type == rr || type == "ANY"; };
        if (owner == zone.name) {
            if (want("SOA")) {
                auto soa = zone.servers.front() + " hostmaster." + zone.name + " " +
                           std::to_string(zone.serial) + " 3600 600 86400 " +
                           std::to_string(zone.ttl);
                reply.answers.push_back({"SOA", std::move(soa), {}, zone.ttl});
            }
            if (want("NS"))
                for (const auto& ns : zone.servers)
                    reply.answers.push_back({"NS", ns, {}, zone.ttl});
        }
        const auto it = zone.records.find(owner);
        if (it == zone.records.end()) {
            // The 4.9 pipe backend drops empty fields, but its ENT parser
            // rejects nonempty content. A zero-TTL empty TXT at intermediate
            // names preserves NODATA for address queries without hiding children.
            if (owner != zone.name && zone.owns(owner) && want("TXT") && zone.has_children(owner))
                reply.answers.push_back({"TXT", "\"\"", {}, 0});
            return reply;
        }
        if (!want("A") && !want("AAAA"))
            return reply;
        const auto& record = it->second;
        const auto& states = health(zone);
        const auto now = unix_seconds();
        bool configured = false;
        for (const auto* rr : {"A", "AAAA"}) {
            if (!want(rr))
                continue;
            std::string selected;
            std::pair<std::uint64_t, std::uint64_t> best{};
            for (const auto& id : record.ids) {
                const auto& site = zone.sites.at(id);
                if (site.ip.is_v4() != (std::string_view(rr) == "A"))
                    continue;
                configured = true;
                const auto row = states.find(id);
                if (row == states.end())
                    continue;
                const auto& state = row->second;
                if (!state.usable(now))
                    continue;
                const auto score =
                    rank(site, state, record.policy, latency(site, client, reply.scope));
                if (selected.empty() || std::tie(score, id) < std::tie(best, selected)) {
                    selected = id;
                    best = score;
                }
            }
            if (!selected.empty()) {
                const auto valid = states.at(selected).until - now;
                const auto ttl = static_cast<unsigned>(std::min<std::uint64_t>(valid, zone.ttl));
                reply.answers.push_back(
                    {rr, zone.sites.at(selected).ip.to_string(), selected, ttl});
            }
        }
        if (configured && reply.answers.empty())
            throw Error("no eligible DNS endpoint");
        return reply;
    }
};

void query(Backend& backend, const std::string& line) {
    std::istringstream fields(line);
    std::array<std::string, 8> q;
    for (auto& field : q)
        if (!std::getline(fields, field, '\t') || field.empty())
            throw Error("missing DNS query field");
    if (!fields.eof() || q[0] != "Q" || q[2] != "IN" || q[5].contains('/') || q[6].contains('/'))
        throw Error("unsupported DNS question");
    if (q[4] != "-1")
        number(q[4]);
    source(q[5]);
    source(q[6]);
    const auto owner = canonical(std::move(q[1]));
    const auto reply = backend.lookup(owner, q[3], source(q[7]));
    for (const auto& rr : reply.answers)
        std::cout << "DATA\t" << reply.scope << "\t1\t" << owner << "\tIN\t" << rr.type << '\t'
                  << rr.ttl << '\t' << zone_id << '\t' << rr.content << '\n';
    std::cout << "END\n";
}

int pipe_backend(Backend& backend) {
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    bool ready = false;
    std::string line;
    for (char c; std::cin.get(c);) {
        if (c != '\n') {
            if (line.size() <= max_line)
                line += c;
            continue;
        }
        try {
            if (line.starts_with("HELO\t"))
                ready = false;
            if (line.size() > max_line || line.contains('\0') || line.contains('\r'))
                throw Error("malformed DNS question");
            if (line == "HELO\t3") {
                backend.settings();
                ready = true;
                std::cout << "OK\tFlayerConnect\n";
            } else if (!ready) {
                std::cout << "FAIL\n";
            } else {
                query(backend, line);
            }
        } catch (const std::exception&) {
            std::cout << "FAIL\n";
        }
        if (!std::cout.flush())
            return 1;
        line.clear();
    }
    return std::cin.eof() ? 0 : 1;
}
} // namespace

int dns_command(int argc, char** argv) {
    if (argc == 4 || argc == 7) {
        Backend backend(argv[3]);
        const std::string_view verb(argv[2]);
        if (argc == 4 && verb == "pipe")
            return pipe_backend(backend);
        if (argc == 4 && verb == "check") {
            const auto& zone = backend.settings();
            const auto& states = backend.health(zone);
            std::cout << "zone=" << zone.name << " names=" << zone.records.size()
                      << " endpoints=" << zone.sites.size() << " health=" << states.size() << '\n';
            return 0;
        }
        if (argc == 7 && verb == "lookup") {
            const auto owner = hostname(argv[4]);
            const auto reply = backend.lookup(owner, argv[5], source(argv[6]));
            if (reply.answers.empty())
                throw Error("no matching DNS record");
            for (const auto& rr : reply.answers) {
                std::cout << owner << ' ' << rr.ttl << " IN " << rr.type << ' ' << rr.content;
                if (!rr.id.empty())
                    std::cout << " id=" << rr.id;
                std::cout << " scope=" << reply.scope << '\n';
            }
            return 0;
        }
    }
    throw Error("usage: flayer dns check CONFIG | lookup CONFIG NAME A|AAAA SOURCE | pipe CONFIG");
}
} // namespace flayer
