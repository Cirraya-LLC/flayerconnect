#include "dns.hpp"
#include "addresses.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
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
using Words = std::vector<std::string>;
constexpr unsigned max_rate = 1'000'000'000;
constexpr std::size_t max_line = 4096;
constexpr unsigned zone_id = 1;

// Only local regular files. Observe renames even for equal sizes and mtimes.
auto version(const struct stat& s) {
#ifdef __APPLE__
    const auto modified = s.st_mtimespec;
    const auto changed = s.st_ctimespec;
#else
    const auto modified = s.st_mtim;
    const auto changed = s.st_ctim;
#endif
    return std::tuple{s.st_dev,         s.st_ino,       s.st_size,      modified.tv_sec,
                      modified.tv_nsec, changed.tv_sec, changed.tv_nsec};
}

template <typename T> struct Snapshot {
    std::optional<decltype(version({}))> seen;
    std::optional<T> value;

    // A malformed replacement cannot partially update the live set or leave
    // a withdrawn endpoint serving from an old snapshot.
    const T& read_snapshot(const fs::path& file, auto parse) {
        struct stat s{};
        if (lstat(file.c_str(), &s) || !S_ISREG(s.st_mode) || s.st_size < 1 ||
            s.st_size > 1'048'576)
            throw Error("expected a non-empty regular DNS file of at most 1 MiB: " + file.string());
        const auto stamp = version(s);
        if (seen == stamp) {
            if (!value)
                throw Error("invalid DNS snapshot");
            return *value;
        }
        std::string body(static_cast<std::size_t>(s.st_size), '\0');
        const int fd = open(file.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
            throw Error("cannot open DNS file");
        const auto unchanged = [&] {
            return !fstat(fd, &s) && S_ISREG(s.st_mode) && stamp == version(s);
        };
        const bool ok =
            unchanged() && read(fd, body.data(), body.size()) == s.st_size && unchanged();
        close(fd);
        if (!ok)
            throw Error("changed or unreadable DNS file");
        seen = stamp;
        value.reset();
        if (body.contains('\0'))
            throw Error("invalid DNS file content");
        return value.emplace(parse(std::move(body)));
    }
};

template <class T = unsigned>
T number(std::string_view s, T maximum = std::numeric_limits<T>::max(), T minimum = 0) {
    T result{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), result);
    if (ec != std::errc{} || end != s.data() + s.size() || result < minimum || result > maximum)
        throw Error("invalid DNS integer");
    return result;
}

void rows(std::string text, std::string_view label, auto parse) {
    std::istringstream input(std::move(text));
    unsigned n = 0;
    for (std::string line; std::getline(input, line);) {
        ++n;
        try {
            if (line.size() > max_line)
                throw Error("line too long");
            std::istringstream in(line.substr(0, line.find('#')));
            Words fields;
            for (std::string field; in >> field;)
                fields.push_back(std::move(field));
            if (!fields.empty())
                parse(fields);
        } catch (const std::exception& e) {
            throw Error(std::string(label) + " line " + std::to_string(n) + ": " + e.what());
        }
    }
}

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
            if (!valid_label(w[1]) || w[1] == "all" || w[1].contains('.') || w[2].contains('%') ||
                z.sites.size() >= 256)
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

struct State {
    std::uint64_t until;
    unsigned available, load;
    bool ready;
};
using Status = std::map<std::string, State>;

Status parse_status(std::string text, const Zone& z) {
    Status status;
    rows(std::move(text), "DNS health", [&](const Words& w) {
        if (w.size() < 3 || w.size() > 6 || !z.sites.contains(w[0]) ||
            (w[1] != "up" && w[1] != "down"))
            throw Error("expected endpoint up|down valid-until [kbps [load [budget]]]");
        const auto available = w.size() >= 4 ? number(w[3], max_rate) : max_rate;
        const auto load = w.size() >= 5 ? number(w[4], 100u) : 0u;
        const bool budget = w.size() < 6 || number(w[5], 1u);
        State row{number<std::uint64_t>(w[2]), available, load, w[1] == "up" && budget};
        if (!status.emplace(w[0], row).second)
            throw Error("duplicate DNS health row");
    });
    if (status.empty())
        throw Error("empty DNS health snapshot");
    return status;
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
auto rank(const Site& site, const State& state, std::string_view policy, unsigned ms) {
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
    Snapshot<Zone> zone_;
    Snapshot<Status> status_;

public:
    explicit Backend(fs::path file) : file_(std::move(file)) {}

    const Zone& settings() {
        return zone_.read_snapshot(file_, [&](std::string text) {
            status_ = {};
            return parse_zone(std::move(text));
        });
    }

    const Status& health(const Zone& zone) {
        return status_.read_snapshot(file_.parent_path() / zone.health, [&](std::string text) {
            return parse_status(std::move(text), zone);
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
        const auto now =
            static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                           std::chrono::system_clock::now().time_since_epoch())
                                           .count());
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
                if (!state.ready || state.until <= now || !state.available || state.load == 100)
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
