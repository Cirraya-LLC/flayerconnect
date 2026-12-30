#include "relay_plan.hpp"

#include "doctor.hpp"
#include "keys.hpp"
#include "overlay.hpp"
#include "plan_files.hpp"

#include <sys/stat.h>

#include <cerrno>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <variant>
#include <vector>

namespace flayer {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;

struct Site {
    std::string name;
    Endpoint bind;
};

struct Plan {
    std::string transport;
    Site entry, exit;
    unsigned id{};
    std::vector<Endpoint> chain;
    std::optional<Endpoint> server;
    unsigned fallback{};
    std::uint64_t budget{};
    std::map<std::string, std::string> scopes;
};

std::uint64_t positive(std::string_view word, std::uint64_t limit) {
    std::uint64_t result{};
    const auto [end, error] = std::from_chars(word.data(), word.data() + word.size(), result);
    if (error != std::errc{} || end != word.data() + word.size() || !result || result > limit)
        throw Error("expected an integer in 1.." + std::to_string(limit));
    return result;
}

Endpoint underlay(std::string_view value) {
    const auto endpoint = parse_endpoint(value);
    if (value.contains('%') || endpoint.address.is_unspecified() ||
        (endpoint.address.is_v6() && endpoint.address.to_v6().is_link_local()))
        throw Error("expected a specific unscoped underlay address");
    return endpoint;
}

void directive(Plan& plan, const std::string& op, const std::vector<std::string>& args) {
    const auto count = args.size();
    if (op == "transport" && count == 1 && (args[0] == "udp" || args[0] == "tcp")) {
        plan.transport = args[0];
    } else if (op == "pair" && count == 4) {
        if (!overlay_node_name(args[0]) || !overlay_node_name(args[2]) || args[0] >= args[2] ||
            overlay_file_name(args[0]) == overlay_file_name(args[2]))
            throw Error("expected distinct node names in ascending ASCII order");
        plan.entry = {args[0], underlay(args[1])};
        plan.exit = {args[2], underlay(args[3])};
    } else if (op == "path" && count == 1) {
        plan.id = static_cast<unsigned>(positive(args[0], max_paths));
    } else if (op == "relay" && count == 1) {
        if (plan.chain.size() == max_relay_hops)
            throw Error("too many relay hops");
        plan.chain.push_back(underlay(args[0]));
    } else if (op == "rendezvous" && count == 1) {
        plan.server = underlay(args[0]);
    } else if (op == "fallback" && count == 2) {
        plan.fallback = static_cast<unsigned>(positive(args[0], max_paths));
        plan.budget = positive(args[1], UINT64_MAX);
    } else if (op == "scope" && count == 2) {
        if (!overlay_node_name(args[0]) || !plan.scopes.emplace(args[0], args[1]).second ||
            plan.scopes.size() > 2)
            throw Error("expected one scope per node");
    } else {
        throw Error("unexpected relay plan option or argument count");
    }
}

void validate(const Plan& plan) {
    if (plan.transport.empty() || !plan.id || plan.entry.name.empty())
        throw Error("relay plan requires transport, pair and path");
    const auto& first = plan.entry.bind;
    const auto& last = plan.exit.bind;
    const auto v4 = first.address.is_v4();
    if (!last.port || (first.port == 0) != (plan.transport == "tcp"))
        throw Error("only the TCP entry must use port 0");
    std::set<Endpoint> used{first};
    const auto add = [&](const Endpoint& endpoint) {
        if (!endpoint.port || endpoint.address.is_v4() != v4 || !used.insert(endpoint).second)
            throw Error("expected distinct nonzero endpoints in one address family");
    };
    add(last);
    if (!plan.chain.empty()) {
        if (plan.server || plan.fallback || !plan.scopes.empty())
            throw Error("use either a fixed relay chain or UDP registration in one plan");
        for (const auto& relay : plan.chain)
            add(relay);
        return;
    }
    if (plan.transport != "udp" || !plan.server || !plan.fallback || plan.fallback == plan.id)
        throw Error("expected relay hops or UDP rendezvous with a different fallback ID");
    add(*plan.server);
    for (const auto* site : {&plan.entry, &plan.exit}) {
        if (!plan.scopes.contains(site->name))
            throw Error("provide a peer address scope for each node");
        const auto& cidr = plan.scopes.at(site->name);
        const auto scope = parse_source(cidr);
        const auto canonical =
            std::visit([](const auto& network) { return network.to_string(); }, scope.network);
        if (cidr.contains('%') || canonical != cidr ||
            std::holds_alternative<asio::ip::network_v4>(scope.network) != v4)
            throw Error("expected a canonical peer CIDR in the registration address family");
    }
}

Plan read_plan(const fs::path& source) {
    Plan plan;
    std::set<std::string> seen;
    const auto parse = [&](const std::string& op, const std::vector<std::string>& args) {
        if (op != "relay" && op != "scope" && !seen.insert(op).second)
            throw Error("duplicate setting");
        directive(plan, op, args);
    };
    read_plan_lines(source, "relay plan", std::size_t{64} * 1024, parse);
    validate(plan);
    return plan;
}

std::string endpoint(const Endpoint& value, bool source_only = false) {
    const auto ip = value.address.to_string();
    return (value.address.is_v4() ? ip : "[" + ip + "]") + ":" +
           std::to_string(source_only ? 0 : value.port);
}

void directory(const fs::path& path) {
    if (::mkdir(path.c_str(), 0700))
        throw std::system_error(errno, std::generic_category(), "create private plan directory");
}

void write_file(const fs::path& path, const std::string& text) {
    create_private_file(path, {reinterpret_cast<const unsigned char*>(text.data()), text.size()});
}

void write_server(const fs::path& path, const std::string& text) {
    write_file(path, text);
    validate_config(load_config(path));
}

void fixed_chain(const Plan& plan, const fs::path& root) {
    const auto nodes = root / "nodes";
    const auto& hops = plan.chain;
    const bool tcp = plan.transport == "tcp";
    // UDP relays recognize both exact neighbors. TCP checks the previous
    // hop's IP, then dials the next listener from its own configured IP.
    for (std::size_t i = 0; i < hops.size(); ++i) {
        const auto& left = i ? hops[i - 1] : plan.entry.bind;
        const auto& right = i + 1 == hops.size() ? plan.exit.bind : hops[i + 1];
        std::ostringstream config;
        config << "role relay\nprotocol " << plan.transport << "\nlisten " << endpoint(hops[i])
               << "\nleft " << endpoint(left, tcp) << "\nright " << endpoint(right) << '\n';
        if (tcp)
            config << "target-source " << hops[i].address.to_string() << '\n';
        write_server(root / ("relay-" + std::to_string(i + 1) + ".conf"), config.str());
    }
    const auto path = " " + std::to_string(plan.id) + " ";
    write_file(nodes / plan.entry.name / "network.local.conf",
               "relay " + plan.exit.name + path + endpoint(hops.front()) + "\n");
    write_file(nodes / plan.exit.name / "network.local.conf",
               "relay " + plan.entry.name + path + endpoint(hops.back(), tcp) + "\n");
}

void registration(const Plan& plan, const std::string& listener, const fs::path& root) {
    const auto server = root / "server";
    directory(server);
    write_file(server / ".gitignore", "*\n");
    // One key per pair. Its fingerprint keeps independent exports from
    // colliding when an operator installs another pair on the same node.
    Secret<32> registration_key;
    randombytes_buf(registration_key.bytes.data(), registration_key.bytes.size());
    const auto key = "rv-" + key_id(registration_key.bytes) + ".key";
    create_private_file(server / key, registration_key.bytes);
    std::ostringstream config;
    config << "role rendezvous\nprotocol udp\nlisten " << listener << "\nkey-file " << key
           << "\nrelay-paths " << plan.fallback << "\nrelay-limit " << plan.budget << '\n';
    write_server(server / "register.conf", config.str());

    const auto install = [&](const Site& local, const Site& peer) {
        const auto dir = root / "nodes" / local.name;
        create_private_file(dir / key, registration_key.bytes);
        std::ostringstream fragment;
        fragment << "punch " << peer.name << ' ' << plan.id << ' ' << listener << ' ' << key << ' '
                 << plan.scopes.at(local.name) << "\nvia " << peer.name << ' ' << plan.fallback
                 << ' ' << listener << ' ' << key << "\nstandby " << peer.name << ' '
                 << plan.fallback << '\n';
        write_file(dir / "network.local.conf", fragment.str());
    };
    install(plan.entry, plan.exit);
    install(plan.exit, plan.entry);
}
} // namespace

void init_relay_plan(const fs::path& source, const fs::path& output) {
#ifndef FLAYER_HAVE_DEVICE_TLS
    throw Error("network relay-plan requires a build with device TLS support");
#endif
    const auto plan = read_plan(source);
    stage_network_directory(output, [&](const fs::path& stage) {
        // These directories may be distributed separately, outside this project.
        write_file(stage / ".gitignore", "*\n");
        directory(stage / "nodes");
        for (const auto* site : {&plan.entry, &plan.exit}) {
            const auto node = stage / "nodes" / site->name;
            directory(node);
            write_file(node / ".gitignore", "*\n");
        }
        if (plan.server)
            registration(plan, endpoint(*plan.server), stage);
        else
            fixed_chain(plan, stage);
    });
}
} // namespace flayer
