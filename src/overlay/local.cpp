#include "local.hpp"
#include "links.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace flayer {
namespace {
using Error = std::runtime_error;

struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};

void option(Overlay& network, const std::filesystem::path& root, LocalLinks& links,
            const std::vector<std::string>& args) {
    const auto& op = args.front();
    if (op == "dns") {
        if (network.dns || (args.size() != 2 && args.size() != 3))
            throw Error("expected one dns LOOPBACK:PORT [ZONE]");
        NetworkDnsSettings settings{parse_endpoint(args[1])};
        if (args.size() == 3)
            settings.zone = normalize_network_zone(args[2]);
        validate_network_dns(settings);
        network.dns = std::move(settings);
    } else if (op == "external-routes") {
        if (args.size() != 1 || network.external_routes)
            throw Error("expected external-routes once");
        network.external_routes = true;
    } else if (op == "route" || op == "export") {
        if (args.size() != 3)
            throw Error("expected route or export PEER CIDR");
        auto route = parse_network_route(args[1], args[2], op == "export");
        if (route.exit())
            throw Error("use exit or serve-exit to opt in to default routing");
        network.routes.push_back(std::move(route));
    } else if (op == "exit" || op == "serve-exit") {
        if (args.size() != 3 || (args[2] != "ipv4" && args[2] != "ipv6" && args[2] != "both"))
            throw Error("expected exit or serve-exit PEER ipv4|ipv6|both");
        if (args[2] != "ipv6")
            network.routes.push_back(parse_network_route(args[1], "0.0.0.0/0", op == "serve-exit"));
        if (args[2] != "ipv4")
            network.routes.push_back(parse_network_route(args[1], "::/0", op == "serve-exit"));
    } else {
        links.parse(network, root, args);
    }
    if (network.routes.size() > max_network_routes)
        throw Error("too many network routes");
}
} // namespace

LocalPlan read_network_local(const std::filesystem::path& root) {
    const auto path = root / "network.local.conf";
    File file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.fd < 0 && errno == ENOENT)
        return {};
    struct stat st{};
    if (file.fd < 0 || ::fstat(file.fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        (st.st_mode & 0077) || (st.st_uid != ::geteuid() && ::geteuid() != 0) || st.st_size < 0 ||
        st.st_size > 256 * 1024)
        throw Error("expected a private regular network.local.conf of at most 256 KiB");
    auto text = std::make_shared<std::string>(static_cast<std::size_t>(st.st_size), '\0');
    if (::read(file.fd, text->data(), text->size()) != st.st_size || text->contains('\0'))
        throw Error("failed to read network.local.conf");
    return text;
}

void apply_network_local(Overlay& network, const std::filesystem::path& root, LocalPlan text) {
    if (text) {
        LocalLinks links;
        std::istringstream lines(*text);
        std::size_t line_no = 0;
        for (std::string line; std::getline(lines, line);) {
            ++line_no;
            try {
                if (line.size() > 4096)
                    throw Error("line too long");
                std::istringstream row(line.substr(0, line.find('#')));
                std::vector<std::string> args;
                for (std::string word; row >> word;)
                    args.push_back(std::move(word));
                if (!args.empty())
                    option(network, root, links, args);
            } catch (const std::exception& e) {
                throw Error("network.local.conf line " + std::to_string(line_no) + ": " + e.what());
            }
        }
        check_network_routes(network, network.routes);
    }
    LocalLinks::check(network);
    network.local_plan = std::move(text);
}

void load_network_local(Overlay& network, const std::filesystem::path& root) {
    apply_network_local(network, root, read_network_local(root));
}
} // namespace flayer
