#include "network.hpp"

#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __APPLE__
#include <net/route.h>
#include <sys/sysctl.h>
#endif

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

namespace flayer {
namespace {
using Count = std::uint64_t;
struct Traffic {
    Count tx{}, rx{}, tx_errors{}, rx_errors{}, rx_drops{};
};
struct Interface {
    unsigned index{}, flags{}, mtu{}, v4{}, v6{};
    std::optional<Traffic> traffic;
};
using Interfaces = std::map<std::string, Interface, std::less<>>;

// The quota path reads one known device. The interactive monitor takes one
// pass over all counters, regardless of the number of virtual interfaces.
template <class Visit> bool read_traffic(const char* device, unsigned index, Visit visit) {
#ifdef __APPLE__
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, static_cast<int>(index)};
    size_t size = 0;
    if (sysctl(mib, 6, nullptr, &size, nullptr, 0) != 0)
        return false;
    std::vector<unsigned char> data(size);
    if (sysctl(mib, 6, data.data(), &size, nullptr, 0) != 0 || size > data.size())
        return false;
    for (size_t pos = 0; pos + 4 <= size;) {
        if_msghdr2 msg{};
        std::memcpy(&msg, data.data() + pos, std::min(sizeof(msg), size - pos));
        if (msg.ifm_msglen < 4 || msg.ifm_msglen > size - pos)
            return false;
        if (msg.ifm_type == RTM_IFINFO2 && msg.ifm_msglen >= sizeof(msg) &&
            (!index || msg.ifm_index == index)) {
            std::array<char, IFNAMSIZ> name{};
            const char* current = device ? device : if_indextoname(msg.ifm_index, name.data());
            const auto& d = msg.ifm_data;
            if (current)
                visit(current, msg.ifm_index,
                      Traffic{d.ifi_obytes, d.ifi_ibytes, d.ifi_oerrors, d.ifi_ierrors,
                              d.ifi_iqdrops});
            if (index)
                return true;
        }
        pos += msg.ifm_msglen;
    }
    return !index;
#elif defined(__linux__)
    std::ifstream net("/proc/net/dev");
    if (!net)
        return false;
    for (std::string line; std::getline(net, line);) {
        const auto sep = line.rfind(':');
        const auto pos = line.find_first_not_of(" \t");
        if (sep == std::string::npos || pos >= sep)
            continue;
        auto name = line.substr(pos, sep - pos);
        if (device && name != device)
            continue;
        std::istringstream fields(line.substr(sep + 1));
        std::array<Count, 11> values{};
        for (auto& v : values)
            fields >> v;
        if (!fields)
            continue;
        const auto id = index ? index : if_nametoindex(name.c_str());
        if (id)
            visit(name.c_str(), id,
                  Traffic{values[8], values[0], values[10], values[2], values[3]});
        if (index)
            return true;
    }
    return !index && !net.bad();
#else
    return false;
#endif
}

Interfaces snapshot() {
    ifaddrs* raw = nullptr;
    if (::getifaddrs(&raw) < 0)
        throw std::system_error(errno, std::generic_category(), "list local interfaces");
    std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> list(raw, ::freeifaddrs);
    Interfaces links;
    for (auto* p = raw; p; p = p->ifa_next) {
        if (!p->ifa_name)
            continue;
        const std::string_view key(p->ifa_name);
        if (key.empty() || key.size() >= IFNAMSIZ ||
            key.find_first_not_of(
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:") !=
                std::string_view::npos)
            continue;
        auto& link = links[p->ifa_name];
        link.flags = p->ifa_flags;
        if (p->ifa_addr) {
            link.v4 += p->ifa_addr->sa_family == AF_INET;
            link.v6 += p->ifa_addr->sa_family == AF_INET6;
        }
    }
    // ioctl uses a local handle only. No bind, connect, send or DNS request.
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    for (auto& [name, link] : links) {
        link.index = if_nametoindex(name.c_str());
        ifreq request{};
        std::memcpy(request.ifr_name, name.c_str(), name.size() + 1);
        if (fd >= 0 && ioctl(fd, SIOCGIFMTU, &request) == 0 && request.ifr_mtu > 0)
            link.mtu = static_cast<unsigned>(request.ifr_mtu);
    }
    if (fd >= 0)
        ::close(fd);
    if (!read_traffic(nullptr, 0, [&](const char* name, unsigned index, Traffic values) {
            const auto it = links.find(name);
            if (it != links.end() && it->second.index == index)
                it->second.traffic = values;
        }))
        throw std::runtime_error("cannot read local interface counters");
    return links;
}

void print_rate(const Interface& before, const Interface& after, std::int64_t elapsed) {
    if (!before.traffic || !after.traffic || before.index != after.index || elapsed <= 0 ||
        ((before.flags ^ after.flags) & (IFF_UP | IFF_RUNNING)))
        return;
    const auto& old = *before.traffic;
    const auto& now = *after.traffic;
    if (old.tx > now.tx || old.rx > now.rx || old.rx_errors > now.rx_errors ||
        old.tx_errors > now.tx_errors || old.rx_drops > now.rx_drops)
        return;
    const auto tx = now.tx - old.tx, rx = now.rx - old.rx;
    const auto rate = 1000.0 / static_cast<double>(elapsed);
    std::cout << " sample_ms=" << elapsed << " tx_delta=" << tx << " rx_delta=" << rx << std::fixed
              << std::setprecision(0) << " tx_Bps=" << static_cast<double>(tx) * rate
              << " rx_Bps=" << static_cast<double>(rx) * rate;
}
} // namespace

std::optional<InterfaceUsage> interface_usage(const char* device) {
    const auto index = if_nametoindex(device);
    if (!index)
        return {};
    InterfaceUsage out;
    if (!read_traffic(device, index, [&](const char*, unsigned, Traffic values) {
            out.tx = values.tx;
            out.rx = values.rx;
        }))
        return {};
#ifdef __APPLE__
    int boot_mib[] = {CTL_KERN, KERN_BOOTTIME};
    timeval boot{};
    size_t len = sizeof(boot);
    if (sysctl(boot_mib, 2, &boot, &len, nullptr, 0) != 0)
        return {};
    out.boot = (static_cast<Count>(boot.tv_sec) << 32) | index;
    return out;
#elif defined(__linux__)
    std::ifstream stats("/proc/stat");
    for (std::string item; std::getline(stats, item);) {
        Count boot = 0;
        if (item.starts_with("btime ") && (std::istringstream(item.substr(6)) >> boot)) {
            out.boot = (boot << 32) | index;
            return out;
        }
    }
#endif
    return {};
}

int network_command(int argc, char** argv) {
    using namespace std::chrono;
    unsigned wait = 0;
    if (argc == 4 && std::string_view(argv[2]) == "--sample-ms") {
        const std::string_view s(argv[3]);
        const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), wait);
        if (ec != std::errc{} || p != s.data() + s.size() || wait < 100 || wait > 60000)
            throw std::runtime_error("sample interval must be 100 to 60000 ms");
    } else if (argc != 2)
        throw std::runtime_error("expected net [--sample-ms MILLISECONDS]");
    Interfaces before;
    if (wait)
        before = snapshot();
    const auto start = steady_clock::now();
    if (wait)
        std::this_thread::sleep_for(milliseconds{wait});
    const auto after = snapshot();
    const auto elapsed = duration_cast<milliseconds>(steady_clock::now() - start).count();
    for (const auto& [name, link] : after) {
        if (!link.index)
            continue;
        std::cout << "interface=" << name << " index=" << link.index
                  << " up=" << bool(link.flags & IFF_UP)
                  << " running=" << bool(link.flags & IFF_RUNNING)
                  << " loopback=" << bool(link.flags & IFF_LOOPBACK) << " mtu=" << link.mtu
                  << " ipv4=" << link.v4 << " ipv6=" << link.v6;
        if (link.traffic) {
            const auto& t = *link.traffic;
            std::cout << " tx_bytes=" << t.tx << " rx_bytes=" << t.rx
                      << " tx_errors=" << t.tx_errors << " rx_errors=" << t.rx_errors
                      << " rx_drops=" << t.rx_drops;
            if (const auto prev = before.find(name); prev != before.end())
                print_rate(prev->second, link, elapsed);
        }
        std::cout << '\n';
    }
    return 0;
}
} // namespace flayer
