#include "addresses.hpp"

#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <system_error>

namespace flayer {
bool usable_pool_ip(const Address& ip) {
    if (ip.is_unspecified() || ip.is_multicast())
        return false;
    if (ip.is_v4())
        return ip.to_v4() != asio::ip::address_v4::broadcast();
    const auto v6 = ip.to_v6();
    return !v6.is_v4_mapped() && !v6.is_link_local() && !v6.scope_id();
}

std::vector<LocalAddress> local_addresses() {
    ifaddrs* head = nullptr;
    if (::getifaddrs(&head) < 0)
        throw std::system_error(errno, std::generic_category(), "list local addresses");
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> list(head, ::freeifaddrs);
    std::vector<LocalAddress> out;
    for (auto* it = list.get(); it; it = it->ifa_next) {
        if (!it->ifa_addr || !it->ifa_name || !(it->ifa_flags & IFF_UP))
            continue;
        Address ip;
        if (it->ifa_addr->sa_family == AF_INET) {
            asio::ip::address_v4::bytes_type bytes{};
            const auto* v4 = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
            std::memcpy(bytes.data(), &v4->sin_addr, bytes.size());
            ip = asio::ip::address_v4(bytes);
        } else if (it->ifa_addr->sa_family == AF_INET6) {
            asio::ip::address_v6::bytes_type bytes{};
            const auto* v6 = reinterpret_cast<const sockaddr_in6*>(it->ifa_addr);
            std::memcpy(bytes.data(), &v6->sin6_addr, bytes.size());
            ip = asio::ip::address_v6(bytes, v6->sin6_scope_id);
        } else
            continue;
        if (!usable_pool_ip(ip))
            continue;
        std::string device(it->ifa_name);
        // Interface names can be chosen by local software. Keep the CLI
        // fields unambiguous even with whitespace or terminal controls.
        for (auto& ch : device)
            if (!std::isalnum(static_cast<unsigned char>(ch)) && ch != '-' && ch != '.' &&
                ch != '_')
                ch = '_';
        out.push_back({std::move(device), ip});
    }
    std::ranges::sort(out, [](const auto& a, const auto& b) {
        return std::tie(a.address, a.device) < std::tie(b.address, b.device);
    });
    out.erase(std::unique(out.begin(), out.end(),
                          [](const auto& a, const auto& b) {
                              return a.address == b.address && a.device == b.device;
                          }),
              out.end());
    return out;
}

Mask assigned_paths(std::span<const Link> links) {
    const auto addresses = local_addresses();
    Mask present = 0;
    for (const auto& link : links)
        if (std::ranges::any_of(
                addresses, [&](const auto& item) { return item.address == link.bind.address; }))
            present |= bit(link.path.id);
    return present;
}
} // namespace flayer
