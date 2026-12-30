#include "routes.hpp"
#include "overlay/overlay.hpp"

#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <algorithm>
#include <bit>
#include <cstring>

namespace flayer::tun_detail {
unsigned short width(const Address& ip) {
    return ip.is_v4() ? 32 : 128;
}

unsigned short mask_bits(Packet mask) {
    unsigned short bits = 0;
    for (auto byte : mask) {
        bits += static_cast<unsigned short>(std::countl_one(byte));
        if (byte != 0xff)
            break;
    }
    return bits;
}

Subnet network_of(const Source& source) {
    return std::visit([](const auto& net) { return Subnet{net.network(), net.prefix_length()}; },
                      source.network);
}

bool Subnet::covers(const Address& ip) const {
    if (address.is_v4())
        return Source{asio::ip::network_v4(address.to_v4(), bits)}.matches(ip);
    return Source{asio::ip::network_v6(address.to_v6(), bits)}.matches(ip);
}

Targets checked_addresses(std::span<const Address> local, std::span<const Address> peers,
                          std::span<const Source> prefixes) {
    Targets targets{{}, prefixes};
    const auto add = [&](const Address& ip) {
        if (!virtual_address(ip) || !targets.hosts.insert(ip).second)
            throw std::invalid_argument("invalid or duplicate TUN address " + ip.to_string());
    };
    const auto has_local = [&](const Address& ip) {
        return std::ranges::any_of(local,
                                   [&](const auto& own) { return own.is_v4() == ip.is_v4(); });
    };
    if (local.empty())
        throw std::invalid_argument("TUN requires a local address");
    for (const auto& ip : local)
        add(ip);
    for (const auto& ip : peers) {
        add(ip);
        if (!has_local(ip))
            throw std::invalid_argument("TUN peer has no matching local address family");
    }
    for (std::size_t i = 0; i < prefixes.size(); ++i) {
        const auto& source = prefixes[i];
        const auto subnet = network_of(source);
        const bool aligned = std::visit(
            [](const auto& net) { return net.address() == net.network(); }, source.network);
        const auto* v4 = std::get_if<asio::ip::network_v4>(&source.network);
        if (!aligned || !has_local(subnet.address) || !virtual_address(subnet.address) ||
            (v4 ? !virtual_address(v4->broadcast()) : subnet.bits < 7))
            throw std::invalid_argument(
                "expected a private TUN subnet in an enabled address family");
        if (std::ranges::any_of(targets.hosts, [&](const auto& ip) { return source.matches(ip); }))
            throw std::invalid_argument("TUN subnet overlaps a virtual host");
        for (const auto& previous : prefixes.first(i))
            if (previous.matches(subnet.address) || source.matches(network_of(previous).address))
                throw std::invalid_argument("overlapping TUN subnets");
    }
    return targets;
}

Targets checked_settings(const TunSettings& settings) {
    for (bool v4 : {true, false}) {
        if ((v4 ? settings.exit_v4 : settings.exit_v6) &&
            std::ranges::count_if(settings.local,
                                  [v4](const Address& ip) { return ip.is_v4() == v4; }) != 1)
            throw std::invalid_argument(
                "TUN exit requires one local virtual address in its family");
    }
    return checked_addresses(settings.local, settings.peers, settings.prefixes);
}

// Existing host-only behavior allows more general routes. New subnet
// destinations may coexist with wider routed prefixes, but not on-link
// networks, duplicate routes at other metrics or more-specific exceptions.
void Targets::check(const Address& ip, unsigned short bits, bool connected) const {
    if (bits == width(ip) && hosts.contains(ip))
        throw std::runtime_error("TUN host route already exists for " + ip.to_string());
    for (const auto& source : prefixes) {
        const auto subnet = network_of(source);
        if ((bits >= subnet.bits && source.matches(ip)) ||
            (connected && bits && bits < subnet.bits && Subnet{ip, bits}.covers(subnet.address)))
            throw std::runtime_error("TUN subnet route conflicts with " + ip.to_string() + "/" +
                                     std::to_string(bits));
    }
}

#if defined(__linux__) || defined(__APPLE__)
Address address_at(int family, const void* bytes) {
    if (family == AF_INET) {
        asio::ip::address_v4::bytes_type data{};
        std::memcpy(data.data(), bytes, data.size());
        return asio::ip::address_v4(data);
    }
    asio::ip::address_v6::bytes_type data{};
    std::memcpy(data.data(), bytes, data.size());
    return asio::ip::address_v6(data);
}

void Targets::check_interfaces() const {
    // Down interfaces can own an address without an active route.
    ifaddrs* head = nullptr;
    if (::getifaddrs(&head) < 0)
        failed("inspect TUN address conflicts");
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> list(head, ::freeifaddrs);
    for (auto* item = head; item; item = item->ifa_next) {
        const auto* addr = item->ifa_addr;
        if (!addr || (addr->sa_family != AF_INET && addr->sa_family != AF_INET6))
            continue;
        const bool v4 = addr->sa_family == AF_INET;
        const auto offset =
            v4 ? offsetof(sockaddr_in, sin_addr) : offsetof(sockaddr_in6, sin6_addr);
        const auto ip = address_at(addr->sa_family, reinterpret_cast<const Byte*>(addr) + offset);
        check(ip, width(ip));
        // Linux addresses marked noprefixroute may not appear as on-link
        // networks in the route dump, but still belong to this interface.
        const auto* mask = item->ifa_netmask;
        if (prefixes.empty() || !mask || mask->sa_family != addr->sa_family)
            continue;
        const auto size = v4 ? sizeof(in_addr) : sizeof(in6_addr);
#if defined(__APPLE__)
        if (mask->sa_len < offset + size)
            continue; // Shortened masks are handled by the route dump.
#endif
        check(ip, mask_bits({reinterpret_cast<const Byte*>(mask) + offset, size}), true);
    }
}

void bring_up(int control, const std::string& name, unsigned mtu) {
    ifreq request{};
    std::memcpy(request.ifr_name, name.c_str(), name.size() + 1);
    request.ifr_mtu = static_cast<int>(mtu);
    if (::ioctl(control, SIOCSIFMTU, &request) < 0)
        failed("set TUN MTU");
    if (::ioctl(control, SIOCGIFFLAGS, &request) < 0)
        failed("get TUN interface flags");
    request.ifr_flags |= IFF_UP;
    if (::ioctl(control, SIOCSIFFLAGS, &request) < 0)
        failed("bring up TUN interface");
}
#endif

#if !defined(__linux__) && !defined(__APPLE__)
void extend_routes(unsigned, const std::vector<Address>&) {
    throw std::runtime_error("native TUN requires Linux or macOS");
}
Fd native_tun(const TunSettings&, std::string&, unsigned&) {
    throw std::runtime_error("native TUN requires Linux or macOS");
}
#endif
} // namespace flayer::tun_detail
