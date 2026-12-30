#if defined(__APPLE__)
#include "overlay/overlay.hpp"
#include "routes.hpp"

#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet6/in6_var.h>
#include <sys/kern_control.h>
#include <sys/sockio.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>

#include <algorithm>
#include <charconv>
#include <cstring>

namespace flayer::tun_detail {
namespace {
// NET_RT_DUMP contains variable-length, 4-byte-aligned sockaddrs in RTA
// order. A zero-length netmask still occupies one alignment unit.
Packet next_address(Packet& fields) {
    if (fields.empty())
        throw std::runtime_error("missing utun route address");
    const std::size_t length = fields.front();
    const auto size = length ? align4(length) : 4u;
    if (size > fields.size())
        throw std::runtime_error("truncated utun route address");
    auto value = fields.first(length);
    fields = fields.subspan(size);
    return value;
}

void inspect_route(const rt_msghdr& header, Packet fields, const Targets& targets) {
    if (!(header.rtm_addrs & RTA_DST))
        return;
    const auto dst = next_address(fields);
    if (dst.size() < 2 || (dst[1] != AF_INET && dst[1] != AF_INET6))
        return;
    const auto offset =
        dst[1] == AF_INET ? offsetof(sockaddr_in, sin_addr) : offsetof(sockaddr_in6, sin6_addr);
    const auto width = dst[1] == AF_INET ? sizeof(in_addr) : sizeof(in6_addr);
    if (dst.size() < offset + width)
        throw std::runtime_error("invalid utun route destination");
    const auto address = address_at(dst[1], dst.data() + offset);
    if (header.rtm_flags & RTF_HOST) {
        targets.check(address, static_cast<unsigned short>(width * 8));
        return;
    }
    if (!(header.rtm_addrs & RTA_NETMASK))
        return;
    if (header.rtm_addrs & RTA_GATEWAY)
        next_address(fields);
    // BSD encodes masks as sockaddrs with trailing zero bytes omitted.
    const auto mask = next_address(fields);
    const auto bits = mask.size() > offset
                          ? mask_bits(mask.subspan(offset, std::min(mask.size() - offset, width)))
                          : static_cast<unsigned short>(0);
    targets.check(address, bits, !(header.rtm_flags & RTF_GATEWAY));
}

// Include scoped and cloned routes that a new unscoped route could shadow.
void inspect_routes(const Targets& targets) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0};
    std::size_t size{};
    if (::sysctl(mib, 6, nullptr, &size, nullptr, 0) < 0)
        failed("size utun routing table");
    Bytes dump(size);
    if (::sysctl(mib, 6, dump.data(), &size, nullptr, 0) < 0)
        failed("inspect utun host routes");
    if (size > dump.size())
        throw std::runtime_error("incomplete utun routing table");
    for (std::size_t pos = 0; pos < size;) {
        rt_msghdr header{};
        if (size - pos < sizeof(header))
            throw std::runtime_error("short utun routing message");
        std::memcpy(&header, dump.data() + pos, sizeof(header));
        if (header.rtm_msglen < sizeof(header) || header.rtm_msglen > size - pos)
            throw std::runtime_error("invalid utun routing message");
        inspect_route(
            header, Packet(dump).subspan(pos + sizeof(header), header.rtm_msglen - sizeof(header)),
            targets);
        pos += header.rtm_msglen;
    }
}

sockaddr_in ipv4(const Address& ip) {
    sockaddr_in address{};
    address.sin_len = sizeof(address);
    address.sin_family = AF_INET;
    const auto bytes = ip.to_v4().to_bytes();
    std::memcpy(&address.sin_addr, bytes.data(), bytes.size());
    return address;
}

sockaddr_in6 ipv6(const Address& ip) {
    sockaddr_in6 address{};
    address.sin6_len = sizeof(address);
    address.sin6_family = AF_INET6;
    const auto bytes = ip.to_v6().to_bytes();
    std::memcpy(&address.sin6_addr, bytes.data(), bytes.size());
    return address;
}

void add_address(int control, const std::string& name, const Address& ip) {
    if (ip.is_v4()) {
        ifaliasreq alias{};
        std::memcpy(alias.ifra_name, name.c_str(), name.size() + 1);
        const auto local = ipv4(ip);
        const auto mask = ipv4(asio::ip::address_v4::broadcast());
        // A point-to-point IPv4 interface requires a destination. Use the
        // local address here; peer host routes are installed separately.
        std::memcpy(&alias.ifra_addr, &local, sizeof(local));
        std::memcpy(&alias.ifra_broadaddr, &local, sizeof(local));
        std::memcpy(&alias.ifra_mask, &mask, sizeof(mask));
        if (::ioctl(control, SIOCAIFADDR, &alias) < 0)
            failed("add utun IPv4 /32");
    } else {
        Fd v6(::socket(AF_INET6, SOCK_DGRAM, 0), "open utun IPv6 control");
        in6_aliasreq alias{};
        std::memcpy(alias.ifra_name, name.c_str(), name.size() + 1);
        alias.ifra_addr = ipv6(ip);
        alias.ifra_prefixmask.sin6_len = sizeof(sockaddr_in6);
        alias.ifra_prefixmask.sin6_family = AF_INET6;
        std::memset(&alias.ifra_prefixmask.sin6_addr, 0xff, sizeof(in6_addr));
        alias.ifra_flags = IN6_IFF_NODAD;
        alias.ifra_lifetime.ia6t_vltime = alias.ifra_lifetime.ia6t_pltime = 0xffffffffu;
        if (::ioctl(v6.fd, SIOCAIFADDR_IN6, &alias) < 0)
            failed("add utun IPv6 /128");
    }
}

template <class T>
void add_route(int socket, unsigned short index, const T& dst, const T* mask = nullptr) {
    // PF_ROUTE expects 4-byte-aligned addresses in RTA order. An AF_LINK
    // gateway selects the new interface by index, without a next-hop IP.
    struct Message {
        rt_msghdr header{};
        T destination{};
        sockaddr_dl gateway{};
        T netmask{};
    } message;
    static_assert(sizeof(Message) == sizeof(rt_msghdr) + 2 * sizeof(T) + sizeof(sockaddr_dl));
    message.header.rtm_msglen = mask ? sizeof(message) : offsetof(Message, netmask);
    message.header.rtm_version = RTM_VERSION;
    message.header.rtm_type = RTM_ADD;
    message.header.rtm_flags = RTF_UP | RTF_STATIC;
    message.header.rtm_addrs = RTA_DST | RTA_GATEWAY;
    if (mask) {
        message.header.rtm_addrs |= RTA_NETMASK;
        message.netmask = *mask;
    } else {
        message.header.rtm_flags |= RTF_HOST;
    }
    message.destination = dst;
    message.gateway.sdl_len = sizeof(sockaddr_dl);
    message.gateway.sdl_family = AF_LINK;
    message.gateway.sdl_index = index;
    const auto n = ::write(socket, &message, message.header.rtm_msglen);
    if (n < 0)
        failed("add exclusive utun route");
    if (n != message.header.rtm_msglen)
        throw std::runtime_error("short utun routing message write");
}

void add_subnet(int socket, unsigned short index, const Source& source) {
    if (const auto* net = std::get_if<asio::ip::network_v4>(&source.network)) {
        if (net->prefix_length() == 32)
            return add_route(socket, index, ipv4(net->network()));
        const auto mask = ipv4(net->netmask());
        add_route(socket, index, ipv4(net->network()), &mask);
        return;
    }
    const auto& net = std::get<asio::ip::network_v6>(source.network);
    if (net.prefix_length() == 128)
        return add_route(socket, index, ipv6(net.network()));
    asio::ip::address_v6::bytes_type bytes{};
    for (unsigned bit = 0; bit < net.prefix_length(); ++bit)
        bytes[bit / 8] |= static_cast<Byte>(0x80u >> (bit % 8));
    const auto mask = ipv6(asio::ip::address_v6(bytes));
    add_route(socket, index, ipv6(net.network()), &mask);
}

void add_routes(unsigned index, const std::vector<Address>& peers, bool live,
                std::span<const Source> prefixes = {}) {
    if (peers.empty() && prefixes.empty())
        return;
    Fd routes(::socket(PF_ROUTE, SOCK_RAW, 0), "open macOS routing socket");
    bool installed = false;
    try {
        for (const auto& ip : peers) {
            if (ip.is_v4())
                add_route(routes.fd, static_cast<unsigned short>(index), ipv4(ip));
            else
                add_route(routes.fd, static_cast<unsigned short>(index), ipv6(ip));
            installed = true;
        }
        for (const auto& prefix : prefixes)
            add_subnet(routes.fd, static_cast<unsigned short>(index), prefix);
    } catch (const std::exception& e) {
        // Do not issue a destination-only RTM_DELETE: a concurrent replacement
        // could belong to someone else. On startup the descriptor closes on
        // failure. During a live update the old peers must stay connected.
        if (live && installed)
            throw std::runtime_error(std::string("partial utun route update, restart this node: ") +
                                     e.what());
        throw;
    }
}

} // namespace

void extend_routes(unsigned index, const std::vector<Address>& peers) {
    const Targets targets{{peers.begin(), peers.end()}};
    targets.check_interfaces();
    inspect_routes(targets);
    add_routes(index, peers, true);
}

Fd native_tun(const TunSettings& settings, std::string& name, unsigned& index) {
    if (settings.exit_v4 || settings.exit_v6)
        throw std::invalid_argument(
            "automatic exit routing requires Linux, use external-routes on macOS");
    const auto targets = checked_settings(settings);
    targets.check_interfaces();
    sockaddr_ctl target{};
    target.sc_len = sizeof(target);
    target.sc_family = AF_SYSTEM;
    target.ss_sysaddr = AF_SYS_CONTROL;
    if (settings.name != "auto") {
        if (!native_tun_name(settings.name))
            throw std::invalid_argument("macOS TUN name must be auto or utun with digits");
        const auto* digits = settings.name.data() + 4;
        std::from_chars(digits, settings.name.data() + settings.name.size(), target.sc_unit);
        ++target.sc_unit; // Unit zero asks the kernel to choose a free interface.
    }
    Fd handle(::socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL), "open macOS utun control");
    if (::fcntl(handle.fd, F_SETFD, FD_CLOEXEC) < 0)
        failed("protect utun descriptor");
    ctl_info info{};
    std::memcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(UTUN_CONTROL_NAME));
    if (::ioctl(handle.fd, CTLIOCGINFO, &info) < 0)
        failed("find macOS utun control");
    target.sc_id = info.ctl_id;
    if (::connect(handle.fd, reinterpret_cast<sockaddr*>(&target), sizeof(target)) < 0)
        failed("connect macOS utun (requires root and an unused interface name)");
    char assigned[IFNAMSIZ]{};
    socklen_t length = sizeof(assigned);
    if (::getsockopt(handle.fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, assigned, &length) < 0)
        failed("get macOS utun name");
    name.assign(assigned, strnlen(assigned, sizeof(assigned)));
    if (name.size() >= IFNAMSIZ || !name.starts_with("utun") ||
        (settings.name != "auto" && settings.name != name))
        throw std::runtime_error("unexpected macOS utun name");
    index = ::if_nametoindex(name.c_str());
    if (!index || index > 65535)
        throw std::runtime_error("invalid macOS utun index");
    if (::fcntl(handle.fd, F_SETFL, O_NONBLOCK) < 0)
        failed("set utun nonblocking");

    inspect_routes(targets);
    Fd control(::socket(AF_INET, SOCK_DGRAM, 0), "open utun IPv4 control");
    bring_up(control.fd, name, settings.mtu);
    for (const auto& ip : settings.local)
        add_address(control.fd, name, ip);
    add_routes(index, settings.peers, false, settings.prefixes);
    return handle;
}
} // namespace flayer::tun_detail
#endif
