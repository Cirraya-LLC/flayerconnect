#include "tun.hpp"
#include "overlay.hpp"

#include <asio/posix/stream_descriptor.hpp>

#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <sys/epoll.h>
#elif defined(__APPLE__)
#include <net/if_dl.h>
#include <net/if_utun.h>
#include <net/route.h>
#include <netinet6/in6_var.h>
#include <sys/kern_control.h>
#include <sys/sockio.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <optional>
#include <set>
#include <utility>

namespace flayer {
namespace {
using Packet = std::span<const Byte>;
using Receive = std::function<void(Packet)>;

[[noreturn]] void failed(const char* action, int error = errno) {
    throw std::system_error(error, std::generic_category(), action);
}

struct Fd {
    int fd;
    explicit Fd(int value, const char* action) : fd(value) {
        if (fd == -1)
            failed(action);
    }
    Fd(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd(std::exchange(other.fd, -1)) {}
    ~Fd() {
        if (fd >= 0)
            ::close(fd);
    }
};

Fd adapter(int inherited) {
    Fd copy(::fcntl(inherited, F_DUPFD_CLOEXEC, 3), "duplicate TUN adapter");
    int type{};
    socklen_t length = sizeof(type);
    auto unnamed = [&](auto inspect) {
        sockaddr_un address{};
        socklen_t size = sizeof(address);
        if (inspect(copy.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
            address.sun_family != AF_UNIX)
            return false;
#if defined(__linux__)
        // Even an all-zero name can designate a bound abstract socket.
        return size == offsetof(sockaddr_un, sun_path);
#else
        return size <= sizeof(address) &&
               std::ranges::all_of(address.sun_path, [](char c) { return c == 0; });
#endif
    };
    if (::getsockopt(copy.fd, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_DGRAM ||
        !unnamed(::getsockname) || !unnamed(::getpeername))
        throw std::invalid_argument(
            "TUN adapter requires a connected AF_UNIX SOCK_DGRAM socketpair");
    return copy;
}

using Hosts = std::set<Address>;

Hosts checked_addresses(const std::vector<Address>& local, const std::vector<Address>& peers) {
    Hosts hosts;
    const auto add = [&](const Address& ip) {
        if (!virtual_address(ip) || !hosts.insert(ip).second)
            throw std::invalid_argument("invalid or duplicate TUN address " + ip.to_string());
    };
    if (local.empty())
        throw std::invalid_argument("TUN requires a local address");
    for (const auto& ip : local)
        add(ip);
    for (const auto& ip : peers) {
        add(ip);
        if (std::ranges::none_of(local, [&](const auto& own) { return ip.is_v4() == own.is_v4(); }))
            throw std::invalid_argument("TUN peer has no matching local address family");
    }
    return hosts;
}

#if defined(__linux__) || defined(__APPLE__)
void check_conflict(const Hosts& hosts, const Address& ip) {
    if (hosts.contains(ip))
        throw std::runtime_error("TUN host route already exists for " + ip.to_string());
}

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

void check_host_conflicts(const Hosts& hosts) {
    // Down interfaces can own an address without an active route.
    ifaddrs* head = nullptr;
    if (::getifaddrs(&head) < 0)
        failed("inspect TUN address conflicts");
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> list(head, ::freeifaddrs);
    for (auto* item = head; item; item = item->ifa_next) {
        const auto* addr = item->ifa_addr;
        if (addr && addr->sa_family == AF_INET)
            check_conflict(
                hosts, address_at(AF_INET, &reinterpret_cast<const sockaddr_in*>(addr)->sin_addr));
        if (addr && addr->sa_family == AF_INET6)
            check_conflict(
                hosts,
                address_at(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr));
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

// Native setup is synchronous and precedes all packet I/O. The descriptor
// owns a new, nonpersistent interface, including its addresses and routes.
#if defined(__linux__) || defined(__APPLE__)
constexpr std::size_t align4(std::size_t size) {
    return (size + 3u) & ~std::size_t{3};
}
#endif

#if defined(__linux__)
// One unicast request at a time on a private routing socket. Read replies by
// value because neither a packet nor its aligned attributes promise C++ object
// lifetimes for the kernel's structures.
template <class T> T field(Packet data) {
    if (data.size() < sizeof(T))
        throw std::runtime_error("short TUN netlink reply");
    T value{};
    std::memcpy(&value, data.data(), sizeof(value));
    return value;
}

void inspect_route(Packet reply, const Hosts& hosts) {
    const auto route = field<rtmsg>(reply);
    const bool v4 = route.rtm_family == AF_INET;
    if ((!v4 && route.rtm_family != AF_INET6) || route.rtm_dst_len != (v4 ? 32 : 128))
        return;
    auto attrs = reply.subspan(sizeof(route));
    while (!attrs.empty()) {
        const auto a = field<rtattr>(attrs);
        if (a.rta_len < sizeof(a) || a.rta_len > attrs.size())
            throw std::runtime_error("invalid TUN route attribute");
        if (a.rta_type == RTA_DST) {
            if (a.rta_len != sizeof(a) + (v4 ? 4u : 16u))
                throw std::runtime_error("invalid TUN route destination");
            check_conflict(hosts, address_at(route.rtm_family, attrs.data() + sizeof(a)));
            return;
        }
        attrs = attrs.subspan(std::min(attrs.size(), align4(a.rta_len)));
    }
}

struct Request {
    Bytes data;
    template <class T> Request(unsigned short type, const T& value) {
        nlmsghdr header{};
        header.nlmsg_type = type;
        header.nlmsg_flags = NLM_F_REQUEST | (type == RTM_GETROUTE ? NLM_F_DUMP : NLM_F_ACK);
        if (type == RTM_NEWADDR || type == RTM_NEWROUTE)
            header.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
        data.resize(sizeof(header) + sizeof(value));
        std::memcpy(data.data(), &header, sizeof(header));
        std::memcpy(data.data() + sizeof(header), &value, sizeof(value));
    }
    template <class T> void attr(unsigned short type, const T& value) {
        const rtattr a{sizeof(rtattr) + sizeof(value), type};
        const auto offset = data.size();
        data.resize(offset + align4(a.rta_len));
        std::memcpy(data.data() + offset, &a, sizeof(a));
        std::memcpy(data.data() + offset + sizeof(a), &value, sizeof(value));
    }
    void ip(unsigned short type, const Address& address) {
        if (address.is_v4())
            attr(type, address.to_v4().to_bytes());
        else
            attr(type, address.to_v6().to_bytes());
    }
};

struct Routes {
    Fd socket{::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), "open TUN netlink"};
    std::uint32_t sequence{};

    Routes() {
        const timeval timeout{3, 0};
        if (::setsockopt(socket.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
            failed("set TUN netlink timeout");
    }

    void issue(Request request, const char* action, const Hosts* hosts = nullptr) {
        auto header = field<nlmsghdr>(request.data);
        header.nlmsg_len = static_cast<std::uint32_t>(request.data.size());
        header.nlmsg_seq = ++sequence;
        std::memcpy(request.data.data(), &header, sizeof(header));
        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        if (::sendto(socket.fd, request.data.data(), request.data.size(), 0,
                     reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0)
            failed(action);
        std::array<Byte, 65536> data;
        for (;;) {
            sockaddr_nl sender{};
            socklen_t length = sizeof(sender);
            const auto n = ::recvfrom(socket.fd, data.data(), data.size(), MSG_TRUNC,
                                      reinterpret_cast<sockaddr*>(&sender), &length);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                failed(action);
            }
            if (!n || static_cast<std::size_t>(n) > data.size() || length != sizeof(sender) ||
                sender.nl_family != AF_NETLINK || sender.nl_pid != 0)
                throw std::runtime_error("invalid TUN netlink reply");
            Packet messages(data.data(), static_cast<std::size_t>(n));
            while (!messages.empty()) {
                const auto h = field<nlmsghdr>(messages);
                if (h.nlmsg_len < sizeof(h) || h.nlmsg_len > messages.size() ||
                    h.nlmsg_seq != sequence || (h.nlmsg_flags & NLM_F_DUMP_INTR))
                    throw std::runtime_error("incomplete TUN netlink reply");
                const auto body = messages.first(h.nlmsg_len).subspan(sizeof(h));
                if (h.nlmsg_type == NLMSG_ERROR || h.nlmsg_type == NLMSG_DONE) {
                    if (h.nlmsg_type == NLMSG_ERROR || !body.empty()) {
                        if (const int error = field<int>(body))
                            failed(action, -error);
                    }
                    if ((h.nlmsg_type == NLMSG_DONE) != bool(hosts))
                        throw std::runtime_error("unexpected TUN netlink acknowledgement");
                    return;
                }
                if (!hosts || h.nlmsg_type != RTM_NEWROUTE)
                    throw std::runtime_error("unexpected TUN netlink message");
                inspect_route(body, *hosts);
                messages = messages.subspan(std::min(messages.size(), align4(h.nlmsg_len)));
            }
        }
    }
};

// Suppress automatic fe80::/64 setup before bringing up this interface.
// IFLA_AF_SPEC nests an AF_INET6 attribute containing an aligned u8 mode.
void disable_autoconf(Routes& routes, unsigned index, const std::vector<Address>& local) {
    struct Family {
        rtattr family, mode;
        Byte value;
        Byte padding[3];
    };
    const Family options{{sizeof(Family), AF_INET6},
                         {sizeof(rtattr) + 1, IFLA_INET6_ADDR_GEN_MODE},
                         IN6_ADDR_GEN_MODE_NONE,
                         {}};
    ifinfomsg link{};
    link.ifi_index = static_cast<int>(index);
    Request change(RTM_NEWLINK, link);
    change.attr(IFLA_AF_SPEC, options);
    try {
        routes.issue(std::move(change), "disable TUN IPv6 link-local address generation");
    } catch (const std::system_error& issue) {
        // An IPv4-only namespace may have no IPv6 protocol handler.
        if ((issue.code() != std::errc::address_family_not_supported &&
             issue.code() != std::errc::operation_not_supported) ||
            std::ranges::any_of(local, [](const auto& ip) { return ip.is_v6(); }))
            throw;
    }
}

void host_route(Routes& routes, unsigned index, const Address& ip, bool add) {
    rtmsg route{};
    route.rtm_family = ip.is_v4() ? AF_INET : AF_INET6;
    route.rtm_dst_len = ip.is_v4() ? 32 : 128;
    route.rtm_table = RT_TABLE_MAIN;
    route.rtm_protocol = RTPROT_STATIC;
    route.rtm_scope = RT_SCOPE_LINK;
    route.rtm_type = RTN_UNICAST;
    Request change(add ? RTM_NEWROUTE : RTM_DELROUTE, route);
    change.ip(RTA_DST, ip);
    change.attr(RTA_OIF, index);
    routes.issue(std::move(change), add ? "add exclusive TUN host route" : "undo TUN host route");
}

void extend_routes(unsigned index, const std::vector<Address>& peers) {
    const Hosts hosts(peers.begin(), peers.end());
    check_host_conflicts(hosts);
    Routes routes;
    routes.issue({RTM_GETROUTE, rtmsg{}}, "inspect TUN host routes", &hosts);
    std::size_t installed = 0;
    try {
        for (const auto& ip : peers) {
            host_route(routes, index, ip, true);
            ++installed;
        }
    } catch (...) {
        // Only undo acknowledged additions, using the same destination,
        // output device, table, type and protocol as in the original request.
        bool complete = true;
        while (installed) {
            try {
                host_route(routes, index, peers[--installed], false);
            } catch (const std::exception&) {
                complete = false;
            }
        }
        if (!complete)
            throw std::runtime_error("TUN host route rollback incomplete, restart this node");
        throw;
    }
}

Fd native_tun(const TunSettings& settings, std::string& name, unsigned& index) {
    const auto hosts = checked_addresses(settings.local, settings.peers);
    check_host_conflicts(hosts);
    if (!native_tun_name(settings.name))
        throw std::invalid_argument("Linux TUN name must be auto or flayer with optional digits");
    Fd handle(::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC),
              "open /dev/net/tun (requires the tun driver and CAP_NET_ADMIN)");
    ifreq request{};
    request.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL);
    const std::string pattern = settings.name == "auto" ? "flayer%d" : settings.name;
    if (pattern.size() >= IFNAMSIZ)
        throw std::invalid_argument("Linux TUN name too long");
    std::memcpy(request.ifr_name, pattern.c_str(), pattern.size() + 1);
    if (::ioctl(handle.fd, TUNSETIFF, &request) < 0)
        failed("TUNSETIFF (requires CAP_NET_ADMIN and an unused interface name)");
    name = request.ifr_name;
    index = ::if_nametoindex(name.c_str());
    if (!index)
        failed("look up new TUN interface");

    Routes routes;
    // Look across tables and metrics first. Creation itself is exclusive, so
    // a concurrent administrator's route can never be replaced either.
    routes.issue({RTM_GETROUTE, rtmsg{}}, "inspect TUN host routes", &hosts);
    Fd control(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "open TUN control");
    disable_autoconf(routes, index, settings.local);
    bring_up(control.fd, name, settings.mtu);
    for (const auto& ip : settings.local) {
        ifaddrmsg address{};
        address.ifa_index = index;
        address.ifa_family = ip.is_v4() ? AF_INET : AF_INET6;
        address.ifa_prefixlen = ip.is_v4() ? 32 : 128;
        if (ip.is_v6())
            address.ifa_flags = IFA_F_NODAD;
        Request add(RTM_NEWADDR, address);
        // The local table still owns the address. Do not synthesize another
        // route for it in the main table, even for a single-host IPv6 prefix.
        const std::uint32_t flags = IFA_F_NOPREFIXROUTE | address.ifa_flags;
        add.attr(IFA_FLAGS, flags);
        add.ip(IFA_LOCAL, ip);
        add.ip(IFA_ADDRESS, ip);
        routes.issue(std::move(add), "add TUN local address");
    }
    for (const auto& ip : settings.peers)
        host_route(routes, index, ip, true);
    return handle;
}
#elif defined(__APPLE__)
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

void inspect_route(const rt_msghdr& header, Packet fields, const Hosts& hosts) {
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
    // An explicit /32 or /128 can also be represented as a network route.
    if (!(header.rtm_flags & RTF_HOST)) {
        if (!(header.rtm_addrs & RTA_NETMASK))
            return;
        if (header.rtm_addrs & RTA_GATEWAY)
            next_address(fields);
        const auto mask = next_address(fields);
        if (mask.size() < offset + width ||
            !std::ranges::all_of(mask.subspan(offset, width), [](Byte b) { return b == 0xff; }))
            return;
    }
    check_conflict(hosts, address_at(dst[1], dst.data() + offset));
}

// Include scoped and cloned routes that a new unscoped route could shadow.
void inspect_routes(const Hosts& hosts) {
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
            hosts);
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

template <class T> void add_route(int socket, unsigned short index, const T& dst) {
    // PF_ROUTE expects 4-byte-aligned addresses in RTA order. An AF_LINK
    // gateway selects the new interface by index, without a next-hop IP.
    struct Message {
        rt_msghdr header{};
        T destination{};
        sockaddr_dl gateway{};
    } message;
    static_assert(sizeof(Message) == sizeof(rt_msghdr) + sizeof(T) + sizeof(sockaddr_dl));
    message.header.rtm_msglen = sizeof(message);
    message.header.rtm_version = RTM_VERSION;
    message.header.rtm_type = RTM_ADD;
    message.header.rtm_flags = RTF_UP | RTF_HOST | RTF_STATIC;
    message.header.rtm_addrs = RTA_DST | RTA_GATEWAY;
    message.destination = dst;
    message.gateway.sdl_len = sizeof(sockaddr_dl);
    message.gateway.sdl_family = AF_LINK;
    message.gateway.sdl_index = index;
    const auto n = ::write(socket, &message, sizeof(message));
    if (n < 0)
        failed("add exclusive utun host route");
    if (n != static_cast<ssize_t>(sizeof(message)))
        throw std::runtime_error("short utun routing message write");
}

void add_host_routes(unsigned index, const std::vector<Address>& peers, bool live) {
    if (peers.empty())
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

void extend_routes(unsigned index, const std::vector<Address>& peers) {
    const Hosts hosts(peers.begin(), peers.end());
    check_host_conflicts(hosts);
    inspect_routes(hosts);
    add_host_routes(index, peers, true);
}

Fd native_tun(const TunSettings& settings, std::string& name, unsigned& index) {
    const auto hosts = checked_addresses(settings.local, settings.peers);
    check_host_conflicts(hosts);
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

    inspect_routes(hosts);
    Fd control(::socket(AF_INET, SOCK_DGRAM, 0), "open utun IPv4 control");
    bring_up(control.fd, name, settings.mtu);
    for (const auto& ip : settings.local)
        add_address(control.fd, name, ip);
    add_host_routes(index, settings.peers, false);
    return handle;
}
#else
void extend_routes(unsigned, const std::vector<Address>&) {
    throw std::runtime_error("native TUN requires Linux or macOS");
}
Fd native_tun(const TunSettings&, std::string&, unsigned&) {
    throw std::runtime_error("native TUN requires Linux or macOS");
}
#endif

// A weak wait also lets the owner tear down a pending read immediately.
class Channel final : public std::enable_shared_from_this<Channel> {
public:
    Channel(Loop& loop, Fd handle, bool adapter, unsigned mtu, Receive receive)
        : descriptor_(loop), packet_fd_(handle.fd), adapter_(adapter), mtu_(mtu),
          receive_(std::move(receive)) {
#if defined(__linux__)
        if (adapter_) {
            // Older Asio reactors set O_NONBLOCK even on async_wait. dup()
            // shares file status flags with the caller, so register a private
            // epoll watch and use MSG_DONTWAIT on the socket itself.
            Fd watch(::epoll_create1(EPOLL_CLOEXEC), "create TUN adapter watch");
            epoll_event event{};
            event.events = EPOLLIN;
            if (::epoll_ctl(watch.fd, EPOLL_CTL_ADD, packet_fd_, &event) != 0)
                failed("watch TUN adapter");
            adapter_socket_.emplace(std::move(handle));
            descriptor_.assign(watch.fd);
            watch.fd = -1;
            return;
        }
#endif
        descriptor_.assign(handle.fd);
        handle.fd = -1;
    }

    void listen() {
        descriptor_.async_wait(asio::posix::descriptor_base::wait_read,
                               [weak = weak_from_this()](const Error& error) {
                                   if (auto self = weak.lock()) {
                                       if (error)
                                           throw std::system_error(error, "wait for TUN packet");
                                       self->read();
                                       self->listen();
                                   }
                               });
    }

    bool send(Packet packet) {
        if (packet.empty() || packet.size() > mtu_)
            return false;
        const auto version = packet.front() >> 4;
        if (version != 4 && version != 6)
            return false;
        const int fd = packet_fd_;
        const auto size = static_cast<ssize_t>(packet.size());
        if (adapter_)
            return ::send(fd, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL) == size;
#if defined(__APPLE__)
        // Darwin utun expects a 32-bit address family in network byte order.
        auto family = htonl(version == 4 ? AF_INET : AF_INET6);
        iovec parts[] = {{&family, sizeof(family)},
                         { const_cast<Byte*>(packet.data()),
                           packet.size() }};
        return ::writev(fd, parts, 2) == size + static_cast<ssize_t>(sizeof(family));
#else
        return ::write(fd, packet.data(), packet.size()) == size;
#endif
    }

private:
    void read() {
        const int fd = packet_fd_;
#if defined(__linux__)
        if (adapter_) {
            epoll_event event{};
            const auto ready = ::epoll_wait(descriptor_.native_handle(), &event, 1, 0);
            if (ready < 0 && errno != EINTR)
                failed("poll TUN adapter");
            if (ready <= 0)
                return;
            if (!(event.events & EPOLLIN))
                throw std::runtime_error("TUN adapter disconnected");
        }
#endif
        // Leave one byte beyond the maximum legal datagram to detect truncation.
        const auto n = adapter_ ? ::recv(fd, input_.data(), input_.size(), MSG_DONTWAIT)
                                : ::read(fd, input_.data(), input_.size());
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return;
            failed("read TUN packet");
        }
        if (!n && !adapter_)
            throw std::runtime_error("TUN interface closed");
        Packet packet(input_.data(), static_cast<std::size_t>(n));
#if defined(__APPLE__)
        if (!adapter_) {
            std::uint32_t family{};
            if (packet.size() <= sizeof(family))
                return;
            std::memcpy(&family, packet.data(), sizeof(family));
            packet = packet.subspan(sizeof(family));
            const auto version = packet.front() >> 4;
            if (!((version == 4 && ntohl(family) == AF_INET) ||
                  (version == 6 && ntohl(family) == AF_INET6)))
                return;
        }
#endif
        if (!packet.empty() && packet.size() <= mtu_)
            receive_(packet);
    }

    asio::posix::stream_descriptor descriptor_;
    int packet_fd_;
#if defined(__linux__)
    std::optional<Fd> adapter_socket_;
#endif
    bool adapter_;
    unsigned mtu_;
    Receive receive_;
    std::array<Byte, 1500 + sizeof(std::uint32_t) + 1> input_{};
};

class Interface final : public Tun {
public:
    Interface(std::string name, std::shared_ptr<Channel> channel, unsigned index,
              const TunSettings& settings)
        : name_(std::move(name)), channel_(std::move(channel)), index_(index),
          local_(settings.local), peers_(settings.peers) {}
    std::string_view name() const override { return name_; }
    bool write(Packet packet) override { return channel_->send(packet); }
    void add_peers(const std::vector<Address>& peers) override {
        if (peers.empty())
            return;
        auto next = peers_;
        next.insert(next.end(), peers.begin(), peers.end());
        checked_addresses(local_, next);
        if (index_) {
            if (::if_nametoindex(name_.c_str()) != index_)
                throw std::runtime_error("TUN interface changed, restart this node");
            extend_routes(index_, peers);
        }
        peers_.swap(next);
    }

private:
    std::string name_;
    std::shared_ptr<Channel> channel_;
    unsigned index_;
    std::vector<Address> local_, peers_;
};
} // namespace

std::unique_ptr<Tun> open_tun(Loop& loop, const TunSettings& settings, int inherited_fd,
                              std::function<void(std::span<const Byte>)> on_packet) {
    if (!on_packet || settings.mtu < 1280 || settings.mtu > 1500 || inherited_fd < -1 ||
        !tun_name(settings.name))
        throw std::invalid_argument("invalid TUN parameters");
    std::string name = "socketpair";
    unsigned index = 0;
    auto handle = inherited_fd >= 0 ? adapter(inherited_fd) : native_tun(settings, name, index);
    auto state = std::make_shared<Channel>(loop, std::move(handle), inherited_fd >= 0, settings.mtu,
                                           std::move(on_packet));
    state->listen();
    return std::make_unique<Interface>(std::move(name), std::move(state), index, settings);
}
} // namespace flayer
