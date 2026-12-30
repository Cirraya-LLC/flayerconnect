#if defined(__linux__)
#include "overlay/overlay.hpp"
#include "routes.hpp"

#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <linux/fib_rules.h>
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

namespace flayer::tun_detail {
namespace {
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

template <class Visit> void attributes(Packet attrs, Visit visit) {
    while (!attrs.empty()) {
        const auto a = field<rtattr>(attrs);
        if (a.rta_len < sizeof(a) || a.rta_len > attrs.size())
            throw std::runtime_error("invalid TUN netlink attribute");
        visit(a.rta_type, attrs.subspan(sizeof(a), a.rta_len - sizeof(a)));
        attrs = attrs.subspan(std::min(attrs.size(), align4(a.rta_len)));
    }
}

Address read_address(int family, Packet value) {
    if (value.size() != (family == AF_INET ? 4u : 16u))
        throw std::runtime_error("invalid TUN netlink address");
    return address_at(family, value.data());
}

void inspect_route(Packet reply, const Targets& targets) {
    const auto route = field<rtmsg>(reply);
    if (route.rtm_family != AF_INET && route.rtm_family != AF_INET6)
        return;
    attributes(reply.subspan(sizeof(route)), [&](unsigned short type, Packet value) {
        if (type == RTA_DST) {
            const auto ip = read_address(route.rtm_family, value);
            targets.check(ip, route.rtm_dst_len, route.rtm_protocol == RTPROT_KERNEL);
        }
    });
}

struct Request {
    Bytes data;
    template <class T> Request(unsigned short type, const T& value) {
        nlmsghdr header{};
        header.nlmsg_type = type;
        const bool dump = type == RTM_GETROUTE || type == RTM_GETRULE;
        header.nlmsg_flags = NLM_F_REQUEST | (dump ? NLM_F_DUMP : NLM_F_ACK);
        if (type == RTM_NEWADDR || type == RTM_NEWROUTE || type == RTM_NEWRULE)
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

    void issue(Request request, const char* action,
               const std::function<void(Packet)>& inspect = {}) {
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
                    if ((h.nlmsg_type == NLMSG_DONE) != bool(inspect))
                        throw std::runtime_error("unexpected TUN netlink acknowledgement");
                    return;
                }
                const auto expected = header.nlmsg_type == RTM_GETRULE ? RTM_NEWRULE : RTM_NEWROUTE;
                if (!inspect || h.nlmsg_type != expected)
                    throw std::runtime_error("unexpected TUN netlink message");
                inspect(body);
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

void set_route(Routes& routes, unsigned index, const Subnet& dest, bool add,
               std::uint32_t table = RT_TABLE_MAIN) {
    rtmsg route{};
    route.rtm_family = dest.address.is_v4() ? AF_INET : AF_INET6;
    route.rtm_dst_len = static_cast<unsigned char>(dest.bits);
    route.rtm_table = table == RT_TABLE_MAIN ? RT_TABLE_MAIN : RT_TABLE_UNSPEC;
    route.rtm_protocol = RTPROT_STATIC;
    route.rtm_scope = RT_SCOPE_LINK;
    route.rtm_type = RTN_UNICAST;
    Request change(add ? RTM_NEWROUTE : RTM_DELROUTE, route);
    if (dest.bits)
        change.ip(RTA_DST, dest.address);
    if (table != RT_TABLE_MAIN)
        change.attr(RTA_TABLE, table);
    change.attr(RTA_OIF, index);
    routes.issue(std::move(change), add ? "add exclusive TUN route" : "undo TUN host route");
}

void host_route(Routes& routes, unsigned index, const Address& ip, bool add) {
    set_route(routes, index, {ip, width(ip)}, add);
}

// A selector matches exactly one virtual source address. Other applications,
// tunnel transports and the control plane continue using the existing rules.
// Reserve a deterministic table per source so an abrupt process death can
// be distinguished from another administrator's active policy on restart.
constexpr std::uint32_t exit_priority = 32000;
constexpr std::uint8_t exit_protocol = 241;

std::uint32_t exit_table(const Address& ip) {
    const auto table = [](const auto& bytes) {
        std::uint32_t id = 0;
        for (const auto byte : bytes)
            id = id * 257u + byte;
        return 0x46000000u | (id & 0x00ffffffu);
    };
    return ip.is_v4() ? table(ip.to_v4().to_bytes()) : table(ip.to_v6().to_bytes());
}

bool reusable_rule(Routes& routes, const Address& source) {
    const auto family = source.is_v4() ? AF_INET : AF_INET6;
    const auto table = exit_table(source);
    // A previous SIGKILL removes the TUN and all its routes. Never insert a
    // default into a table with any remaining route, even a different metric.
    rtmsg query{};
    query.rtm_family = static_cast<unsigned char>(family);
    routes.issue({RTM_GETROUTE, query}, "inspect TUN exit table", [&](Packet data) {
        const auto route = field<rtmsg>(data);
        if (route.rtm_family != family)
            return;
        attributes(data.subspan(sizeof(route)), [&](unsigned short type, Packet value) {
            if (type == RTA_TABLE && field<std::uint32_t>(value) == table)
                throw std::runtime_error("TUN exit policy conflicts with a route in table " +
                                         std::to_string(table) + " for " + source.to_string());
        });
    });

    bool reuse = false;
    fib_rule_hdr filter{};
    filter.family = static_cast<unsigned char>(family);
    routes.issue({RTM_GETRULE, filter}, "inspect TUN exit rules", [&](Packet data) {
        const auto rule = field<fib_rule_hdr>(data);
        if (rule.family != family)
            return;
        std::uint32_t rule_table = rule.table, priority = 0;
        std::uint8_t protocol = 0;
        bool exact_source = false, covers_source = false;
        bool plain = rule.action == FR_ACT_TO_TBL && !rule.flags && !rule.tos && !rule.dst_len;
        attributes(data.subspan(sizeof(rule)), [&](unsigned short type, Packet value) {
            switch (type) {
            case FRA_SRC: {
                const Subnet selector{read_address(family, value), rule.src_len};
                covers_source = rule.src_len && selector.covers(source);
                exact_source = covers_source && rule.src_len == width(source);
                break;
            }
            case FRA_PRIORITY:
                priority = field<std::uint32_t>(value);
                break;
            case FRA_TABLE:
                rule_table = field<std::uint32_t>(value);
                break;
            case FRA_PROTOCOL:
                protocol = field<std::uint8_t>(value);
                break;
            case FRA_SUPPRESS_PREFIXLEN:
            case FRA_SUPPRESS_IFGROUP:
                plain &= field<std::uint32_t>(value) == UINT32_MAX;
                break;
            default:
                plain = false;
                break;
            }
        });
        // A catch-all or inverted rule before this lookup could leak a
        // bound application's traffic into a different routing table. Keep
        // the kernel's local lookup and rules with a disjoint source.
        const bool local =
            priority == 0 && rule_table == RT_TABLE_LOCAL && rule.action == FR_ACT_TO_TBL;
        const bool earlier = !local && priority <= exit_priority &&
                             (!rule.src_len || (rule.flags & FIB_RULE_INVERT));
        if (!covers_source && rule_table != table && !earlier)
            return;
        if (reuse || !plain || !exact_source || rule_table != table || priority != exit_priority ||
            protocol != exit_protocol)
            throw std::runtime_error("TUN exit policy conflicts with rule priority " +
                                     std::to_string(priority) + " table " +
                                     std::to_string(rule_table) + " for " + source.to_string());
        reuse = true;
    });
    return reuse;
}

void set_rule(Routes& routes, const Address& source, bool add) {
    fib_rule_hdr rule{};
    rule.family = source.is_v4() ? AF_INET : AF_INET6;
    rule.src_len = static_cast<unsigned char>(width(source));
    rule.action = FR_ACT_TO_TBL;
    Request change(add ? RTM_NEWRULE : RTM_DELRULE, rule);
    change.ip(FRA_SRC, source);
    change.attr(FRA_TABLE, exit_table(source));
    change.attr(FRA_PRIORITY, exit_priority);
    change.attr(FRA_PROTOCOL, exit_protocol);
    routes.issue(std::move(change), add ? "add TUN source rule" : "remove TUN source rule");
}

} // namespace

void ExitRules::install(unsigned index, const TunSettings& settings) {
    if (!settings.exit_v4 && !settings.exit_v6)
        return;
    // Preflight both families before claiming a rule. A conflict in one
    // must not remove even a stale policy for the other during rollback.
    Routes routes;
    std::vector<std::pair<Address, bool>> pending;
    for (const auto& ip : settings.local) {
        if (ip.is_v4() ? settings.exit_v4 : settings.exit_v6)
            pending.emplace_back(ip, reusable_rule(routes, ip));
    }
    installed_.reserve(pending.size());
    for (const auto& [ip, reuse] : pending) {
        if (!reuse) {
            set_rule(routes, ip, true);
            installed_.push_back(ip);
        }
        // Only this TUN owns the route. The main table's default is untouched.
        set_route(routes, index, {ip, 0}, true, exit_table(ip));
    }
    for (const auto& [ip, reuse] : pending)
        if (reuse)
            installed_.push_back(ip);
}

ExitRules::~ExitRules() {
    for (const auto& ip : installed_) {
        try {
            Routes routes;
            set_rule(routes, ip, false);
        } catch (const std::exception& error) {
            std::fprintf(stderr, "TUN exit policy cleanup failed: %s\n", error.what());
        }
    }
}

void extend_routes(unsigned index, const std::vector<Address>& peers) {
    const Targets targets{{peers.begin(), peers.end()}};
    targets.check_interfaces();
    Routes routes;
    routes.issue({RTM_GETROUTE, rtmsg{}}, "inspect TUN routes",
                 [&](Packet data) { inspect_route(data, targets); });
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
    const auto targets = checked_settings(settings);
    targets.check_interfaces();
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
    routes.issue({RTM_GETROUTE, rtmsg{}}, "inspect TUN routes",
                 [&](Packet data) { inspect_route(data, targets); });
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
    for (const auto& source : settings.prefixes)
        set_route(routes, index, network_of(source), true);
    return handle;
}
} // namespace flayer::tun_detail
#endif
