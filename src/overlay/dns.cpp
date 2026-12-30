#include "dns.hpp"
#include "overlay.hpp"
#include "transport/listeners.hpp"

#include <asio/read.hpp>
#include <asio/write.hpp>

#include <algorithm>
#include <array>

namespace flayer {
namespace {
constexpr std::size_t max_query = 4096;
constexpr unsigned type_a = 1, type_ptr = 12, type_aaaa = 28, type_any = 255;
constexpr unsigned malformed = 1, unavailable = 2, nxdomain = 3, unsupported = 4, refused = 5;

std::string lower(std::string_view input) {
    std::string result(input);
    for (auto& c : result)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    return result;
}

bool reverse_name(std::string_view name) {
    return name == "in-addr.arpa" || name == "ip6.arpa" || name.ends_with(".in-addr.arpa") ||
           name.ends_with(".ip6.arpa");
}

std::string reverse(const Address& address) {
    std::string result;
    if (address.is_v4()) {
        const auto bytes = address.to_v4().to_bytes();
        for (auto i = bytes.rbegin(); i != bytes.rend(); ++i)
            result += std::to_string(*i) + '.';
        return result + "in-addr.arpa";
    }
    const auto bytes = address.to_v6().to_bytes();
    constexpr std::string_view digits = "0123456789abcdef";
    for (auto i = bytes.rbegin(); i != bytes.rend(); ++i) {
        result += digits[*i & 15u];
        result += '.';
        result += digits[*i >> 4u];
        result += '.';
    }
    return result + "ip6.arpa";
}

unsigned field(std::span<const Byte> packet, std::size_t offset) {
    return (unsigned(packet[offset]) << 8u) | packet[offset + 1];
}

void append(Bytes& packet, unsigned word) {
    packet.push_back(static_cast<Byte>(word >> 8u));
    packet.push_back(static_cast<Byte>(word));
}

Bytes wire_name(std::string_view name) {
    Bytes bytes;
    while (!name.empty()) {
        const auto label = name.substr(0, name.find('.'));
        bytes.push_back(static_cast<Byte>(label.size()));
        bytes.insert(bytes.end(), label.begin(), label.end());
        if (label.size() == name.size())
            break;
        name.remove_prefix(label.size() + 1);
    }
    bytes.push_back(0);
    return bytes;
}

struct Question {
    std::string name;
    unsigned type{}, klass{};
    std::size_t end{};
    bool edns{}, bad_version{}, dnssec{};

    bool parse(std::span<const Byte> packet) {
        if (field(packet, 4) != 1 || field(packet, 6) || field(packet, 8) || field(packet, 10) > 1)
            return false;
        std::size_t pos = 12;
        while (pos < packet.size() && packet[pos] != 0) {
            const auto size = packet[pos++];
            // There is no earlier name to reference in a single question.
            // Reject pointers and embedded dots instead of flattening them.
            if (size > 63 || pos + size >= packet.size() || pos + size - 12 > 254)
                return false;
            const std::string_view label(reinterpret_cast<const char*>(packet.data() + pos), size);
            if (label.contains('.') || label.contains('\0'))
                return false;
            if (!name.empty())
                name += '.';
            name += lower(label);
            pos += size;
        }
        if (pos + 5 > packet.size())
            return false;
        type = field(packet, pos + 1);
        klass = field(packet, pos + 3);
        end = pos + 5;
        if (!field(packet, 10))
            return end == packet.size();
        // Only one OPT record. Validate option lengths, ignore client options
        // (including ECS) and never echo client-provided option data.
        if (end + 11 > packet.size() || packet[end] != 0 || field(packet, end + 1) != 41 ||
            packet[end + 5] || end + 11 + field(packet, end + 9) != packet.size())
            return false;
        for (pos = end + 11; pos < packet.size();) {
            if (pos + 4 > packet.size())
                return false;
            pos += 4 + field(packet, pos + 2);
            if (pos > packet.size())
                return false;
        }
        edns = true;
        bad_version = packet[end + 6] != 0;
        dnssec = (packet[end + 7] & 0x80u) != 0;
        return true;
    }
};

void record(Bytes& reply, unsigned type, std::span<const Byte> data) {
    // All owners are the original question. Publish a zero TTL so positive
    // answers need not outlive a membership or permission change.
    ++reply[7];
    append(reply, 0xc00c);
    append(reply, type);
    append(reply, 1);
    append(reply, 0);
    append(reply, 0);
    append(reply, static_cast<unsigned>(data.size()));
    reply.insert(reply.end(), data.begin(), data.end());
}

struct Resolver {
    std::string zone;
    NetworkDnsLookup hosts;

    unsigned lookup(const Question& q, Bytes& reply) const {
        const bool ptr = reverse_name(q.name);
        const bool in_zone = q.name.size() > zone.size() && q.name.ends_with(zone) &&
                             q.name[q.name.size() - zone.size() - 1] == '.';
        if (q.klass != 1 || (!ptr && q.name != zone && !in_zone))
            return refused;
        const auto [active, host] = hosts(q.name);
        if (!active)
            return unavailable;
        if (q.name == zone)
            return 0;
        // Claim reverse authority only for individual visible addresses.
        if (!host)
            return ptr ? refused : nxdomain;
        if (ptr) {
            if (q.type == type_ptr || q.type == type_any)
                record(reply, type_ptr, wire_name(host->name));
            return 0;
        }
        for (const auto& ip : host->addresses) {
            if (ip.is_v4() && (q.type == type_a || q.type == type_any))
                record(reply, type_a, ip.to_v4().to_bytes());
            if (ip.is_v6() && (q.type == type_aaaa || q.type == type_any))
                record(reply, type_aaaa, ip.to_v6().to_bytes());
        }
        return 0; // A known name without this type gives NODATA.
    }

    Bytes answer(std::span<const Byte> bytes) const {
        if (bytes.size() < 12 || bytes.size() > max_query || (bytes[2] & 0x80u))
            return {};
        Bytes reply(12);
        reply[0] = bytes[0];
        reply[1] = bytes[1];
        reply[2] = 0x80u | (bytes[2] & 0x79u); // QR, opcode, RD. No recursion.
        reply[3] = bytes[3] & 0x10u;           // CD
        Question q;
        if (bytes[2] & 0x78u) {
            reply[3] |= unsupported;
        } else if ((bytes[2] & 6u) || (bytes[3] & 0x4fu) || !q.parse(bytes)) {
            reply[3] |= malformed;
        } else {
            reply[5] = 1;
            const auto question = bytes.subspan(12, q.end - 12);
            reply.insert(reply.end(), question.begin(), question.end());
            if (!q.bad_version) {
                const auto status = lookup(q, reply);
                if (!status || status == nxdomain)
                    reply[2] |= 4u;
                reply[3] |= static_cast<Byte>(status);
            }
            if (q.edns) {
                reply[11] = 1;
                reply.push_back(0);
                append(reply, 41);
                append(reply, max_query);
                append(reply, q.bad_version ? 0x0100 : 0); // BADVERS, advertise v0.
                append(reply, q.dnssec ? 0x8000 : 0);
                append(reply, 0);
            }
        }
        return reply;
    }
};

// Allow persistent and pipelined DNS clients. Keep exactly one outstanding
// response per connection, with a deadline covering the entire frame.
class Client : public std::enable_shared_from_this<Client> {
public:
    Client(Tcp::socket socket, const std::shared_ptr<Resolver>& resolver)
        : socket_(std::move(socket)), timeout_(socket_.get_executor()), resolver_(resolver) {}

    void read() {
        timeout_.expires_after(Millis{5000});
        timeout_.async_wait([self = shared_from_this()](Error ec) {
            if (!ec)
                self->stop();
        });
        asio::async_read(socket_, asio::buffer(size_),
                         [self = shared_from_this()](Error ec, std::size_t) {
                             if (ec || !self->socket_.is_open())
                                 return self->stop();
                             self->read_question(field(self->size_, 0));
                         });
    }

    void stop() {
        Error ignored;
        socket_.close(ignored);
        timeout_.cancel();
    }

private:
    void read_question(unsigned n) {
        if (n < 12 || n > max_query)
            return stop();
        question_.resize(n);
        asio::async_read(socket_, asio::buffer(question_),
                         [self = shared_from_this()](Error ec, std::size_t) {
                             const auto resolver = self->resolver_.lock();
                             if (ec || !resolver || !self->socket_.is_open())
                                 return self->stop();
                             self->reply(resolver->answer(self->question_));
                         });
    }

    void reply(Bytes bytes) {
        if (bytes.empty())
            return stop();
        answer_ = std::move(bytes);
        size_[0] = static_cast<Byte>(answer_.size() >> 8u);
        size_[1] = static_cast<Byte>(answer_.size());
        const std::array buffers{asio::buffer(size_), asio::buffer(answer_)};
        asio::async_write(socket_, buffers, [self = shared_from_this()](Error ec, std::size_t) {
            if (ec || !self->socket_.is_open())
                return self->stop();
            self->read();
        });
    }

    Tcp::socket socket_;
    asio::steady_timer timeout_;
    std::weak_ptr<Resolver> resolver_;
    std::array<Byte, 2> size_{};
    Bytes question_, answer_;
};

class Server final : public NetworkDns {
public:
    Server(Loop& io, const NetworkDnsSettings& settings, NetworkDnsLookup hosts)
        : resolver_(
              std::make_shared<Resolver>(normalize_network_zone(settings.zone), std::move(hosts))),
          udp_(std::make_shared<UdpListener>(io, settings.listen, max_query)),
          tcp_(std::make_shared<TcpListener>(io, settings.listen)) {}

    void start() {
        udp_->start([this](const Udp::endpoint& client, std::span<const Byte> bytes) {
            if (!client.address().is_loopback() || !client.port())
                return;
            const auto reply = resolver_->answer(bytes);
            if (!reply.empty())
                udp_->send(client, reply);
        });
        tcp_->start([this](Tcp::socket socket, const Address& source) {
            if (!source.is_loopback())
                return;
            const auto slot =
                std::ranges::find_if(clients_, [](const auto& p) { return p.expired(); });
            if (slot != clients_.end()) {
                const auto client = std::make_shared<Client>(std::move(socket), resolver_);
                *slot = client;
                client->read();
            }
        });
    }

    ~Server() override {
        tcp_->stop();
        udp_->stop();
        for (const auto& slot : clients_)
            if (const auto client = slot.lock())
                client->stop();
    }

private:
    std::shared_ptr<Resolver> resolver_;
    std::shared_ptr<UdpListener> udp_;
    std::shared_ptr<TcpListener> tcp_;
    std::array<std::weak_ptr<Client>, max_dns_clients> clients_{};
};
} // namespace

NetworkDnsDirectory::NetworkDnsDirectory(const Overlay& network) {
    hosts_.reserve(network.peers.size() + 1);
    index_.reserve((network.peers.size() + 1) * (network.local.size() + 1));
    auto add = [&](const std::string& node, const std::vector<Address>& addresses) {
        const auto slot = hosts_.size();
        const auto& host =
            hosts_.emplace_back(lower(node) + "." + network.dns->zone, addresses, slot);
        if (!index_.emplace(host.name, slot).second)
            throw std::runtime_error("duplicate network DNS name");
        for (const auto& ip : addresses)
            if (!index_.emplace(reverse(ip), slot).second)
                throw std::runtime_error("duplicate network DNS address");
    };
    add(network.node, network.local);
    for (const auto& [name, peer] : network.peers)
        add(name, peer.addresses);
}

const NetworkDnsDirectory::Host* NetworkDnsDirectory::find(const std::string& name) const {
    const auto it = index_.find(name);
    return it == index_.end() ? nullptr : &hosts_[it->second];
}

std::string normalize_network_zone(std::string_view input) {
    if (input.ends_with('.'))
        input.remove_suffix(1);
    const auto name = lower(input);
    // A 40-character device label and the separating dot must still fit.
    if (name.empty() || name.ends_with('.') || name.size() > 212 || name == "arpa" ||
        reverse_name(name) ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-.") != name.npos)
        throw std::runtime_error("invalid network DNS zone");
    for (std::string_view part = name; !part.empty();) {
        const auto label = part.substr(0, part.find('.'));
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
            throw std::runtime_error("invalid network DNS zone label");
        if (label.size() == part.size())
            break;
        part.remove_prefix(label.size() + 1);
    }
    return name;
}

void validate_network_dns(const NetworkDnsSettings& settings) {
    const auto& address = settings.listen.address;
    if (!settings.listen.port || !address.is_loopback() ||
        (address.is_v6() && address.to_v6().scope_id()))
        throw std::runtime_error("network DNS requires a loopback address and nonzero port");
    normalize_network_zone(settings.zone);
}

std::unique_ptr<NetworkDns> start_network_dns(Loop& io, const NetworkDnsSettings& settings,
                                              NetworkDnsLookup hosts) {
    validate_network_dns(settings);
    if (!hosts)
        throw std::runtime_error("network DNS requires a membership provider");
    auto server = std::make_unique<Server>(io, settings, std::move(hosts));
    server->start();
    return server;
}
} // namespace flayer
