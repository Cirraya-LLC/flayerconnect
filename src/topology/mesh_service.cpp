#include "mesh.hpp"
#include "platform/addresses.hpp"
#include "pool.hpp"
#include "security/permit.hpp"
#include "segments.hpp"
#include "transport/rendezvous.hpp"
#include "transport/transport.hpp"

#include <algorithm>
#include <asio/steady_timer.hpp>
#include <cstring>
#include <iostream>

namespace flayer {
namespace {
using namespace std::chrono_literals;
using Signature = std::array<Byte, crypto_sign_BYTES>;
using Identity = Secret<crypto_sign_SECRETKEYBYTES>;
using Tag = std::array<Byte, 4>;
constexpr Tag magic{'F', 'M', 'D', 1};
constexpr Byte offer = 1, challenge = 2, proof = 3;

// All fields are byte strings. Only the node with the configured public key
// can sign offers and answer a challenge from the advertised UDP source.
struct Notice {
    Tag tag = magic;
    Byte type = 0, receiver = 0, protocol = 0;
    Epoch network{};
    NodeKey key{};
    Epoch token{}, cookie{};
    Signature signature{};
};
static_assert(sizeof(Notice) == 151 && offsetof(Notice, signature) == 87);

struct Pending {
    Epoch token, cookie;
    Endpoint source;
    Time expires;
};

Endpoint base(const Config& cfg) {
    if (cfg.role == Role::transit)
        return cfg.listen;
    auto endpoint = cfg.mesh->nodes.at(cfg.self).base;
    if (cfg.access_bind)
        endpoint.address = *cfg.access_bind;
    return endpoint;
}

std::unique_ptr<Identity> load_identity(const Config& cfg) {
    if (cfg.identity.empty())
        return {};
    auto identity = std::make_unique<Identity>();
    read_key(cfg.identity, identity->bytes);
    NodeKey pub{};
    Identity derived;
    if (crypto_sign_seed_keypair(pub.data(), derived.bytes.data(), identity->bytes.data()) ||
        pub != cfg.mesh->nodes.at(cfg.self).key ||
        sodium_memcmp(derived.bytes.data(), identity->bytes.data(), identity->bytes.size()))
        throw std::runtime_error("wrong discovery identity");
    return identity;
}

class MeshService final : public Service {
public:
    MeshService(Loop& io, Config cfg)
        : cfg_(std::move(cfg)), identity_(load_identity(cfg_)),
          control_(io, udp_endpoint(base(cfg_))), poll_(io) {
        control_.non_blocking(true);
        expired_ = cfg_.pool && cfg_.mesh->expires <= unix_seconds();
        if (expired_)
            for (auto& link : cfg_.links)
                link.available = false;
        if (cfg_.role == Role::transit) {
            Config leg;
            leg.role = Role::transit;
            quotas_ = std::make_shared<Quotas>(cfg_.quotas);
            leg.protocol = cfg_.outer();
            for (unsigned i = 1; i <= cfg_.mesh->slots; ++i) {
                const auto id = static_cast<PathId>(i);
                leg.listen = slot(base(cfg_), id);
                if (!cfg_.access_key.empty())
                    relays_.push_back(make_ingress(io, cfg_, id, quotas_));
                else
                    relays_.push_back(make_relay(io, leg, quotas_));
            }
            configure_relays();
        } else
            tunnel_ = make_forwarder(io, cfg_);
        update_topology();
        if (!cfg_.measure_key.empty()) {
            segments_ = std::make_unique<Segments>(
                cfg_, tunnel_.get(),
                [this](PathId id, const Endpoint& dest, std::span<const Byte> packet) {
                    return measure_send(id, dest, packet);
                },
                [this](PathId id, const Address& ip) {
                    return bit(id) && id <= relays_.size() && relays_[id - 1]->registered(ip);
                });
        }
        receive();
        pulse();
    }

    void flush_usage() override {
        if (tunnel_)
            tunnel_->flush_usage();
    }
    void report() const override {
        std::cout << "link-transport mode=" << (cfg_.outer() == Protocol::tcp ? "tcp" : "udp")
                  << " roaming=" << cfg_.mesh->roaming << '\n';
        if (segments_ && !expired_ && !retired_)
            segments_->report(std::cout);
        if (cfg_.pool) {
            // A completed future stays valid until the next pulse consumes it.
            // A console sampling every two seconds can otherwise report a
            // one-second local subscription as perpetually downloading.
            const bool ready = download_.ready();
            std::cout << "pool group=" << cfg_.pool->group << " revision=" << cfg_.mesh->revision
                      << " expires=" << cfg_.mesh->expires << " expired=" << expired_
                      << " retired=" << retired_ << " pending=" << (download_.pending() && !ready)
                      << " failures=" << failures_ << " interval=" << cfg_.pool->interval
                      << " sources=" << cfg_.pool->sources.size() << " checked=" << checked_
                      << " succeeded=" << succeeded_ << " result_ready=" << ready << '\n';
        }
        if (quotas_)
            quotas_->report(std::cout);
        std::cout << "mesh node=" << cfg_.self << " routes=" << cfg_.mesh->routes.size()
                  << " slots=" << cfg_.mesh->slots << " learned=" << locations_.size()
                  << " control_tx_bytes=" << tx_ << " control_rx_bytes=" << rx_
                  << " refused=" << rejected_ << " layers=" << cfg_.mesh->layers.size() << '\n';
        if (tunnel_) {
            tunnel_->report();
            return;
        }
        std::uint64_t total = 0;
        for (std::size_t i = 0; i < relays_.size(); ++i) {
            const auto bytes = relays_[i]->forwarded_bytes();
            total += bytes;
            if (!cfg_.access_key.empty() && (legs_[i].active || bytes))
                relays_[i]->report();
            if (legs_[i].active || bytes)
                std::cout << "transit id=" << i + 1 << " active=" << legs_[i].active
                          << " bytes=" << bytes << '\n';
        }
        std::cout << "summary bytes=" << total << '\n';
    }

    void reload() override {
        if (!cfg_.pool)
            return Service::reload();
        next_fetch_ = {};
        std::cout << "pool-refresh\n";
    }

    void reconfigure(Config&& next) override {
        if (!next.mesh || next.mesh_file != cfg_.mesh_file || next.role != cfg_.role ||
            next.pool != cfg_.pool || next.outer() != cfg_.outer() ||
            next.access_key != cfg_.access_key || next.access_key_id != cfg_.access_key_id ||
            (cfg_.pool && (next.mesh->revision < cfg_.mesh->revision ||
                           (next.mesh->revision == cfg_.mesh->revision &&
                            next.mesh->signature != cfg_.mesh->signature))) ||
            next.protocol != cfg_.protocol || next.self != cfg_.self || base(next) != base(cfg_) ||
            next.mesh->slots != cfg_.mesh->slots || next.identity != cfg_.identity ||
            next.measure_key != cfg_.measure_key || next.measure_interval != cfg_.measure_interval)
            throw std::runtime_error("mesh identity, base and slot count require a restart");
        const bool changed = next.mesh->digest != cfg_.mesh->digest;
        auto identity = load_identity(next);
        const bool expired = next.pool && next.mesh->expires <= unix_seconds();
        if (tunnel_) {
            locate_links(next, changed ? Locations{} : locations_);
            if (expired)
                for (auto& link : next.links)
                    link.available = false;
            tunnel_->reconfigure(Config(next));
        } else
            *quotas_ = Quotas(next.quotas);
        if (changed) {
            pending_.clear();
            expires_.clear();
            locations_.clear();
        }
        cfg_ = std::move(next);
        expired_ = expired;
        retired_ = false;
        identity_ = std::move(identity);
        if (!tunnel_)
            configure_relays();
        update_topology();
    }

private:
    void update_topology() {
        if (segments_)
            segments_->reset();
        neighbors_ = cfg_.mesh->adjacent(cfg_.self);
        Error ec;
        stamp_ = std::filesystem::last_write_time(cfg_.mesh_file, ec);
        next_offer_ = {};
        for (const auto& route : cfg_.mesh->routes)
            std::cout << "circuit id=" << +route.path.id << " chain=" << route.path.chain
                      << " penalty_ms=" << route.path.penalty_ms
                      << " standby=" << route.path.standby << '\n';
    }

    void configure_relays() {
        legs_ = expired_ || retired_ ? std::vector<Leg>(cfg_.mesh->slots)
                                     : transit_legs(cfg_, locations_);
        for (std::size_t i = 0; i < relays_.size(); ++i)
            relays_[i]->configure(legs_[i]);
    }

    void refresh() {
        if (segments_)
            segments_->reset();
        if (tunnel_) {
            locate_links(cfg_, locations_);
            if (expired_)
                for (auto& link : cfg_.links)
                    link.available = false;
            tunnel_->relocate(cfg_.links);
        } else
            configure_relays();
    }

    void apply_update(std::shared_ptr<const Mesh> topology, const PoolUpdate* update) {
        auto next = cfg_;
        next.links.clear();
        if (next.identity.empty() && next.role == Role::transit)
            next.listen = {};
        // Changing an existing name's fixed address also retires the old
        // process. A staged replacement is already bound to the new address.
        const auto node = topology->nodes.find(next.self);
        if (update && next.role == Role::transit &&
            (node == topology->nodes.end() ||
             (!node->second.allowed && node->second.base != cfg_.listen) ||
             (node->second.allowed.has_value() != !cfg_.identity.empty()) ||
             ((topology->roaming && topology->ingress.contains(next.self)) !=
              !cfg_.access_key.empty()))) {
            store_pool(cfg_, *update);
            retired_ = true;
            cfg_.mesh = std::move(topology);
            if (segments_)
                segments_->reset();
            pending_.clear();
            expires_.clear();
            locations_.clear();
            neighbors_.clear();
            configure_relays();
            std::cout << "pool-retired revision=" << cfg_.mesh->revision << '\n';
            return;
        }
        apply_mesh(next, std::move(topology), {});
        if (next.mesh->slots != cfg_.mesh->slots || base(next) != base(cfg_))
            throw std::runtime_error("mesh base or slot count changed");
        for (std::size_t i = 0; i < next.links.size(); ++i) {
            auto& link = next.links[i];
            link.tx_limit = cfg_.links[i].tx_limit;
            link.path.weight = cfg_.links[i].path.weight;
            link.path.capacity_kbps = cfg_.links[i].path.capacity_kbps;
            link.path.cost = cfg_.links[i].path.cost;
            link.path.standby |= bool(next.standby_mask & bit(link.path.id));
        }
        if (update)
            store_pool(cfg_, *update);
        reconfigure(std::move(next));
        std::cout << "mesh-updated\n";
        if (update)
            std::cout << "pool-updated revision=" << cfg_.mesh->revision << '\n';
    }

    void sync_pool(Time now) {
        if (!expired_ && unix_seconds() >= cfg_.mesh->expires) {
            expired_ = true;
            refresh();
            std::cout << "pool-expired revision=" << cfg_.mesh->revision << '\n';
        }
        try {
            if (download_.ready()) {
                checked_ = unix_seconds();
                auto next = download_.finish();
                if (next.mesh && next.mesh->revision > cfg_.mesh->revision)
                    apply_update(next.mesh, &next);
                failures_ = 0;
                succeeded_ = checked_;
            }
            if (cfg_.pool && !download_.pending() && now >= next_fetch_) {
                next_fetch_ = now + std::chrono::seconds(cfg_.pool->interval);
                if (!cfg_.pool->sources.empty())
                    download_.start(cfg_);
            }
        } catch (const std::exception& e) {
            ++failures_;
            std::cerr << "pool-rejected " << e.what() << '\n';
        }
    }

    void watch() {
        Error ec;
        const auto stamp = std::filesystem::last_write_time(cfg_.mesh_file, ec);
        if (ec || stamp == stamp_)
            return;
        stamp_ = stamp;
        // Reload only the topology. A file edit must not silently apply
        // unrelated, unfinished changes to local service bindings or ACLs.
        try {
            apply_update(std::make_shared<Mesh>(read_mesh(cfg_.mesh_file)), nullptr);
        } catch (const std::exception& e) {
            std::cerr << "mesh-rejected " << e.what() << '\n';
        }
    }

    Byte index(const std::string& name) const {
        return static_cast<Byte>(
            std::distance(cfg_.mesh->nodes.begin(), cfg_.mesh->nodes.find(name)));
    }

    void send(Notice& n, const Endpoint& to) {
        if (n.type != challenge)
            crypto_sign_detached(n.signature.data(), nullptr, reinterpret_cast<const Byte*>(&n),
                                 offsetof(Notice, signature), identity_->bytes.data());
        else
            n.signature = {};
        Error ec;
        auto* q = quotas_ ? quotas_->server() : nullptr;
        if (q && !q->spend(sizeof(n), 0))
            return;
        const auto sent = control_.send_to(asio::buffer(&n, sizeof(n)), udp_endpoint(to), 0, ec);
        if (!ec)
            tx_ += sent;
        else if (q)
            q->refund(sizeof(n));
    }

    void announce() {
        Notice n;
        n.type = offer;
        n.network = cfg_.mesh->digest;
        n.protocol = static_cast<Byte>(cfg_.protocol);
        n.key = cfg_.mesh->nodes.at(cfg_.self).key;
        n.token = last_token_ = random_epoch();
        for (const auto& name : neighbors_) {
            n.receiver = index(name);
            send(n, cfg_.mesh->nodes.at(name).base);
        }
    }

    void pulse() {
        const auto now = Clock::now();
        if (cfg_.pool)
            sync_pool(now);
        else if (now >= next_watch_) {
            watch();
            next_watch_ = now + 1s;
        }
        if (!expired_ && !retired_ && identity_ && now >= next_offer_) {
            announce();
            next_offer_ = now + cfg_.mesh->discovery_interval;
        }
        bool expired = false;
        for (auto it = expires_.begin(); it != expires_.end();) {
            if (now < it->second) {
                ++it;
                continue;
            }
            std::cout << "node-down name=" << it->first << '\n';
            locations_.erase(it->first);
            it = expires_.erase(it);
            expired = true;
        }
        if (expired)
            refresh();
        if (!expired_ && !retired_ && segments_)
            segments_->tick(now, locations_);
        poll_.expires_after(std::min(250ms, cfg_.mesh->discovery_interval / 2));
        poll_.async_wait([this](Error ec) {
            if (!ec)
                pulse();
        });
    }

    bool challenge_received(Notice& n, const Endpoint& source) {
        if (n.type != challenge || n.token != last_token_ || n.cookie == Epoch{} ||
            n.key != cfg_.mesh->nodes.at(cfg_.self).key)
            return false;
        for (const auto& name : neighbors_) {
            if (index(name) != n.receiver || cfg_.mesh->nodes.at(name).base != source)
                continue;
            n.type = proof;
            send(n, source);
            return true;
        }
        return false;
    }

    bool resolve(Notice& n, const Endpoint& source) {
        if (n.tag != magic || n.network != cfg_.mesh->digest ||
            n.protocol != static_cast<Byte>(cfg_.protocol))
            return false;
        if (identity_)
            return challenge_received(n, source);
        if (n.receiver != index(cfg_.self) || (n.type != offer && n.type != proof) ||
            conflicts(*cfg_.mesh, source))
            return false;
        if (cfg_.overlaps_service(source, cfg_.mesh->slots))
            return false;
        for (const auto& name : neighbors_) {
            const auto& node = cfg_.mesh->nodes.at(name);
            if (!node.allowed || n.key != node.key || !node.allowed->matches(source.address))
                continue;
            if (crypto_sign_verify_detached(n.signature.data(), reinterpret_cast<const Byte*>(&n),
                                            offsetof(Notice, signature), node.key.data()))
                return false;
            const auto now = Clock::now();
            if (n.type == offer) {
                auto current = pending_.find(name);
                if (current != pending_.end() && current->second.expires > now &&
                    current->second.token == n.token)
                    return false;
                n.cookie = random_epoch();
                pending_[name] = {n.token, n.cookie, source, now + cfg_.mesh->discovery_interval};
                n.type = challenge;
                send(n, source);
                return true;
            }
            auto p = pending_.find(name);
            if (p == pending_.end() || now >= p->second.expires || p->second.source != source ||
                p->second.token != n.token || p->second.cookie != n.cookie)
                return false;
            pending_.erase(p);
            for (const auto& [other, peer] : locations_)
                if (other != name && source.address == peer.address &&
                    source.port <= peer.port + cfg_.mesh->slots &&
                    peer.port <= source.port + cfg_.mesh->slots)
                    return false;
            expires_[name] = now + cfg_.mesh->discovery_interval * 4;
            if (!locations_.contains(name) || locations_[name] != source) {
                locations_[name] = source;
                std::cout << "node-up name=" << name << '\n';
                refresh();
            }
            return true;
        }
        return false;
    }

    struct Extra {
        explicit Extra(Udp::socket s) : socket(std::move(s)) {}
        Udp::socket socket;
        Udp::endpoint from;
        std::array<Byte, Segments::wire_size + 1> input{};
    };
    void listen_extra(const std::shared_ptr<Extra>& port) {
        port->socket.async_receive_from(
            asio::buffer(port->input), port->from, [this, port](Error ec, std::size_t n) {
                if (!ec && !expired_ && !retired_) {
                    rx_ += n;
                    if (!segments_->receive(std::span(port->input).first(n),
                                            {port->from.address(), port->from.port()}, locations_))
                        ++rejected_;
                }
                if (ec != asio::error::operation_aborted && port->socket.is_open())
                    listen_extra(port);
            });
    }
    Udp::socket* measurement_socket(PathId id) {
        auto it = cfg_.uplinks.find(id);
        if (it == cfg_.uplinks.end())
            return &control_;
        const auto& uplink = it->second;
        const auto& source = uplink.source;
        if (source == base(cfg_).address) {
            // All uplinks sharing this source must use the same device, and
            // neither can change on reload. Linux can deny even a same-device
            // rebind on an unprivileged socket. Retry only a failed first bind.
            if (!control_pinned_) {
                if (bind_device(control_.native_handle(), uplink.device, source.is_v6()))
                    return nullptr;
                control_pinned_ = true;
            }
            return &control_;
        }
        auto& port = extra_[source];
        if (!port) {
            Error ec;
            const Udp::endpoint local{source, cfg_.mesh->roaming ? static_cast<unsigned short>(0)
                                                                 : base(cfg_).port};
            Udp::socket s(control_.get_executor());
            s.open(local.protocol(), ec);
            if (ec || bind_device(s.native_handle(), uplink.device, source.is_v6()))
                return nullptr;
            s.bind(local, ec);
            if (ec)
                return nullptr;
            s.non_blocking(true, ec);
            if (ec)
                return nullptr;
            port = std::make_shared<Extra>(std::move(s));
            listen_extra(port);
        }
        return &port->socket;
    }
    bool measure_send(PathId id, const Endpoint& destination, std::span<const Byte> packet) {
        auto* socket = measurement_socket(id);
        if (!socket)
            return false;
        if (tunnel_ && !tunnel_->meter_control(id, packet.size(), 0))
            return false;
        auto* q = quotas_ ? quotas_->server() : nullptr;
        if (q && !q->spend(packet.size(), 0))
            return false;
        Error ec;
        const auto sent = socket->send_to(asio::buffer(packet.data(), packet.size()),
                                          udp_endpoint(destination), 0, ec);
        if (!ec)
            tx_ += sent;
        else if (q)
            q->refund(packet.size());
        if (ec && socket != &control_) {
            socket->close(ec);
            extra_[cfg_.uplinks.at(id).source].reset();
            return false;
        }
        return !ec;
    }

    void receive() {
        control_.async_receive_from(asio::buffer(buffer_), from_, [this](Error ec, std::size_t n) {
            auto* q = quotas_ ? quotas_->server() : nullptr;
            if (!ec && !expired_ && !retired_ && (!q || q->spend(0, n))) {
                rx_ += n;
                const Endpoint from{from_.address(), from_.port()};
                if (segments_ && n == Segments::wire_size) {
                    if (!segments_->receive(std::span(buffer_).first(n), from, locations_))
                        ++rejected_;
                } else {
                    Notice notice;
                    if (n == sizeof(notice))
                        std::memcpy(&notice, buffer_.data(), sizeof(notice));
                    if (n != sizeof(notice) || !resolve(notice, from))
                        ++rejected_;
                }
            }
            if (ec != asio::error::operation_aborted)
                receive();
        });
    }

    Config cfg_;
    PoolDownload download_;
    Time next_fetch_{};
    bool expired_ = false, retired_ = false, control_pinned_ = false;
    std::uint64_t failures_ = 0, checked_ = 0, succeeded_ = 0;
    std::shared_ptr<Quotas> quotas_;
    std::unique_ptr<Identity> identity_;
    std::unique_ptr<Tunnel> tunnel_;
    std::unique_ptr<Segments> segments_;
    std::vector<std::unique_ptr<Relay>> relays_;
    std::vector<Leg> legs_;
    std::set<std::string> neighbors_;
    std::filesystem::file_time_type stamp_{};
    Udp::socket control_;
    std::map<Address, std::shared_ptr<Extra>> extra_;
    Udp::endpoint from_;
    std::array<Byte, sizeof(Notice) + 1> buffer_{};
    asio::steady_timer poll_;
    Epoch last_token_{};
    Time next_offer_{}, next_watch_{};
    Locations locations_;
    std::map<std::string, Pending> pending_;
    std::map<std::string, Time> expires_;
    std::uint64_t tx_ = 0, rx_ = 0, rejected_ = 0;
};
} // namespace

std::unique_ptr<Service> make_mesh(Loop& io, Config cfg) {
    return std::make_unique<MeshService>(io, std::move(cfg));
}
} // namespace flayer
