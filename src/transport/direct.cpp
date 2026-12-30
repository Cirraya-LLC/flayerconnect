#include "backend.hpp"
#include "listeners.hpp"
#include "udp_backend.hpp"

#include <asio/write.hpp>

#include <algorithm>
#include <iostream>
#include <set>

namespace flayer {
namespace {
constexpr std::size_t max_datagram = 65507;

struct Port {
    Port(Loop& io, PortKey binding) : key(std::move(binding)) {
        if (key.first == Protocol::tcp)
            tcp = std::make_shared<TcpListener>(io, key.second);
        else
            udp = std::make_shared<UdpListener>(io, key.second, max_datagram);
    }
    void stop() {
        if (tcp)
            tcp->stop();
        else
            udp->stop();
    }
    PortKey key;
    std::shared_ptr<TcpListener> tcp;
    std::shared_ptr<UdpListener> udp;
    std::uint64_t opened = 0, active = 0, rejected = 0, errors = 0, up = 0, down = 0;
};
using Binding = std::shared_ptr<Port>;

struct Connection {
    Connection(Loop& io, Binding binding, const Address& peer, Tcp::socket socket)
        : port(std::move(binding)), source(peer), client(std::move(socket)), target(io) {}
    Binding port;
    Address source;
    Tcp::socket client, target;
    BackendConnection backend;
    // Only the prefix returned by async_read_some is written. Avoid touching
    // both large buffers on connections that never finish dialing.
    alignas(64) std::array<Byte, 32768> request, response;
    int directions = 2;
    bool closed = false;
};
using Stream = std::shared_ptr<Connection>;

struct Association {
    Association(Loop& io, Binding binding, const Udp::endpoint& peer, const Endpoint& destination)
        : port(std::move(binding)), client(peer), target(destination), socket(io) {}
    Binding port;
    Udp::endpoint client;
    Endpoint target;
    UdpBinding backend;
    Udp::socket socket;
    Time last = Clock::now();
    alignas(64) std::array<Byte, max_datagram + 1> reply;
};
using Datagram = std::shared_ptr<Association>;
using ClientKey = std::pair<PortKey, Udp::endpoint>;

// Direct port forwarding uses configured targets only. Each TCP flow has one
// outstanding write in each direction. UDP state is scoped to a listener.
class Direct final : public Service {
public:
    Direct(Loop& io, DirectConfig config)
        : io_(io), timer_(io), udp_backends_(io, [this] { expire_datagrams(); }) {
        install(std::move(config));
        expire();
    }

    void reconfigure(Config&& config) override {
        if (config.role != Role::forward)
            throw std::runtime_error("cannot change role during reload");
        install(std::move(config.direct));
        expire();
    }

    void report() const override {
        for (const auto& [key, port] : ports_) {
            std::cout << "map protocol=" << (key.first == Protocol::tcp ? "tcp" : "udp")
                      << " listen=" << tcp_endpoint(key.second)
                      << " target=" << tcp_endpoint(config_.mappings.at(key).target)
                      << " active=" << port->active << " opened=" << port->opened
                      << " up_bytes=" << port->up << " down_bytes=" << port->down
                      << " rejected=" << port->rejected << " errors=" << port->errors << '\n';
            if (port->tcp)
                backends_.at(key.second).report(key.second);
        }
        udp_backends_.report();
        std::cout << "summary maps=" << ports_.size() << " tcp=" << streams_.size()
                  << " udp=" << datagrams_.size() << " opened=" << opened_
                  << " rejected=" << rejected_ << " errors=" << errors_ << '\n';
    }

private:
    void install(DirectConfig next) {
        // No old socket or rule is changed until every new socket is bound.
        std::map<PortKey, Binding> staged;
        std::map<Endpoint, BackendPool> pools;
        for (const auto& [key, rule] : next.mappings) {
            if (key.first == Protocol::tcp) {
                const auto prior = backends_.find(key.second);
                pools.try_emplace(key.second, prior == backends_.end() ? nullptr : &prior->second,
                                  rule.target, rule.backups, next.connect_timeout,
                                  next.backend_cooldown);
            }
            const auto old = ports_.find(key);
            if (old != ports_.end()) {
                staged.emplace(key, old->second);
                continue;
            }
            try {
                staged.emplace(key, std::make_shared<Port>(io_, key));
            } catch (const std::system_error& e) {
                throw std::runtime_error("cannot bind port " + std::to_string(key.second.port) +
                                         ": " + e.what());
            }
        }
        udp_backends_.configure(next.udp_pools);
        for (auto& [key, port] : ports_)
            if (!staged.contains(key))
                port->stop();
        ports_.swap(staged);
        backends_.swap(pools);
        config_ = std::move(next);

        // Keep established streams on their current socket. A pending dial
        // must not try a withdrawn backup. Access revocation closes both.
        for (auto it = streams_.begin(); it != streams_.end();) {
            const auto f = *it++;
            const auto rule = config_.mappings.find(f->port->key);
            if (rule == config_.mappings.end() || !rule->second.allows(f->source) ||
                f->backend.stale(backends_.at(f->port->key.second)))
                close(f);
        }
        for (auto it = datagrams_.begin(); it != datagrams_.end();) {
            auto f = (it++)->second;
            const auto rule = config_.mappings.find(f->port->key);
            if (rule == config_.mappings.end() || !rule->second.allows(f->client.address()) ||
                !udp_backends_.keep(f->port->key.second, f->backend,
                                    f->target == rule->second.target) ||
                stale(f, Clock::now()))
                close(f);
        }
        for (const auto& [key, port] : ports_) {
            if (staged.contains(key))
                continue;
            if (port->tcp) {
                port->tcp->start([this, key](Tcp::socket client, const Address& source) {
                    accept(ports_.at(key), source, std::move(client));
                });
            } else {
                port->udp->start(
                    [this, key](const Udp::endpoint& peer, std::span<const Byte> data) {
                        datagram(ports_.at(key), peer, data);
                    });
            }
        }
    }

    bool full() const { return streams_.size() + datagrams_.size() >= config_.max_flows; }

    void reject(const Binding& port) {
        ++port->rejected;
        ++rejected_;
    }
    void error(const Binding& port) {
        ++port->errors;
        ++errors_;
    }
    void opened(const Binding& port) {
        ++port->opened;
        ++port->active;
        ++opened_;
    }

    void accept(const Binding& port, const Address& source, Tcp::socket socket) {
        const auto& rule = config_.mappings.at(port->key);
        if (full() || !rule.allows(source))
            return reject(port);
        auto f = std::make_shared<Connection>(io_, port, source, std::move(socket));
        streams_.insert(f);
        opened(port);
        f->backend.start(f->target, backends_.at(port->key.second), [this, f](Error ec) {
            if (!ec)
                f->client.set_option(Tcp::no_delay(true), ec);
            if (!ec)
                f->target.set_option(Tcp::no_delay(true), ec);
            if (ec)
                return close(f, true);
            pump(f, true);
            pump(f, false);
        });
    }

    void pump(const Stream& f, bool up) {
        auto& input = up ? f->client : f->target;
        input.async_read_some(
            asio::buffer(up ? f->request : f->response), [this, f, up](Error ec, std::size_t n) {
                if (f->closed)
                    return;
                auto& output = up ? f->target : f->client;
                if (ec == asio::error::eof) {
                    output.shutdown(Tcp::socket::shutdown_send, ec);
                    if (ec && ec != asio::error::not_connected)
                        return close(f, true);
                    if (!--f->directions)
                        close(f);
                    return;
                }
                if (ec)
                    return close(f, true);
                asio::async_write(output, asio::buffer(up ? f->request : f->response, n),
                                  [this, f, up](Error result, std::size_t sent) {
                                      if (f->closed)
                                          return;
                                      (up ? f->port->up : f->port->down) += sent;
                                      if (result)
                                          return close(f, true);
                                      pump(f, up);
                                  });
            });
    }

    void close(const Stream& f, bool failed = false) {
        if (failed)
            error(f->port);
        f->closed = true;
        f->backend.close();
        Error ignored;
        f->client.close(ignored);
        f->target.close(ignored);
        --f->port->active;
        streams_.erase(f);
    }

    void datagram(const Binding& port, const Udp::endpoint& client, std::span<const Byte> data) {
        const auto& rule = config_.mappings.at(port->key);
        if (!rule.allows(client.address()) || data.size() > max_datagram)
            return reject(port);
        const ClientKey key{port->key, client};
        Datagram f;
        if (auto it = datagrams_.find(key); it != datagrams_.end()) {
            if (stale(it->second, Clock::now()))
                close(it->second);
            else
                f = it->second;
        }
        Error ec;
        if (!f) {
            if (full())
                return reject(port);
            auto binding = udp_backends_.select(port->key.second);
            if (!binding)
                return reject(port);
            const auto& target = binding->destination(rule.target);
            f = std::make_shared<Association>(io_, port, client, target);
            f->backend = std::move(*binding);
            const auto dest = udp_endpoint(target);
            f->socket.open(dest.protocol(), ec);
            if (!ec)
                f->socket.connect(dest, ec);
            if (!ec)
                f->socket.non_blocking(true, ec);
            if (ec)
                return error(port);
            datagrams_.emplace(key, f);
            opened(port);
            f->backend.opened();
            reply(f);
        }
        const auto n = f->socket.send(asio::buffer(data.data(), data.size()), 0, ec);
        if (ec || n != data.size())
            return error(port);
        f->last = Clock::now();
        port->up += n;
    }

    void reply(const Datagram& f) {
        f->socket.async_receive(asio::buffer(f->reply), [this, f](Error ec, std::size_t n) {
            if (!f->socket.is_open())
                return;
            if (ec || stale(f, Clock::now())) {
                if (ec)
                    error(f->port);
                return close(f);
            }
            if (n > max_datagram)
                reject(f->port);
            else if (f->port->udp->send(f->client, std::span(f->reply).first(n))) {
                f->last = Clock::now();
                f->port->down += n;
            } else
                error(f->port);
            reply(f);
        });
    }

    void close(const Datagram& f) {
        Error ignored;
        f->socket.close(ignored);
        f->backend.closed();
        --f->port->active;
        datagrams_.erase({f->port->key, f->client});
    }

    bool stale(const Datagram& f, Time now) const {
        return now - f->last >= config_.udp_idle || f->backend.expired();
    }

    void expire_datagrams() {
        const auto now = Clock::now();
        for (auto it = datagrams_.begin(); it != datagrams_.end();) {
            auto f = (it++)->second;
            if (stale(f, now))
                close(f);
        }
    }

    void expire() {
        timer_.expires_after(std::min(config_.udp_idle, Millis{1000}));
        timer_.async_wait([this](Error ec) {
            if (ec)
                return;
            expire_datagrams();
            expire();
        });
    }

    Loop& io_;
    asio::steady_timer timer_;
    DirectConfig config_;
    std::map<PortKey, Binding> ports_;
    std::map<Endpoint, BackendPool> backends_;
    UdpBackends udp_backends_;
    std::set<Stream> streams_;
    std::map<ClientKey, Datagram> datagrams_;
    std::uint64_t opened_ = 0, rejected_ = 0, errors_ = 0;
};
} // namespace

std::unique_ptr<Service> make_direct(Loop& io, DirectConfig config) {
    return std::make_unique<Direct>(io, std::move(config));
}
} // namespace flayer
