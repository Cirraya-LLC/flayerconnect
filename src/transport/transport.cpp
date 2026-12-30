#include "transport.hpp"
#include "platform/addresses.hpp"
#include "platform/kernel.hpp"
#include "platform/udp_batch.h"
#include "platform/xdp.hpp"
#include "rendezvous.hpp"
#include "topology/mesh.hpp"

#include <asio/post.hpp>
#include <asio/read.hpp>
#include <asio/write.hpp>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <deque>
#include <iostream>

namespace flayer {
Bytes PacketPool::acquire(std::size_t size) {
    auto& bucket = cache_[group(size)];
    Bytes out;
    if (bucket.empty()) {
        ++misses_;
        out.reserve(size <= small ? small
                                  : (size <= medium ? medium : max_wire(Protocol::tcp) + 2));
    } else {
        ++hits_;
        out = std::move(bucket.back());
        bucket.pop_back();
    }
    return out;
}

void PacketPool::recycle(Bytes&& packet) {
    auto& bucket = cache_[group(packet.size())];
    if (bucket.size() < limit_)
        bucket.push_back(std::move(packet));
}

namespace {
using namespace std::chrono_literals;

class UdpLink final : public Transport {
public:
    UdpLink(Loop& io, const Config& config, const Link& link, Receiver receiver)
        : socket_(io), local_(udp_endpoint(link.bind)), peer_(udp_endpoint(link.peer)),
          receiver_(std::move(receiver)),
          pool_id_((config.ip_pool || !link.device.empty()) ? link.path.id : 0),
          device_(link.device), overlay_(config.ip_policy.has_value()) {
        if (config.punches.contains(link.path.id) || !config.access_key.empty())
            punch_ = std::make_unique<PunchClient>(socket_, receiver_, config, link);
        if (pool_id_)
            return;
        socket_.open(local_.protocol());
        socket_.bind(local_);
        Kernel::tag(socket_.native_handle(), link.path.id);
        socket_.non_blocking(true);
    }
    void start() override {
        if (socket_.is_open())
            receive();
    }
    void set_peer(const Endpoint& peer) override {
        peer_ = udp_endpoint(peer);
        if (punch_)
            punch_->set_server(peer_);
    }
    Rebind prepare_local(const Endpoint& endpoint, bool active) override {
        if (!pool_id_)
            throw std::logic_error("only IP pools can replace local sockets");
        const auto local = udp_endpoint(endpoint);
        std::shared_ptr<Udp::socket> next;
        if (active) {
            next = std::make_shared<Udp::socket>(socket_.get_executor(), local.protocol());
            if (auto ec = bind_device(next->native_handle(), device_, local.address().is_v6()))
                throw std::system_error(ec);
            next->bind(local);
            next->non_blocking(true);
        }
        return [this, local, next] {
            enable(false);
            local_ = local;
            if (next) {
                socket_ = std::move(*next);
                Kernel::tag(socket_.native_handle(), pool_id_);
                enable(true);
                if (!receiving_)
                    receive();
            }
        };
    }
    void enable(bool value) override {
        if (enabled_ == value)
            return;
        enabled_ = value;
        if (!enabled_ && punch_)
            punch_->forget_route();
        if (!pool_id_)
            return;
        retry_ = {};
        if (!enabled_) {
            ++generation_;
            Error ec;
            socket_.close(ec);
        }
    }
    void lost_probes() override {
        if (punch_)
            punch_->lost_probes();
    }
    void refresh_underlay() override {
        if (punch_ && !punch_->relayed() && punch_->peer() &&
            !receiver_.allow_candidate(punch_->peer()->address())) {
            punch_->forget_route();
            receiver_.down();
        }
    }
    void maintain(Time now) override {
        if (pool_id_ && enabled_ && !socket_.is_open() && now >= retry_) {
            Error ec;
            socket_.open(local_.protocol(), ec);
            if (!ec)
                ec = bind_device(socket_.native_handle(), device_, local_.address().is_v6());
            if (!ec)
                socket_.bind(local_, ec);
            if (!ec)
                socket_.non_blocking(true, ec);
            if (ec) {
                if (retry_ == Time{})
                    std::cerr << "path-bind-failed id=" << +pool_id_ << " error=" << ec.message()
                              << '\n';
                socket_.close(ec);
                retry_ = now + 1s;
                return;
            }
            Kernel::tag(socket_.native_handle(), pool_id_);
            retry_ = {};
            if (!receiving_)
                receive();
        }
        if (enabled_ && punch_ && socket_.is_open())
            punch_->maintain(now);
    }
    std::size_t extra() const override { return punch_ && punch_->relayed() ? relay_wrapper : 0; }
    bool send(Bytes packet, Priority) override {
        if (!socket_.is_open()) {
            receiver_.buffers.recycle(std::move(packet));
            return false;
        }
        Error ec;
        const bool ok =
            punch_ ? punch_->send_data(packet)
                   : socket_.send_to(asio::buffer(packet), peer_, 0, ec) == packet.size() && !ec;
        receiver_.buffers.recycle(std::move(packet));
        return ok;
    }

private:
    void dispatch(std::size_t size) {
        const auto packet = std::span(buffer_).first(size);
        if (punch_ && from_ == peer_)
            punch_->receive(packet);
        else if (size <= max_wire(Protocol::udp) && punch_ && punch_->peer() == from_) {
            if (receiver_.incoming(packet) == Reception::authenticated)
                punch_->authenticated();
        } else if (size <= max_wire(Protocol::udp) && !punch_ && from_ == peer_)
            receiver_.incoming(packet);
    }

    void receive() {
        // Keep the buffer exclusively until the callback yields. A policy
        // change during dispatch can close the socket or replace its address.
        receiving_ = true;
        socket_.async_receive_from(
            asio::buffer(buffer_), from_,
            [this, generation = generation_](Error ec, std::size_t size) {
                const auto budget = overlay_ ? overlay_receive_burst : 1u;
                for (unsigned i = 0; i < budget && enabled_ && generation == generation_; ++i) {
                    if (i != 0)
                        size = socket_.receive_from(asio::buffer(buffer_), from_, 0, ec);
                    if (ec)
                        break;
                    dispatch(size);
                }
                receiving_ = false;
                if (socket_.is_open())
                    receive();
            });
    }
    Udp::socket socket_;
    Udp::endpoint local_, peer_, from_;
    Receiver receiver_;
    PathId pool_id_{};
    std::string device_;
    const bool overlay_;
    bool enabled_ = true;
    bool receiving_ = false;
    std::uint64_t generation_ = 0;
    Time retry_{};
    std::unique_ptr<PunchClient> punch_;
    std::array<Byte, max_wire(Protocol::udp) + relay_wrapper + 1> buffer_{};
};

// One independent framed TCP connection per path. Losing it must never close
// either application's socket. Outstanding logical frames live in the flow.
class TcpLink final : public Transport {
    struct Pipe {
        explicit Pipe(Tcp::socket sock) : socket(std::move(sock)) {}
        Tcp::socket socket;
        bool connected = false;
        Time last_received = Clock::now();
        std::array<Byte, 2> prefix{};
        Bytes input;
        OutputQueue output;
    };
    using Ptr = std::shared_ptr<Pipe>;

public:
    TcpLink(Loop& io, const Config& config, const Link& link, Receiver receiver)
        : io_(io), link_(link), receiver_(std::move(receiver)),
          timeout_(std::max(Millis{3000}, config.interval * 8)),
          listener_(!link.dials_tcp(config.role)), pooled_(config.ip_pool.has_value()) {
        if (listener_ && !pooled_)
            acceptor_ = Tcp::acceptor(io_, tcp_endpoint(link.bind));
    }
    void start() override {
        if (acceptor_.is_open())
            accept();
    }
    void enable(bool value) override {
        if (enabled_ == value)
            return;
        enabled_ = value;
        if (!enabled_ && pipe_)
            close(pipe_);
        if (pooled_) {
            retry_ = {};
            if (!enabled_ && acceptor_.is_open()) {
                ++generation_;
                Error ec;
                acceptor_.close(ec);
            }
        }
    }
    void set_peer(const Endpoint& peer) override {
        link_.peer = peer;
        if (pipe_)
            close(pipe_);
        retry_ = {};
    }
    Rebind prepare_local(const Endpoint& endpoint, bool active) override {
        if (!pooled_)
            throw std::logic_error("only IP pools can replace local sockets");
        std::shared_ptr<Tcp::acceptor> next;
        if (active && listener_)
            next = std::make_shared<Tcp::acceptor>(io_, tcp_endpoint(endpoint));
        // Outbound connections use an ephemeral port. Validate the
        // interface here, and let maintain() choose a fresh port on connect.
        if (active && !listener_) {
            Tcp::socket trial(io_, tcp_endpoint(endpoint).protocol());
            if (auto ec =
                    bind_device(trial.native_handle(), link_.device, endpoint.address.is_v6()))
                throw std::system_error(ec);
            trial.bind(tcp_endpoint(endpoint));
        }
        return [this, endpoint, next] {
            enable(false);
            link_.bind = endpoint;
            bind_failed_ = false;
            if (next) {
                acceptor_ = std::move(*next);
                enable(true);
                accept();
            }
        };
    }
    void maintain(Time now) override {
        if (!enabled_)
            return;
        // A scheduled quiet interval alone is not a stalled connection.
        if (pipe_ && last_probe_ - pipe_->last_received > timeout_)
            close(pipe_);
        last_probe_ = now;
        if (acceptor_.is_open() || pipe_ || now < retry_)
            return;
        if (listener_) {
            try {
                acceptor_ = Tcp::acceptor(io_, tcp_endpoint(link_.bind));
            } catch (const std::system_error& e) {
                if (!bind_failed_)
                    std::cerr << "path-bind-failed id=" << +link_.path.id
                              << " error=" << e.code().message() << '\n';
                bind_failed_ = true;
                retry_ = now + 1s;
                return;
            }
            bind_failed_ = false;
            accept();
            return;
        }
        Tcp::socket s(io_);
        const auto local = tcp_endpoint(link_.bind);
        Error bind_error;
        s.open(local.protocol(), bind_error);
        if (!bind_error)
            bind_error = bind_device(s.native_handle(), link_.device, local.address().is_v6());
        if (!bind_error)
            s.bind(local, bind_error);
        if (bind_error) {
            // A temporarily unavailable local interface must not take down
            // the other paths or the application sockets.
            if (!bind_failed_)
                std::cerr << "path-bind-failed id=" << +link_.path.id
                          << " error=" << bind_error.message() << '\n';
            bind_failed_ = true;
            retry_ = now + 1s;
            return;
        }
        bind_failed_ = false;
        pipe_ = std::make_shared<Pipe>(std::move(s));
        Kernel::tag(pipe_->socket.native_handle(), link_.path.id);
        pipe_->socket.async_connect(tcp_endpoint(link_.peer), [this, p = pipe_](Error ec) {
            if (pipe_ != p)
                return;
            if (ec)
                close(p);
            else
                start(p);
        });
    }
    std::size_t queued_bytes() const override { return pipe_ ? pipe_->output.bytes() : 0; }
    void discard_queued() override {
        if (!pipe_ || !pipe_->connected)
            return;
        // An Asio write completion only means the kernel accepted the bytes.
        // Check the kernel queue at grant changes, never in the send loop.
        if (pipe_->output.empty() && kernel_drained(pipe_->socket))
            return;
        // A record may already be partially written. Abort this stream instead
        // of letting another record complete its length prefix. Outstanding
        // callbacks retain the old pipe and its buffers until completion.
        Error ignored;
        pipe_->socket.set_option(Tcp::socket::linger(true, 0), ignored);
        close(pipe_);
    }
    bool send(Bytes packet, Priority priority) override {
        const bool start_write = pipe_ && pipe_->output.empty();
        if (!pipe_ || !pipe_->connected || !pipe_->output.try_push(packet, priority)) {
            receiver_.buffers.recycle(std::move(packet));
            return false;
        }
        if (start_write)
            write(pipe_);
        return true;
    }

private:
    static bool kernel_drained(Tcp::socket& socket) {
        // If the queue cannot be inspected, do not reuse this stream.
#if defined(__linux__) && defined(TIOCOUTQ)
        int bytes = 0;
        return ::ioctl(socket.native_handle(), TIOCOUTQ, &bytes) == 0 && bytes == 0;
#elif defined(__APPLE__) && defined(SO_NWRITE)
        int bytes = 0;
        socklen_t length = sizeof(bytes);
        return ::getsockopt(socket.native_handle(), SOL_SOCKET, SO_NWRITE, &bytes, &length) == 0 &&
               length == sizeof(bytes) && bytes == 0;
#else
        (void)socket;
        return false;
#endif
    }

    void close(const Ptr& p) {
        if (pipe_ != p)
            return;
        Error ignored;
        p->socket.close(ignored);
        pipe_.reset();
        retry_ = Clock::now() + 200ms;
        receiver_.down();
    }
    void accept() {
        acceptor_.async_accept([this, generation = generation_](Error ec, Tcp::socket s) {
            if (generation != generation_)
                return;
            if (!ec && enabled_ && !pipe_ &&
                s.remote_endpoint(ec).address() == link_.peer.address && !ec) {
                Kernel::tag(s.native_handle(), link_.path.id);
                pipe_ = std::make_shared<Pipe>(std::move(s));
                start(pipe_);
            }
            if (ec != asio::error::operation_aborted)
                accept();
        });
    }
    void start(const Ptr& p) {
        Error ec;
        p->socket.set_option(Tcp::no_delay(true), ec);
        if (ec)
            return close(p);
        p->connected = true;
        read(p);
    }
    void read(const Ptr& p) {
        asio::async_read(p->socket, asio::buffer(p->prefix), [this, p](Error ec, std::size_t) {
            if (pipe_ != p)
                return;
            if (ec)
                return close(p);
            const auto size = (std::size_t{p->prefix[0]} << 8) | p->prefix[1];
            if (size < overhead || size > max_wire(Protocol::tcp))
                return close(p);
            p->input.resize(size);
            asio::async_read(
                p->socket, asio::buffer(p->input), [this, p](Error error, std::size_t) {
                    if (pipe_ != p)
                        return;
                    if (error)
                        return close(p);
                    const auto result = receiver_.incoming(p->input);
                    if (pipe_ != p)
                        return;
                    const auto now = Clock::now();
                    if (result == Reception::authenticated)
                        p->last_received = now;
                    else if (result == Reception::rejected || now - p->last_received >= timeout_)
                        return close(p);
                    read(p);
                });
        });
    }
    void write(const Ptr& p) {
        asio::async_write(p->socket, asio::buffer(p->output.front()),
                          [this, p](Error ec, std::size_t) {
                              if (pipe_ != p)
                                  return;
                              if (ec)
                                  return close(p);
                              receiver_.buffers.recycle(p->output.complete());
                              if (!p->output.empty())
                                  write(p);
                          });
    }
    Loop& io_;
    Link link_;
    Receiver receiver_;
    Millis timeout_;
    bool listener_, pooled_;
    std::uint64_t generation_ = 0;
    bool enabled_ = true;
    bool bind_failed_ = false;
    Time retry_{};
    Time last_probe_{};
    Tcp::acceptor acceptor_{io_};
    Ptr pipe_;
};

class UdpRelay final : public Relay {
public:
    UdpRelay(Loop& io, const Config& c, std::shared_ptr<Quotas> shared)
        : Relay(c, std::move(shared)), socket_(io, udp_endpoint(c.listen)),
          left_(udp_endpoint(c.left)), right_(udp_endpoint(c.right)), xdp_(io, c) {
        socket_.non_blocking(true);
        receive();
    }
    void report() const override {
        quotas_->report(std::cout);
        const auto fast = xdp_.report(std::cout);
        std::cout << "summary relayed=" << stats_.packets + fast.packets
                  << " rejected=" << stats_.rejected << " bytes=" << stats_.bytes + fast.bytes
                  << " errors=" << stats_.failed << " batches=" << stats_.batches
                  << " batch_peak=" << stats_.peak << '\n';
    }
    void configure(const Leg& leg) override {
        enabled_ = leg.active;
        left_ = udp_endpoint(leg.left);
        right_ = udp_endpoint(leg.right);
    }
    std::uint64_t forwarded_bytes() const override { return stats_.bytes; }

private:
#if defined(FLAYER_BATCH_UDP)
    void pump() {
        // The quota may have been attached after async_wait started.
        if (!quotas_->empty())
            return receive();
        switch (fc_udp_pump(batch_.get(), socket_.native_handle(), enabled_, left_.data(),
                            right_.data(), &stats_)) {
        case FC_UDP_MORE:
            asio::post(socket_.get_executor(), [this] { pump(); });
            return;
        case FC_UDP_FALLBACK:
            batch_.reset();
            break;
        case FC_UDP_WAIT:
            break;
        }
        receive();
    }
    std::unique_ptr<fc_udp_batch, decltype(&fc_udp_destroy)> batch_{
        fc_udp_prepare(overhead, max_wire(Protocol::udp)), fc_udp_destroy};
#endif
    void receive() {
#if defined(FLAYER_BATCH_UDP)
        if (batch_ && quotas_->empty()) {
            socket_.async_wait(Udp::socket::wait_read, [this](Error ec) {
                if (!ec)
                    pump();
                else if (ec != asio::error::operation_aborted)
                    receive();
            });
            return;
        }
#endif
        socket_.async_receive_from(asio::buffer(buf_), from_, [this](Error ec, std::size_t n) {
            if (enabled_ && !ec && (from_ == left_ || from_ == right_) && n >= overhead &&
                n < buf_.size() && (!quotas_->server() || quotas_->server()->spend(n, n))) {
                socket_.send_to(asio::buffer(buf_.data(), n), from_ == left_ ? right_ : left_, 0,
                                ec);
                if (!ec) {
                    ++stats_.packets;
                    stats_.bytes += n;
                } else {
                    if (auto* q = quotas_->server())
                        q->refund(n);
                    ++stats_.failed;
                }
            } else
                ++stats_.rejected;
            if (ec != asio::error::operation_aborted)
                receive();
        });
    }
    Udp::socket socket_;
    Udp::endpoint left_, right_, from_;
    std::array<Byte, max_wire(Protocol::udp) + 1> buf_{};
    void prepare_quotas(const Config& config) override { xdp_.configure(config); }
    fc_udp_stats stats_{};
    XdpRelay xdp_;
    bool enabled_ = true;
};

class TcpRelay final : public Relay {
    struct Pair {
        Pair(Tcp::socket client, Loop& io) : left(std::move(client)), right(io) {}
        Tcp::socket left, right;
        alignas(64) std::array<Byte, 32768> up, down;
    };
    using Ptr = std::shared_ptr<Pair>;

public:
    TcpRelay(Loop& io, const Config& c, std::shared_ptr<Quotas> shared)
        : Relay(c, std::move(shared)), io_(io), acceptor_(io, tcp_endpoint(c.listen)),
          peer_(c.left.address), target_(tcp_endpoint(c.right)),
          source_(c.target_source.value_or(c.listen.address)),
          pin_source_(c.role == Role::transit || c.target_source.has_value()) {
        accept();
    }
    void report() const override {
        quotas_->report(std::cout);
        std::cout << "summary bytes=" << bytes_ << " active=" << bool(pair_) << '\n';
    }
    void configure(const Leg& leg) override {
        const auto next = tcp_endpoint(leg.right);
        if (pair_ && (!leg.active || next != target_ || peer_ != leg.left.address))
            close(pair_);
        enabled_ = leg.active;
        peer_ = leg.left.address;
        target_ = next;
    }
    std::uint64_t forwarded_bytes() const override { return bytes_; }

private:
    void accept() {
        acceptor_.async_accept([this](Error ec, Tcp::socket sock) {
            if (enabled_ && !ec && !pair_ && sock.remote_endpoint(ec).address() == peer_ && !ec &&
                (!quotas_->server() || quotas_->server()->available())) {
                pair_ = std::make_shared<Pair>(std::move(sock), io_);
                if (pin_source_) {
                    pair_->right.open(target_.protocol(), ec);
                    if (!ec)
                        pair_->right.bind({source_, 0}, ec);
                    if (ec) {
                        close(pair_);
                        return accept();
                    }
                }
                pair_->right.async_connect(target_, [this, p = pair_](Error error) {
                    if (p != pair_)
                        return;
                    if (error)
                        return close(p);
                    p->left.set_option(Tcp::no_delay(true), error);
                    if (!error)
                        p->right.set_option(Tcp::no_delay(true), error);
                    if (error)
                        return close(p);
                    pump(p, true);
                    pump(p, false);
                });
            }
            if (ec != asio::error::operation_aborted)
                accept();
        });
    }
    void close(const Ptr& p) {
        Error ignored;
        p->left.close(ignored);
        p->right.close(ignored);
        if (p == pair_)
            pair_.reset();
    }
    void pump(const Ptr& p, bool up) {
        auto& source = up ? p->left : p->right;
        source.async_read_some(
            asio::buffer(up ? p->up : p->down), [this, p, up](Error ec, std::size_t n) {
                if (ec || (quotas_->server() && !quotas_->server()->spend(n, n)))
                    return close(p);
                auto& dest = up ? p->right : p->left;
                asio::async_write(dest, asio::buffer((up ? p->up : p->down).data(), n),
                                  [this, p, up](Error error, std::size_t sent) {
                                      if (error)
                                          return close(p);
                                      bytes_ += sent;
                                      pump(p, up);
                                  });
            });
    }
    Loop& io_;
    Tcp::acceptor acceptor_;
    Address peer_;
    Tcp::endpoint target_;
    Address source_;
    bool pin_source_, enabled_ = true;
    Ptr pair_;
    std::uint64_t bytes_ = 0;
};
} // namespace

std::unique_ptr<Transport> connect_link(Loop& io, const Config& c, const Link& link,
                                        Receiver receiver) {
    if (c.outer() == Protocol::udp)
        return std::make_unique<UdpLink>(io, c, link, std::move(receiver));
    return std::make_unique<TcpLink>(io, c, link, std::move(receiver));
}
std::unique_ptr<Relay> make_relay(Loop& io, const Config& c, std::shared_ptr<Quotas> shared) {
    if (c.protocol == Protocol::udp)
        return std::make_unique<UdpRelay>(io, c, std::move(shared));
    return std::make_unique<TcpRelay>(io, c, std::move(shared));
}
} // namespace flayer
