#include "forward.hpp"
#include "listeners.hpp"

#include <iostream>
#include <map>

namespace flayer {
namespace {
using namespace std::chrono_literals;
constexpr std::size_t capacity = 512;
using Buffer = std::array<Byte, udp_payload + 1>;

struct DatagramFlow {
    explicit DatagramFlow(Loop& io) : upstream(io) {}
    Route route;
    Time last = Clock::now();
    Udp::endpoint client;
    Udp::socket upstream;
};

// Entry flows share the listener's buffer. Each exit flow needs a buffer
// that stays alive until its independent application read completes.
struct TargetFlow final : DatagramFlow {
    using DatagramFlow::DatagramFlow;
    alignas(64) Buffer input;
};

class UdpForwarder final : public Forwarder {
    using Ptr = std::shared_ptr<DatagramFlow>;

public:
    UdpForwarder(Loop& io, const Config& c) : Forwarder(io, c) { remap(c); }

private:
    void report_flows() const override {
        for (const auto& [id, f] : flows_) {
            report_route(f->route, f->client.address());
            std::cout << '\n';
        }
    }
    void forget_peer() override {
        waiting_.clear();
        while (!flows_.empty()) {
            auto f = flows_.begin()->second;
            close(*f);
        }
        window_ = {};
    }

    void remap(const Config& next) override {
        if (entry())
            replace_listeners(
                listeners_, cfg_, next,
                [this](const auto& address) {
                    return std::make_shared<UdpListener>(io_, address, udp_payload);
                },
                [this](ServiceId id) {
                    return [this, id](const Udp::endpoint& client, std::span<const Byte> bytes) {
                        read_client(id, client, bytes);
                    };
                });
        rejected_ += waiting_.size();
        waiting_.clear();
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            const auto& policy = f->route.policy;
            if (!next.services.contains(policy.service) ||
                next.services.at(policy.service) != cfg_.services.at(policy.service) ||
                (entry() && next.policy_for(f->client.address(), policy.service) != policy))
                close(*f);
        }
    }

    bool has_flows() const override { return !flows_.empty(); }

    void read_client(ServiceId id, const Udp::endpoint& client, std::span<const Byte> bytes) {
        const auto policy = cfg_.policy_for(client.address(), id);
        if (bytes.size() > udp_payload || !policy || !allowed(*policy)) {
            ++rejected_;
            return;
        }
        const auto key = std::make_pair(id, client);
        if (auto it = clients_.find(key); it != clients_.end()) {
            forward(*it->second, bytes);
        } else if (flows_.size() < capacity) {
            auto f = std::make_shared<DatagramFlow>(io_);
            f->client = client;
            f->route = {opened(id), *policy};
            clients_.emplace(key, f);
            flows_.emplace(f->route.id, f);
            forward(*f, bytes);
        } else
            ++rejected_;
    }

    void forward(DatagramFlow& f, std::span<const Byte> bytes) {
        f.last = Clock::now();
        select(f.route, f.last);
        sent(f.route.policy.service, bytes.size());
        if (entry() && !paired()) {
            // A budget stop must not turn into a delayed datagram when an
            // operator tops up a previously exhausted tunnel.
            if (!has_budget(f.route.policy)) {
                ++rejected_;
                return;
            }
            if (waiting_.size() < startup_limit)
                waiting_.push_back(
                    {f.last + startup_wait, f.route.id, Bytes(bytes.begin(), bytes.end())});
            else
                ++rejected_;
            return;
        }
        if (!waiting_.empty())
            drain_waiting(f.last);
        send(f.route, Kind::datagram, ++serial_, bytes);
    }

    void drain_waiting(Time now) {
        std::erase_if(waiting_, [&](const Waiting& item) {
            const auto it = flows_.find(item.flow);
            if (now >= item.deadline || it == flows_.end() || !allowed(it->second->route.policy) ||
                !has_budget(it->second->route.policy)) {
                ++rejected_;
                return true;
            }
            auto& route = it->second->route;
            if (!paired())
                return false;
            select(route, now);
            if (!route.choice.primary)
                return false;
            send(route, Kind::datagram, ++serial_, item.bytes);
            return true;
        });
    }
    void read_target(const std::shared_ptr<TargetFlow>& f) {
        f->upstream.async_receive(asio::buffer(f->input), [this, f](Error ec, std::size_t n) {
            if (!f->upstream.is_open())
                return;
            if (!ec && n <= udp_payload)
                forward(*f, std::span(f->input).first(n));
            else
                ++rejected_;
            if (ec != asio::error::operation_aborted)
                read_target(f);
        });
    }

    Ptr target(const Frame& message) {
        const auto dest = cfg_.services.find(message.policy.service);
        if (dest == cfg_.services.end() || flows_.size() >= capacity)
            return {};
        auto f = std::make_shared<TargetFlow>(io_);
        f->route = {message.flow, message.policy};
        auto address = udp_endpoint(dest->second);
        Error ec;
        f->upstream.open(address.protocol(), ec);
        if (!ec && cfg_.target_source)
            f->upstream.bind(Udp::endpoint(*cfg_.target_source, 0), ec);
        if (!ec)
            f->upstream.connect(address, ec);
        if (!ec)
            f->upstream.non_blocking(true, ec);
        if (ec)
            return {};
        opened(message.policy.service);
        flows_.emplace(message.flow, f);
        read_target(f);
        return f;
    }

    void receive(Frame message) override {
        // Check the serial before allocating a socket or touching the target.
        if (!window_.admit(message.serial)) {
            ++duplicates_;
            return;
        }
        auto it = flows_.find(message.flow);
        Ptr f = it != flows_.end() ? it->second : (entry() ? nullptr : target(message));
        if (!f || f->route.policy != message.policy) {
            ++rejected_;
            return;
        }
        f->last = Clock::now();
        bool success;
        if (entry()) {
            success = listeners_.at(f->route.policy.service)->send(f->client, message.body);
        } else {
            Error ec;
            success =
                f->upstream.send(asio::buffer(message.body), 0, ec) == message.body.size() && !ec;
        }
        if (success)
            delivered(f->route.policy.service, message.body.size());
        else
            ++rejected_;
    }

    void close(DatagramFlow& f) {
        closed(f.route.policy.service);
        if (f.upstream.is_open()) {
            Error ec;
            f.upstream.close(ec);
        } else
            clients_.erase({f.route.policy.service, f.client});
        flows_.erase(f.route.id);
    }

    void tick(Time now) override {
        if (!waiting_.empty())
            drain_waiting(now);
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            if (allowed(f->route.policy) && now - f->last < 60s)
                select(f->route, now);
            else
                close(*f);
        }
    }

    struct Waiting {
        Time deadline;
        std::uint64_t flow;
        Bytes bytes;
    };
    std::vector<Waiting> waiting_;
    ReplayWindow window_;
    std::uint64_t serial_ = 0;
    std::map<std::uint64_t, Ptr> flows_;
    std::map<std::pair<ServiceId, Udp::endpoint>, Ptr> clients_;
    std::map<ServiceId, std::shared_ptr<UdpListener>> listeners_;
};
} // namespace

std::unique_ptr<Tunnel> make_udp_forwarder(Loop& io, const Config& c) {
    return std::make_unique<UdpForwarder>(io, c);
}
} // namespace flayer
