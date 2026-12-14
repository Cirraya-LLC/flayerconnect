#include "forward.hpp"
#include "listeners.hpp"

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
    Buffer input{};
};

class UdpForwarder final : public Forwarder {
    using Ptr = std::shared_ptr<DatagramFlow>;

public:
    UdpForwarder(Loop& io, const Config& c) : Forwarder(io, c) {
        if (entry()) {
            for (const auto& [id, address] : c.services) {
                auto socket = std::make_shared<UdpListener>(io, address, udp_payload);
                socket->start([this, id](const Udp::endpoint& client, std::span<const Byte> bytes) {
                    read_client(id, client, bytes);
                });
                listeners_.emplace(id, std::move(socket));
            }
        }
    }

private:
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
            f->route = {++opened_, *policy};
            clients_.emplace(key, f);
            flows_.emplace(f->route.id, f);
            forward(*f, bytes);
        } else
            ++rejected_;
    }

    void forward(DatagramFlow& f, std::span<const Byte> bytes) {
        f.last = Clock::now();
        select(f.route, f.last);
        send(f.route, Kind::datagram, ++serial_, Bytes(bytes.begin(), bytes.end()));
    }

    void read_target(const Ptr& f) {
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
        auto f = std::make_shared<DatagramFlow>(io_);
        f->route = {message.flow, message.policy};
        auto address = udp_endpoint(dest->second);
        Error ec;
        f->upstream.open(address.protocol(), ec);
        if (!ec)
            f->upstream.connect(address, ec);
        if (!ec)
            f->upstream.non_blocking(true, ec);
        if (ec)
            return {};
        ++opened_;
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
        bool sent;
        if (entry()) {
            sent = listeners_.at(f->route.policy.service)->send(f->client, message.body);
        } else {
            Error ec;
            sent =
                f->upstream.send(asio::buffer(message.body), 0, ec) == message.body.size() && !ec;
        }
        if (sent)
            ++delivered_;
        else
            ++rejected_;
    }

    void tick(Time now) override {
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto& f = *it->second;
            if (allowed(f.route.policy) && now - f.last < 60s) {
                select(f.route, now);
                ++it;
                continue;
            }
            if (f.upstream.is_open()) {
                Error ec;
                f.upstream.close(ec);
            } else
                clients_.erase({f.route.policy.service, f.client});
            it = flows_.erase(it);
        }
    }

    ReplayWindow window_;
    std::uint64_t serial_ = 0;
    std::map<std::uint64_t, Ptr> flows_;
    std::map<std::pair<ServiceId, Udp::endpoint>, Ptr> clients_;
    std::map<ServiceId, std::shared_ptr<UdpListener>> listeners_;
};
} // namespace

std::unique_ptr<Service> make_udp_forwarder(Loop& io, const Config& c) {
    return std::make_unique<UdpForwarder>(io, c);
}
} // namespace flayer
