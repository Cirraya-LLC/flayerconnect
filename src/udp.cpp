#include "forward.hpp"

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
            listener_ = Udp::socket(io, udp_endpoint(c.service));
            listener_.non_blocking(true);
            read_client();
        }
    }

private:
    bool has_flows() const override { return !flows_.empty(); }

    void read_client() {
        listener_.async_receive_from(
            asio::buffer(buffer_), client_, [this](Error ec, std::size_t n) {
                const auto policy = cfg_.policy_for(client_.address());
                if (!ec && n <= udp_payload && policy && allowed(*policy)) {
                    if (auto it = clients_.find(client_); it != clients_.end()) {
                        forward(*it->second, buffer_, n);
                    } else if (flows_.size() < capacity) {
                        auto f = std::make_shared<DatagramFlow>(io_);
                        f->client = client_;
                        f->route = {++opened_, *policy};
                        clients_.emplace(client_, f);
                        flows_.emplace(f->route.id, f);
                        forward(*f, buffer_, n);
                    } else
                        ++rejected_;
                } else
                    ++rejected_;
                if (ec != asio::error::operation_aborted)
                    read_client();
            });
    }

    void forward(DatagramFlow& f, const Buffer& buf, std::size_t n) {
        f.last = Clock::now();
        select(f.route, f.last);
        send(f.route, Kind::datagram, ++serial_, Bytes(buf.data(), buf.data() + n));
    }

    void read_target(const Ptr& f) {
        f->upstream.async_receive(asio::buffer(f->input), [this, f](Error ec, std::size_t n) {
            if (!f->upstream.is_open())
                return;
            if (!ec && n <= udp_payload)
                forward(*f, f->input, n);
            else
                ++rejected_;
            if (ec != asio::error::operation_aborted)
                read_target(f);
        });
    }

    Ptr target(const Frame& message) {
        if (flows_.size() >= capacity)
            return {};
        auto f = std::make_shared<DatagramFlow>(io_);
        f->route = {message.flow, message.policy};
        auto dest = udp_endpoint(cfg_.service);
        Error ec;
        f->upstream.open(dest.protocol(), ec);
        if (!ec)
            f->upstream.connect(dest, ec);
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
        Error ec;
        if (entry())
            listener_.send_to(asio::buffer(message.body), f->client, 0, ec);
        else
            f->upstream.send(asio::buffer(message.body), 0, ec);
        if (!ec)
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
                clients_.erase(f.client);
            it = flows_.erase(it);
        }
    }

    ReplayWindow window_;
    std::uint64_t serial_ = 0;
    std::map<std::uint64_t, Ptr> flows_;
    std::map<Udp::endpoint, Ptr> clients_;
    Udp::socket listener_{io_};
    Udp::endpoint client_;
    Buffer buffer_{};
};
} // namespace

std::unique_ptr<Service> make_udp_forwarder(Loop& io, const Config& c) {
    return std::make_unique<UdpForwarder>(io, c);
}
} // namespace flayer
