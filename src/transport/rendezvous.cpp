#include "rendezvous.hpp"
#include "topology/mesh.hpp"

#include <algorithm>
#include <iostream>

namespace flayer {
namespace {
constexpr std::size_t mac_size = 16, header_size = relay_wrapper - mac_size;
constexpr auto max_relay = max_wire(Protocol::udp) + relay_wrapper;
static_assert(max_relay + 48 <= 1280);
} // namespace

bool RelayAuth::set(const Epoch& next, const Secret<32>& master) {
    if (epoch_ == next)
        return false;
    epoch_ = next;
    if (crypto_generichash(key_.bytes.data(), key_.bytes.size(), epoch_.data(), epoch_.size(),
                           master.bytes.data(), master.bytes.size()) != 0)
        throw std::runtime_error("failed to derive relay key");
    seen_ = {};
    tx_ = 0;
    return true;
}

void RelayAuth::wrap(std::span<Byte> out, Byte side, PathId path, std::span<const Byte> data) {
    if (out.size() != data.size() + relay_wrapper || tx_ == UINT64_MAX || epoch_ == Epoch{})
        throw std::runtime_error("invalid relay record");
    out[0] = path;
    out[1] = side;
    ++tx_;
    for (unsigned i = 0; i < 8; ++i)
        out[2 + i] = static_cast<Byte>(tx_ >> ((7 - i) * 8));
    std::copy(data.begin(), data.end(), out.begin() + header_size);
    if (crypto_generichash(out.last(mac_size).data(), mac_size, out.data(), out.size() - mac_size,
                           key_.bytes.data(), key_.bytes.size()) != 0)
        throw std::runtime_error("failed to authenticate relay record");
}

bool RelayAuth::verify(std::span<const Byte> packet) {
    if (packet.size() < overhead + relay_wrapper || packet.size() > max_relay || epoch_ == Epoch{})
        return false;
    std::array<Byte, mac_size> tag;
    if (crypto_generichash(tag.data(), tag.size(), packet.data(), packet.size() - tag.size(),
                           key_.bytes.data(), key_.bytes.size()) != 0 ||
        sodium_memcmp(tag.data(), packet.last(tag.size()).data(), tag.size()) != 0)
        return false;
    std::uint64_t seq = 0;
    for (const Byte b : packet.subspan(2, 8))
        seq = (seq << 8) | b;
    return seen_.admit(seq);
}

namespace {
using namespace std::chrono_literals;
constexpr auto lease = 90s;
constexpr auto transaction = 5s;
enum class Action : Byte { hello = 1, challenge, proof, answer, relayed };
struct Message {
    Action action;
    Byte side;
    PathId path;
    Epoch request;
    Epoch challenge{};
    std::optional<Udp::endpoint> endpoint{};
    Epoch session{};
};

// All control messages have the same fixed wire length. The server never accepts
// a client-supplied address and never sends an unsolicited notification.
using Plain = std::array<Byte, 58>;
constexpr std::array<Byte, 4> magic{'F', 'L', 'R', 1};
constexpr auto nonce = crypto_secretbox_NONCEBYTES;
using Record = std::array<Byte, nonce + crypto_secretbox_MACBYTES + Plain{}.size()>;
static_assert(crypto_secretbox_KEYBYTES == 32);

Record encode(const Message& m, const Secret<32>& key) {
    Plain p{};
    std::copy(magic.begin(), magic.end(), p.begin());
    p[4] = static_cast<Byte>(m.action);
    p[5] = m.side;
    p[6] = m.path;
    std::copy(m.request.begin(), m.request.end(), p.begin() + 8);
    std::copy(m.challenge.begin(), m.challenge.end(), p.begin() + 24);
    if (m.session != Epoch{}) {
        p[7] = 1;
        std::copy(m.session.begin(), m.session.end(), p.begin() + 40);
    } else if (m.endpoint) {
        const auto address = m.endpoint->address();
        if (address.is_v4()) {
            p[7] = 4;
            const auto bytes = address.to_v4().to_bytes();
            std::copy(bytes.begin(), bytes.end(), p.begin() + 40);
        } else {
            p[7] = 6;
            const auto bytes = address.to_v6().to_bytes();
            std::copy(bytes.begin(), bytes.end(), p.begin() + 40);
        }
        p[56] = static_cast<Byte>(m.endpoint->port() >> 8);
        p[57] = static_cast<Byte>(m.endpoint->port());
    }
    Record record;
    randombytes_buf(record.data(), nonce);
    if (crypto_secretbox_easy(record.data() + nonce, p.data(), p.size(), record.data(),
                              key.bytes.data()) != 0)
        throw std::runtime_error("rendezvous encryption failed");
    return record;
}

std::optional<Message> decode(std::span<const Byte> data, const Secret<32>& key) {
    Plain p;
    if (data.size() != Record{}.size() ||
        crypto_secretbox_open_easy(p.data(), data.data() + nonce, data.size() - nonce, data.data(),
                                   key.bytes.data()) != 0 ||
        !std::equal(magic.begin(), magic.end(), p.begin()) || p[4] < 1 || p[4] > 5 || p[5] > 1 ||
        !bit(p[6]))
        return {};
    Message m{static_cast<Action>(p[4]), p[5], p[6], {}};
    std::copy_n(p.begin() + 8, 16, m.request.begin());
    std::copy_n(p.begin() + 24, 16, m.challenge.begin());
    if (m.request == Epoch{} || ((m.action == Action::hello) != (m.challenge == Epoch{})))
        return {};
    if (p[7] == 1) {
        std::copy_n(p.begin() + 40, 16, m.session.begin());
        if (m.session == Epoch{})
            return {};
    } else if (p[7]) {
        if (m.action != Action::answer)
            return {};
        Address address;
        if (p[7] == 4) {
            asio::ip::address_v4::bytes_type b;
            std::copy_n(p.begin() + 40, b.size(), b.begin());
            address = asio::ip::address_v4(b);
            if (address.to_v4() == asio::ip::address_v4::broadcast())
                return {};
        } else if (p[7] == 6) {
            asio::ip::address_v6::bytes_type b;
            std::copy_n(p.begin() + 40, b.size(), b.begin());
            address = asio::ip::address_v6(b);
            if (address.to_v6().is_v4_mapped() || address.to_v6().is_link_local())
                return {};
        } else
            return {};
        const auto port = static_cast<unsigned short>((unsigned{p[56]} << 8) | p[57]);
        if (!port || address.is_multicast() || address.is_unspecified())
            return {};
        m.endpoint = Udp::endpoint(address, port);
    }
    return m;
}

// The first hop of a roaming mesh terminates the registration envelope
// only. It has a per-ingress key, never the endpoint service key. Downstream
// legs still expect the original authenticated tunnel frames.
class AccessRelay final : public Relay {
public:
    AccessRelay(Loop& io, const Config& cfg, PathId id, std::shared_ptr<Quotas> shared)
        : Relay(cfg, std::move(shared)), socket_(io, udp_endpoint(slot(cfg.listen, id))), id_(id) {
        read_key(cfg.access_key, key_.bytes);
        if (key_id(key_.bytes) != cfg.access_key_id)
            throw std::runtime_error("ingress key changed");
        socket_.non_blocking(true);
        receive();
    }
    void configure(const Leg& leg) override {
        enabled_ = leg.active;
        right_ = udp_endpoint(leg.right);
        if (!enabled_) {
            until_ = deadline_ = {};
            client_ = {};
        }
    }
    void report() const override {
        std::cout << "access id=" << +id_ << " registered=" << (Clock::now() < until_)
                  << " bytes=" << bytes_ << " rejected=" << rejected_ << '\n';
    }
    std::uint64_t forwarded_bytes() const override { return bytes_; }
    bool registered(const Address& ip) const override {
        return enabled_ && Clock::now() < until_ && ip == client_.address();
    }

private:
    void receive() {
        socket_.async_receive_from(asio::buffer(buffer_), from_, [this](Error ec, std::size_t n) {
            if (!ec && enabled_) {
                auto* q = quotas_->server();
                if ((q && !q->spend(0, n)) || !process(std::span(buffer_).first(n)))
                    ++rejected_;
            }
            if (ec != asio::error::operation_aborted)
                receive();
        });
    }
    bool send(std::span<const Byte> data, const Udp::endpoint& to) {
        auto* q = quotas_->server();
        if (q && !q->spend(data.size(), 0))
            return false;
        Error ec;
        socket_.send_to(asio::buffer(data.data(), data.size()), to, 0, ec);
        if (ec && q)
            q->refund(data.size());
        if (!ec)
            bytes_ += data.size();
        return !ec;
    }
    bool process(std::span<const Byte> data) {
        const auto now = Clock::now();
        if (from_ == right_) {
            if (now >= until_ || data.size() < overhead || data.size() > max_wire(Protocol::udp))
                return false;
            std::array<Byte, max_relay> buf;
            auto packet = std::span(buf).first(data.size() + relay_wrapper);
            sent_.wrap(packet, 1, id_, data);
            return send(packet, client_);
        }
        if (data.size() != Record{}.size()) {
            if (now >= until_ || from_ != client_ || data.size() < overhead + relay_wrapper ||
                data[0] != id_ || data[1] != 0 || !received_.verify(data))
                return false;
            return send(data.subspan(header_size, data.size() - relay_wrapper), right_);
        }
        auto m = decode(data, key_);
        if (!m || m->path != id_ || m->side != 0 || m->session == Epoch{})
            return false;
        if (m->action == Action::hello) {
            if (now < next_)
                return false;
            next_ = now + 100ms;
            deadline_ = now + transaction;
            candidate_ = from_;
            m->challenge = random_epoch();
            m->action = Action::challenge;
            pending_ = *m;
        } else if (m->action == Action::proof && now < deadline_ && from_ == candidate_ &&
                   m->request == pending_.request && m->session == pending_.session &&
                   m->challenge == pending_.challenge) {
            deadline_ = {};
            if (received_.set(m->session, key_))
                sent_.set(random_epoch(), key_);
            if (from_ != client_ || now >= until_)
                std::cout << "access-ready id=" << +id_ << '\n';
            until_ = now + lease;
            client_ = from_;
            m->session = sent_.epoch();
            m->action = Action::relayed;
        } else
            return false;
        return send(encode(*m, key_), from_);
    }
    Udp::socket socket_;
    PathId id_;
    Udp::endpoint right_, from_, client_, candidate_;
    Secret<32> key_;
    RelayAuth received_, sent_;
    Time deadline_{}, until_{}, next_{};
    Message pending_{};
    bool enabled_{};
    std::array<Byte, max_relay + 1> buffer_{};
    std::uint64_t bytes_{}, rejected_{};
};

class Rendezvous final : public Service {
    struct Slot {
        Udp::endpoint candidate{}, confirmed{};
        Epoch request{}, challenge{}, candidate_session{};
        RelayAuth auth;
        std::optional<Message> held;
        Time reply_until{};
        Time expires{}, valid_until{}, next_hello{};
    };

public:
    Rendezvous(Loop& io, const Config& c)
        : socket_(io, udp_endpoint(c.listen)), paths_(c.relay_paths),
          limit_(c.relay_limit.value_or(0)), quotas_(c.quotas) {
        read_key(c.key, key_.bytes);
        socket_.non_blocking(true);
        receive();
    }
    void reconfigure(Config&& next) override {
        Secret<32> key;
        if (next.role != Role::rendezvous ||
            udp_endpoint(next.listen) != socket_.local_endpoint() || next.relay_paths != paths_ ||
            next.relay_limit.value_or(0) != limit_)
            throw std::runtime_error("rendezvous settings require a restart");
        read_key(next.key, key.bytes);
        if (sodium_memcmp(key.bytes.data(), key_.bytes.data(), key.bytes.size()) != 0)
            throw std::runtime_error("rendezvous key changed");
        quotas_ = Quotas(next.quotas);
    }
    void report() const override {
        quotas_.report(std::cout);
        const auto now = Clock::now();
        unsigned active = 0;
        for (const auto& pair : slots_)
            for (const auto& slot : pair)
                if (slot.valid_until > now)
                    ++active;
        std::cout << "summary registrations=" << registrations_ << " active=" << active
                  << " relayed=" << relayed_ << " relay_bytes=" << bytes_
                  << " relay_limit=" << limit_ << " relay_exhausted=" << exhausted_
                  << " answers=" << answers_ << " rejected=" << rejected_ << '\n';
    }

private:
    void receive() {
        socket_.async_receive_from(asio::buffer(buffer_), from_, [this](Error ec, std::size_t n) {
            if (!ec && ((quotas_.server() && !quotas_.server()->spend(0, n)) ||
                        !process(std::span(buffer_).first(n))))
                ++rejected_;
            if (ec != asio::error::operation_aborted)
                receive();
        });
    }
    bool forward(std::span<const Byte> packet) {
        if (packet.size() < overhead + relay_wrapper || packet.size() > max_relay ||
            !(bit(packet[0]) & paths_) || packet[1] > 1 || exhausted_)
            return false;
        auto& pair = slots_[packet[0] - 1];
        auto& sender = pair[packet[1]];
        const auto& recipient = pair[1u - packet[1]];
        const auto now = Clock::now();
        if (sender.confirmed != from_ || recipient.confirmed == from_ ||
            sender.valid_until <= now || recipient.valid_until <= now ||
            !sender.auth.verify(packet))
            return false;
        if (packet.size() > limit_ - bytes_) {
            exhausted_ = true;
            std::cout << "relay-budget-exhausted bytes=" << bytes_ << '\n';
            return false;
        }
        if (!send_packet(packet, recipient.confirmed))
            return false;
        const auto n = packet.size();
        ++relayed_;
        bytes_ += n;
        return true;
    }
    bool send_packet(std::span<const Byte> packet, const Udp::endpoint& to) {
        auto* q = quotas_.server();
        if (q && !q->spend(packet.size(), 0))
            return false;
        Error ec;
        socket_.send_to(asio::buffer(packet.data(), packet.size()), to, 0, ec);
        if (ec && q)
            q->refund(packet.size());
        return !ec;
    }
    bool respond(const Message& message, const Udp::endpoint& to) {
        return send_packet(encode(message, key_), to);
    }
    bool process(std::span<const Byte> packet) {
        if (packet.size() != Record{}.size())
            return forward(packet);
        auto m = decode(packet, key_);
        if (!m || ((m->session != Epoch{}) != bool(paths_ & bit(m->path))))
            return false;
        auto& pair = slots_[m->path - 1];
        auto& me = pair[m->side];
        const auto now = Clock::now();
        if (m->action == Action::hello) {
            if (now < me.next_hello)
                return false;
            me.next_hello = now + 100ms;
            me.held.reset();
            me.candidate = from_;
            me.request = m->request;
            me.candidate_session = m->session;
            me.expires = now + transaction;
            me.challenge = random_epoch();
            m->challenge = me.challenge;
            m->action = Action::challenge;
        } else if (m->action == Action::proof) {
            if (now >= me.expires || from_ != me.candidate || me.request != m->request ||
                me.challenge != m->challenge || me.candidate_session != m->session)
                return false;
            me.expires = {};
            me.valid_until = now + lease;
            me.confirmed = from_;
            if (m->session != Epoch{})
                me.auth.set(m->session, key_);
            ++registrations_;
            m->action = Action::answer;
            auto& peer = pair[1u - m->side];
            if (peer.valid_until > now && peer.confirmed != from_) {
                if (m->session != Epoch{}) {
                    m->action = Action::relayed;
                    m->session = peer.auth.epoch();
                } else {
                    m->endpoint = peer.confirmed;
                    // Release a still-pending first proof at the same time.
                    // Staggered first probes can cause a NAT to allocate a
                    // different source port for the reverse direction.
                    if (peer.held && now < peer.reply_until) {
                        peer.held->endpoint = from_;
                        if (respond(*peer.held, peer.confirmed))
                            ++answers_;
                    }
                    peer.held.reset();
                }
                ++answers_;
            } else if (m->session == Epoch{}) {
                me.held = *m;
                me.reply_until = now + 1s;
                return true;
            }
        } else
            return false;
        return respond(*m, from_);
    }
    Secret<32> key_;
    Udp::socket socket_;
    Udp::endpoint from_;
    std::array<Byte, max_relay + 1> buffer_{};
    Mask paths_;
    std::uint64_t limit_, bytes_ = 0, relayed_ = 0;
    Quotas quotas_;
    bool exhausted_ = false;
    std::array<std::array<Slot, 2>, max_paths> slots_{};
    std::uint64_t registrations_ = 0, answers_ = 0, rejected_ = 0;
};
} // namespace

PunchClient::PunchClient(Udp::socket& socket, Receiver& receiver, const Config& c, const Link& link)
    : socket_(socket), receiver_(receiver), id_(link.path.id), side_(c.role == Role::entry ? 0 : 1),
      refresh_(Millis{10000}) {
    if (!c.access_key.empty()) {
        access_ = std::make_unique<Secret<32>>();
        read_key(c.access_key, access_->bytes);
        if (key_id(access_->bytes) != c.access_key_id)
            throw std::runtime_error("client access key changed");
        set_server(udp_endpoint(link.peer));
        return;
    }
    server_ = udp_endpoint(link.peer);
    const auto& cfg = c.punches.at(id_);
    refresh_ = cfg.refresh;
    read_key(cfg.key, key_.bytes);
    if (key_id(key_.bytes) != cfg.key_id)
        throw std::runtime_error("rendezvous key changed");
    if (cfg.relayed())
        sent_.set(random_epoch(), key_);
    else
        scope_ = parse_source(cfg.scope);
}

void PunchClient::set_server(const Udp::endpoint& server) {
    if (!access_ || server == server_)
        return;
    server_ = server;
    forget_route();
    if (server.port() <= id_)
        return;
    ingress_key(access_->bytes,
                {server.address(), static_cast<unsigned short>(server.port() - id_)}, key_.bytes);
    sent_.set(random_epoch(), key_);
}

void PunchClient::forget_route() {
    // Abandon any in-flight confirmation as well as the learned tuple.
    // Keep the relay replay windows across suspension and reauthorization.
    stage_ = Stage::idle;
    peer_.reset();
    next_ = {};
}

void PunchClient::send(bool proof) {
    const auto packet = encode({proof ? Action::proof : Action::hello,
                                side_,
                                id_,
                                request_,
                                challenge_,
                                {},
                                sent_.epoch()},
                               key_);
    if (!receiver_.control_room(packet.size()))
        return;
    Error ec;
    const auto n = socket_.send_to(asio::buffer(packet), server_, 0, ec);
    if (!ec)
        receiver_.control_bytes(n, 0);
    else
        receiver_.control_refund(packet.size());
}

bool PunchClient::send_data(std::span<const Byte> data) {
    if (!peer_ || data.size() > max_wire(Protocol::udp))
        return false;
    Error ec;
    if (!relayed())
        return socket_.send_to(asio::buffer(data.data(), data.size()), *peer_, 0, ec) ==
                   data.size() &&
               !ec;
    std::array<Byte, max_relay> buffer;
    const auto packet = std::span(buffer).first(data.size() + relay_wrapper);
    sent_.wrap(packet, side_, id_, data);
    return socket_.send_to(asio::buffer(packet.data(), packet.size()), *peer_, 0, ec) ==
               packet.size() &&
           !ec;
}

void PunchClient::lost_probes() {
    // Ask for a fresh NAT mapping on loss, without waiting for the ordinary
    // lease refresh. Retain both replay windows until a new epoch is proved.
    if (access_ && stage_ == Stage::idle) {
        peer_.reset();
        next_ = {};
    }
}

void PunchClient::maintain(Time now) {
    if (!server_.port())
        return;
    if (peer_ && now >= keep_until_) {
        peer_.reset();
        receiver_.down();
    }
    if (now < next_)
        return;
    // A short configured refresh must not cancel an in-flight response
    // on a slow link. Use a longer retry interval until a leg replies.
    next_ = now + std::max(peer_ ? refresh_ : Millis{1000}, Millis{1000});
    stage_ = Stage::waiting;
    request_ = random_epoch();
    challenge_ = {};
    expires_ = now + transaction;
    send(false);
}

void PunchClient::authenticated() {
    keep_until_ = Clock::now() + lease;
}

void PunchClient::receive(std::span<const Byte> packet) {
    if (packet.size() != Record{}.size()) {
        if (relayed() && peer_ && packet.size() >= overhead + relay_wrapper && packet[0] == id_ &&
            packet[1] == 1u - side_ && received_.verify(packet) &&
            receiver_.incoming(packet.subspan(header_size, packet.size() - relay_wrapper)) ==
                Reception::authenticated)
            authenticated();
        return;
    }
    if (!receiver_.control_bytes(0, packet.size()))
        return;
    const auto now = Clock::now();
    if (now >= expires_ || stage_ == Stage::idle)
        return;
    auto m = decode(packet, key_);
    if (!m || m->path != id_ || m->side != side_ || m->request != request_ ||
        (m->session != Epoch{}) != relayed())
        return;
    if (m->action == Action::challenge && stage_ == Stage::waiting) {
        if (m->session != sent_.epoch())
            return;
        challenge_ = m->challenge;
        stage_ = Stage::confirming;
        next_ = std::max(next_, now + 1s);
        send(true);
    } else if ((m->action == Action::answer || m->action == Action::relayed) &&
               stage_ == Stage::confirming && m->challenge == challenge_) {
        stage_ = Stage::idle;
        next_ = now + std::min(refresh_, Millis{1000});
        bool changed = false;
        if (!scope_) {
            if (m->action != Action::relayed)
                return;
            changed = received_.set(m->session, key_) || !peer_;
            peer_ = server_;
        } else {
            if (m->action != Action::answer || !m->endpoint || *m->endpoint == server_ ||
                *m->endpoint == socket_.local_endpoint() ||
                !scope_->matches(m->endpoint->address()) ||
                !receiver_.allow_candidate(m->endpoint->address()))
                return;
            changed = peer_ != m->endpoint;
            peer_ = m->endpoint;
        }
        next_ = now + refresh_;
        keep_until_ = now + lease;
        if (!changed)
            return;
        receiver_.down();
        receiver_.start_probes();
        std::cout << (relayed() ? "via-peer id=" : "punch-peer id=") << +id_ << '\n';
    }
}

std::unique_ptr<Relay> make_ingress(Loop& io, const Config& cfg, PathId id,
                                    std::shared_ptr<Quotas> shared) {
    return std::make_unique<AccessRelay>(io, cfg, id, std::move(shared));
}

std::unique_ptr<Service> make_rendezvous(Loop& io, const Config& cfg) {
    return std::make_unique<Rendezvous>(io, cfg);
}
} // namespace flayer
