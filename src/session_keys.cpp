#include "session_keys.hpp"
#include "device.hpp"
#ifdef FLAYER_HAVE_DEVICE_TLS
#include "device_tls.hpp"
#endif

#include <algorithm>
#include <bitset>
#include <ostream>
#include <stdexcept>

namespace flayer {
namespace {
using namespace std::chrono_literals;
constexpr std::string_view magic = "FLY3KEX1";
#ifdef FLAYER_HAVE_DEVICE_TLS
// Every record fits the minimum UDP budget, even via an IPv6 relay. Its
// signature binds the intended recipient. Retries can use another allowed
// path without changing the TLS transcript or disclosing either public key.
enum class Flight : Byte { hello = 1, server, finish, request };
constexpr std::size_t header = 68, chunk = 320, maximum = 8192, tag = crypto_sign_BYTES;
static_assert(header + tag >= overhead && header + chunk + tag <= min_record_payload + overhead);
constexpr auto timeout = 10s;
constexpr auto overlap = 3s;
constexpr auto extension = 30s;

void append(Bytes& to, std::span<const Byte> value) {
    to.insert(to.end(), value.begin(), value.end());
}

void number(Bytes& to, unsigned value) {
    for (auto shift : {24, 16, 8, 0})
        to.push_back(static_cast<Byte>(value >> shift));
}

Epoch epoch(std::span<const Byte> p, std::size_t at) {
    Epoch result{};
    std::ranges::copy(p.subspan(at, result.size()), result.begin());
    return result;
}

struct Fragment {
    Flight type{};
    Epoch id{}, from{};
    unsigned period{};
    std::size_t total{}, offset{};
    std::span<const Byte> contents;
};

struct Round {
    Epoch id, remote{};
    Time deadline;
    unsigned period{};
    Flight expected;
    std::unique_ptr<DeviceTls> tls;
    std::unique_ptr<Codec> candidate;
    std::bitset<(maximum + chunk - 1) / chunk> seen;
    Bytes input;

    Round(Epoch nonce, Time now, Flight first)
        : id(nonce), deadline(now + timeout), expected(first) {}

    bool collect(const Fragment& f) {
        if (input.empty()) {
            input.resize(f.total);
            remote = f.from;
            period = f.period;
        }
        const auto index = f.offset / chunk;
        if (input.size() != f.total || remote != f.from || f.period != period || seen[index])
            return false;
        seen.set(index);
        std::ranges::copy(f.contents, input.data() + f.offset);
        return seen.count() == (input.size() + chunk - 1) / chunk;
    }
};
#endif
} // namespace

#ifdef FLAYER_HAVE_DEVICE_TLS
struct SessionKeys::Exchange {
    std::unique_ptr<DeviceIdentity> keys;
    DeviceTlsContext context;
    const Role role;
    const Protocol protocol;
    const Cipher cipher;
    const bool numbered;
    const unsigned interval;
    const std::array<Byte, 4> settings;
    // Local associated data, never sent in a handshake record. Empty for
    // existing port services so their signatures and exporter stay identical.
    static constexpr std::size_t max_context = 192;
    const Bytes ip_context;
    Epoch local, installed{}, installed_peer{}, retired_peer{};
    std::uint64_t sequence{};
    std::unique_ptr<Round> round;
    std::vector<Bytes> flight;
    Time repeat{}, rotate{}, requested{};
    Millis backoff{};
    unsigned effective{};

    Exchange(const Config& cfg, const Epoch& process, std::unique_ptr<DeviceIdentity> pair)
        : keys(std::move(pair)), context(*keys), role(cfg.role), protocol(cfg.protocol),
          cipher(cfg.cipher), numbered(cfg.numbered()), interval(cfg.rekey_seconds),
          settings{static_cast<Byte>(protocol), static_cast<Byte>(cfg.outer()),
                   static_cast<Byte>(cipher), static_cast<Byte>(cfg.ip_policy ? 2 : numbered)},
          ip_context(cfg.ip_context.begin(), cfg.ip_context.end()), local(process) {
        if (ip_context.size() > max_context || cfg.ip_policy.has_value() != !ip_context.empty())
            throw std::runtime_error("protocol ip needs a network host assignment");
    }

    bool entry() const { return role == Role::entry; }

    void send(Flight type, const Epoch& id, const Epoch& dest, std::span<const Byte> bytes) {
        if (bytes.size() > maximum || (bytes.empty() != (type == Flight::request)))
            throw std::runtime_error("invalid TLS flight length");
        flight.clear();
        repeat = {};
        backoff = 200ms;
        std::size_t offset = 0;
        do {
            auto& packet = flight.emplace_back();
            packet.reserve(header + chunk + tag);
            packet.insert(packet.end(), magic.begin(), magic.end());
            packet.push_back(static_cast<Byte>(type));
            append(packet, settings);
            number(packet, interval);
            packet.push_back(static_cast<Byte>(offset / chunk));
            packet.push_back(static_cast<Byte>(bytes.size() >> 8));
            packet.push_back(static_cast<Byte>(bytes.size()));
            append(packet, id);
            append(packet, local);
            append(packet, dest);
            append(packet, bytes.subspan(offset, std::min(chunk, bytes.size() - offset)));
            const auto wire_size = packet.size();
            append(packet, keys->peer);
            append(packet, ip_context);
            std::array<Byte, tag> signature{};
            if (crypto_sign_detached(signature.data(), nullptr, packet.data(), packet.size(),
                                     keys->secret.bytes.data()) != 0)
                throw std::runtime_error("device signing failed");
            packet.resize(wire_size);
            append(packet, signature);
            offset += chunk;
        } while (offset < bytes.size());
    }

    std::optional<Fragment> parse(std::span<const Byte> p) const {
        if (p.size() < header + tag || p.size() > header + chunk + tag ||
            !SessionKeys::control(p) || !std::ranges::equal(settings, p.subspan(9, 4)))
            return {};
        Fragment f{};
        f.type = static_cast<Flight>(p[8]);
        if (entry() ? f.type != Flight::server && f.type != Flight::request
                    : f.type != Flight::hello && f.type != Flight::finish)
            return {};
        for (Byte b : p.subspan(13, 4))
            f.period = (f.period << 8) | b;
        f.offset = p[17] * chunk;
        f.total = std::size_t{p[18]} * 256 + p[19];
        f.id = epoch(p, 20);
        f.from = epoch(p, 36);
        const bool request = f.type == Flight::request;
        const bool initial = request || f.type == Flight::hello;
        if (f.period < 5 || f.period > 86400 || f.from == Epoch{} ||
            epoch(p, 52) != (initial ? Epoch{} : local) || (f.id == Epoch{}) != request ||
            f.total > maximum || (request ? f.total || f.offset : f.offset >= f.total))
            return {};
        f.contents = p.subspan(header, p.size() - header - tag);
        if (f.contents.size() != std::min(chunk, f.total - f.offset))
            return {};
        std::array<Byte, header + chunk + crypto_sign_PUBLICKEYBYTES + max_context> signed_bytes{};
        const auto end = std::ranges::copy(p.first(p.size() - tag), signed_bytes.begin()).out;
        const auto after_key = std::ranges::copy(keys->local, end).out;
        std::ranges::copy(ip_context, after_key);
        if (crypto_sign_verify_detached(p.last(tag).data(), signed_bytes.data(),
                                        p.size() - tag + keys->local.size() + ip_context.size(),
                                        keys->peer.data()) != 0)
            return {};
        return f;
    }

    void begin(Time now) {
        round = std::make_unique<Round>(random_epoch(), now, Flight::server);
        // Within a random process epoch the first half is a monotonic
        // counter. A delayed ClientHello from *any* completed rotation
        // cannot reserve the single reassembly slot on the exit.
        ++sequence;
        for (unsigned i = 0; i < 8; ++i)
            round->id[i] = static_cast<Byte>(sequence >> (56 - 8 * i));
        round->tls = std::make_unique<DeviceTls>(context, true);
        send(Flight::hello, round->id, {}, round->tls->advance({}));
    }

    // The TLS 1.3 exporter is bound to both pinned identities (including the
    // client), both process epochs and the exact settings of this exchange.
    void derive(Round& r) const {
        Bytes binding;
        append(binding, settings);
        append(binding, entry() ? keys->local : keys->peer);
        append(binding, entry() ? keys->peer : keys->local);
        append(binding, entry() ? local : r.remote);
        append(binding, entry() ? r.remote : local);
        append(binding, r.id);
        number(binding, std::min(interval, r.period));
        append(binding, ip_context);
        Secret<32> secret;
        r.tls->export_key(binding, secret);
        r.tls.reset();
        r.candidate = std::make_unique<Codec>(secret, protocol, role, numbered, cipher);
    }

    void clear_round() {
        round.reset();
        flight.clear();
    }

    void fail(Time now) {
        clear_round();
        rotate = now + 250ms;
    }
};
#else
struct SessionKeys::Exchange {};
#endif

SessionKeys::SessionKeys(const Config& cfg, const Epoch& local) : device_(cfg.device_mode()) {
    if (!device_) {
        current_ =
            std::make_unique<Codec>(cfg.key, cfg.protocol, cfg.role, cfg.numbered(), cfg.cipher);
        id_ = current_->service_id();
        return;
    }
#ifdef FLAYER_HAVE_DEVICE_TLS
    if (auto pair = load_device(cfg)) {
        id_ = device_pair_id(*pair, cfg.role == Role::entry);
        identity_ = pair->local;
        exchange_ = std::make_unique<Exchange>(cfg, local, std::move(pair));
    }
#else
    (void)local;
    throw std::runtime_error("device TLS is disabled");
#endif
}
SessionKeys::~SessionKeys() = default;

std::unique_ptr<SessionKeys> SessionKeys::replacement(const Config& cfg, const Epoch& local) const {
    if (!device_) {
        if (endpoint_id(cfg) != id_)
            throw std::runtime_error("service key changed");
        return nullptr;
    }
    auto next = std::make_unique<SessionKeys>(cfg, local);
    if (cfg.device_revoked())
        next->identity_ = identity_;
    if (identity_ != decltype(identity_){} && next->identity_ != identity_)
        throw std::runtime_error("device key changed");
    if (next->id_ == id_)
        return nullptr;
    next->generation_ = generation_;
    next->rotations_ = rotations_;
    next->expirations_ = expirations_;
    next->retries_ = retries_;
    next->failures_ = failures_;
    return next;
}

bool SessionKeys::control(std::span<const Byte> packet) {
    return packet.size() >= magic.size() && std::ranges::equal(magic, packet.first(magic.size()));
}

#ifdef FLAYER_HAVE_DEVICE_TLS
void SessionKeys::install(Time now) {
    auto& x = *exchange_;
    auto& r = *x.round;
    const bool rotation = current_ && r.remote == peer_;
    previous_.reset();
    if (rotation) {
        previous_ = std::move(current_);
        retire_ = std::min(expires_, now + overlap);
        ++rotations_;
    }
    if (r.remote != x.installed_peer)
        x.retired_peer = x.installed_peer;
    x.installed_peer = r.remote;
    current_ = std::move(r.candidate);
    peer_ = r.remote;
    ++generation_;
    x.installed = r.id;
    x.effective = std::min(x.interval, r.period);
    x.rotate = now + std::chrono::seconds{x.effective};
    expires_ = x.rotate + extension;
    x.requested = now + 1s;
    x.clear_round();
}

void SessionKeys::expire(const Epoch& fresh) {
    auto& x = *exchange_;
    current_.reset();
    previous_.reset();
    peer_ = {};
    x.local = fresh;
    // Keep only the public replay watermark across local key expiry.
    x.rotate = {};
    x.requested = {};
    x.clear_round();
    ++expirations_;
}

Time SessionKeys::next_event(bool allow_handshake) const {
    if (!exchange_)
        return Time::max();
    const auto& x = *exchange_;
    auto next = current_ ? expires_ : Time::max();
    if (previous_)
        next = std::min(next, retire_);
    if (x.round)
        next = std::min(next, x.round->deadline);
    if (!allow_handshake)
        return next;
    if (!x.flight.empty())
        next = std::min(next, x.repeat);
    else if (!x.round && (x.entry() || !current_))
        next = std::min(next, x.rotate);
    // Only the entry initiates rekeying. An active, idle exit needs no
    // timer until the old-key overlap ends or the sender reaches expiry.
    return next;
}

void SessionKeys::poll(Time now, bool allow_handshake) {
    if (!exchange_)
        return;
    auto& x = *exchange_;
    if (previous_ && now >= retire_)
        previous_.reset();
    if (x.round && now >= x.round->deadline) {
        ++failures_;
        x.fail(now);
    }
    if (!allow_handshake || x.round || now < x.rotate)
        return;
    try {
        if (x.entry())
            x.begin(now);
        else if (!current_ && x.flight.empty())
            x.send(Flight::request, {}, {}, {});
    } catch (const std::runtime_error&) {
        ++failures_;
        x.fail(now);
    }
}

std::span<const Bytes> SessionKeys::outgoing(Time now) {
    if (!exchange_ || exchange_->flight.empty() || now < exchange_->repeat)
        return {};
    auto& x = *exchange_;
    if (x.repeat != Time{})
        ++retries_;
    x.repeat = now + x.backoff;
    x.backoff = std::min(1000ms, x.backoff * 2);
    return x.flight;
}

bool SessionKeys::accept(std::span<const Byte> packet, Time now) {
    if (!exchange_ || expired(now))
        return false;
    auto& x = *exchange_;
    const auto part = x.parse(packet);
    if (!part)
        return false;
    const auto& f = *part;
    try {
        if (f.from == x.retired_peer)
            return true;
        if (f.type == Flight::request) {
            // A restarted exit cannot know the entry's epoch. A request may
            // prompt a fresh exchange, never evict or activate a session.
            if (!x.round && f.from != peer_ && now >= x.requested) {
                x.requested = now + 1s;
                x.begin(now);
            }
            return true;
        }
        if (f.from == x.installed_peer && f.id <= x.installed)
            return true;
        if (!x.round && f.type == Flight::hello)
            x.round = std::make_unique<Round>(f.id, now, Flight::hello);
        if (!x.round || x.round->id != f.id || x.round->expected != f.type ||
            now >= x.round->deadline || x.round->candidate)
            return true;
        auto& r = *x.round;
        if (f.type == Flight::finish && (f.from != r.remote || f.period != r.period))
            return false;
        if (!r.collect(f))
            return true;
        if (f.type == Flight::hello) {
            r.tls = std::make_unique<DeviceTls>(x.context, false);
            const auto response = r.tls->advance(r.input);
            x.send(Flight::server, r.id, r.remote, response);
            r.input.clear();
            r.seen.reset();
            r.expected = Flight::finish;
            return true;
        }
        const auto final = r.tls->advance(r.input);
        x.derive(r);
        if (x.entry()) {
            // TLS completion at the client does not prove delivery of its
            // Finished. Keep sending on the old key until a record opens on
            // the new one. The exit sends an immediate authenticated probe.
            x.send(Flight::finish, r.id, r.remote, final);
        } else {
            if (!final.empty())
                throw std::runtime_error("unexpected TLS server flight");
            install(now);
        }
        return true;
    } catch (const std::runtime_error&) {
        ++failures_;
        x.fail(now);
        return false;
    }
}
#else
void SessionKeys::expire(const Epoch&) {}
void SessionKeys::poll(Time, bool) {}
Time SessionKeys::next_event(bool) const {
    return Time::max();
}
std::span<const Bytes> SessionKeys::outgoing(Time) {
    return {};
}
bool SessionKeys::accept(std::span<const Byte>, Time) {
    return false;
}
#endif

std::optional<Frame> SessionKeys::open(PathId path, std::span<const Byte> packet, Time now) {
    if (!device_)
        return current_->open(path, packet);
#ifdef FLAYER_HAVE_DEVICE_TLS
    if (!exchange_ || expired(now))
        return {};
    if (current_) {
        auto frame = current_->open(path, packet);
        if (frame && frame->source == peer_)
            return frame;
    }
    auto& x = *exchange_;
    if (x.round && x.round->candidate && now < x.round->deadline) {
        if (auto frame = x.round->candidate->open(path, packet);
            frame && frame->source == x.round->remote &&
            (frame->kind == Kind::ping || frame->destination == x.local)) {
            install(now);
            return frame;
        }
    }
    if (previous_ && now < retire_) {
        auto frame = previous_->open(path, packet);
        if (frame && frame->source == peer_)
            return frame;
    }
#else
    (void)now;
#endif
    return {};
}

void SessionKeys::report(std::ostream& out, std::string_view prefix) const {
    out << prefix;
    if (!device_) {
        out << " mode=psk state=static generation=0 rotations=0\n";
        return;
    }
#ifdef FLAYER_HAVE_DEVICE_TLS
    const auto* state = !exchange_         ? "revoked"
                        : !current_        ? "pending"
                        : exchange_->round ? "rotating"
                                           : "active";
    out << " mode=device state=" << state << " generation=" << generation_
        << " rotations=" << rotations_ << " expirations=" << expirations_;
    if (exchange_)
        out << " rekey_seconds=" << (current_ ? exchange_->effective : exchange_->interval);
    out << " handshake_retries=" << retries_ << " handshake_failures=" << failures_ << '\n';
#endif
}
} // namespace flayer
