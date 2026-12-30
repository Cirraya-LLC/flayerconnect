#pragma once

#include "wire.hpp"

#include <iosfwd>
#include <memory>

namespace flayer {
// One session for all paths. Only the receiver may use a retired key, and
// only for in-flight records from the same authenticated process.
class SessionKeys {
public:
    SessionKeys(const Config&, const Epoch& local);
    ~SessionKeys();
    SessionKeys(const SessionKeys&) = delete;
    SessionKeys& operator=(const SessionKeys&) = delete;

    const std::string& service_id() const { return id_; }
    const Codec* sender(Time now) const { return now < expires_ ? current_.get() : nullptr; }
    const Codec* sender() const { return device_ ? sender(Clock::now()) : current_.get(); }
    std::optional<Frame> open(PathId, std::span<const Byte>, Time);
    // Prepare before rebinding sockets. Return a fresh session only when
    // the trust decision changes. A revocation needs no working key file.
    std::unique_ptr<SessionKeys> replacement(const Config&, const Epoch&) const;

    static bool control(std::span<const Byte>);
    bool accept(std::span<const Byte>, Time);
    // Retire keys and abandoned rounds even while policy forbids handshakes.
    void poll(Time, bool allow_handshake = true);
    Time next_event(bool allow_handshake = true) const;
    std::span<const Bytes> outgoing(Time);
    bool expired(Time now) const { return current_ && now >= expires_; }
    void expire(const Epoch&);
    std::uint64_t generation() const { return generation_; }
    Epoch peer() const { return peer_; }
    void report(std::ostream&, std::string_view prefix = "session_keys") const;

private:
    struct Exchange;
    void install(Time);
    std::unique_ptr<Exchange> exchange_;
    std::unique_ptr<Codec> current_, previous_;
    std::array<Byte, 32> identity_{};
    std::string id_;
    bool device_;
    Epoch peer_{};
    Time expires_{Time::max()}, retire_{};
    std::uint64_t generation_{}, rotations_{}, expirations_{}, retries_{}, failures_{};
};
} // namespace flayer
