#pragma once
#include "transport.hpp"

namespace flayer {
inline constexpr std::size_t relay_wrapper = 2 + 8 + 16;

// Each confirmed registration owns a separate MAC key and replay window.
// A lease renewal for an unchanged epoch must not reset that window.
class RelayAuth {
public:
    bool set(const Epoch&, const Secret<32>&);
    const Epoch& epoch() const { return epoch_; }
    void wrap(std::span<Byte> out, Byte side, PathId path, std::span<const Byte> data);
    bool verify(std::span<const Byte> packet);

private:
    Secret<32> key_;
    Epoch epoch_{};
    ReplayWindow seen_;
    std::uint64_t tx_ = 0;
};

// Uses the same UDP socket as encrypted data and path probes, so the server
// observes the mapping that the other endpoint must try to reach.
class PunchClient {
public:
    PunchClient(Udp::socket&, Receiver&, const Config&, const Link&);
    void set_server(const Udp::endpoint&);
    void forget_route();
    void lost_probes();
    void maintain(Time now);
    void receive(std::span<const Byte> packet);
    const std::optional<Udp::endpoint>& peer() const { return peer_; }
    void authenticated();
    bool send_data(std::span<const Byte>);
    bool relayed() const { return !scope_; }

private:
    enum class Stage : std::uint8_t { idle, waiting, confirming };
    Udp::socket& socket_;
    Receiver& receiver_;
    PathId id_;
    Byte side_;
    Udp::endpoint server_;
    std::optional<Source> scope_;
    RelayAuth sent_, received_;
    Millis refresh_;
    Secret<32> key_;
    std::unique_ptr<Secret<32>> access_;
    Stage stage_ = Stage::idle;
    Epoch request_{}, challenge_{};
    Time next_{}, expires_{}, keep_until_{};
    std::optional<Udp::endpoint> peer_;
    void send(bool proof);
};

std::unique_ptr<Relay> make_ingress(Loop&, const Config&, PathId, std::shared_ptr<Quotas>);
std::unique_ptr<Service> make_rendezvous(Loop&, const Config&);
} // namespace flayer
