#pragma once

#include "tun.hpp"

#include <unistd.h>

#include <cerrno>
#include <set>
#include <utility>

namespace flayer::tun_detail {
using Packet = std::span<const Byte>;

[[noreturn]] inline void failed(const char* action, int error = errno) {
    throw std::system_error(error, std::generic_category(), action);
}

struct Fd {
    int fd;
    explicit Fd(int value, const char* action) : fd(value) {
        if (fd == -1)
            failed(action);
    }
    Fd(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd(std::exchange(other.fd, -1)) {}
    ~Fd() {
        if (fd >= 0)
            ::close(fd);
    }
};

constexpr std::size_t align4(std::size_t size) {
    return (size + 3u) & ~std::size_t{3};
}

struct Subnet {
    Address address;
    unsigned short bits;
    bool covers(const Address&) const;
};

Subnet network_of(const Source&);
unsigned short width(const Address&);
unsigned short mask_bits(Packet mask);

struct Targets {
    std::set<Address> hosts;
    std::span<const Source> prefixes{};

    void check(const Address& destination, unsigned short bits, bool connected = false) const;
    void check_interfaces() const;
};

Targets checked_addresses(std::span<const Address> local, std::span<const Address> peers,
                          std::span<const Source> prefixes);
Targets checked_settings(const TunSettings&);
Address address_at(int family, const void* bytes);
void bring_up(int control, const std::string& name, unsigned mtu);
void extend_routes(unsigned index, const std::vector<Address>& peers);
Fd native_tun(const TunSettings&, std::string& name, unsigned& index);

#if defined(__linux__)
// Linux destroys device routes when the descriptor is closed, but policy
// rules require explicit cleanup. Keep this guard inside the live interface.
class ExitRules {
public:
    ExitRules() = default;
    ExitRules(const ExitRules&) = delete;
    ExitRules& operator=(const ExitRules&) = delete;
    ~ExitRules();
    void install(unsigned index, const TunSettings&);

private:
    std::vector<Address> installed_;
};
#endif
} // namespace flayer::tun_detail
