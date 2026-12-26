#include "overlay_packet.hpp"

#include <algorithm>

namespace flayer {
namespace {
template <class IP> Address read_ip(std::span<const std::uint8_t> bytes) {
    typename IP::bytes_type address;
    std::ranges::copy(bytes.first(address.size()), address.begin());
    return IP(address);
}

// A host link carries TCP, UDP and family-specific ICMP. In particular,
// never accept a routing header or a second, encapsulated network layer.
bool supported(unsigned protocol, bool v6) {
    return protocol == 6 || protocol == 17 || protocol == (v6 ? 58u : 1u);
}
} // namespace

std::optional<IpHosts> ip_hosts(std::span<const std::uint8_t> packet, unsigned mtu) {
    if (packet.size() < 20 || packet.size() > mtu)
        return {};
    auto word = [&](std::size_t i) { return std::size_t{packet[i]} * 256 + packet[i + 1]; };
    if (packet[0] == 0x45) {
        if (word(2) != packet.size() || !packet[8] || !supported(packet[9], false) ||
            (packet[6] & 0x80))
            return {};
        std::size_t sum = 0;
        for (unsigned i = 0; i < 20; i += 2)
            sum += word(i);
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        if (sum != 0xffff)
            return {};
        return IpHosts{read_ip<asio::ip::address_v4>(packet.subspan(12)),
                       read_ip<asio::ip::address_v4>(packet.subspan(16))};
    }
    if ((packet[0] >> 4) != 6 || packet.size() < 40 || word(4) + 40 != packet.size() || !packet[7])
        return {};
    // An IPv6 fragment must name a supported upper layer directly. Checking
    // every fragment prevents a hidden routing header after reassembly.
    if (packet[6] == 44) {
        if (packet.size() < 48 || !supported(packet[40], true))
            return {};
    } else if (!supported(packet[6], true))
        return {};
    return IpHosts{read_ip<asio::ip::address_v6>(packet.subspan(8)),
                   read_ip<asio::ip::address_v6>(packet.subspan(24))};
}
} // namespace flayer
