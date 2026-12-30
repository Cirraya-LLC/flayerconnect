#include "carrier.hpp"

#include <asio/ip/network_v4.hpp>
#include <asio/ip/network_v6.hpp>

#include <algorithm>
#include <charconv>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace flayer {
bool valid_label(std::string_view name) {
    return !name.empty() && name.size() <= 64 &&
           name.find_first_not_of(
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") ==
               std::string_view::npos;
}

namespace {
std::string_view field(std::string_view value) {
    if (value.size() >= 2 && value.starts_with('"') && value.ends_with('"'))
        return value.substr(1, value.size() - 2);
    return value;
}

// Read just the two numeric columns at the front of a GeoLite ASN Blocks
// record. The organization column is deliberately ignored, including commas.
std::pair<std::string, std::string> row(const std::string& line, bool csv) {
    if (!csv) {
        std::istringstream input(line.substr(0, line.find('#')));
        std::string net, label, extra;
        if (!(input >> net))
            return {};
        if (!(input >> label) || input >> extra || !valid_label(label) || label == "unknown")
            throw std::runtime_error("expected CIDR and a carrier label");
        return {net, label};
    }
    auto record = std::string_view(line);
    const auto comma = record.find(',');
    if (comma == std::string_view::npos)
        throw std::runtime_error("expected an ASN record");
    const auto net = field(record.substr(0, comma));
    record.remove_prefix(comma + 1);
    const auto value = field(record.substr(0, record.find(',')));
    std::uint32_t asn{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), asn);
    if (error != std::errc{} || !asn || end != value.data() + value.size())
        throw std::runtime_error("expected a positive ASN");
    return {std::string(net), "AS" + std::to_string(asn)};
}
} // namespace

CarrierMap::CarrierMap(const std::vector<std::filesystem::path>& files) {
    for (const auto& file : files) {
        std::ifstream input(file);
        if (!input)
            throw std::runtime_error("cannot open carrier file");
        std::size_t n = 0;
        bool csv = false, populated = false;
        for (std::string line; std::getline(input, line);) {
            ++n;
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (n == 1 && line.starts_with("\xef\xbb\xbf"))
                line.erase(0, 3);
            if (n == 1 && (line.starts_with("network,autonomous_system_number,") ||
                           line.starts_with("\"network\",\"autonomous_system_number\","))) {
                csv = true;
                continue;
            }
            try {
                auto [network, label] = row(line, csv);
                if (network.empty() && label.empty())
                    continue;
                if (network.find(':') == std::string::npos) {
                    const auto net = asio::ip::make_network_v4(network);
                    ipv4_[net.prefix_length()].push_back({net.network(), std::move(label)});
                } else {
                    const auto net = asio::ip::make_network_v6(network);
                    ipv6_[net.prefix_length()].push_back({net.network(), std::move(label)});
                }
                populated = true;
            } catch (const std::exception& e) {
                throw std::runtime_error("carrier file line " + std::to_string(n) + ": " +
                                         e.what());
            }
        }
        if (!populated || input.bad())
            throw std::runtime_error("empty or unreadable carrier file");
    }
    for (auto* table : {&ipv4_, &ipv6_}) {
        for (auto& [length, rows] : *table) {
            std::ranges::sort(rows, {}, &Range::base);
            if (std::ranges::adjacent_find(rows, {}, &Range::base) != rows.end())
                throw std::runtime_error("duplicate carrier prefix");
        }
    }
}

const std::string& CarrierMap::lookup(const Address& ip) const {
    for (const auto& [length, rows] : (ip.is_v4() ? ipv4_ : ipv6_)) {
        const auto base = ip.is_v4() ? Address(asio::ip::network_v4(ip.to_v4(), length).network())
                                     : Address(asio::ip::network_v6(ip.to_v6(), length).network());
        const auto it = std::ranges::lower_bound(rows, base, {}, &Range::base);
        if (it != rows.end() && it->base == base)
            return it->label;
    }
    static const std::string unknown = "unknown";
    return unknown;
}
} // namespace flayer
