#pragma once

#include <asio/ip/address.hpp>

#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace flayer {
using Address = asio::ip::address;

bool valid_label(std::string_view name);

// Store sorted, canonical network addresses grouped by family and length.
// The lookup cost depends on the distinct prefix lengths, not all the rows.
class CarrierMap {
public:
    explicit CarrierMap(const std::vector<std::filesystem::path>& files);
    const std::string& lookup(const Address& ip) const;

private:
    struct Range {
        Address base;
        std::string label;
    };
    using Table = std::map<unsigned short, std::vector<Range>, std::greater<>>;
    Table ipv4_, ipv6_;
};
} // namespace flayer
