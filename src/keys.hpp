#pragma once

#include <sodium.h>

#include <array>
#include <filesystem>
#include <span>

namespace flayer {
template <std::size_t N> struct Secret {
    std::array<unsigned char, N> bytes{};
    Secret() = default;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    ~Secret() { sodium_memzero(bytes.data(), bytes.size()); }
};

void create_private_file(const std::filesystem::path&, std::span<const unsigned char>);
void read_key(const std::filesystem::path&, std::span<unsigned char>);
} // namespace flayer
