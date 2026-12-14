#pragma once

#include <cstdint>
#include <filesystem>

namespace flayer {
// Compile a deployment into private, independently distributable directories.
enum class Deployment : std::uint8_t { pair, protect };
void deploy(Deployment layout, const std::filesystem::path& manifest,
            const std::filesystem::path& destination);
} // namespace flayer
