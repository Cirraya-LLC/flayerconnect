#pragma once

#include <filesystem>

namespace flayer {
// Compile a deployment into private, independently distributable directories.
enum class Deployment { pair, protect };
void deploy(Deployment layout, const std::filesystem::path& manifest,
            const std::filesystem::path& destination);
} // namespace flayer
