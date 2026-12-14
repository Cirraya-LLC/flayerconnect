#pragma once

#include <filesystem>

namespace flayer {
// Compile a deployment into private, independently distributable directories.
void protect(const std::filesystem::path& manifest, const std::filesystem::path& destination);
} // namespace flayer
