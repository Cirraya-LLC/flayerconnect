#pragma once

#include <filesystem>

namespace flayer {
// Build and validate a complete set of per-node configurations before publishing it.
void init_overlay(const std::filesystem::path& plan, const std::filesystem::path& output);
} // namespace flayer
