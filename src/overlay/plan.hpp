#pragma once

#include "control/managed.hpp"

namespace flayer {
// Build and validate a complete set of per-node configurations before publishing it.
void init_overlay(const std::filesystem::path& plan, const std::filesystem::path& output);
// Translate signed membership into the same fixed paths as an offline plan.
Config managed_overlay(ManagedLease lease, std::string_view body);
} // namespace flayer
