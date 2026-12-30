#pragma once

#include <filesystem>

namespace flayer {
// Produce relay configs and per-node fragments in a new private tree.
// The generator never opens a socket or modifies an existing node.
void init_relay_plan(const std::filesystem::path& plan, const std::filesystem::path& output);
} // namespace flayer
