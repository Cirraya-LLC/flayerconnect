#pragma once

#include "overlay.hpp"

namespace flayer {
using LocalPlan = std::shared_ptr<const std::string>;
LocalPlan read_network_local(const std::filesystem::path& root);
void apply_network_local(Overlay&, const std::filesystem::path&, LocalPlan);
void load_network_local(Overlay&, const std::filesystem::path&);
} // namespace flayer
