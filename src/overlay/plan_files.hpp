#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace flayer {
// Tokenize bounded plan input and attach line numbers to directive errors.
// The caller owns the grammar and the total byte limit for its format.
using PlanDirective = std::function<void(std::string, const std::vector<std::string>&)>;
void read_plan_lines(const std::filesystem::path& file, const std::string& label,
                     std::size_t max_bytes, const PlanDirective& apply);

// Build in a private sibling directory. Only publish a fully validated tree,
// atomically and without replacing a previous deployment.
void stage_network_directory(const std::filesystem::path& output,
                             const std::function<void(const std::filesystem::path&)>& build);
} // namespace flayer
