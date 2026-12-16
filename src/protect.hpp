#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace flayer {
// Shared by pair, protect and the signed pool publisher. None of these
// private endpoint directives belong on a transit node or in a public feed.
struct DeploymentServices {
    std::string entry, exit;
    bool add(const std::string& key, const std::vector<std::string>& args, const std::string& line);
};

// Compile a deployment into private, independently distributable directories.
enum class Deployment : std::uint8_t { pair, protect };
void deploy(Deployment layout, const std::filesystem::path& manifest,
            const std::filesystem::path& destination);
} // namespace flayer
