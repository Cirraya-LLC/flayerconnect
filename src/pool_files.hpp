#pragma once

#include "pool.hpp"

// Shared by the native publisher and subscriber. Both verify the exact
// same envelope and enforce the same monotonic revision rule.
namespace flayer::pool_files {
inline constexpr std::size_t max_size = 256 * 1024;
std::string read_file(const std::filesystem::path&);
std::uint64_t integer(std::string_view);
PoolUpdate verify(std::string, const PoolTrust&);
void check_next(const Mesh&, const Mesh&);
void install(const std::filesystem::path&, const PoolTrust&, const PoolUpdate&);
std::pair<PoolTrust, PoolUpdate> sign(const std::filesystem::path&, const std::string& group,
                                      std::uint64_t revision, std::uint64_t expiry,
                                      const std::string& data);
int deploy(int argc, char** argv);
int install_client(int argc, char** argv);
} // namespace flayer::pool_files
