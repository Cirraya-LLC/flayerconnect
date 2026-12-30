#pragma once

#include "config/config.hpp"

#include <iosfwd>

namespace flayer {
// Distinct sets of paths removed by failure of one configured domain.
std::vector<Mask> shared_domains(std::span<const Path> paths);
void drill(const Config&, const Address& source, ServiceId service, std::ostream&);
} // namespace flayer
