#pragma once

#include "config.hpp"

namespace flayer {
// Validate endpoint credentials without installing a permit. Return the paths
// permitted by local selection and the signed grant before checking interfaces.
Mask validate_config(const Config& cfg);
int doctor_command(int argc, char** argv);
} // namespace flayer
