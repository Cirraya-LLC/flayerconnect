#pragma once

#include "transport/transport.hpp"

namespace flayer {
std::unique_ptr<Service> make_overlay(Loop&, const Config&, int inherited_fd);
int overlay_command(int argc, char** argv);
} // namespace flayer
