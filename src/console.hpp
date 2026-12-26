#pragma once
#include <cstdint>

namespace flayer {
enum class Console : std::uint8_t { menu, gui, lab, dns_health, metrics, service, control };
[[noreturn]] void launch_console(Console mode, int argc, char** argv);
} // namespace flayer
