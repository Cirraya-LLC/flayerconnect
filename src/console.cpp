#include "console.hpp"

#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

#include <cerrno>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace flayer {
namespace {
namespace fs = std::filesystem;

const char* resource_name(Console mode) {
    switch (mode) {
    case Console::menu:
        return "panel/terminal.py";
    case Console::gui:
        return "panel/run.py";
    case Console::lab:
        return "panel/experiment.py";
    case Console::dns_health:
        return "tools/edge_health.py";
    case Console::metrics:
        return "tools/metrics.py";
    case Console::control:
        return "tools/control.py";
    case Console::service:
        return "tools/service.py";
    }
    throw std::logic_error("unknown console");
}

fs::path executable() {
#if defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    std::vector<char> path(size);
    if (_NSGetExecutablePath(path.data(), &size))
        throw std::runtime_error("无法定位 flayer 程序");
    return fs::canonical(path.data());
#else
    return fs::canonical("/proc/self/exe");
#endif
}
} // namespace

[[noreturn]] void launch_console(Console mode, int argc, char** argv) {
    // Only look alongside this executable or in its installed share tree.
    // In particular, no script is loaded from the caller's working directory.
    const auto binary = executable();
    const auto bin = binary.parent_path();
    const auto resource = fs::path("share/flayer") / resource_name(mode);
    auto script = bin / resource;
    if (!fs::is_regular_file(script) && bin.filename() == "bin")
        script = bin.parent_path() / resource;
    if (!fs::is_regular_file(script))
        throw std::runtime_error("未找到交互组件，请完整安装 flayer 和 share/flayer 目录");

    std::vector<std::string> args{"python3",       "-BEs",     "-X",           "utf8",
                                  script.string(), "--binary", binary.string()};
    if (mode == Console::control)
        args.emplace_back(argv[1]);
    if (mode == Console::gui)
        args.emplace_back("--open");
    for (int i = 2; i < argc; ++i)
        args.emplace_back(argv[i]);
    std::vector<char*> command;
    command.reserve(args.size() + 1);
    for (auto& arg : args)
        command.push_back(arg.data());
    command.push_back(nullptr);
    execvp(command.front(), command.data());
    throw std::system_error(errno, std::generic_category(),
                            "交互模式需要 Python 3.10 或更新版本，直接转发可用 flayer forward");
}
} // namespace flayer
