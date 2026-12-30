#include "plan_files.hpp"

#if defined(__linux__)
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#endif
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace flayer {
namespace {
namespace fs = std::filesystem;

// A plain rename can replace an empty directory created concurrently.
void publish(const fs::path& from, const fs::path& to) {
#if defined(__APPLE__)
    const auto result = ::renamex_np(from.c_str(), to.c_str(), RENAME_EXCL);
#elif defined(__linux__) && defined(SYS_renameat2)
    const auto result =
        ::syscall(SYS_renameat2, AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE);
#else
    (void)from;
    (void)to;
    errno = ENOTSUP;
    const auto result = -1;
#endif
    if (result != 0)
        throw std::system_error(errno, std::generic_category(), "publish network");
}
} // namespace

void read_plan_lines(const fs::path& file, const std::string& label, std::size_t max_bytes,
                     const PlanDirective& apply) {
    std::ifstream in(file);
    if (!in)
        throw std::runtime_error("cannot open " + label);
    // Reserve room for one excess byte and the terminator. A single long
    // line must not allocate unbounded memory before the size check.
    constexpr std::size_t max_line = 4096;
    std::array<char, max_line + 2> buffer{};
    std::size_t line_no = 0, bytes = 0;
    while (in.getline(buffer.data(), buffer.size())) {
        ++line_no;
        const auto count = static_cast<std::size_t>(in.gcount());
        bytes += count;
        const std::string line(buffer.data(), count - (in.eof() ? 0u : 1u));
        if (bytes > max_bytes || line.size() > max_line || line.contains('\0'))
            throw std::runtime_error(label + " too large or contains a NUL byte");
        std::istringstream row(line.substr(0, line.find('#')));
        std::string key;
        if (!(row >> key))
            continue;
        std::vector<std::string> args;
        for (std::string value; row >> value;)
            args.push_back(value);
        try {
            apply(std::move(key), args);
        } catch (const std::exception& e) {
            throw std::runtime_error(label + " line " + std::to_string(line_no) + ": " + e.what());
        }
    }
    if (in.bad() || !in.eof())
        throw std::runtime_error("cannot read " + label + " or line exceeds " +
                                 std::to_string(max_line) + " bytes");
}

void stage_network_directory(const fs::path& output,
                             const std::function<void(const fs::path&)>& build) {
    const auto dest = output.has_filename() ? output : output.parent_path();
    auto stage = (dest.parent_path() / ".flayer-network.XXXXXX").string();
    if (!::mkdtemp(stage.data()))
        throw std::system_error(errno, std::generic_category(), "stage network");
    try {
        build(stage);
        publish(stage, dest);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(stage, ignored);
        throw;
    }
}
} // namespace flayer
