#pragma once

#include <sys/stat.h>

#include <charconv>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace flayer {
struct HealthState {
    std::uint64_t until{};
    unsigned available{}, load{};
    bool ready{};

    // The snapshot may be cached, but expiry is evaluated on every selection.
    bool usable(std::uint64_t now) const { return ready && until > now && available && load < 100; }
};
using HealthTable = std::map<std::string, HealthState>;
bool valid_health_id(std::string_view name);

// DNS uses this reader for both its zone and its health file.
namespace snapshot {
constexpr unsigned max_rate = 1'000'000'000;
constexpr std::size_t max_line = 4096;
constexpr std::size_t max_bytes = 1'048'576;
using Words = std::vector<std::string>;

template <class T = unsigned>
T number(std::string_view s, T maximum = std::numeric_limits<T>::max(), T minimum = 0) {
    T result{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), result);
    if (ec != std::errc{} || end != s.data() + s.size() || result < minimum || result > maximum)
        throw std::runtime_error("invalid DNS integer");
    return result;
}

void rows(std::string text, std::string_view label, const std::function<void(const Words&)>& parse);
HealthTable parse_health(std::string text,
                         const std::function<bool(const std::string&)>& known = {});

// Observe renames even for equal sizes and mtimes.
inline auto version(const struct stat& s) {
#ifdef __APPLE__
    const auto modified = s.st_mtimespec;
    const auto changed = s.st_ctimespec;
#else
    const auto modified = s.st_mtim;
    const auto changed = s.st_ctim;
#endif
    return std::tuple{s.st_dev,         s.st_ino,       s.st_size,      modified.tv_sec,
                      modified.tv_nsec, changed.tv_sec, changed.tv_nsec};
}

using Stamp = decltype(version({}));
struct Rules {
    std::size_t maximum = max_bytes;
    bool reject_shared_writes = false;
};
std::optional<std::string> changed_file(const std::filesystem::path&, std::optional<Stamp>&, Rules);

template <typename T> class File {
    std::optional<Stamp> seen_;
    std::optional<T> value_;

public:
    bool same_file(const File& other) const {
        return seen_ && other.seen_ && std::get<0>(*seen_) == std::get<0>(*other.seen_) &&
               std::get<1>(*seen_) == std::get<1>(*other.seen_);
    }

    // A malformed replacement must not leave a withdrawn endpoint serving
    // from an old snapshot. Remember invalid versions until the file changes.
    const T& read_snapshot(const std::filesystem::path& file, auto parse, Rules rules = {}) {
        auto body = changed_file(file, seen_, rules);
        if (body) {
            value_.reset();
            if (body->contains('\0'))
                throw std::runtime_error("invalid DNS file content");
            return value_.emplace(parse(std::move(*body)));
        }
        if (!value_)
            throw std::runtime_error("invalid DNS snapshot");
        return *value_;
    }
};
} // namespace snapshot

// A single health file may name backends from several services. Validate all
// rows on change and check usability again when choosing a particular backend.
class HealthSnapshot {
    snapshot::File<HealthTable> file_;

public:
    bool same_file(const HealthSnapshot& other) const { return file_.same_file(other.file_); }
    const HealthTable& read(const std::filesystem::path&,
                            std::size_t maximum = snapshot::max_bytes);
};
} // namespace flayer
