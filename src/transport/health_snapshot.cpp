#include "health_snapshot.hpp"
#include "routing/carrier.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <sstream>

namespace flayer {
bool valid_health_id(std::string_view name) {
    return valid_label(name) && name != "all" && !name.contains('.');
}

namespace snapshot {
using Error = std::runtime_error;

std::optional<std::string> changed_file(const std::filesystem::path& file,
                                        std::optional<Stamp>& seen, Rules rules) {
    const auto limit = std::min(rules.maximum, max_bytes);
    struct stat s{};
    if (lstat(file.c_str(), &s) || !S_ISREG(s.st_mode) || s.st_size < 1 ||
        static_cast<std::uintmax_t>(s.st_size) > limit) {
        if (rules.reject_shared_writes)
            throw Error("expected a non-empty regular health file of at most " +
                        std::to_string(limit) + " bytes");
        throw Error("expected a non-empty regular DNS file of at most 1 MiB: " + file.string());
    }
    if (rules.reject_shared_writes && (s.st_nlink != 1 || (s.st_mode & (S_IWGRP | S_IWOTH))))
        throw Error("health files need one link and private write access");
    const auto stamp = version(s);
    if (seen == stamp)
        return std::nullopt;
    std::string body(static_cast<std::size_t>(s.st_size), '\0');
    const int fd = open(file.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        throw Error("cannot open DNS file");
    const auto unchanged = [&] {
        return !fstat(fd, &s) && S_ISREG(s.st_mode) && stamp == version(s);
    };
    const bool ok = unchanged() && read(fd, body.data(), body.size()) == s.st_size && unchanged();
    close(fd);
    if (!ok)
        throw Error("changed or unreadable DNS file");
    seen = stamp;
    return body;
}

void rows(std::string text, std::string_view label,
          const std::function<void(const Words&)>& parse) {
    std::istringstream input(std::move(text));
    unsigned n = 0;
    for (std::string line; std::getline(input, line);) {
        ++n;
        try {
            if (line.size() > max_line)
                throw Error("line too long");
            std::istringstream in(line.substr(0, line.find('#')));
            Words fields;
            for (std::string field; in >> field;)
                fields.push_back(std::move(field));
            if (!fields.empty())
                parse(fields);
        } catch (const std::exception& e) {
            throw Error(std::string(label) + " line " + std::to_string(n) + ": " + e.what());
        }
    }
}

HealthTable parse_health(std::string text, const std::function<bool(const std::string&)>& known) {
    HealthTable status;
    rows(std::move(text), "DNS health", [&](const Words& w) {
        if (w.size() < 3 || w.size() > 6 || !valid_health_id(w[0]) || (known && !known(w[0])) ||
            (w[1] != "up" && w[1] != "down"))
            throw Error("expected endpoint up|down valid-until [kbps [load [budget]]]");
        const auto available = w.size() >= 4 ? number(w[3], max_rate) : max_rate;
        const auto load = w.size() >= 5 ? number(w[4], 100u) : 0u;
        const bool budget = w.size() < 6 || number(w[5], 1u);
        HealthState row{number<std::uint64_t>(w[2]), available, load, w[1] == "up" && budget};
        if (!status.emplace(w[0], row).second)
            throw Error("duplicate DNS health row");
    });
    if (status.empty())
        throw Error("empty DNS health snapshot");
    return status;
}
} // namespace snapshot

const HealthTable& HealthSnapshot::read(const std::filesystem::path& path, std::size_t maximum) {
    return file_.read_snapshot(
        path, [](std::string text) { return snapshot::parse_health(std::move(text)); },
        {maximum, true});
}
} // namespace flayer
