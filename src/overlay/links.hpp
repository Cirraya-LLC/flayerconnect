#pragma once

#include "overlay.hpp"
#include <set>

namespace flayer {
// Per-peer path settings are local choices. They can never replace a
// remote identity, add a signed path slot or widen a permit.
class LocalLinks {
public:
    void parse(Overlay&, const std::filesystem::path&, const std::vector<std::string>&);
    static void check(Overlay&);

private:
    bool idle_set_{};
    std::set<std::tuple<std::string, PathId, std::string>> seen_;
};
} // namespace flayer
