#include "drill.hpp"
#include "mesh.hpp"
#include "permit.hpp"
#include "wire.hpp"

#include <algorithm>
#include <bit>
#include <map>
#include <ostream>
#include <stdexcept>

namespace flayer {
std::vector<Mask> shared_domains(std::span<const Path> paths) {
    // One multi-hop route can share different failure domains with
    // different neighbors. Keep each single-domain outage separate.
    std::map<std::string_view, Mask> groups;
    for (const auto& path : paths) {
        const auto b = bit(path.id);
        groups[path.domain] |= b;
        for (const auto& name : path.domains)
            groups[name] |= b;
    }
    std::vector<Mask> result;
    for (const auto& [name, mask] : groups)
        if (std::popcount(mask) > 1 && std::ranges::find(result, mask) == result.end())
            result.push_back(mask);
    return result;
}

namespace {
void ids(std::ostream& out, Mask mask) {
    if (!mask)
        out << "none";
    for (bool first = true; mask; mask &= mask - 1) {
        out << (first ? "" : ",") << std::countr_zero(mask) + 1;
        first = false;
    }
}
} // namespace

void drill(const Config& cfg, const Address& source, ServiceId service, std::ostream& out) {
    if (cfg.role != Role::entry)
        throw std::runtime_error("drill expects an entry");
    if (service && !cfg.services.contains(service))
        throw std::runtime_error("unknown service ID");
    Codec codec(cfg.key, cfg.protocol, cfg.role, cfg.numbered(), cfg.cipher);
    Mask grant = cfg.eligible();
    if (cfg.permit)
        grant &=
            verify_permit(*cfg.permit, codec.service_id(), cfg.mask(), 0, PermitUse::check).allowed;
    if (cfg.pool && cfg.mesh->expires <= unix_seconds())
        throw std::runtime_error("pool expired");
    std::vector<Path> paths;
    Mask known = 0, spare = 0;
    for (const auto& link : cfg.links) {
        if (!link.available)
            continue;
        paths.push_back(link.path);
        known |= bit(link.path.id);
        if (link.path.standby)
            spare |= bit(link.path.id);
    }
    const auto domains = shared_domains(paths);
    out << "drill scope=configuration probes=0 health=assumed credit=assumed\n";
    for (const auto& [id, endpoint] : cfg.services) {
        if (service && service != id)
            continue;
        const auto policy = cfg.policy_for(source, id);
        const Mask allowed = policy ? (policy->allowed & grant & known) : 0;
        out << "service id=" << id << " port=" << endpoint.port
            << " mode=" << (policy ? mode_name(policy->mode) : "denied") << " paths=";
        ids(out, allowed);
        out << " standby=";
        ids(out, allowed & spare);
        out << '\n';
        unsigned trials = 0, uncovered = 0;
        const auto test = [&](std::string_view cause, Mask removed) {
            if (!(allowed & removed))
                return;
            ++trials;
            const Mask remaining = allowed & ~removed;
            const Mask regular = remaining & ~spare;
            if (!remaining)
                ++uncovered;
            out << "fail service=" << id << " cause=" << cause << " remove=";
            ids(out, removed);
            out << " use="
                << (!remaining ? "none"
                    : regular  ? "regular"
                               : "standby")
                << " candidates=";
            ids(out, regular ? regular : remaining);
            out << '\n';
        };
        for (Mask leg = allowed; leg; leg &= leg - 1)
            test("path", leg & (0u - leg));
        for (const auto mask : domains)
            test("domain", mask);
        for (const auto& quota : cfg.quotas)
            test("quota", quota.paths & known);
        out << "coverage service=" << id << " trials=" << trials << " no_path=" << uncovered
            << " state="
            << (!allowed    ? "blocked"
                : uncovered ? "exposed"
                            : "covered")
            << '\n';
    }
}
} // namespace flayer
