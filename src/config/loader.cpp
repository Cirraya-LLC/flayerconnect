#include "overlay/overlay.hpp"
#include "reader.hpp"
#include "security/device.hpp"
#include "security/keys.hpp"
#include "security/permit.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace flayer {
using config_detail::Error;
static Config read_config_impl(std::istream& input, const std::filesystem::path& root,
                               bool allow_network) {
    Config c;
    config_detail::Draft draft(c);
    bool first = true;
    std::size_t n = 0;
    for (std::string line; std::getline(input, line);) {
        ++n;
        std::istringstream parts(line.substr(0, line.find('#')));
        std::string key;
        if (!(parts >> key))
            continue;
        std::vector<std::string> args;
        for (std::string s; parts >> s;)
            args.push_back(s);
        if (first && allow_network && key == "role" && args.size() == 1 && args[0] == "network")
            return read_overlay(input, root, n);
        if (first && allow_network && key == "role" && args.size() == 1 && args[0] == "managed") {
            std::string extra;
            if (std::getline(input, extra) || !input.eof())
                throw Error("role managed uses the pinned node directory only");
            return load_membership(root.empty() ? std::filesystem::path(".") : root);
        }
        first = false;
        try {
            draft.parse(key, args, root);
        } catch (const std::exception& e) {
            throw Error("config line " + std::to_string(n) + ": " + e.what());
        }
    }
    if (input.bad())
        throw Error("reading config failed");
    draft.finish(root);
    return c;
}

Config read_config(std::istream& input, const std::filesystem::path& root) {
    return read_config_impl(input, root, true);
}

static Config load_config_impl(const std::filesystem::path& source, bool allow_network) {
    const auto path = std::filesystem::is_directory(source) ? source / "flayer.local.conf" : source;
    std::ifstream input(path);
    if (!input)
        throw Error("cannot open config");
    auto c = read_config_impl(input, path.parent_path(), allow_network);
    if (!c.quotas.empty()) {
        // Validate without sampling or changing the accounting period.
        const Quotas check(c.quotas);
    }
    if (!c.carrier_files.empty()) {
        for (auto& file : c.carrier_files)
            if (file.is_relative())
                file = path.parent_path() / file;
        c.prefixes = std::make_shared<CarrierMap>(c.carrier_files);
    }
    if (!c.key.empty() && c.key.is_relative())
        c.key = path.parent_path() / c.key;
    if (c.device_mode() && c.device_key.is_relative())
        c.device_key = path.parent_path() / c.device_key;
    if (!c.access_key.empty()) {
        Secret<32> access;
        read_key(c.access_key, access.bytes);
        c.access_key_id = key_id(access.bytes);
        for (const auto& file : {c.key, c.measure_key}) {
            if (file.empty())
                continue;
            Secret<32> other;
            read_key(file, other.bytes);
            if (!sodium_memcmp(access.bytes.data(), other.bytes.data(), 32))
                throw Error("access-key must be distinct from the other keys");
        }
    }
    if (!c.measure_key.empty()) {
        Secret<32> measurement;
        read_key(c.measure_key, measurement.bytes);
        if (!c.key.empty()) {
            Secret<32> service;
            read_key(c.key, service.bytes);
            if (!sodium_memcmp(measurement.bytes.data(), service.bytes.data(), 32))
                throw Error("measure-key must be distinct from the service key");
        }
    }
    if (c.role == Role::rendezvous || !c.punches.empty()) {
        Secret<32> main_key;
        if (!c.device_mode())
            read_key(c.key, main_key.bytes);
        for (auto& [id, options] : c.punches) {
            if (options.key.is_relative())
                options.key = path.parent_path() / options.key;
            Secret<32> registration;
            read_key(options.key, registration.bytes);
            if (!c.device_mode() && sodium_memcmp(registration.bytes.data(), main_key.bytes.data(),
                                                  main_key.bytes.size()) == 0)
                throw Error("punch requires a separate rendezvous key");
            options.key_id = key_id(registration.bytes);
        }
    }
    if (c.permit) {
        if (c.permit->file.is_relative())
            c.permit->file = path.parent_path() / c.permit->file;
        c.permit->state = path.string() + ".permit-state";
        if (c.permit->file.lexically_normal() == c.permit->state.lexically_normal())
            throw Error("permit and local state must use separate files");
    }
    return c;
}

Config load_config(const std::filesystem::path& source) {
    return load_config_impl(source, true);
}

Config load_overlay_peer(const std::filesystem::path& source) {
    auto peer = load_config_impl(source, false);
    if (!peer.ip_policy)
        throw Error("network peers require protocol ip");
    return peer;
}

Mask validate_config(const Config& cfg) {
    if (cfg.overlay) {
        for (const auto& [name, peer] : cfg.overlay->peers)
            validate_config(peer.tunnel);
        return 0;
    }
    if (cfg.device_revoked())
        return 0;
    auto allowed = cfg.eligible();
    if (cfg.role == Role::entry || cfg.role == Role::exit) {
        const auto id = endpoint_id(cfg);
        if (cfg.permit)
            allowed &= verify_permit(cfg, id, 0, PermitUse::check).allowed;
    }
    return allowed;
}
} // namespace flayer
