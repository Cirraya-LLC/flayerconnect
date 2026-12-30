#include "control/managed.hpp"
#include "forward.hpp"
#include "platform/addresses.hpp"
#include "routing/drill.hpp"

#include <algorithm>
#include <bit>
#include <iostream>

namespace flayer {
void Forwarder::start_services() {
    remap(cfg_, [this] {
        if (cfg_.permit && !cfg_.device_revoked())
            apply_permit(read_permit());
    });
}

void Forwarder::reconfigure(Config&& next) {
    commit(prepare(std::move(next)));
}

Forwarder::Update Forwarder::prepare(Config next) const {
    if (cfg_.ip_policy.has_value() != next.ip_policy.has_value() ||
        cfg_.ip_context != next.ip_context)
        throw std::runtime_error("network assignment requires a restart");
    if (cfg_.tcp_window != next.tcp_window || cfg_.path_mtu != next.path_mtu)
        throw std::runtime_error("tcp-window and path-mtu require a restart");
    if (cfg_.role != next.role || cfg_.protocol != next.protocol || cfg_.outer() != next.outer() ||
        cfg_.uplinks != next.uplinks || cfg_.access_bind != next.access_bind ||
        cfg_.cipher != next.cipher || cfg_.target_source != next.target_source ||
        cfg_.ip_pool.has_value() != next.ip_pool.has_value() || cfg_.punches != next.punches ||
        cfg_.mesh_file != next.mesh_file || cfg_.numbered() != next.numbered() ||
        cfg_.interval != next.interval || cfg_.key != next.key || cfg_.permit != next.permit ||
        cfg_.device_key != next.device_key || cfg_.rekey_seconds != next.rekey_seconds ||
        cfg_.mask() != next.mask())
        throw std::runtime_error("tunnel identity, probe-ms and path IDs require a restart");
    const auto fresh = random_epoch();
    auto replacement = keys_->replacement(next, fresh);
    std::vector<Transport::Rebind> rebind(links_.size());
    std::optional<Mask> assigned;
    // Index-based timers, health and budget history belong to the original
    // logical path. Reordering config lines must never transfer those counters.
    for (std::size_t i = 0; i < cfg_.links.size(); ++i) {
        auto& original = cfg_.links[i];
        auto match = std::ranges::find_if(
            next.links, [&](const Link& link) { return link.path.id == original.path.id; });
        if (match == next.links.end() ||
            (match->bind != original.bind && (!cfg_.ip_pool || cfg_.permit)))
            throw std::runtime_error("path IDs and local binds require a restart");
        if (cfg_.ip_policy && match->peer != original.peer)
            throw std::runtime_error("network path addresses require a restart");
        if (match->reverse != original.reverse)
            throw std::runtime_error("changing TCP connection direction requires a restart");
        if (match->bind != original.bind) {
            if (!assigned)
                assigned = assigned_paths(next.links);
            const auto path = bit(original.path.id);
            match->available = (*assigned & path) != 0;
            rebind[i] =
                links_[i]->prepare_local(match->bind, match->available && (next.eligible() & path));
        } else if (cfg_.ip_pool)
            match->available = original.available;
        if (cfg_.punches.contains(original.path.id) && match->peer != original.peer)
            throw std::runtime_error("changing rendezvous requires a restart");
        if (cfg_.permit &&
            (match->peer != original.peer || match->path.domain != original.path.domain))
            throw std::runtime_error("cannot replace a permitted path during reload");
        std::iter_swap(next.links.begin() + static_cast<std::ptrdiff_t>(i), match);
    }
    Quotas quotas(next.quotas);
    PermitInstall install;
    if (replacement && next.permit && !next.device_revoked())
        install = reserve_permit(next, replacement->service_id(), 0);
    return {std::move(next),    fresh, std::move(replacement), std::move(rebind), std::move(quotas),
            std::move(install), {}};
}

void Forwarder::commit(Update&& update) {
    auto& [next, fresh, replacement, rebind, quotas, install, grant] = update;
    flush_usage();
    remap(next, [&] { update.stage_permit(); });
    const bool reset = bool(replacement);
    if (reset) {
        apply(0);
        clear_peer();
        local_ = fresh;
        keys_ = std::move(replacement);
        schedule_keys(keys_->next_event(false));
        permit_ = grant;
    }
    quotas_ = std::move(quotas);
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto& link = next.links[i];
        if (rebind[i])
            rebind[i]();
        change_link(i, link, rebind[i] && !reset ? next.eligible() : enabled_);
        paths_[i].domain = link.path.domain;
        paths_[i].domains = link.path.domains;
        paths_[i].chain = link.path.chain;
        paths_[i].penalty_ms = link.path.penalty_ms;
        paths_[i].standby = link.path.standby;
        paths_[i].weight = link.path.weight;
        paths_[i].capacity_kbps = link.path.capacity_kbps;
        paths_[i].cost = link.path.cost;
        paths_[i].preference_ms = link.path.preference_ms;
        paths_[i].segment_penalty_ms = paths_[i].segment_loss = 0;
        const auto old = cfg_.links[i].tx_limit;
        if (usage_[i].exhausted && (!link.tx_limit || (old && *link.tx_limit > *old))) {
            usage_[i].exhausted = false;
            warmup_probes_ = 4;
        }
    }
    table_.configure(paths_);
    domains_ = shared_domains(paths_);
    rank_dirty_ = true;
    cfg_ = std::move(next);
    if (!cfg_.punches.empty())
        for (const auto& link : links_)
            link->refresh_underlay();
    rates_.configure(cfg_, Clock::now());
    refresh_quotas();
    if (cfg_.ip_pool || cfg_.ip_policy || reset) {
        const auto allowed =
            permit_ ? (unix_seconds() < permit_->expires ? permit_->allowed : Mask{}) : cfg_.mask();
        apply(cfg_.eligible() & allowed);
    }
    std::erase_if(ports_, [this](const auto& port) { return !cfg_.services.contains(port.first); });
    for (const auto& [id, address] : cfg_.services)
        ports_.try_emplace(id);
    for (std::size_t i = 0; i < paths_.size(); ++i)
        room(i, wire_bytes(overhead) + links_[i]->extra());
    next_probe_ = {};
    tick(Clock::now());
}

void Forwarder::apply(Mask enabled) {
    if (cfg_.device_revoked())
        enabled = 0;
    const Mask changed = enabled_ ^ enabled;
    if (changed)
        clear_early();
    if (changed & enabled)
        warmup_probes_ = 4;
    if (cfg_.device_mode() && bool(enabled_) != bool(enabled))
        schedule_keys(keys_->next_event(enabled != 0));
    enabled_ = enabled;
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const Mask path = bit(paths_[i].id);
        if (!(changed & path))
            continue;
        if (!(enabled & path))
            down(i);
        links_[i]->enable(cfg_.links[i].available && (enabled & ~paused_ & path) != 0);
    }
}

Permit Forwarder::read_permit() const {
    if (!cfg_.permit)
        throw std::runtime_error("no permit configured");
    if (cfg_.device_revoked())
        throw std::runtime_error("device peer revoked");
    return verify_permit(cfg_, keys_->service_id(), permit_ ? permit_->revision : 0,
                         PermitUse::install);
}

void Forwarder::apply_permit(Permit next) {
    permit_ = next;
    apply(next.allowed & cfg_.eligible());
    std::cout << "permit revision=" << next.revision << " mask=" << next.allowed << '\n';
}

void Forwarder::reload() {
    // Verify the whole replacement before touching a live path or a timer.
    const auto next = read_permit();
    if (permit_ && unix_seconds() >= permit_->expires) {
        check_expiry();
        tick(Clock::now());
    }
    apply_permit(next);
    tick(Clock::now());
}

bool Forwarder::reload_network_permit() {
    // A node reloads many independent grants. An unchanged, still-valid
    // statement is a no-op. A changed one passes the usual strict check
    // again while installing, including the persisted revision floor.
    if (permit_) {
        const auto next =
            verify_permit(cfg_, keys_->service_id(), permit_->revision - 1, PermitUse::check);
        if (next.revision == permit_->revision) {
            if (next.allowed != permit_->allowed || next.expires != permit_->expires)
                throw std::runtime_error("conflicting network permit at same revision");
            return false;
        }
    }
    reload();
    return true;
}

void Forwarder::check_expiry() {
    // A delayed roster watcher must not leave an expired peer's sockets
    // enabled. A subsequent valid roster reconfigures the tunnel to resume.
    if (enabled_ && cfg_.managed_gate && !cfg_.managed_gate->active())
        apply(0);
    if (permit_ && enabled_ && unix_seconds() >= permit_->expires) {
        const auto revision = permit_->revision;
        apply(0);
        std::cout << "permit-expired revision=" << revision << '\n';
    }
}

} // namespace flayer
