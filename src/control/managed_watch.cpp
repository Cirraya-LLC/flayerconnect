#include "managed_watch.hpp"
#include "overlay/local.hpp"

#include <algorithm>

#include <sys/stat.h>

#include <iostream>

namespace flayer {
ManagedWatch::ManagedWatch(Loop& loop, Service& service, std::shared_ptr<const Overlay> network)
    : timer_(loop), service_(service), current_(std::move(network)),
      applied_(current_->membership()), seen_(applied_) {
    schedule();
}

void ManagedWatch::schedule() {
    timer_.expires_after(Millis{500});
    timer_.async_wait([this](Error ec) {
        if (ec)
            return;
        try {
            refresh(false);
            failure_.clear();
        } catch (const std::exception& e) {
            if (failure_ != e.what()) {
                failure_ = e.what();
                std::cerr << "membership-rejected " << failure_ << '\n';
            }
        }
        schedule();
    });
}

void ManagedWatch::report() const {
    std::cout << "membership revision=" << applied_.revision << " seen=" << seen_.revision
              << " expires=" << applied_.expires << " active=" << applied_.active()
              << " revoked=" << seen_.revoked << " restricted=" << restricted_
              << " update_error=" << !failure_.empty() << '\n';
}

void ManagedWatch::apply(const std::shared_ptr<const Overlay>& next) {
    Config config;
    config.role = Role::network;
    config.overlay = next;
    service_.reconfigure(std::move(config));
    current_ = next;
}

void ManagedWatch::suspend(bool revoked) {
    if (!suspended_) {
        // Stop admitting traffic even if resource exhaustion prevents cleanup.
        applied_.gate->blocked = true;
        auto offline = std::make_shared<Overlay>(*current_);
        for (auto& [name, peer] : offline->peers)
            peer.tunnel.peer_key = "revoked";
        apply(offline);
        suspended_ = true;
        std::cout << (revoked ? "membership-revoked" : "membership-expired") << '\n';
    }
}

// Apply loss of trust before trying an unrelated new route or listener. A
// conflicting local port must never delay an authenticated revocation. The
// remaining peers keep their old deadline until the full update succeeds.
void ManagedWatch::restrict_pins(const Overlay& next) {
    std::shared_ptr<Overlay> limited;
    for (const auto& [name, peer] : current_->peers) {
        const auto found = next.peers.find(name);
        if (peer.tunnel.device_revoked() ||
            (found != next.peers.end() && found->second.tunnel.peer_key == peer.tunnel.peer_key))
            continue;
        if (!limited)
            limited = std::make_shared<Overlay>(*current_);
        limited->peers.at(name).tunnel.peer_key = "revoked";
    }
    // A lost subnet or exit grant takes effect even if an unrelated
    // new endpoint cannot be staged. Never resuscitate removed authority
    // by renewing an earlier snapshot on a failed activation.
    for (const auto& grant : current_->grants) {
        if (std::ranges::find(next.grants, grant) == next.grants.end()) {
            if (!limited)
                limited = std::make_shared<Overlay>(*current_);
            std::erase_if(limited->grants, [&](const auto& route) {
                return std::ranges::find(next.grants, route) == next.grants.end();
            });
            break;
        }
    }
    if (limited) {
        try {
            apply(limited);
            restricted_ = true;
        } catch (...) {
            applied_.gate->blocked = true;
            throw;
        }
    }
}

ManagedWatch::Stamp ManagedWatch::stamp(const std::filesystem::path& path) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) || !S_ISREG(st.st_mode))
        throw std::runtime_error("missing or invalid membership file");
#ifdef __APPLE__
    const auto changed = st.st_ctimespec;
#else
    const auto changed = st.st_ctim;
#endif
    return {static_cast<std::uintmax_t>(st.st_dev), st.st_ino, changed.tv_sec, changed.tv_nsec};
}

void ManagedWatch::refresh(bool force) {
    if (!applied_.active())
        suspend(seen_.revoked);
    // A publisher can atomically replace two files inside one filesystem
    // timestamp tick. Check both inode identities as well as change times.
    const std::array snapshot{stamp(applied_.root / "membership.signed"),
                              stamp(applied_.root / ".membership-state")};
    if (!force && stamp_ == snapshot)
        return;
    stamp_.reset();
    const auto config = load_membership(applied_.root, false);
    const auto& next = config.overlay->membership();
    check_successor(seen_, next);
    seen_ = next;
    if (next.revoked) {
        suspend(true);
        stamp_ = snapshot;
        return;
    }
    if (!next.active()) {
        suspend(false);
        throw std::runtime_error("inactive membership lease");
    }
    if (next.revision == applied_.revision && next.issued == applied_.issued &&
        next.expires == applied_.expires) {
        if (!applied_.active())
            throw std::runtime_error("a new lease is required");
        stamp_ = snapshot;
        return;
    }
    if (applied_.active() && !restricted_ && applied_.digest == next.digest) {
        // A pure renewal must not touch socket state, probe timers or sessions.
        const auto gate = applied_.gate;
        *gate = *next.gate;
        applied_ = next;
        applied_.gate = gate;
    } else {
        restrict_pins(*config.overlay);
        if (current_->local_plan) {
            auto staged = std::make_shared<Overlay>(*config.overlay);
            apply_network_local(*staged, applied_.root, current_->local_plan);
            apply(staged);
        } else {
            apply(config.overlay);
        }
        applied_ = next;
        suspended_ = restricted_ = false;
    }
    stamp_ = snapshot;
    std::cout << "membership-applied revision=" << next.revision << " expires=" << next.expires
              << '\n';
}
} // namespace flayer
