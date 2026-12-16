#include "udp_backend.hpp"
#include "permit.hpp"

#include <algorithm>
#include <iostream>

namespace flayer {
struct UdpTarget {
    std::filesystem::path file;
    std::string name;
    Endpoint address;
    std::uint64_t until{}, opened{}, active{}, withdrawn{};
};

bool UdpBinding::expired() const {
    return target_ && target_->until <= unix_seconds();
}

void UdpBinding::opened() {
    if (target_) {
        ++target_->opened;
        ++target_->active;
    }
}

void UdpBinding::closed() {
    if (target_) {
        --target_->active;
        if (expired())
            ++target_->withdrawn;
        target_.reset();
    }
}

void UdpBackends::configure(const UdpPools& pools) {
    if (pools.empty() && pools_.empty())
        return;
    decltype(pools_) staged;
    decltype(files_) files;
    for (const auto& [key, pool] : pools) {
        auto& candidates = staged[key];
        auto& file = files[pool.file];
        const auto prior = files_.find(pool.file);
        const auto old = pools_.find(key);
        for (const auto& [name, address] : pool.targets) {
            // Never let a live status row authorize a different address on reload.
            if (prior != files_.end()) {
                const auto it = prior->second.names.find(name);
                if (it != prior->second.names.end() && it->second != address)
                    throw std::runtime_error("use a new udp-pool name when changing a target");
            }
            file.names.emplace(name, address);
            std::shared_ptr<UdpTarget> target;
            if (old != pools_.end()) {
                const auto match = std::ranges::find_if(old->second, [&](const auto& item) {
                    return item->file == pool.file && item->name == name;
                });
                if (match != old->second.end())
                    target = *match;
            }
            if (!target)
                target = std::make_shared<UdpTarget>(UdpTarget{pool.file, name, address});
            candidates.push_back(target);
            file.targets.push_back(std::move(target));
        }
    }
    // Invalidate removed targets even if their old lease has time remaining.
    // The caller reconciles all open sockets after committing its other rules.
    for (const auto& [key, candidates] : pools_)
        for (const auto& target : candidates)
            target->until = 0;
    pools_.swap(staged);
    files_.swap(files);
    timer_.cancel();
    refresh(false);
}

void UdpBackends::refresh(bool reconcile) {
    if (files_.empty())
        return;
    const auto now = unix_seconds();
    bool lost = false;
    for (auto& [path, file] : files_) {
        const HealthTable* states{};
        try {
            states = &file.snapshot.read(path, 65536);
        } catch (const std::runtime_error&) {
            // A missing or malformed publication withdraws every target using it.
        }
        for (const auto& target : file.targets) {
            target->until = 0;
            if (states) {
                const auto row = states->find(target->name);
                if (row != states->end() && row->second.usable(now) &&
                    row->second.until - now <= 3600)
                    target->until = row->second.until;
            }
            lost |= target->active && !target->until;
        }
    }
    if (reconcile && lost)
        withdraw_();
    timer_.expires_after(Millis{1000});
    timer_.async_wait([this](Error ec) {
        if (!ec && timer_.expiry() <= Clock::now())
            refresh(true);
    });
}

bool UdpBackends::select(const UdpPoolKey& key, UdpBinding& binding, Endpoint& destination) const {
    if (pools_.empty())
        return true;
    const auto pool = pools_.find(key);
    if (pool == pools_.end())
        return true;
    const auto now = unix_seconds();
    for (const auto& target : pool->second)
        if (target->until > now) {
            binding.target_ = target;
            destination = target->address;
            return true;
        }
    return false;
}

bool UdpBackends::keep(const UdpPoolKey& key, const UdpBinding& binding, bool same_primary) const {
    if (binding.target_)
        return !binding.expired();
    return same_primary && !pools_.contains(key);
}

void UdpBackends::report() const {
    if (pools_.empty())
        return;
    const auto now = unix_seconds();
    for (const auto& [key, candidates] : pools_) {
        unsigned slot = 0;
        for (const auto& target : candidates) {
            std::cout << "udp-backend ";
            if (const auto* listener = std::get_if<Endpoint>(&key))
                std::cout << "listen=" << udp_endpoint(*listener);
            else
                std::cout << "service=" << std::get<ServiceId>(key);
            std::cout << " slot=" << ++slot << " eligible=" << (target->until > now ? 1 : 0)
                      << " active=" << target->active << " opened=" << target->opened
                      << " withdrawn=" << target->withdrawn << '\n';
        }
    }
}
} // namespace flayer
