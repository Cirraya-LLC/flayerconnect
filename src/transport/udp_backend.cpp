#include "udp_backend.hpp"
#include "security/permit.hpp"

#include <algorithm>
#include <iostream>

namespace flayer {
struct UdpTarget {
    std::filesystem::path file;
    std::string name;
    Endpoint address;
    std::uint64_t until{}, opened{}, active{}, withdrawn{};
};

const Endpoint& UdpBinding::destination(const Endpoint& primary) const {
    return target_ ? target_->address : primary;
}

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

void UdpBackends::configure(const UdpPools& pools, const std::function<void()>& before_apply) {
    if (pools.empty() && pools_.empty() && !before_apply)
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
    // A case-insensitive filesystem can resolve distinct spellings to one
    // publication. Do not let a spelling change bypass the name check above.
    for (const auto& [path, file] : files)
        if (!files_.contains(path))
            for (const auto& [old, previous] : files_) {
                std::error_code ec;
                if (std::filesystem::equivalent(path, old, ec))
                    throw std::runtime_error("use one path per udp-pool health file");
            }
    if (before_apply)
        before_apply();
    pools_.swap(staged);
    files_.swap(files);
    timer_.cancel();
    refresh(false);
}

void UdpBackends::refresh(bool reconcile) {
    if (files_.empty())
        return;
    for (auto& [path, file] : files_) {
        try {
            file.states = &file.snapshot.read(path, 65536);
        } catch (const std::runtime_error&) {
            file.states = nullptr;
        }
    }
    const auto now = unix_seconds();
    bool expired = false, lost = false;
    for (const auto& [path, file] : files_) {
        // A status file may first appear after startup. Check actual file
        // identities before admitting either alias, with no extra syscalls.
        const bool ambiguous = std::ranges::any_of(files_, [&](const auto& item) {
            const auto& other = item.second;
            return &other != &file && other.states && file.snapshot.same_file(other.snapshot);
        });
        const auto* states = ambiguous ? nullptr : file.states;
        for (const auto& target : file.targets) {
            // A delayed timer or reload may see a fresh publication after
            // the previous lease expired. Retire old bindings before renewal,
            // including queued requests that do not own a socket yet.
            const auto previous = target->until;
            if (!expired && previous && previous <= now) {
                withdraw_();
                expired = true; // The callback checks all bindings at once.
            }
            target->until = 0;
            if (states) {
                const auto row = states->find(target->name);
                if (row != states->end() && row->second.usable(now) &&
                    row->second.until - now <= 3600)
                    target->until = row->second.until;
            }
            lost |= previous > now && !target->until;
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

std::optional<UdpBinding> UdpBackends::select(const UdpPoolKey& key) const {
    const auto pool = pools_.find(key);
    if (pool == pools_.end())
        return UdpBinding{};
    const auto now = unix_seconds();
    for (const auto& target : pool->second)
        if (target->until > now) {
            UdpBinding binding;
            binding.target_ = target;
            return binding;
        }
    return std::nullopt;
}

bool UdpBackends::keep(const UdpPoolKey& key, const UdpBinding& binding, bool same_primary) const {
    const auto it = pools_.find(key);
    if (!binding.target_)
        return same_primary && it == pools_.end();
    // A removed target may still have a valid lease. Only a target retained
    // by this service can keep a socket across a configuration change.
    return it != pools_.end() && !binding.expired() &&
           std::ranges::find(it->second, binding.target_) != it->second.end();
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
