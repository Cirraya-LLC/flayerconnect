#include "rate.hpp"
#include "security/wire.hpp"

#include <algorithm>
#include <ostream>

namespace flayer {
namespace {
using Seconds = std::chrono::duration<double>;
constexpr std::size_t max_sources = 4096;
} // namespace

void PayloadRates::Bucket::configure(unsigned kib, std::size_t minimum, Time now) {
    if (speed == 1024.0 * kib && capacity >= static_cast<double>(minimum))
        return;
    refill(now);
    const auto old = speed;
    speed = 1024.0 * kib;
    // Stream reads are sized to the burst. UDP needs one complete datagram.
    capacity = std::max(static_cast<double>(minimum), speed * 0.05);
    credit = old > 0 ? std::min(credit, capacity) : capacity;
    updated = now;
}

void PayloadRates::Bucket::refill(Time now) {
    if (now > updated) {
        credit = std::min(capacity, credit + Seconds(now - updated).count() * speed);
        updated = now;
    }
}

Time PayloadRates::Bucket::ready(double bytes, Time now) {
    refill(now);
    if (speed == 0 || credit >= bytes)
        return now;
    return now + std::chrono::ceil<Clock::duration>(Seconds((bytes - credit) / speed));
}

void PayloadRates::configure(const Config& cfg, Time now) {
    datagrams_ = cfg.protocol == Protocol::udp;
    minimum_ = datagrams_ ? max_datagram_payload : 1;
    const bool entry = cfg.role == Role::entry;
    for (const auto& [id, rate] : cfg.rates) {
        auto& limit = limits_[id];
        limit.total.configure(entry ? rate.upload : rate.download, minimum_, now);
        limit.per_source = rate.per_source;
    }
    std::erase_if(limits_, [&](const auto& item) {
        return !cfg.rates.contains(item.first) ||
               (item.second.total.speed == 0 && !item.second.per_source);
    });
    refills_.clear();
    std::erase_if(sources_, [&](const auto& item) {
        const auto it = limits_.find(item.first.first);
        return it == limits_.end() || !it->second.per_source;
    });
    for (auto& [key, bucket] : sources_)
        bucket.configure(limits_.at(key.first).per_source, minimum_, now);
}

void PayloadRates::reclaim_source(Time now) {
    if (refills_.empty())
        for (auto& [key, bucket] : sources_)
            refills_.emplace(bucket.ready(bucket.capacity, now), key);
    while (!refills_.empty() && refills_.begin()->first <= now) {
        auto candidate = refills_.extract(refills_.begin());
        auto current = sources_.find(candidate.mapped());
        auto& bucket = current->second;
        candidate.key() = bucket.ready(bucket.capacity, now);
        if (candidate.key() <= now) {
            sources_.erase(current);
            return;
        }
        refills_.insert(std::move(candidate));
    }
}

std::size_t PayloadRates::chunk(ServiceId id, std::size_t maximum) const {
    const auto it = limits_.find(id);
    if (it == limits_.end())
        return maximum;
    const auto& limit = it->second;
    auto speed = limit.total.speed;
    if (limit.per_source && (speed == 0 || 1024.0 * limit.per_source < speed))
        speed = 1024.0 * limit.per_source;
    return static_cast<std::size_t>(std::min(static_cast<double>(maximum), speed * 0.05));
}

PayloadRates::Admission PayloadRates::admit(ServiceId id, const Address& source, std::size_t bytes,
                                            Time now) {
    auto it = limits_.find(id);
    if (it == limits_.end() || !bytes)
        return {now};
    auto& limit = it->second;
    const auto amount = static_cast<double>(bytes);
    auto& total = limit.total;
    const auto shared = total.ready(amount, now);
    auto due = shared;
    Bucket* client = nullptr;
    if (limit.per_source && shared <= now) {
        const auto key = std::make_pair(id, source);
        auto found = sources_.find(key);
        if (found == sources_.end()) {
            // Reclaim only fully replenished buckets. Evicting a partially
            // used one would give a burst to a client cycling source ports.
            if (sources_.size() >= max_sources)
                reclaim_source(now);
            if (sources_.size() >= max_sources) {
                ++limit.overflow;
                due = Time::max();
            } else {
                found = sources_.try_emplace(key).first;
                found->second.configure(limit.per_source, minimum_, now);
                if (!refills_.empty())
                    refills_.emplace(now, key);
            }
        }
        if (found != sources_.end()) {
            client = &found->second;
            due = std::max(due, client->ready(amount, now));
        }
    }
    // Debit both together. A constrained source must not consume another
    // source's share of the service while waiting for its own bucket.
    if (due == now) {
        if (total.speed > 0)
            total.credit -= amount;
        if (client)
            client->credit -= amount;
    } else if (datagrams_) {
        ++limit.dropped;
        limit.dropped_bytes += bytes;
    } else
        ++limit.waits;
    return {due, shared > now && due == shared};
}

void PayloadRates::report(std::ostream& out) const {
    for (const auto& [id, limit] : limits_)
        out << "rate service=" << id
            << " send_kib_s=" << static_cast<unsigned>(limit.total.speed / 1024)
            << " source_kib_s=" << limit.per_source << " waits=" << limit.waits
            << " dropped=" << limit.dropped << " dropped_bytes=" << limit.dropped_bytes
            << " source_overflow=" << limit.overflow << '\n';
}
} // namespace flayer
