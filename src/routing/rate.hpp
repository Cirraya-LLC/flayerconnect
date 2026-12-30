#pragma once

#include "config/config.hpp"

namespace flayer {
// Account for application bytes once, before the tunnel assigns sequence
// numbers. Path replication, repair and control traffic have separate budgets.
class PayloadRates {
public:
    void configure(const Config&, Time now);
    bool empty() const { return limits_.empty(); }
    bool active(ServiceId id) const { return limits_.contains(id); }
    // Recompute before admitting held TCP data. A live reload can shrink
    // the burst while a read is outstanding.
    std::size_t chunk(ServiceId, std::size_t maximum) const;
    struct Admission {
        Time ready;
        bool service_wait = false;
    };
    Admission admit(ServiceId, const Address& source, std::size_t bytes, Time now);
    void report(std::ostream&) const;

private:
    struct Bucket {
        double speed = 0, capacity = 0, credit = 0;
        Time updated{};
        void configure(unsigned kib, std::size_t minimum, Time now);
        void refill(Time now);
        Time ready(double bytes, Time now);
    };
    struct Limit {
        Bucket total;
        unsigned per_source = 0;
        std::uint64_t dropped = 0, dropped_bytes = 0, waits = 0, overflow = 0;
    };
    std::map<ServiceId, Limit> limits_;
    // NAT clients share a source bucket. Port churn cannot refresh its burst.
    using SourceKey = std::pair<ServiceId, Address>;
    std::map<SourceKey, Bucket> sources_;
    // Only built on saturation. Subsequent debits can postpone a refill,
    // so the index gives a lower bound and we recheck before eviction.
    std::multimap<Time, SourceKey> refills_;
    void reclaim_source(Time now);
    std::size_t minimum_ = 0;
    bool datagrams_ = false;
};
} // namespace flayer
