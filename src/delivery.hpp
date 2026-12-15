#pragma once

#include "routing.hpp"

#include <algorithm>

namespace flayer {
// Only authenticated receipts for original application bytes enter the
// estimate. An application-limited trickle is not a capacity measurement.
class DeliveryRate {
public:
    bool confirm(std::size_t bytes, Time sent, Time now) {
        if (!bytes || now < sent || now - sent > Millis{4000})
            return false;
        if (!bytes_ || now - last_ > Millis{1000}) {
            bytes_ = 0;
            start_ = sent;
        }
        // Several flights may overlap. Count the time up to a cumulative
        // acknowledgement only once, even for many segments in one RTT.
        start_ = std::max(sampled_, std::min(start_, sent));
        last_ = now;
        bytes_ += bytes;
        const auto span = std::chrono::duration<double, std::milli>(now - start_).count();
        // A compressed ACK burst is part of the same flight. After the
        // initial estimate, collect at least 50 ms of delivery before each update.
        if (bytes_ < 24 * 1024 || span < 1 || (span < 50 && (rate(now) || bytes_ < 192 * 1024)))
            return false;
        const double kbps =
            std::clamp(8.0 * static_cast<double>(bytes_) / std::max(span, 1.0), 1.0, 1.0e9);
        const double old = rate(now);
        // React to a newly discovered faster route more quickly than to
        // short pauses in an otherwise fast transfer.
        rate_ = old == 0 ? kbps : old + (kbps - old) * (kbps > old ? 0.5 : 0.2);
        sampled_ = now;
        bytes_ = 0;
        return true;
    }
    unsigned rate(Time now) const {
        return now - sampled_ < Millis{30000} ? static_cast<unsigned>(rate_) : 0;
    }

private:
    Time start_{}, last_{}, sampled_{};
    std::uint64_t bytes_{};
    double rate_{};
};
} // namespace flayer
