#pragma once

#include "routing/routing.hpp"

#include <algorithm>

namespace flayer {
// Feedback may briefly queue after the data has arrived. When even the
// fallback's extra RTT exceeds the full feedback deadline, spend at most
// half of that difference waiting for an ACK. The cap also bounds the
// extra delay on a genuine outage. No extra probes or data copies.
inline Millis feedback_deadline(double rtt_ms, bool udp, double reserve_rtt_ms = 0) {
    const auto base = std::clamp(1.5 * rtt_ms + (udp ? 45.0 : 16.0), 60.0, 4000.0);
    // UDP drops cached data at one second. Never consume the last 50 ms
    // of its replay window with extra grace or shorten a pre-existing wait.
    const double allowance = udp ? std::clamp(950.0 - base, 0.0, 50.0) : 50.0;
    const auto grace = std::clamp((reserve_rtt_ms - rtt_ms - base) / 2, 0.0, allowance);
    return Millis{static_cast<Millis::rep>(std::min(4000.0, base + grace))};
}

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
