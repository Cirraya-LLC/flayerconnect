#pragma once

#include "routing/routing.hpp"

#include <algorithm>
#include <cstddef>

namespace flayer {

// The sender and receiver each keep one bounded sequence space per stream.
// Counts are in logical records. Replicas and repairs consume no extra slots.
class TcpWindow {
public:
    static constexpr std::size_t initial = 16, maximum = 4096;

    std::size_t size() const { return size_; }
    unsigned cuts() const { return cuts_; }
    Time ready() const { return ready_; }

    // Preserve low latency for a fresh request. After a long idle period the
    // old bandwidth estimate can no longer justify a large initial burst.
    void restart() {
        size_ = initial;
        threshold_ = maximum;
        credit_ = 0;
        baseline_ = round_min_ = Clock::duration::max();
        through_ = round_end_ = 0;
        reset_train();
    }

    // Multiplicative decrease only once for a given flight. A run of gap
    // reports about the same data must not keep halving the next window.
    void loss(std::uint64_t serial, std::uint64_t sent) {
        if (serial <= through_)
            return;
        through_ = sent;
        if (size_ > initial) {
            size_ = std::max(initial, size_ / 2);
            ++cuts_;
        }
        threshold_ = std::max(initial * 2, size_);
        credit_ = 0;
        round_end_ = 0;
        round_min_ = Clock::duration::max();
        reset_train();
    }

    // Only original data with an unambiguous send time may open the window.
    // An application-limited exchange cannot train a bulk sender. Use the
    // smallest ACK delay across a flight to filter isolated scheduling spikes.
    void acknowledge(std::uint64_t ack, std::uint64_t sent, std::size_t flight,
                     Clock::duration delay, std::size_t ceiling) {
        if (ack <= through_ || ceiling == initial || flight * 2 < size_ ||
            delay <= Clock::duration::zero())
            return;
        if (!round_end_)
            round_end_ = sent;
        round_min_ = std::min(round_min_, delay);
        baseline_ = std::min(baseline_, delay);
        if (ack >= round_end_) {
            if (round_min_ > baseline_ + baseline_ / 2 + Millis{5}) {
                // Relearn the baseline after a sustained change in route latency.
                baseline_ = round_min_;
                loss(ack, sent);
                return;
            }
            round_end_ = 0;
            round_min_ = Clock::duration::max();
        }
        if (size_ >= ceiling)
            return;
        // Credit each retired segment once, including cumulative ACKs. The
        // receiver cannot acknowledge unsent data (checked by TcpForwarder).
        const auto retired = flight - static_cast<std::size_t>(sent - ack);
        if (size_ < threshold_) {
            size_ = std::min({size_ + retired, threshold_, ceiling});
        } else {
            credit_ += retired;
            if (credit_ >= size_) {
                credit_ -= size_;
                ++size_;
            }
        }
    }

    // The ACK clock limits total data in flight. Smooth compressed ACKs into
    // small trains at up to twice the measured window per round trip, leaving
    // enough headroom for slow start without a timer per segment.
    void sent(Time now) {
        if (size_ <= initial || baseline_ == Clock::duration::max() || baseline_ < Millis{2})
            return;
        if (burst_++ == 0)
            train_ = now;
        if (burst_ == initial) {
            ready_ = train_ + baseline_ * static_cast<Clock::rep>(initial) /
                                  static_cast<Clock::rep>(size_ * 2);
            burst_ = 0;
        }
    }

private:
    void reset_train() {
        burst_ = 0;
        ready_ = {};
    }
    std::size_t size_{initial}, threshold_{maximum}, credit_{}, burst_{};
    std::uint64_t through_{}, round_end_{};
    Clock::duration baseline_{Clock::duration::max()}, round_min_{Clock::duration::max()};
    Time ready_{}, train_{};
    unsigned cuts_{};
};
} // namespace flayer
