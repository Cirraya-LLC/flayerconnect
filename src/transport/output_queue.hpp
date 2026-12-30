#pragma once

#include "security/wire.hpp"

#include <deque>

namespace flayer {
enum class Priority : Byte { normal, interactive, bulk };

// The asynchronous writer keeps front() until completion. Priority changes
// affect only the choice of the next frame.
class OutputQueue {
public:
    static constexpr std::size_t capacity = 1024 * 1024;
    static constexpr std::size_t reserve = 32 * 1024;
    bool empty() const { return bytes_ == 0; }
    std::size_t bytes() const { return bytes_; }

    // Take ownership only on success. The caller can recycle a rejected
    // packet with its original size and storage.
    [[nodiscard]] bool try_push(Bytes& packet, Priority priority) {
        const auto limit = priority == Priority::bulk ? capacity - reserve : capacity;
        if (packet.empty() || packet.size() > limit || bytes_ > limit - packet.size())
            return false;
        const bool fast = priority == Priority::interactive;
        if (empty())
            writing_fast_ = fast;
        bytes_ += packet.size();
        (fast ? fast_ : normal_).push_back(std::move(packet));
        return true;
    }
    const Bytes& front() const { return (writing_fast_ ? fast_ : normal_).front(); }
    Bytes complete() {
        auto& active = writing_fast_ ? fast_ : normal_;
        auto packet = std::move(active.front());
        active.pop_front();
        bytes_ -= packet.size();
        // One ordinary frame after every eight priority writes prevents
        // starvation of the download queue under a busy interactive load.
        if (writing_fast_ && !normal_.empty())
            ++burst_;
        else
            burst_ = 0;
        writing_fast_ = !fast_.empty() && (normal_.empty() || burst_ < 8);
        return packet;
    }

private:
    std::deque<Bytes> fast_, normal_;
    std::size_t bytes_{};
    unsigned burst_{};
    bool writing_fast_{};
};
} // namespace flayer
