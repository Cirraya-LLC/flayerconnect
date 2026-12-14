#include "quota.hpp"

#include "keys.hpp"

#include <fcntl.h>
#include <net/if.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <net/route.h>
#include <sys/sysctl.h>
#endif

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace flayer {
std::int64_t quota_next_reset(std::int64_t now, unsigned day, int offset) {
    using namespace std::chrono;
    if (!day)
        return 0;
    const auto local = sys_seconds{seconds{now}} + minutes{offset};
    const year_month_day date{floor<days>(local)};
    const auto boundary = [day](year_month month) {
        const year_month_day_last end{month / last};
        return sys_days{month / std::min(std::chrono::day{day}, end.day())};
    };
    auto month = date.year() / date.month();
    auto next = boundary(month);
    if (next <= local)
        next = boundary(month + months{1});
    return duration_cast<seconds>((next - minutes{offset}).time_since_epoch()).count();
}

namespace {
using Bytes = std::uint64_t;
using Error = std::runtime_error;
constexpr Bytes stop = Bytes{1} << 63, editing = stop >> 1, offline = stop >> 2,
                max_bytes = (Bytes{1} << 53) - 1;
// Include a generation in the same CAS as the byte count. An edit or
// rollover can leave the same byte count under a different ceiling.
constexpr Bytes tag(Bytes revision) {
    return (revision & 255U) << 53;
}
constexpr Bytes magic = 0x3141544f55514346; // Local binary state, version 1.
constexpr unsigned out = 1, in = 2, both = 3;
struct Counters {
    Bytes tx = 0, rx = 0, boot = 0;
};
struct Profile {
    Bytes limit = 0, reserve = 0;
    std::int64_t next = 0;
    std::uint32_t direction = both, day = 1;
    std::int32_t offset = 0;
    char device[32]{};
};
struct Disk {
    Bytes signature = magic;
    alignas(8) Bytes revision = 1, meter = 0;
    Profile profile{};
    Counters baseline{};
};
static_assert(std::atomic_ref<Bytes>::is_always_lock_free);
static_assert(std::is_trivially_copyable_v<Disk>);

struct Lock {
    int fd;
    explicit Lock(int descriptor) : fd(descriptor) {
        while (flock(fd, LOCK_EX) < 0)
            if (errno != EINTR)
                throw Error("cannot lock local quota");
    }
    ~Lock() { flock(fd, LOCK_UN); }
};

bool valid_device(std::string_view name) {
    return name.size() < IFNAMSIZ && name.size() < sizeof(Profile::device) &&
           name.find_first_not_of(
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:") ==
               std::string_view::npos;
}
void validate(const Profile& p) {
    if (!p.limit || p.limit > max_bytes || p.reserve >= p.limit || p.day > 31 || p.offset < -720 ||
        p.offset > 840 || p.direction < out || p.direction > both ||
        p.device[sizeof(p.device) - 1] || !valid_device(p.device) ||
        (p.day ? (p.next <= 0) : p.next != 0))
        throw Error("invalid quota (require 0 <= reserve < limit, day 0..31, UTC -12:00..+14:00)");
}

std::optional<Counters> sample(const char* device) {
#ifdef __APPLE__
    const auto index = if_nametoindex(device);
    if (!index)
        return {};
    int mib[] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, static_cast<int>(index)};
    size_t size = 0;
    if (sysctl(mib, 6, nullptr, &size, nullptr, 0) != 0)
        return {};
    std::vector<unsigned char> data(size);
    if (sysctl(mib, 6, data.data(), &size, nullptr, 0) != 0)
        return {};
    int boot_mib[] = {CTL_KERN, KERN_BOOTTIME};
    timeval boot{};
    size_t len = sizeof(boot);
    if (sysctl(boot_mib, 2, &boot, &len, nullptr, 0) != 0)
        return {};
    for (size_t pos = 0; pos + 4 <= size;) {
        if_msghdr2 msg{};
        std::memcpy(&msg, data.data() + pos, std::min(sizeof(msg), size - pos));
        if (msg.ifm_msglen < 4 || msg.ifm_msglen > size - pos)
            return {};
        if (msg.ifm_type == RTM_IFINFO2 && msg.ifm_msglen >= sizeof(msg) && msg.ifm_index == index)
            return Counters{msg.ifm_data.ifi_obytes, msg.ifm_data.ifi_ibytes,
                            (static_cast<Bytes>(boot.tv_sec) << 32) | index};
        pos += msg.ifm_msglen;
    }
#elif defined(__linux__)
    const auto index = if_nametoindex(device);
    if (!index)
        return {};
    std::ifstream net("/proc/net/dev");
    for (std::string line; std::getline(net, line);) {
        const auto sep = line.rfind(':');
        if (sep == std::string::npos)
            continue;
        const auto pos = line.find_first_not_of(" \t");
        if (pos >= sep || line.substr(pos, sep - pos) != device)
            continue;
        std::istringstream fields(line.substr(sep + 1));
        std::array<Bytes, 9> values{};
        for (auto& v : values)
            if (!(fields >> v))
                return {};
        std::ifstream stats("/proc/stat");
        for (std::string item; std::getline(stats, item);) {
            Bytes boot = 0;
            if (item.starts_with("btime ") && (std::istringstream(item.substr(6)) >> boot))
                return Counters{values[8], values[0], (boot << 32) | index};
        }
    }
#endif
    return {};
}

Bytes add(Bytes a, Bytes b) {
    return a + std::min(b, max_bytes - a);
}
Bytes parse_number(std::string_view value, Bytes upper) {
    Bytes n = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), n);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || n > upper)
        throw Error("invalid quota number");
    return n;
}
Bytes amount(std::string_view value) {
    const auto end = value.find_first_not_of("0123456789");
    const auto suffix = end == value.npos ? std::string_view{} : value.substr(end);
    Bytes factor = 1;
    if (!suffix.empty() && suffix != "B") {
        const auto pos = std::string_view("KMGTP").find(suffix.front());
        const auto tail = suffix.substr(1);
        if (pos == suffix.npos || (tail != "B" && tail != "iB"))
            throw Error("expected bytes or a unit such as MB, GiB or TB");
        for (size_t i = 0; i <= pos; ++i)
            factor *= tail == "B" ? 1000U : 1024U;
    }
    return factor * parse_number(value.substr(0, end), max_bytes / factor);
}
int utc_offset(std::string_view value) {
    if (value.size() != 6 || (value[0] != '+' && value[0] != '-') || value[3] != ':')
        throw Error("enter a fixed UTC offset, e.g. +08:00");
    int minutes = static_cast<int>(parse_number(value.substr(1, 2), 14) * 60 +
                                   parse_number(value.substr(4), 59));
    return value[0] == '+' ? minutes : -minutes;
}
struct Changes {
    std::optional<Bytes> limit, reserve, used, expected;
    std::optional<unsigned> day, direction;
    std::optional<int> offset;
    std::optional<std::string> device;
    void set(std::string_view option, std::string_view value) {
        if (option == "--limit")
            limit = amount(value);
        else if (option == "--expect-revision")
            expected = parse_number(value, max_bytes);
        else if (option == "--reserve")
            reserve = amount(value);
        else if (option == "--used")
            used = amount(value);
        else if (option == "--day")
            day = static_cast<unsigned>(parse_number(value, 31));
        else if (option == "--utc-offset")
            offset = utc_offset(value);
        else if (option == "--interface" && !value.empty() && valid_device(value))
            device = value == "-" ? "" : value;
        else if (option == "--direction" && (value == "tx" || value == "rx" || value == "both"))
            direction = value == "tx" ? out : value == "rx" ? in : both;
        else
            throw Error("invalid quota option or value");
    }
    Profile apply(Profile p, std::int64_t now) const {
        if (limit)
            p.limit = *limit;
        if (reserve)
            p.reserve = *reserve;
        if (day)
            p.day = *day;
        if (offset)
            p.offset = *offset;
        if (direction)
            p.direction = *direction;
        if (device) {
            std::memset(p.device, 0, sizeof(p.device));
            std::memcpy(p.device, device->data(), device->size());
        }
        if (!p.next || day || offset)
            p.next = quota_next_reset(now, p.day, p.offset);
        validate(p);
        return p;
    }
};

Bytes flags(const Profile& profile, Bytes used) {
    return used >= profile.limit - profile.reserve ? stop : 0;
}
Counters initial(const Profile& p) {
    if (!*p.device)
        return {};
    const auto reading = sample(p.device);
    if (!reading)
        throw Error("cannot read quota interface counters");
    return *reading;
}
bool valid_file(const struct stat& s) {
    return S_ISREG(s.st_mode) && s.st_uid == geteuid() && s.st_nlink == 1 &&
           (s.st_mode & 0777) == 0600 && s.st_size == sizeof(Disk);
}
} // namespace

struct Quota::Impl {
    std::filesystem::path path;
    int fd = -1;
    Disk* state = nullptr;
    struct stat original{};
    Profile profile{};
    Bytes revision = 0, claim_revision = 0, claimed = 0;
    std::int64_t checked = 0;
    Time sampled{};
    Bytes activity = 0;
    bool failed = false;
    std::atomic_ref<Bytes> meter() const { return std::atomic_ref<Bytes>(state->meter); }
    std::atomic_ref<Bytes> version() const { return std::atomic_ref<Bytes>(state->revision); }
    ~Impl() {
        if (state)
            munmap(state, sizeof(Disk));
        if (fd >= 0)
            close(fd);
    }
    void open_file(const std::filesystem::path& file) {
        path = file;
        fd = ::open(file.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0 || fstat(fd, &original) < 0 || !valid_file(original))
            throw Error("expected an existing private local quota file (mode 0600)");
        auto* mapped = mmap(nullptr, sizeof(Disk), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (mapped == MAP_FAILED)
            throw Error("cannot map local quota");
        state = static_cast<Disk*>(mapped);
        Lock lock(fd);
        validate_file();
        profile = state->profile;
        revision = version().load();
    }
    void validate_file() const {
        struct stat current{};
        if (lstat(path.c_str(), &current) < 0 || !valid_file(current) ||
            original.st_dev != current.st_dev || original.st_ino != current.st_ino ||
            state->signature != magic || !version().load() || (meter().load() & editing))
            throw Error("quota file missing, replaced or incomplete");
        if ((meter().load() & (offline - 1) & ~max_bytes) != tag(version().load()))
            throw Error("inconsistent quota revision");
        validate(state->profile);
    }

    // Only slow operations use a file lock. The counter stays live while
    // reading the NIC. Freeze it briefly to commit a new policy or period.
    void sync(std::int64_t now, const Changes* changes = nullptr) {
        Lock lock(fd);
        validate_file();
        auto p = state->profile;
        auto base = state->baseline;
        const bool renew = p.next && now >= p.next;
        if (changes && changes->expected && (*changes->expected != version().load() || renew))
            throw Error("quota settings or billing cycle changed");
        Counters reading{};
        bool missing = false;
        if (*p.device) {
            const auto current = sample(p.device);
            if (current)
                reading = *current;
            else
                missing = true;
        }
        if (renew)
            p.next = quota_next_reset(now, p.day, p.offset);
        const auto updated = changes ? changes->apply(p, now) : p;
        const bool switch_device = std::strcmp(p.device, updated.device) != 0;
        if (changes && missing && !switch_device)
            throw Error("cannot read quota interface counters");
        const auto replacement = switch_device ? initial(updated) : Counters{};
        if (changes || renew || *p.device) {
            const auto previous = meter().fetch_or(editing);
            auto used = renew ? 0 : (previous & max_bytes);
            if (*p.device && !missing) {
                // Deltas during downtime belong to the current period if
                // the previous period ended while the sampler was stopped.
                auto delta = [&](Bytes before, Bytes current) {
                    return base.boot != reading.boot || current < before ? current
                                                                         : current - before;
                };
                if (p.direction & out)
                    used = add(used, delta(base.tx, reading.tx));
                if (p.direction & in)
                    used = add(used, delta(base.rx, reading.rx));
                base = reading;
            }
            if (changes && changes->used)
                used = *changes->used;
            if (switch_device)
                base = replacement;
            auto status = flags(updated, used);
            if (missing && !switch_device)
                status |= offline;
            if (!renew && (previous & stop) &&
                (!changes ||
                 (!changes->used && updated.limit - updated.reserve <= p.limit - p.reserve &&
                  !switch_device && updated.direction == p.direction)))
                status |= stop;
            state->baseline = base;
            state->profile = updated;
            if (changes || renew)
                version().fetch_add(1);
            meter().store(used | status | tag(version().load()));
        }
        if ((changes || renew) && msync(state, sizeof(Disk), MS_SYNC) < 0)
            throw Error("cannot persist quota");
        profile = updated;
        revision = version().load();
        checked = now;
        sampled = Clock::now();
        activity = 0;
        failed = false;
    }
    void refresh(std::int64_t now, bool force = false) {
        if (!force && now == checked &&
            (failed || (version().load() == revision && !(meter().load() & editing))))
            return;
        try {
            sync(now);
        } catch (const std::exception&) {
            checked = now;
            failed = true;
        }
    }
    // Traffic on the bound links is a hint for *when* to read the NIC.
    // It never increments the NIC counter. Normal operation samples about
    // once per second. Approach the cutoff in progressively shorter steps.
    bool resample(Bytes bytes, Bytes remaining) const {
        if (!bytes)
            return false;
        const bool burst = add(activity, bytes) >= remaining / 4;
        if (!burst && remaining > 64 * 1024 * 1024)
            return false;
        const auto elapsed = Clock::now() - sampled;
        if (burst)
            return elapsed >= Millis{1} || activity >= 65536;
        return elapsed >= (remaining > 1024 * 1024 ? Millis{100} : Millis{5});
    }
    bool charge(Bytes tx, Bytes rx, bool commit) {
        bool sampled_now = false;
        for (;;) {
            refresh(std::time(nullptr));
            if (failed)
                return false;
            auto observed = meter().load();
            if ((observed & editing) || version().load() != revision)
                continue;
            if (observed & (stop | offline))
                return false;
            const auto sent = (profile.direction & out) ? tx : 0;
            const auto cap = profile.limit - profile.reserve;
            if (*profile.device) {
                const auto remaining = cap - std::min(cap, observed & max_bytes);
                const auto bytes = add(tx, rx);
                if (!sampled_now && (sent > remaining || resample(bytes, remaining))) {
                    refresh(std::time(nullptr), true);
                    sampled_now = true;
                    continue;
                }
                if (sent > remaining) {
                    if (meter().compare_exchange_weak(observed, observed | stop))
                        return false;
                    continue;
                }
                if (commit)
                    activity = add(activity, bytes);
                return true;
            }
            const auto received = (profile.direction & in) ? rx : 0;
            const auto used = add(observed & max_bytes, received);
            const bool allowed = used < cap && sent <= cap - used;
            if (allowed && !commit)
                return true;
            const auto next = allowed ? used + sent : used;
            const auto value = next | tag(revision) | ((!allowed || next >= cap) ? stop : 0);
            if (value != observed && !meter().compare_exchange_weak(observed, value))
                continue;
            if (allowed && commit && sent) {
                claimed = sent;
                claim_revision = revision;
            }
            // RX has already arrived. Deliver the last accepted inbound
            // frame to the local application; no further TX is permitted.
            return allowed || (!tx && received);
        }
    }
};

Quota::Quota(const std::filesystem::path& file) : impl_(std::make_unique<Impl>()) {
    impl_->open_file(file);
}
Quota::~Quota() = default;
bool Quota::fits(Bytes tx) {
    return impl_->charge(tx, 0, false);
}
bool Quota::available() {
    return fits(0);
}
void Quota::refresh(std::int64_t now) {
    impl_->refresh(now);
}
bool Quota::spend(Bytes tx, Bytes rx) {
    impl_->claimed = 0;
    return impl_->charge(tx, rx, true);
}
void Quota::refund(Bytes tx) {
    if (!tx || impl_->claimed != tx)
        return;
    impl_->claimed = 0;
    auto previous = impl_->meter().load();
    while (!(previous & editing) && impl_->version().load() == impl_->claim_revision &&
           (previous & max_bytes) >= tx) {
        if (impl_->meter().compare_exchange_weak(previous, ((previous & max_bytes) - tx) |
                                                               tag(impl_->claim_revision)))
            return;
    }
}
void Quota::report(std::ostream& output, Mask paths, bool detail) {
    auto& q = *impl_;
    q.refresh(std::time(nullptr));
    const auto& p = q.profile;
    auto raw = q.failed ? offline : q.meter().load();
    const auto used = raw & max_bytes;
    const auto cap = p.limit - p.reserve;
    output << "quota";
    if (paths)
        output << " paths=" << paths;
    output << " limit=" << p.limit << " used=" << used << " reserve=" << p.reserve
           << " remaining=" << (cap - std::min(cap, used))
           << " blocked=" << bool(raw & (offline | stop | editing))
           << " unavailable=" << bool(raw & (offline | editing)) << " direction="
           << (p.direction == out  ? "tx"
               : p.direction == in ? "rx"
                                   : "both")
           << " day=" << p.day << " offset=" << p.offset << " next_reset=" << p.next
           << " source=" << (*p.device ? "interface" : "paths");
    if (detail)
        output << " revision=" << q.revision;
    if (detail && *p.device)
        output << " interface=" << p.device;
    output << '\n';
}

Quotas::Quotas(const std::vector<QuotaBinding>& bindings) {
    for (const auto& b : bindings) {
        auto& [mask, q] = groups_.emplace_back(b.paths, std::make_unique<Quota>(b.file));
        for (unsigned i = 0; i < max_paths; ++i)
            if (mask & (Mask{1} << i))
                by_path_[i] = q.get();
    }
}
void Quotas::report(std::ostream& output) const {
    for (const auto& [mask, q] : groups_)
        q->report(output, mask);
}

int quota_command(int argc, char** argv) {
    constexpr auto usage =
        "quota create FILE LIMIT | update FILE [--limit SIZE] | show FILE\n"
        "  [--used SIZE] [--reserve SIZE] [--direction tx|rx|both] [--day 0..31]\n"
        "  [--utc-offset +08:00] [--interface NAME|-]    SIZE = bytes, GB, GiB, TB ...";
    if (argc < 4)
        throw Error(usage);
    const std::string_view mode(argv[2]);
    const bool create = mode == "create";
    if ((mode == "show" && argc != 4) || (create && argc < 5) || (mode == "update" && argc < 6) ||
        (!create && mode != "show" && mode != "update"))
        throw Error(usage);
    Changes changes;
    std::set<std::string_view> options;
    if (create) {
        changes.set("--limit", argv[4]);
        options.emplace("--limit");
    }
    for (int i = create ? 5 : 4; i < argc; i += 2) {
        if (i + 1 >= argc || !options.emplace(argv[i]).second)
            throw Error(usage);
        changes.set(argv[i], argv[i + 1]);
    }
    if (changes.expected && mode != "update")
        throw Error(usage);
    const auto now = std::time(nullptr);
    if (create) {
        Disk data{};
        data.profile = changes.apply({}, now);
        data.baseline = initial(data.profile);
        auto used = changes.used.value_or(0);
        data.meter = used | flags(data.profile, used) | tag(data.revision);
        create_private_file(argv[3], {reinterpret_cast<const unsigned char*>(&data), sizeof(data)});
    }
    Quota q(argv[3]);
    if (mode == "update")
        q.impl_->sync(now, &changes);
    q.report(std::cout, 0, true);
    return 0;
}
} // namespace flayer
