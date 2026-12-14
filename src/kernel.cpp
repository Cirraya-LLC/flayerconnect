#include "kernel.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>

#ifdef FLAYER_HAVE_BPF
#include "bpf/observations.h"
#include "observe.bpf.inc"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <net/if.h>
#include <sodium.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <system_error>
#endif

namespace flayer {
#ifdef FLAYER_HAVE_BPF
namespace {
static_assert(FC_PATHS == max_paths);
[[noreturn]] void unavailable(const char* why) {
    throw std::system_error(errno ? errno : EIO, std::generic_category(), why);
}

std::filesystem::path own_group() {
    std::ifstream file("/proc/self/cgroup");
    for (std::string line; std::getline(file, line);) {
        if (!line.starts_with("0::/"))
            continue;
        const std::filesystem::path relative(line.substr(4));
        if (relative.is_absolute())
            break;
        for (const auto& part : relative)
            if (part == "..")
                throw std::runtime_error("cgroup namespace is outside its mount");
        return std::filesystem::path("/sys/fs/cgroup") / relative;
    }
    throw std::runtime_error("cgroup v2 unavailable");
}

bool join_group(const std::filesystem::path& group) {
    const int fd = open((group / "cgroup.procs").c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    const bool ok = write(fd, "0", 1) == 1;
    close(fd);
    return ok;
}

__u64 cookie_of(int fd) {
    __u64 value{};
    socklen_t size = sizeof(value);
    if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &value, &size) || size != sizeof(value))
        return 0;
    return value;
}
} // namespace
#endif

struct Kernel::State {
#ifdef FLAYER_HAVE_BPF
    bpf_object* object{};
    std::array<int, 3> links{-1, -1, -1};
    int directory = -1, samples = -1, paths = -1, totals = -1, meters = -1;
    std::filesystem::path parent, group;
    bool owned = false, joined = false, strict = false;
    std::array<__u64, FC_PATHS + 1> tagged{};
    std::map<std::array<unsigned char, 17>, std::size_t> aliases;

    ~State() {
        for (int fd : links)
            if (fd >= 0)
                close(fd);
        if (directory >= 0)
            close(directory);
        if (object)
            bpf_object__close(object);
        if (joined && !join_group(parent))
            std::cerr << "kernel-cleanup cannot leave private cgroup\n";
        if (owned && rmdir(group.c_str()) && errno != ENOENT)
            std::cerr << "kernel-cleanup private cgroup retained\n";
    }

    int map(const char* name) const {
        const int fd = bpf_object__find_map_fd_by_name(object, name);
        if (fd < 0)
            unavailable("missing kernel map");
        return fd;
    }

    void attach(bool required) {
        strict = required;
        parent = own_group();
        group = parent /
                ("flayer." + std::to_string(getpid()) + "." + std::to_string(randombytes_random()));
        if (mkdir(group.c_str(), 0700))
            unavailable("create private cgroup");
        owned = true;
        directory = open(group.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
        if (directory < 0)
            unavailable("open private cgroup");
        object = bpf_object__open_mem(observe_bpf, sizeof observe_bpf, nullptr);
        if (!object)
            unavailable("open observation programs");
        if (bpf_object__load(object))
            unavailable("load observation programs");
        samples = map("samples");
        paths = map("paths");
        totals = map("usage");
        meters = map("meters");
        const char* names[] = {"connection", "packet_in", "packet_out"};
        const bpf_attach_type types[] = {BPF_CGROUP_SOCK_OPS, BPF_CGROUP_INET_INGRESS,
                                         BPF_CGROUP_INET_EGRESS};
        for (unsigned i = 0; i < links.size(); ++i) {
            auto* program = bpf_object__find_program_by_name(object, names[i]);
            if (!program)
                unavailable("missing observation program");
            // Require real kernel links: process exit, including SIGKILL,
            // must unhook all three programs without a cleanup utility.
            links[i] = bpf_link_create(bpf_program__fd(program), directory, types[i], nullptr);
            if (links[i] < 0)
                unavailable("attach private kernel link");
        }
        if (!join_group(group))
            unavailable("enter private cgroup");
        joined = true;
    }

    std::optional<ConnectionSample> read_sample(__u64 cookie) const {
        fc_tcp_quality value{};
        if (!cookie || bpf_map_lookup_elem(samples, &cookie, &value) || !value.smoothed_us)
            return {};
        return ConnectionSample{value.smoothed_us / 1000.0, value.retransmits, value.timeouts,
                                value.events, cookie};
    }
    void report(std::ostream& out) {
        fc_traffic_key previous{}, next{};
        unsigned rows = 0;
        // No remote addresses, payloads or literal local IPs in status logs.
        // The alias remains stable within this process.
        while (rows < FC_METER_ROWS &&
               !bpf_map_get_next_key(meters, rows ? &previous : nullptr, &next)) {
            previous = next;
            ++rows;
            fc_l3 data{};
            if (bpf_map_lookup_elem(meters, &next, &data))
                continue;
            std::array<unsigned char, 17> ip{};
            ip[0] = next.family;
            std::copy_n(next.local, 16, ip.begin() + 1);
            auto number = aliases.try_emplace(ip, aliases.size() + 1).first->second;
            char device[IF_NAMESIZE]{};
            out << "kernel-meter id=" << next.path << " ifindex=" << next.device
                << " device=" << (if_indextoname(next.device, device) ? device : "unknown")
                << " family=" << +next.family << " local=ip" << number << " port=" << next.port
                << " proto=" << +next.proto << " tx=" << data.tx_bytes << " rx=" << data.rx_bytes
                << " tx_packets=" << data.tx_packets << " rx_packets=" << data.rx_packets << '\n';
        }
        out << "kernel active=1 rows=" << rows << " full=" << (rows == FC_METER_ROWS) << '\n';
    }
#endif
};
Kernel::State* Kernel::current_ = nullptr;
bool Kernel::active() {
    return current_ != nullptr;
}
Kernel::Kernel(const Config& config) {
    if (config.kernel == KernelMode::off)
        return;
    try {
#ifdef FLAYER_HAVE_BPF
        state_ = std::make_unique<State>();
        state_->attach(config.kernel == KernelMode::required);
        current_ = state_.get();
        std::cout << "kernel active=1 scope=process\n";
#else
        throw std::runtime_error("Linux eBPF support not built");
#endif
    } catch (const std::exception& error) {
        state_.reset();
        if (config.kernel == KernelMode::required)
            throw;
        std::cerr << "kernel-fallback " << error.what() << '\n';
    }
}
Kernel::~Kernel() {
    current_ = nullptr;
}
void Kernel::capabilities(std::ostream& out) {
#ifdef FLAYER_HAVE_BPF
    out << "kernel built=1 xdp=1 cgroup2="
        << (access("/sys/fs/cgroup/cgroup.controllers", F_OK) == 0)
        << " libbpf=" << libbpf_version_string() << " scope=process\n";
#else
    out << "kernel built=0 xdp=0 scope=portable\n";
#endif
}

void Kernel::report(std::ostream& out) const {
#ifdef FLAYER_HAVE_BPF
    if (state_)
        state_->report(out);
#else
    (void)out;
#endif
}
void Kernel::tag(int fd, PathId id) {
#ifdef FLAYER_HAVE_BPF
    if (!current_ || !bit(id))
        return;
    const auto cookie = cookie_of(fd);
    const __u32 path = id;
    if (!cookie || bpf_map_update_elem(current_->paths, &cookie, &path, BPF_ANY)) {
        if (current_->strict)
            unavailable("tag tunnel socket");
        return;
    }
    current_->tagged[id] = cookie;
#else
    (void)fd;
    (void)id;
#endif
}
std::optional<ConnectionSample> Kernel::path_sample(PathId id) {
#ifdef FLAYER_HAVE_BPF
    if (current_ && bit(id))
        return current_->read_sample(current_->tagged[id]);
#else
    (void)id;
#endif
    return {};
}
std::optional<ConnectionSample> Kernel::sample(int fd) {
#ifdef FLAYER_HAVE_BPF
    if (current_)
        return current_->read_sample(cookie_of(fd));
#else
    (void)fd;
#endif
    return {};
}
std::optional<KernelUsage> Kernel::usage(PathId id) {
#ifdef FLAYER_HAVE_BPF
    if (current_ && bit(id)) {
        const __u32 key = id;
        fc_l3 data{};
        if (!bpf_map_lookup_elem(current_->totals, &key, &data))
            return KernelUsage{data.tx_bytes, data.rx_bytes, data.tx_headers, data.rx_headers};
        if (current_->strict)
            unavailable("read tunnel traffic");
    }
#else
    (void)id;
#endif
    return {};
}
} // namespace flayer
