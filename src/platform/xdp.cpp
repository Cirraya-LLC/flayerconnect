#include "xdp.hpp"
#include "addresses.hpp"
#include "security/wire.hpp"

#include <iostream>
#include <stdexcept>

#ifdef FLAYER_HAVE_BPF
#include "bpf/relay.h"
#include "relay.bpf.inc"

#include <asio/steady_timer.hpp>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <unistd.h>

#include <algorithm>
#include <system_error>
#endif

namespace flayer {
struct XdpRelay::State : std::enable_shared_from_this<State> {
#ifdef FLAYER_HAVE_BPF
    static_assert(max_wire(Protocol::udp) <= FC_XDP_MAX);
    asio::steady_timer timer;
    const std::string device;
    Address local;
    unsigned index{};
    bpf_object* object{};
    int link = -1, counters = -1, lease = -1;

    State(asio::io_context& loop, const Config& cfg)
        : timer(loop), device(cfg.xdp_device), local(cfg.listen.address) {}
    ~State() {
        detach();
        if (object)
            bpf_object__close(object);
    }
    void detach() {
        if (link >= 0) {
            close(link);
            link = -1;
        }
    }
    [[noreturn]] static void fail(const char* operation) {
        throw std::system_error(errno ? errno : EIO, std::generic_category(), operation);
    }
    int map(const char* name) const {
        int fd = bpf_object__find_map_fd_by_name(object, name);
        if (fd < 0)
            fail("XDP map");
        return fd;
    }
    void attach(const Config& config) {
        index = if_nametoindex(device.c_str());
        if (!index || local.is_loopback())
            throw std::runtime_error("no eligible XDP device");
        object = bpf_object__open_mem(relay_bpf, sizeof relay_bpf, nullptr);
        if (!object)
            fail("open XDP program");
        if (bpf_object__load(object))
            fail("load XDP program");
        const fc_xdp_rule rule{htonl(local.to_v4().to_uint()),
                               htonl(config.left.address.to_v4().to_uint()),
                               htonl(config.right.address.to_v4().to_uint()),
                               htons(config.listen.port),
                               htons(config.left.port),
                               htons(config.right.port),
                               overhead,
                               max_wire(Protocol::udp)};
        const __u32 zero = 0;
        if (bpf_map_update_elem(map("rule"), &zero, &rule, BPF_ANY))
            fail("set XDP rule");
        counters = map("counters");
        lease = map("lease");
        renew();
        auto* program = bpf_object__find_program_by_name(object, "fixed_udp");
        if (!program)
            fail("find XDP program");
        // A native bpf_link is exclusive. Never replace another owner's
        // program, enter generic mode or pin a link across process exit.
        bpf_link_create_opts opts{};
        opts.sz = sizeof(opts);
        opts.flags = XDP_FLAGS_DRV_MODE;
        link = bpf_link_create(bpf_program__fd(program), static_cast<int>(index), BPF_XDP, &opts);
        if (link < 0)
            fail("attach native XDP link");
    }
    void renew() {
        if (index != if_nametoindex(device.c_str()) ||
            !std::ranges::any_of(local_addresses(), [&](const LocalAddress& a) {
                return a.device == device && a.address == local;
            }))
            throw std::runtime_error("listening address unavailable on XDP device");
        timespec ts{};
        if (clock_gettime(CLOCK_MONOTONIC, &ts))
            fail("read XDP clock");
        const __u64 expires =
            (static_cast<__u64>(ts.tv_sec) + 2) * 1000000000 + static_cast<__u64>(ts.tv_nsec);
        const __u32 zero = 0;
        if (bpf_map_update_elem(lease, &zero, &expires, BPF_ANY))
            fail("refresh XDP lease");
        timer.expires_after(Millis{500});
        timer.async_wait([weak = weak_from_this()](std::error_code ec) {
            if (ec)
                return;
            if (auto self = weak.lock()) {
                try {
                    self->renew();
                } catch (const std::exception& e) {
                    self->detach();
                    std::cerr << "xdp-fallback " << e.what() << '\n';
                }
            }
        });
    }
    Stats snapshot(Stats total) const {
        const __u32 zero = 0;
        fc_xdp_counts data{};
        if (!bpf_map_lookup_elem(counters, &zero, &data)) {
            total.packets += data.frames;
            total.bytes += data.bytes;
            total.route_miss += data.route_miss;
            total.checksum_miss += data.checksum_miss;
            total.forwarding_off += data.forwarding_off;
        }
        return total;
    }
#endif
};

XdpRelay::XdpRelay(asio::io_context& loop, const Config& config)
    : loop_(loop), requested_(config.xdp != KernelMode::off) {
    configure(config);
}
XdpRelay::~XdpRelay() = default;

void XdpRelay::configure(const Config& config) {
    if (!requested_)
        return;
    if (!config.quotas.empty()) {
#ifdef FLAYER_HAVE_BPF
        if (state_) {
            state_->detach();
            retired_ = state_->snapshot(retired_);
            state_.reset();
        }
#endif
        std::cout << "xdp-fallback quota\n";
        return;
    }
    try {
#ifdef FLAYER_HAVE_BPF
        if (state_ && state_->link >= 0)
            return;
        if (state_)
            retired_ = state_->snapshot(retired_);
        state_ = std::make_shared<State>(loop_, config);
        state_->attach(config);
        std::cout << "xdp active=1 device=" << config.xdp_device << '\n';
#else
        (void)loop_;
        throw std::runtime_error("Linux XDP support not built");
#endif
    } catch (const std::exception& error) {
        state_.reset();
        if (config.xdp == KernelMode::required)
            throw;
        std::cerr << "xdp-fallback " << error.what() << '\n';
    }
}

XdpRelay::Stats XdpRelay::report(std::ostream& out) const {
    bool active = false;
    Stats current = retired_;
#ifdef FLAYER_HAVE_BPF
    if (state_) {
        active = state_->link >= 0;
        current = state_->snapshot(current);
    }
#endif
    if (requested_)
        out << "xdp active=" << active << " packets=" << current.packets
            << " bytes=" << current.bytes << " route_miss=" << current.route_miss
            << " forwarding_off=" << current.forwarding_off
            << " checksum_miss=" << current.checksum_miss << '\n';
    return current;
}
} // namespace flayer
