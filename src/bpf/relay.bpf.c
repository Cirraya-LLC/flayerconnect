// Only accelerate the exact tuple of a single fixed IPv4 relay. No packet
// may be changed before the last possible fallback to the normal UDP socket.
#include "relay.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>

#define ONE_ROW(value_type, name)                                                                  \
    struct {                                                                                       \
        __uint(type, BPF_MAP_TYPE_ARRAY);                                                          \
        __uint(max_entries, 1);                                                                    \
        __type(key, __u32);                                                                        \
        __type(value, value_type);                                                                 \
    } name SEC(".maps")

ONE_ROW(struct fc_xdp_rule, rule);
ONE_ROW(struct fc_xdp_counts, counters);
ONE_ROW(__u64, lease);

static __always_inline __u16 fold(__u32 sum) {
    sum = (sum & 0xffff) + (sum >> 16);
    return (sum & 0xffff) + (sum >> 16);
}
static __always_inline __u32 word(const __u8* p) {
    return ((__u32)p[0] << 8) | p[1];
}
static __always_inline __u32 ip_sum(const struct iphdr* ip) {
    const __u8* p = (const __u8*)ip;
    __u32 sum = 0;
#pragma unroll
    for (unsigned j = 0; j < 20; j += 2)
        sum += word(p + j);
    return sum;
}
static __always_inline __u32 addr_sum(__be32 ip) {
    const __u32 a = bpf_ntohl(ip);
    return (a & 0xffff) + (a >> 16);
}

// Keep clang from strength-reducing the comparison to >= data_end+1.
// The verifier accepts a checked packet pointer, never data_end arithmetic.
static __always_inline int exceeds(__u8* limit, void* end) {
    barrier_var(limit);
    return limit > (__u8*)end;
}

// Sum equal-size blocks first to keep the verifier budget bounded. Payload
// bytes are read only to validate the UDP checksum and are never retained.
static __always_inline __u32 data_sum(__u8* p, void* end, __u32 length) {
    __u32 sum = 0;
#pragma clang loop unroll(disable)
    for (unsigned j = 0; j < FC_XDP_MAX / 16 && length >= 16; j++) {
        if (exceeds(p + 16, end))
            return 0xffffffff;
#pragma unroll
        for (unsigned k = 0; k < 16; k += 2)
            sum += word(p + k);
        p += 16;
        length -= 16;
    }
    if (length >= 16)
        return 0xffffffff;
#pragma clang loop unroll(disable)
    for (unsigned j = 0; j < 8 && length >= 2; j++) {
        if (exceeds(p + 2, end))
            return 0xffffffff;
        sum += word(p);
        p += 2;
        length -= 2;
    }
    if (length) {
        if (exceeds(p + 1, end))
            return 0xffffffff;
        sum += (__u32)p[0] << 8;
    }
    return sum;
}

SEC("xdp")
int fixed_udp(struct xdp_md* ctx) {
    void* end = (void*)(long)ctx->data_end;
    struct ethhdr* eth = (void*)(long)ctx->data;
    struct iphdr* ip = (void*)(eth + 1);
    struct udphdr* udp = (void*)(ip + 1);
    if ((void*)(udp + 1) > end || eth->h_proto != bpf_htons(ETH_P_IP) || *(__u8*)ip != 0x45 ||
        ip->protocol != 17 || !ip->ttl || (ip->frag_off & bpf_htons(0xbfff)))
        return XDP_PASS;
    const __u32 zero = 0;
    const struct fc_xdp_rule* r = bpf_map_lookup_elem(&rule, &zero);
    if (!r || ip->daddr != r->local || udp->dest != r->port)
        return XDP_PASS;
    const __u32 len = bpf_ntohs(udp->len);
    const __u32 frame_len = (__u8*)end - (__u8*)eth;
    if (len < 8 || len > FC_XDP_MAX + 8 || len - 8 < r->minimum || len - 8 > r->maximum ||
        bpf_ntohs(ip->tot_len) != len + 20 || frame_len != len + 34)
        return XDP_PASS;
    __be32 next;
    __be16 port;
    if (ip->saddr == r->left && udp->source == r->left_port) {
        next = r->right;
        port = r->right_port;
    } else if (ip->saddr == r->right && udp->source == r->right_port) {
        next = r->left;
        port = r->left_port;
    } else
        return XDP_PASS;

    const __u64* until = bpf_map_lookup_elem(&lease, &zero);
    if (!until || *until <= bpf_ktime_get_ns())
        return XDP_PASS;
    struct fc_xdp_counts* stats = bpf_map_lookup_elem(&counters, &zero);
    if (!stats)
        return XDP_PASS;
    // Require a route through the incoming device, a usable neighbour and
    // a packet for this device. The kernel handles ARP and any exceptions.
    struct bpf_fib_lookup route = {
        .family = 2,
        .l4_protocol = 17,
        .sport = r->port,
        .dport = port,
        .tot_len = len + 20,
        .ifindex = ctx->ingress_ifindex,
        .ipv4_src = r->local,
        .ipv4_dst = next,
    };
    const long status = bpf_fib_lookup(ctx, &route, sizeof(route), BPF_FIB_LOOKUP_OUTPUT);
    if (status != BPF_FIB_LKUP_RET_SUCCESS || route.ifindex != ctx->ingress_ifindex ||
        __builtin_memcmp(eth->h_dest, route.smac, 6)) {
        __sync_fetch_and_add(&stats->route_miss, 1);
        if (status == BPF_FIB_LKUP_RET_FWD_DISABLED)
            __sync_fetch_and_add(&stats->forwarding_off, 1);
        return XDP_PASS;
    }
    const __u32 payload = data_sum((__u8*)(udp + 1), end, len - 8);
    const __u32 common = 17 + len + len + addr_sum(r->local) + bpf_ntohs(r->port) + payload;
    if (payload == 0xffffffff || fold(ip_sum(ip)) != 0xffff ||
        (udp->check && fold(common + addr_sum(ip->saddr) + bpf_ntohs(udp->source) +
                            bpf_ntohs(udp->check)) != 0xffff)) {
        __sync_fetch_and_add(&stats->checksum_miss, 1);
        return XDP_PASS;
    }
    const __u16 check = ~fold(common + addr_sum(next) + bpf_ntohs(port));
    __builtin_memcpy(eth->h_dest, route.dmac, 6);
    __builtin_memcpy(eth->h_source, route.smac, 6);
    ip->saddr = r->local;
    ip->daddr = next;
    ip->ttl = 64;
    ip->tos = 0;
    ip->id = 0;
    ip->frag_off = bpf_htons(0x4000);
    ip->check = 0;
    ip->check = bpf_htons((__u16)~fold(ip_sum(ip)));
    udp->source = r->port;
    udp->dest = port;
    udp->check = check ? bpf_htons(check) : 0xffff;
    __sync_fetch_and_add(&stats->frames, 1);
    __sync_fetch_and_add(&stats->bytes, len - 8);
    return XDP_TX;
}
char LICENSE[] SEC("license") = "Dual BSD/GPL";
