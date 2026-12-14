// Only attached to a private leaf cgroup containing this instance of flayer.
// These programs observe socket events and L3 counters. They never deny packets.
#include "observations.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, struct fc_tcp_quality);
} samples SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u32);
} paths SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, FC_PATHS + 1);
    __type(key, __u32);
    __type(value, struct fc_l3);
} usage SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, FC_METER_ROWS);
    __type(key, struct fc_traffic_key);
    __type(value, struct fc_l3);
} meters SEC(".maps");

SEC("sockops")
int connection(struct bpf_sock_ops* ops) {
    const __u32 op = ops->op;
    const __u64 cookie = bpf_get_socket_cookie(ops);
    if (!cookie)
        return 1;
    if (op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB || op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
        struct fc_tcp_quality init = {};
        init.smoothed_us = ops->srtt_us >> 3;
        bpf_map_update_elem(&samples, &cookie, &init, BPF_ANY);
        bpf_sock_ops_cb_flags_set(ops, ops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_RTT_CB_FLAG |
                                           BPF_SOCK_OPS_RETRANS_CB_FLAG | BPF_SOCK_OPS_RTO_CB_FLAG);
        return 1;
    }
    if (op != BPF_SOCK_OPS_RTT_CB && op != BPF_SOCK_OPS_RETRANS_CB && op != BPF_SOCK_OPS_RTO_CB)
        return 1;
    struct fc_tcp_quality* q = bpf_map_lookup_elem(&samples, &cookie);
    if (!q)
        return 1;
    if (op == BPF_SOCK_OPS_RTT_CB)
        q->sample_us = ops->args[0];
    if (op == BPF_SOCK_OPS_RTO_CB)
        q->timeouts++;
    q->smoothed_us = ops->srtt_us >> 3;
    q->retransmits = ops->total_retrans;
    q->events++;
    return 1;
}

static __always_inline void count(struct fc_l3* s, __u32 length, int tx) {
    if (!s)
        return;
    if (tx) {
        __sync_fetch_and_add(&s->tx_bytes, length);
        __sync_fetch_and_add(&s->tx_packets, 1);
    } else {
        __sync_fetch_and_add(&s->rx_bytes, length);
        __sync_fetch_and_add(&s->rx_packets, 1);
    }
}

static __always_inline int observe(struct __sk_buff* skb, int tx) {
    const __u64 cookie = bpf_get_socket_cookie(skb);
    const __u32* path = bpf_map_lookup_elem(&paths, &cookie);
    struct fc_traffic_key k = {};
    k.device = skb->ifindex;
    k.path = path ? *path : 0;
    struct fc_l3* total = bpf_map_lookup_elem(&usage, &k.path);
    count(total, skb->len, tx);
    __u8 ip[40];
    if (bpf_skb_load_bytes(skb, 0, ip, 20))
        return 1;
    k.family = ip[0] >> 4;
    __u32 offset;
    if (k.family == 4) {
        k.proto = ip[9];
        __builtin_memcpy(k.local, ip + (tx ? 12 : 16), 4);
        offset = (ip[0] & 15) * 4;
        if (offset < 20 || (ip[6] & 31) || ip[7])
            offset = 0;
    } else if (k.family == 6) {
        if (bpf_skb_load_bytes(skb, 0, ip, 40))
            return 1;
        k.proto = ip[6];
        __builtin_memcpy(k.local, ip + (tx ? 8 : 24), 16);
        offset = 40;
    } else
        return 1;
    if (offset && (k.proto == 6 || k.proto == 17)) {
        __u16 local = 0;
        if (!bpf_skb_load_bytes(skb, offset + (tx ? 0 : 2), &local, 2))
            k.port = bpf_ntohs(local);
    }
    if (total && offset && k.path) {
        __u32 header = 0;
        if (k.proto == 17)
            header = offset + 8;
        if (k.proto == 6) {
            __u8 data_offset = 0;
            if (!bpf_skb_load_bytes(skb, offset + 12, &data_offset, 1) && data_offset >= 0x50)
                header = offset + (data_offset >> 4) * 4;
        }
        if (header && header <= skb->len) {
            if (tx)
                __sync_fetch_and_add(&total->tx_headers, header);
            else
                __sync_fetch_and_add(&total->rx_headers, header);
        }
    }
    struct fc_l3* s = bpf_map_lookup_elem(&meters, &k);
    if (!s) {
        const struct fc_l3 init = {};
        bpf_map_update_elem(&meters, &k, &init, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&meters, &k);
    }
    count(s, skb->len, tx);
    return 1;
}
SEC("cgroup_skb/ingress") int packet_in(struct __sk_buff* skb) {
    return observe(skb, 0);
}
SEC("cgroup_skb/egress") int packet_out(struct __sk_buff* skb) {
    return observe(skb, 1);
}
char LICENSE[] SEC("license") = "Dual BSD/GPL";
