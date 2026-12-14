#pragma once
#include <linux/types.h>

// Addresses and ports are in network byte order. Bounds exclude UDP headers.
struct fc_xdp_rule {
    __be32 local, left, right;
    __be16 port, left_port, right_port;
    __u16 minimum, maximum;
};
struct fc_xdp_counts {
    __u64 frames, bytes, route_miss, checksum_miss, forwarding_off;
};
#define FC_XDP_MAX 1200
