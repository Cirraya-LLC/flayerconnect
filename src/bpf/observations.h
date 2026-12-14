#pragma once
#include <linux/types.h>

struct fc_tcp_quality {
    __u32 smoothed_us;
    __u32 sample_us;
    __u32 retransmits;
    __u32 timeouts;
    __u64 events;
};
struct fc_l3 {
    __u64 tx_bytes;
    __u64 rx_bytes;
    __u64 tx_packets;
    __u64 rx_packets;
    __u64 tx_headers;
    __u64 rx_headers;
};
struct fc_traffic_key {
    __u32 device;
    __u32 path;
    __u8 local[16];
    __u16 port;
    __u8 family;
    __u8 proto;
};
#define FC_PATHS 32
#define FC_METER_ROWS 1024
