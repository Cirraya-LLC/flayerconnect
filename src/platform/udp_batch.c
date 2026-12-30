#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "udp_batch.h"
#include "routing/fast.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

enum { max_batch = 32, alignment = 64 };

struct fc_udp_batch {
    unsigned count;
    size_t minimum, maximum;
    struct sockaddr_storage from[max_batch];
    struct iovec buffers[max_batch];
    struct mmsghdr input[max_batch], output[max_batch];
    _Alignas(alignment) unsigned char data[];
};

unsigned fc_udp_capacity(void) {
    const unsigned packets = 2 * fc_runtime()->buffers;
    return packets <= max_batch ? packets : max_batch;
}

fc_udp_batch* fc_udp_prepare(size_t minimum, size_t maximum) {
    if (!minimum || maximum < minimum || maximum > 65535)
        return NULL;
    const unsigned count = fc_udp_capacity();
    const size_t stride = (maximum + alignment - 1) / alignment * alignment;
    void* storage;
    if (posix_memalign(&storage, alignment, sizeof(fc_udp_batch) + count * stride))
        return NULL;
    fc_udp_batch* b = storage;
    memset(b, 0, sizeof(*b));
    b->count = count;
    b->minimum = minimum;
    b->maximum = maximum;
    for (unsigned i = 0; i < count; ++i) {
        b->buffers[i].iov_base = b->data + i * stride;
        b->buffers[i].iov_len = maximum;
        struct msghdr* in = &b->input[i].msg_hdr;
        in->msg_name = &b->from[i];
        in->msg_namelen = sizeof(b->from[i]);
        in->msg_iov = &b->buffers[i];
        in->msg_iovlen = 1;
        b->output[i].msg_hdr.msg_iovlen = 1;
    }
    return b;
}

void fc_udp_destroy(fc_udp_batch* batch) {
    free(batch);
}

// Compare exactly the tuple used by the portable transport, ignoring
// sockaddr padding and IPv6 flow labels. Never trust a truncated address.
static int matches(const struct sockaddr_storage* from, socklen_t len,
                   const struct sockaddr* peer) {
    if (from->ss_family != peer->sa_family)
        return 0;
    if (peer->sa_family == AF_INET && len == sizeof(struct sockaddr_in)) {
        const struct sockaddr_in* a = (const struct sockaddr_in*)from;
        const struct sockaddr_in* b = (const struct sockaddr_in*)peer;
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    if (peer->sa_family == AF_INET6 && len == sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6* a = (const struct sockaddr_in6*)from;
        const struct sockaddr_in6* b = (const struct sockaddr_in6*)peer;
        return a->sin6_port == b->sin6_port && a->sin6_scope_id == b->sin6_scope_id &&
               !memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr));
    }
    return 0;
}

static int unavailable(void) {
    return errno == ENOSYS || errno == EPERM || errno == EOPNOTSUPP;
}

// The event loop calls this only for a readable, nonblocking UDP socket.
// Process one bounded burst, then yield even when traffic is continuous.
fc_udp_result fc_udp_pump(fc_udp_batch* b, int fd, int enabled, const struct sockaddr* left,
                          const struct sockaddr* right, fc_udp_stats* stats) {
    const int got = recvmmsg(fd, b->input, b->count, MSG_DONTWAIT, NULL);
    if (got < 0)
        return unavailable() ? FC_UDP_FALLBACK : FC_UDP_WAIT;
    if (!got)
        return FC_UDP_WAIT;
    const unsigned n = (unsigned)got;
    ++stats->batches;
    if (n > stats->peak)
        stats->peak = n;

    unsigned count = 0;
    for (unsigned i = 0; i < n; ++i) {
        struct msghdr* in = &b->input[i].msg_hdr;
        const unsigned size = b->input[i].msg_len;
        const socklen_t len = in->msg_namelen;
        in->msg_namelen = sizeof(b->from[i]);
        const struct sockaddr* to = NULL;
        if (enabled && !(in->msg_flags & MSG_TRUNC) && size >= b->minimum && size <= b->maximum) {
            if (matches(&b->from[i], len, left))
                to = right;
            else if (matches(&b->from[i], len, right))
                to = left;
        }
        if (!to) {
            ++stats->rejected;
            continue;
        }
        // Compact descriptors only. The original datagram stays in place
        // until every synchronous send attempt for this batch has finished.
        struct msghdr* out = &b->output[count++].msg_hdr;
        out->msg_name = (void*)to;
        out->msg_namelen =
            to->sa_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        b->buffers[i].iov_len = size;
        out->msg_iov = &b->buffers[i];
    }
    fc_udp_result result = n == b->count ? FC_UDP_MORE : FC_UDP_WAIT;
    if (!count)
        return result;
    const int sent = sendmmsg(fd, b->output, count, MSG_DONTWAIT);
    if (sent < 0 && unavailable())
        result = FC_UDP_FALLBACK;
    // A short send commits the prefix. Try only the remaining datagrams
    // individually, so an error on one peer cannot discard the opposite leg.
    for (unsigned i = 0; i < count; ++i) {
        struct msghdr* out = &b->output[i].msg_hdr;
        const size_t length = out->msg_iov->iov_len;
        const ssize_t sent_bytes =
            (int)i < sent ? (ssize_t)b->output[i].msg_len : sendmsg(fd, out, MSG_DONTWAIT);
        if (sent_bytes == (ssize_t)length) {
            ++stats->packets;
            stats->bytes += length;
        } else
            ++stats->failed;
        out->msg_iov->iov_len = b->maximum;
    }
    return result;
}
