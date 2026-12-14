#ifndef FLAYER_UDP_BATCH_H
#define FLAYER_UDP_BATCH_H
#include <stdint.h>

typedef struct {
    uint64_t packets;
    uint64_t rejected;
    uint64_t bytes;
    uint64_t failed;
    uint64_t batches;
    unsigned peak;
} fc_udp_stats;

#if defined(FLAYER_BATCH_UDP)
#include <stddef.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct fc_udp_batch fc_udp_batch;
typedef enum { FC_UDP_WAIT, FC_UDP_MORE, FC_UDP_FALLBACK } fc_udp_result;
unsigned fc_udp_capacity(void);
fc_udp_batch* fc_udp_prepare(size_t minimum, size_t maximum);
void fc_udp_destroy(fc_udp_batch* batch);
fc_udp_result fc_udp_pump(fc_udp_batch* batch, int fd, int enabled, const struct sockaddr* left,
                          const struct sockaddr* right, fc_udp_stats* stats);

#ifdef __cplusplus
}
#endif
#else
static inline unsigned fc_udp_capacity(void) {
    return 1;
}
#endif
#endif
