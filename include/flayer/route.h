#ifndef FLAYER_ROUTE_H
#define FLAYER_ROUTE_H

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define FLAYER_API __attribute__((visibility("default")))
#else
#define FLAYER_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Pure in-process routing. The caller supplies measurements, monotonic time,
 * permissions and quota eligibility. No sockets, threads or timers are started. */
#define FLAYER_ROUTE_ABI 1u
#define FLAYER_MAX_PATHS 32u

typedef struct flayer_table flayer_table;
typedef struct flayer_flow flayer_flow;

enum flayer_result {
    FLAYER_OK = 0,
    FLAYER_NO_ROUTE = 1,
    FLAYER_INVALID = -1,
    FLAYER_NO_MEMORY = -2,
    FLAYER_INTERNAL = -3
};

enum flayer_mode {
    FLAYER_BEST = 1,
    FLAYER_DUPLICATE = 2,
    FLAYER_ADAPTIVE = 3,
    FLAYER_STRIPE = 4,
    FLAYER_ECONOMY = 5,
    FLAYER_AUTO = 6,
    FLAYER_GAME = 7,
    FLAYER_BANDWIDTH = 8,
    FLAYER_STABLE = 9,
    FLAYER_COST = 10
};

enum flayer_demand { FLAYER_INTERACTIVE = 0, FLAYER_BALANCED = 1, FLAYER_BULK = 2 };
enum flayer_flags { FLAYER_UP = 1u, FLAYER_STANDBY = 2u };

typedef struct flayer_path {
    uint32_t id;     /* 1..32, unique per table */
    uint32_t domain; /* equal IDs share a failure domain, including 0 */
    uint32_t flags;  /* FLAYER_UP and/or FLAYER_STANDBY */
    uint32_t weight; /* 0 defaults to 1, maximum 1000 */
    uint32_t rtt_us;
    uint32_t jitter_us;
    uint32_t loss_ppm;      /* 0..1000000 */
    uint32_t capacity_kbps; /* 0 if unknown, maximum 1000000000 */
    uint32_t cost;          /* relative preference 0..1000000 */
    uint32_t queue_bytes;
    uint32_t penalty_ms; /* 0..60000 */
} flayer_path;

typedef struct flayer_decision {
    uint32_t transmit_mask; /* actual copies for this data frame */
    uint32_t primary;       /* preferred path ID, can differ from a striped send */
    uint32_t reserve;       /* repair candidate ID, or 0 */
    uint32_t stripe_mask;   /* weighted candidate set, or 0 */
    uint32_t demand;        /* enum flayer_demand */
} flayer_decision;

static inline uint32_t flayer_path_bit(uint32_t id) {
    return id >= 1 && id <= FLAYER_MAX_PATHS ? UINT32_C(1) << (id - 1) : 0;
}

FLAYER_API uint32_t flayer_route_abi(void);

/* Tables may be read concurrently by different flows. Serialize replacements.
 * Allocation failure returns NULL. Destroy functions accept NULL. */
FLAYER_API flayer_table* flayer_table_create(void);
FLAYER_API void flayer_table_destroy(flayer_table* table);
/* A complete replacement copies the input. Invalid snapshots preserve the
 * old table. Pass NULL and count 0 to withdraw every path. */
FLAYER_API int flayer_table_replace(flayer_table* table, const flayer_path* paths, size_t count);

/* Use one flow per sending direction. An unknown mode returns NULL.
 * Serialize all operations on the same flow. */
FLAYER_API flayer_flow* flayer_flow_create(uint32_t mode);
FLAYER_API void flayer_flow_destroy(flayer_flow* flow);

/* Nondecreasing milliseconds per flow, 0..2^42. Call once per original
 * application frame. payload_bytes may be 0, frame_bytes includes overhead
 * and must be in 1..1048576. An empty allowed mask denies all paths.
 * On any result other than FLAYER_OK the output is cleared. */
FLAYER_API int flayer_flow_select(flayer_flow* flow, const flayer_table* table, uint64_t now_ms,
                                  uint32_t allowed, uint32_t overdue, uint32_t payload_bytes,
                                  uint32_t frame_bytes, flayer_decision* out);

/* Feedback-aware modes only. A positive retry delay (1..30000 ms) reports
 * a missing acknowledgement. A zero delay confirms delivery. */
FLAYER_API int flayer_flow_feedback(flayer_flow* flow, uint64_t now_ms, uint32_t path_id,
                                    uint32_t retry_ms);

#ifdef __cplusplus
}
#endif
#endif
