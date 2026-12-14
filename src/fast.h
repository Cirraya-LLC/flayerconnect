#ifndef FLAYER_FAST_H
#define FLAYER_FAST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// A partial word can straddle either end of an 8192-sequence window.
typedef struct {
    uint64_t high;
    uint64_t words[129];
} fc_window;

int fc_admit(fc_window* window, uint64_t serial);

typedef enum { FC_GENERIC, FC_INTEL, FC_AMD, FC_APPLE, FC_ARM } fc_vendor;
typedef enum { FC_SCALAR, FC_SSE2, FC_AVX2, FC_AVX512, FC_NEON } fc_isa;
typedef struct {
    fc_vendor vendor;
    unsigned family;
    unsigned model;
    unsigned cache_line;
    unsigned l2_kib;
    unsigned has_sse2;
    unsigned has_avx2;
    unsigned has_avx512;
    unsigned has_neon;
} fc_cpu;

typedef struct {
    const char* name;
    fc_isa isa;
    unsigned buffers;
} fc_tuning;

// Separating the policy from the host query permits testing old or masked
// CPU features without executing an instruction the running OS did not enable.
fc_tuning fc_policy(fc_cpu cpu);
const fc_cpu* fc_hardware(void);
const fc_tuning* fc_runtime(void);
const char* fc_isa_name(fc_isa isa);
// Returns 0 on success, or an errno. Never expands the original affinity set.
int fc_bind_cpu(unsigned cpu);

// Order contains one-hot path bits in ascending score order, zero-padded to 32.
typedef uint32_t (*fc_find_fn)(const uint32_t* order, uint32_t allowed);
fc_find_fn fc_rank_kernel(void);
fc_find_fn fc_supported_kernel(fc_isa isa);

#ifdef __cplusplus
}
#endif
#endif
