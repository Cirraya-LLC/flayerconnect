#include "routing/fast.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(condition)                                                                         \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            fprintf(stderr, "failed line %d: %s\n", __LINE__, #condition);                         \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

static uint32_t sample(void) {
    static uint32_t state = 0x5ad83d91;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static void check_profile(fc_vendor vendor, unsigned family, unsigned model, unsigned cache,
                          const char* name, fc_isa expected, unsigned count) {
    fc_cpu cpu = {.vendor = vendor,
                  .family = family,
                  .model = model,
                  .l2_kib = cache,
                  .has_sse2 = 1,
                  .has_avx2 = expected != FC_SSE2,
                  .has_avx512 = 1};
    const fc_tuning t = fc_policy(cpu);
    REQUIRE(!strcmp(t.name, name) && t.isa == expected && t.buffers == count);
    cpu.has_avx512 = 0;
    REQUIRE(fc_policy(cpu).isa != FC_AVX512);
    cpu.has_avx2 = 0;
    REQUIRE(fc_policy(cpu).isa == FC_SSE2);
    cpu.has_sse2 = 0;
    REQUIRE(fc_policy(cpu).isa == FC_SCALAR);
}

static void profiles(void) {
    check_profile(FC_INTEL, 6, 0x2d, 256, "xeon-sandybridge", FC_SSE2, 4);
    check_profile(FC_INTEL, 6, 0x3e, 256, "xeon-ivybridge", FC_SSE2, 4);
    check_profile(FC_INTEL, 6, 0x3f, 256, "xeon-haswell", FC_AVX2, 4);
    check_profile(FC_INTEL, 6, 0x4f, 256, "xeon-broadwell", FC_AVX2, 4);
    check_profile(FC_INTEL, 6, 0x55, 1024, "xeon-skylake", FC_AVX2, 16);
    check_profile(FC_INTEL, 6, 0x6a, 1280, "xeon-icelake", FC_AVX512, 16);
    check_profile(FC_INTEL, 6, 0x8f, 2048, "xeon-sapphire-emerald", FC_AVX512, 16);
    check_profile(FC_INTEL, 6, 0xad, 2048, "xeon-granite", FC_AVX512, 16);
    check_profile(FC_AMD, 0x17, 0x31, 512, "epyc-zen2", FC_AVX2, 8);
    check_profile(FC_AMD, 0x19, 1, 512, "epyc-zen3", FC_AVX2, 8);
    check_profile(FC_AMD, 0x19, 0x11, 1024, "epyc-zen4", FC_AVX2, 16);
    check_profile(FC_AMD, 0x19, 0xa1, 1024, "epyc-zen4", FC_AVX2, 16);
    check_profile(FC_AMD, 0x1a, 2, 1024, "epyc-zen5", FC_AVX512, 16);
    check_profile(FC_AMD, 0x1a, 0x11, 1024, "epyc-zen5", FC_AVX512, 16);
    REQUIRE(fc_policy((fc_cpu){0}).buffers == 4);
    REQUIRE(fc_policy((fc_cpu){.l2_kib = 32}).buffers == 2);
    REQUIRE(fc_policy((fc_cpu){.vendor = FC_ARM, .has_neon = 1}).isa == FC_NEON);
}

static void kernels(void) {
    fc_find_fn reference = fc_supported_kernel(FC_SCALAR);
    REQUIRE(reference && fc_rank_kernel() == fc_supported_kernel(fc_runtime()->isa));
    for (unsigned k = FC_SCALAR; k <= FC_NEON; ++k) {
        fc_find_fn find = fc_supported_kernel((fc_isa)k);
        if (!find)
            continue;
        printf("validated=%s\n", fc_isa_name((fc_isa)k));
        uint32_t data[33];
        // Unaligned array and sparse masks including the unsigned high bit.
        uint32_t* order = data + 1;
        for (unsigned trial = 0; trial < 2048; ++trial) {
            for (unsigned i = 0; i < 32; ++i)
                order[i] = UINT32_C(1) << i;
            for (unsigned i = 31; i > 0; --i) {
                const unsigned j = sample() % (i + 1);
                const uint32_t value = order[i];
                order[i] = order[j];
                order[j] = value;
            }
            for (unsigned i = trial % 33; i < 32; ++i)
                order[i] = 0;
            REQUIRE(find(order, 0) == 0);
            for (unsigned i = 0; i < 64; ++i) {
                const uint32_t mask = i < 32 ? UINT32_C(1) << i : sample();
                REQUIRE(find(order, mask) == reference(order, mask));
            }
        }
    }
}

static void window(void) {
    fc_window w = {0};
    uint64_t high = 0;
    uint64_t seen[8192] = {0};
    REQUIRE(!fc_admit(&w, 0));
    for (unsigned i = 0; i < 500000; ++i) {
        const unsigned action = sample() % 100;
        const unsigned offset = sample() % 8500;
        uint64_t serial = high + 1;
        if (action == 0)
            serial += offset;
        else if (action < 60 && high > offset)
            serial = high - offset;
        if (serial > high)
            high = serial;
        const int expected = high - serial < 8192 && seen[serial % 8192] != serial;
        if (expected)
            seen[serial % 8192] = serial;
        REQUIRE(fc_admit(&w, serial) == expected);
        REQUIRE(!fc_admit(&w, serial));
    }
    REQUIRE(fc_admit(&w, UINT64_MAX));
    REQUIRE(fc_admit(&w, UINT64_MAX - 8191));
    REQUIRE(!fc_admit(&w, UINT64_MAX - 8192));
    REQUIRE(!fc_admit(&w, UINT64_MAX));
    REQUIRE(!fc_admit(&w, 1));
}

int main(void) {
    profiles();
    kernels();
    window();
    return 0;
}
