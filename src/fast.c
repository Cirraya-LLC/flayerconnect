#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "fast.h"
#include <errno.h>
#if defined(__linux__)
#include <sched.h>
#endif

#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#define FC_X86_64 1
#include <cpuid.h>
#include <immintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#define FC_ARM64 1
#include <arm_neon.h>
#endif

int fc_bind_cpu(unsigned cpu) {
#if defined(__linux__)
    if (cpu >= CPU_SETSIZE)
        return EINVAL;
    cpu_set_t mask;
    if (sched_getaffinity(0, sizeof(mask), &mask))
        return errno;
    if (!CPU_ISSET(cpu, &mask))
        return EINVAL;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    if (sched_setaffinity(0, sizeof(mask), &mask))
        return errno;
    return 0;
#else
    (void)cpu;
    return ENOTSUP;
#endif
}

int fc_admit(fc_window* w, uint64_t serial) {
    if (!serial)
        return 0;
    const uint64_t current = serial >> 6;
    if (serial > w->high) {
        const uint64_t last = w->high >> 6;
        if (current - last >= 129)
            memset(w->words, 0, sizeof(w->words));
        else
            for (uint64_t i = last + 1; i <= current; ++i)
                w->words[i % 129] = 0;
        w->high = serial;
    } else if (w->high - serial >= 8192)
        return 0;
    const uint64_t mask = UINT64_C(1) << (serial & 63);
    uint64_t* word = &w->words[current % 129];
    if (*word & mask)
        return 0;
    *word |= mask;
    return 1;
}

static uint32_t scalar(const uint32_t* order, uint32_t allowed) {
    for (unsigned i = 0; i < 32 && order[i]; ++i)
        if (allowed & order[i])
            return order[i];
    return 0;
}

#if FC_X86_64
// One bit per lane. movemask extracts only the sign bit after the comparison.
__attribute__((target("sse2"))) static uint32_t sse2(const uint32_t* order, uint32_t allowed) {
    const __m128i mask = _mm_set1_epi32((int)allowed);
    for (unsigned i = 0; i < 32; i += 4) {
        const __m128i ids = _mm_loadu_si128((const __m128i*)(order + i));
        const __m128i absent = _mm_cmpeq_epi32(_mm_and_si128(ids, mask), _mm_setzero_si128());
        unsigned lanes = (~(unsigned)_mm_movemask_ps(_mm_castsi128_ps(absent))) & 15u;
        if (lanes)
            return order[i + (unsigned)__builtin_ctz(lanes)];
    }
    return 0;
}

__attribute__((target("avx2"))) static uint32_t avx2(const uint32_t* order, uint32_t allowed) {
    const __m256i mask = _mm256_set1_epi32((int)allowed);
    for (unsigned i = 0; i < 32; i += 8) {
        const __m256i ids = _mm256_loadu_si256((const __m256i*)(order + i));
        const __m256i absent =
            _mm256_cmpeq_epi32(_mm256_and_si256(ids, mask), _mm256_setzero_si256());
        unsigned lanes = (~(unsigned)_mm256_movemask_ps(_mm256_castsi256_ps(absent))) & 255u;
        if (lanes)
            return order[i + (unsigned)__builtin_ctz(lanes)];
    }
    return 0;
}

__attribute__((target("avx512f"))) static uint32_t avx512(const uint32_t* order, uint32_t allowed) {
    const __m512i mask = _mm512_set1_epi32((int)allowed);
    for (unsigned i = 0; i < 32; i += 16) {
        const __m512i ids = _mm512_loadu_si512((const void*)(order + i));
        const unsigned lanes = _mm512_test_epi32_mask(ids, mask);
        if (lanes)
            return order[i + (unsigned)__builtin_ctz(lanes)];
    }
    return 0;
}
#elif FC_ARM64
static uint32_t neon(const uint32_t* order, uint32_t allowed) {
    const uint32x4_t mask = vdupq_n_u32(allowed);
    const uint32_t offsets[4] = {0, 1, 2, 3};
    const uint32x4_t index = vld1q_u32(offsets);
    for (unsigned i = 0; i < 32; i += 4) {
        const uint32x4_t ids = vld1q_u32(order + i);
        const uint32x4_t absent = vceqzq_u32(vandq_u32(ids, mask));
        const unsigned first = vminvq_u32(vorrq_u32(absent, index));
        if (first < 4)
            return order[i + first];
    }
    return 0;
}
#endif

static fc_cpu detect(void) {
    fc_cpu c = {0};
    c.cache_line = 64;
#if FC_X86_64
    unsigned a, b, d, e;
    const unsigned highest = __get_cpuid_max(0, NULL);
    if (!highest)
        return c;
    __cpuid(0, a, b, e, d);
    if (b == 0x756e6547 && d == 0x49656e69 && e == 0x6c65746e)
        c.vendor = FC_INTEL;
    if (b == 0x68747541 && d == 0x69746e65 && e == 0x444d4163)
        c.vendor = FC_AMD;
    __cpuid(1, a, b, e, d);
    c.family = (a >> 8) & 15u;
    c.model = (a >> 4) & 15u;
    if (c.family == 6 || c.family == 15)
        c.model |= (a >> 12) & 0xf0u;
    if (c.family == 15)
        c.family += (a >> 20) & 255u;
    if (d & (1u << 19))
        c.cache_line = ((b >> 8) & 255u) * 8u;
    c.has_sse2 = (d >> 26) & 1u;
    // Require XSAVE, OSXSAVE, AVX, and XCR0 state for every vector width.
    if (highest >= 7 && (e & 0x1c000000u) == 0x1c000000u) {
        unsigned lo, hi;
        __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
        __cpuid_count(7, 0, a, b, e, d);
        c.has_avx2 = (lo & 6u) == 6u && (b & (1u << 5));
        c.has_avx512 = c.has_avx2 && (lo & 0xe6u) == 0xe6u && (b & (1u << 16));
    }
    if (__get_cpuid_max(0x80000000u, NULL) >= 0x80000006u) {
        __cpuid(0x80000006u, a, b, e, d);
        c.l2_kib = e >> 16;
    }
    if (c.vendor == FC_INTEL && highest >= 4) {
        for (unsigned id = 0; id < 16; ++id) {
            __cpuid_count(4, id, a, b, e, d);
            if (!(a & 31u))
                break;
            if (((a >> 5) & 7u) == 2u) {
                const uint64_t bytes = (uint64_t)((b & 4095u) + 1) * (((b >> 12) & 1023u) + 1) *
                                       ((b >> 22) + 1) * ((uint64_t)e + 1);
                c.l2_kib = (unsigned)(bytes / 1024);
                break;
            }
        }
    }
#elif FC_ARM64
    c.vendor = FC_ARM;
    c.has_neon = 1;
#if defined(__APPLE__)
    c.vendor = FC_APPLE;
    uint64_t size = 0;
    size_t len = sizeof(size);
    if (!sysctlbyname("hw.cachelinesize", &size, &len, NULL, 0))
        c.cache_line = (unsigned)size;
    size = 0;
    len = sizeof(size);
    if (!sysctlbyname("hw.l2cachesize", &size, &len, NULL, 0))
        c.l2_kib = (unsigned)(size / 1024);
#endif
#endif
#ifdef _SC_LEVEL2_CACHE_SIZE
    if (!c.l2_kib) {
        long bytes = sysconf(_SC_LEVEL2_CACHE_SIZE);
        if (bytes > 0)
            c.l2_kib = (unsigned)(bytes / 1024);
    }
#endif
    return c;
}

fc_tuning fc_policy(fc_cpu c) {
    const char* name = "generic";
    unsigned bound = 16;
    int wide = 0;
    if (c.vendor == FC_INTEL && c.family == 6) {
        switch (c.model) {
        case 0x2d:
            name = "xeon-sandybridge";
            bound = 4;
            break;
        case 0x3e:
            name = "xeon-ivybridge";
            bound = 4;
            break;
        case 0x3f:
            name = "xeon-haswell";
            bound = 4;
            break;
        case 0x4f:
        case 0x56:
            name = "xeon-broadwell";
            bound = 4;
            break;
        case 0x55:
            name = "xeon-skylake";
            break;
        case 0x6a:
        case 0x6c:
            name = "xeon-icelake";
            wide = 1;
            break;
        case 0x8f:
        case 0xcf:
            name = "xeon-sapphire-emerald";
            wide = 1;
            break;
        case 0xad:
        case 0xae:
            name = "xeon-granite";
            wide = 1;
            break;
        }
    } else if (c.vendor == FC_AMD) {
        if (c.family == 0x17 && c.model >= 0x30 && c.model <= 0x3f) {
            name = "epyc-zen2";
            bound = 8;
        } else if (c.family == 0x19 && c.model < 0x10) {
            name = "epyc-zen3";
            bound = 8;
        } else if (c.family == 0x19 && ((c.model >> 4) == 1 || (c.model >> 4) == 10)) {
            name = "epyc-zen4";
        } else if (c.family == 0x1a && c.model < 0x20) {
            name = "epyc-zen5";
            wide = 1;
        }
    } else if (c.vendor == FC_APPLE)
        name = "apple-arm64";
    else if (c.vendor == FC_ARM)
        name = "arm64";
    // L2 may be shared or hidden by a VM. Cap the number of idle 16 KiB
    // records even on a machine reporting a large, shared cache.
    unsigned count = c.l2_kib ? c.l2_kib / 64u : 4;
    if (count < 2)
        count = 2;
    if (count > bound)
        count = bound;
    fc_isa isa = FC_SCALAR;
    if (c.has_neon)
        isa = FC_NEON;
    else if (wide && c.has_avx512 && c.has_avx2)
        isa = FC_AVX512;
    else if (c.has_avx2)
        isa = FC_AVX2;
    else if (c.has_sse2)
        isa = FC_SSE2;
    return (fc_tuning){name, isa, count};
}

static fc_cpu host;
static fc_tuning tuning;
static pthread_once_t initialized = PTHREAD_ONCE_INIT;
static void initialize(void) {
    host = detect();
    tuning = fc_policy(host);
}

const fc_cpu* fc_hardware(void) {
    pthread_once(&initialized, initialize);
    return &host;
}

const fc_tuning* fc_runtime(void) {
    pthread_once(&initialized, initialize);
    return &tuning;
}

const char* fc_isa_name(fc_isa isa) {
    switch (isa) {
    case FC_SCALAR:
        return "scalar";
    case FC_SSE2:
        return "sse2";
    case FC_AVX2:
        return "avx2";
    case FC_AVX512:
        return "avx512f";
    case FC_NEON:
        return "neon";
    }
    return "unknown";
}

fc_find_fn fc_supported_kernel(fc_isa isa) {
    if (isa == FC_SCALAR)
        return scalar;
#if FC_X86_64
    const fc_cpu* cpu = fc_hardware();
    if (isa == FC_SSE2 && cpu->has_sse2)
        return sse2;
    if (isa == FC_AVX2 && cpu->has_avx2)
        return avx2;
    if (isa == FC_AVX512 && cpu->has_avx512)
        return avx512;
#elif FC_ARM64
    if (isa == FC_NEON && fc_hardware()->has_neon)
        return neon;
#endif
    return NULL;
}

fc_find_fn fc_rank_kernel(void) {
    fc_find_fn kernel = fc_supported_kernel(fc_runtime()->isa);
    return kernel ? kernel : scalar;
}
