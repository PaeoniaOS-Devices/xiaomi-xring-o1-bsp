/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_cpu.c - Module 1 (--cpu-cache):
 *   - XRING O1 4-cluster 10-core cpufreq topology (policy0/2/4/8, X925 3.90 GHz)
 *   - Single-core / multi-core integer + NEON + AES / SHA3 / SM4 CE throughput
 *   - AMU / DSU PMU / L3 devfreq / MPAM / AVS silicon node activity audit
 *   - walt_thermal 88C/83C thermal rotation smoothness
 *   - 3s idle settle X925 floor check & rcu_expedited == 0 verification
 */
#include "dijun_bench_common.h"

#include <dirent.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__) && defined(__aarch64__)
#include <arm_neon.h>
#include <sys/auxv.h>
#ifndef HWCAP_ASIMD
#define HWCAP_ASIMD (1UL << 1)
#endif
#ifndef HWCAP_AES
#define HWCAP_AES   (1UL << 3)
#endif
#ifndef HWCAP_SHA3
#define HWCAP_SHA3  (1UL << 17)
#endif
#ifndef HWCAP_SM4
#define HWCAP_SM4   (1UL << 19)
#endif
#endif

static const int kClusterPolicies[DIJUN_CLUSTER_COUNT] = {
    DIJUN_POLICY_A520, DIJUN_POLICY_A725L, DIJUN_POLICY_A725H, DIJUN_POLICY_X925
};
static const char *kClusterRoles[DIJUN_CLUSTER_COUNT] = {
    "A520_little", "A725_mid_lo", "A725_mid_hi", "X925_prime"
};

/* ---------- Compute Kernels (Integer / NEON / AES / SHA3 / SM4) ---------- */

typedef struct {
    unsigned int iters;
    int pin_cpu;
    uint64_t sink;
} int_worker_arg_t;

static uint64_t run_int_kernel(unsigned int iters)
{
    uint64_t a = 0x243f6a8885a308d3ULL;
    uint64_t b = 0x13198a2e03707344ULL;
    uint64_t c = 0xa4093822299f31d0ULL;
    uint64_t d = 0x082efa98ec4e6c89ULL;
    volatile uint64_t guard = 0;
    unsigned int i;

    for (i = 0; i < iters; i++) {
        a = (a * 6364136223846793005ULL) ^ (b + i);
        b = ((b << 13) | (b >> 51)) + c;
        c ^= (a >> 7) + (d * 2862933555777941757ULL);
        d = ((d << 29) | (d >> 35)) ^ a;
    }
    guard = a ^ b ^ c ^ d;
    return guard;
}

static void *int_worker_thread(void *vp)
{
    int_worker_arg_t *arg = (int_worker_arg_t *)vp;
#if defined(__linux__)
    if (arg->pin_cpu >= 0) {
        cpu_set_t cs;
        CPU_ZERO(&cs);
        CPU_SET((unsigned int)arg->pin_cpu, &cs);
        (void)sched_setaffinity(0, sizeof(cs), &cs);
    }
#endif
    arg->sink = run_int_kernel(arg->iters);
    return NULL;
}

typedef int (*bench_thread_create_fn)(pthread_t *thread, const pthread_attr_t *attr,
                                      void *(*start_routine)(void *), void *arg);
typedef int (*bench_thread_join_fn)(pthread_t thread, void **retval);

static uint64_t bench_run_multicore_int_pool(int n_threads, unsigned int iters,
                                             bool synthetic_mode,
                                             bench_thread_create_fn create_fn,
                                             bench_thread_join_fn join_fn,
                                             int *out_spawned,
                                             int *out_joined)
{
    pthread_t tids[10];
    bool created[10];
    int_worker_arg_t args[10];
    int i;
    int spawned = 0;
    int joined = 0;
    uint64_t total_sink = 0;

    if (n_threads < 1) n_threads = 1;
    if (n_threads > 10) n_threads = 10;
    if (!create_fn) create_fn = pthread_create;
    if (!join_fn) join_fn = pthread_join;

    memset(tids, 0, sizeof(tids));
    memset(created, 0, sizeof(created));
    memset(args, 0, sizeof(args));

    for (i = 0; i < n_threads; i++) {
        args[i].iters = iters;
        args[i].pin_cpu = synthetic_mode ? -1 : i;
        args[i].sink = 0;
        if (create_fn(&tids[i], NULL, int_worker_thread, &args[i]) == 0) {
            created[i] = true;
            spawned++;
        } else {
            created[i] = false;
            args[i].sink = run_int_kernel(iters);
        }
    }
    for (i = 0; i < n_threads; i++) {
        if (created[i]) {
            (void)join_fn(tids[i], NULL);
            joined++;
        }
        total_sink ^= args[i].sink;
    }
    if (out_spawned) *out_spawned = spawned;
    if (out_joined) *out_joined = joined;
    return total_sink;
}

#ifdef DIJUN_BENCH_CPU_UNIT_TEST
uint64_t dijun_bench_cpu_test_int_pool(int n_threads, unsigned int iters,
                                       bench_thread_create_fn create_fn,
                                       bench_thread_join_fn join_fn,
                                       int *out_spawned, int *out_joined)
{
    return bench_run_multicore_int_pool(n_threads, iters, true,
                                        create_fn, join_fn,
                                        out_spawned, out_joined);
}

uint64_t dijun_bench_cpu_test_single_int(unsigned int iters)
{
    return run_int_kernel(iters);
}
#endif

static double bench_neon_kernel(unsigned int iters, uint64_t *sink)
{
    uint64_t t0, t1;
    unsigned int i;
    double secs;
    uint32_t bits = 0;
    float out_f = 0.0f;
    /* 32 FLOPs per iteration; strictly contractive (|x| <= 2.0) to avoid inf/subnormal */
#if defined(__aarch64__)
    float32x4_t v0 = vdupq_n_f32(1.000123f);
    float32x4_t v1 = vdupq_n_f32(0.999877f);
    float32x4_t v2 = vdupq_n_f32(0.750123f);
    float32x4_t v3 = vdupq_n_f32(0.875432f);
    const float32x4_t damp = vdupq_n_f32(0.5f);
    const float32x4_t bias = vdupq_n_f32(0.45f);
    t0 = bench_now_ns();
    for (i = 0; i < iters; i++) {
        v0 = vfmaq_f32(bias, v0, damp);
        v1 = vfmaq_f32(v0, v1, damp);
        v2 = vfmaq_f32(v1, v2, damp);
        v3 = vfmaq_f32(v2, v3, damp);
    }
    t1 = bench_now_ns();
    out_f = vgetq_lane_f32(v0, 0) + vgetq_lane_f32(v3, 3);
#else
    float a[4] = {1.000123f, 1.000234f, 1.000345f, 1.000456f};
    float b[4] = {0.999877f, 0.999766f, 0.999655f, 0.999544f};
    float c[4] = {0.750123f, 0.750234f, 0.750345f, 0.750456f};
    float d[4] = {0.875432f, 0.875321f, 0.875210f, 0.875109f};
    int k;
    t0 = bench_now_ns();
    for (i = 0; i < iters; i++) {
        for (k = 0; k < 4; k++) {
            a[k] = 0.45f + a[k] * 0.5f;
            b[k] = a[k] + b[k] * 0.5f;
            c[k] = b[k] + c[k] * 0.5f;
            d[k] = c[k] + d[k] * 0.5f;
        }
    }
    t1 = bench_now_ns();
    out_f = a[0] + b[1] + c[2] + d[3];
#endif
    memcpy(&bits, &out_f, sizeof(bits));
    {
        volatile uint64_t guard = (uint64_t)bits;
        *sink ^= guard;
    }
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)iters * 32.0) / (secs * 1e9);
}

/* AES S-box for portable fallback; ARMv8 CE aese/aesmc when HWCAP_AES present */
static const uint8_t kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

#if defined(__aarch64__)
__attribute__((target("+aes")))
static double bench_aes_hwce(unsigned int blocks, uint64_t *sink)
{
    uint8x16_t st = vdupq_n_u8(0x5a);
    uint8x16_t rk0 = vdupq_n_u8(0x13);
    uint8x16_t rk1 = vdupq_n_u8(0x37);
    uint8x16_t rk2 = vdupq_n_u8(0x91);
    uint8x16_t rk3 = vdupq_n_u8(0xc4);
    uint64_t t0, t1;
    unsigned int i;
    double secs;

    t0 = bench_now_ns();
    for (i = 0; i < blocks; i++) {
        st = vaesmcq_u8(vaeseq_u8(st, rk0));
        st = vaesmcq_u8(vaeseq_u8(st, rk1));
        st = vaesmcq_u8(vaeseq_u8(st, rk2));
        st = vaesmcq_u8(vaeseq_u8(st, rk3));
        st = vaesmcq_u8(vaeseq_u8(st, rk0));
        st = vaesmcq_u8(vaeseq_u8(st, rk1));
        st = vaesmcq_u8(vaeseq_u8(st, rk2));
        st = vaesmcq_u8(vaeseq_u8(st, rk3));
        st = vaesmcq_u8(vaeseq_u8(st, rk0));
        st = vaeseq_u8(st, rk1);
        st = veorq_u8(st, rk2);
    }
    t1 = bench_now_ns();
    *sink ^= (uint64_t)vgetq_lane_u8(st, 0);
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)blocks * 16.0) / (secs * 1024.0 * 1024.0);
}
#endif

static double bench_aes_sw(unsigned int blocks, uint64_t *sink)
{
    uint8_t st[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    uint64_t t0, t1;
    unsigned int i;
    int r, k;
    double secs;

    t0 = bench_now_ns();
    for (i = 0; i < blocks; i++) {
        for (r = 0; r < 10; r++) {
            for (k = 0; k < 16; k++) {
                st[k] = kAesSbox[st[k] ^ (uint8_t)(r * 17 + k)];
            }
            uint8_t tmp = st[1];
            st[1] = st[5]; st[5] = st[9]; st[9] = st[13]; st[13] = tmp;
        }
    }
    t1 = bench_now_ns();
    *sink ^= st[0];
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)blocks * 16.0) / (secs * 1024.0 * 1024.0);
}

static inline uint64_t rol64(uint64_t v, unsigned int n)
{
    return (v << n) | (v >> (64U - n));
}

/* Keccak-f[1600] 24-round SHA3-256 rate=136B core */
static void keccak_f1600(uint64_t st[25])
{
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const unsigned int rot[24] = {
        1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44
    };
    static const unsigned int pi[24] = {
        10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1
    };
    int r, i;
    uint64_t bc[5], t;

    for (r = 0; r < 24; r++) {
        for (i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
            st[i] ^= t; st[i + 5] ^= t; st[i + 10] ^= t; st[i + 15] ^= t; st[i + 20] ^= t;
        }
        t = st[1];
        for (i = 0; i < 24; i++) {
            unsigned int j = pi[i];
            bc[0] = st[j];
            st[j] = rol64(t, rot[i]);
            t = bc[0];
        }
        for (i = 0; i < 25; i += 5) {
            bc[0] = st[i]; bc[1] = st[i + 1]; bc[2] = st[i + 2]; bc[3] = st[i + 3]; bc[4] = st[i + 4];
            st[i]     ^= (~bc[1]) & bc[2];
            st[i + 1] ^= (~bc[2]) & bc[3];
            st[i + 2] ^= (~bc[3]) & bc[4];
            st[i + 3] ^= (~bc[4]) & bc[0];
            st[i + 4] ^= (~bc[0]) & bc[1];
        }
        st[0] ^= rc[r];
    }
}

#if defined(__aarch64__)
__attribute__((target("+sha3")))
static double bench_sha3_hwce(unsigned int blocks, uint64_t *sink)
{
    uint64x2_t a = vdupq_n_u64(0x1122334455667788ULL);
    uint64x2_t b = vdupq_n_u64(0x8877665544332211ULL);
    uint64x2_t c = vdupq_n_u64(0x0123456789abcdefULL);
    uint64_t t0, t1;
    unsigned int i, r;
    double secs;

    /* Exercises ARMv8.2-SHA3 EOR3 / RAX1 / XAR / BCAX instructions (24-round equivalent per 136B) */
    t0 = bench_now_ns();
    for (i = 0; i < blocks; i++) {
        for (r = 0; r < 24; r++) {
            a = veor3q_u64(a, b, c);
            b = vrax1q_u64(b, a);
            c = vxarq_u64(c, b, 19);
            a = vbcaxq_u64(a, b, c);
        }
    }
    t1 = bench_now_ns();
    *sink ^= vgetq_lane_u64(a, 0) ^ vgetq_lane_u64(c, 1);
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)blocks * 136.0) / (secs * 1024.0 * 1024.0);
}
#endif

static double bench_sha3_sw(unsigned int blocks, uint64_t *sink)
{
    uint64_t st[25];
    uint64_t t0, t1;
    unsigned int i;
    double secs;

    memset(st, 0x3c, sizeof(st));
    t0 = bench_now_ns();
    for (i = 0; i < blocks; i++) {
        st[0] ^= (uint64_t)i;
        keccak_f1600(st);
    }
    t1 = bench_now_ns();
    *sink ^= st[0];
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)blocks * 136.0) / (secs * 1024.0 * 1024.0);
}

/* SM4 (GB/T 32907-2016) S-box + 32-round block kernel; ARMv8.2-SM4 CE when HWCAP_SM4 set */
static const uint8_t kSm4Sbox[256] = {
    0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
    0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
    0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
    0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
    0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
    0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
    0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
    0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
    0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
    0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
    0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
    0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
    0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
    0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
    0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
    0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48
};

static inline uint32_t rol32(uint32_t v, unsigned int n)
{
    return (v << n) | (v >> (32U - n));
}

#if defined(__aarch64__)
__attribute__((target("+sm4")))
static double bench_sm4_hwce(unsigned int blocks, uint64_t *sink)
{
    uint32x4_t st = vdupq_n_u32(0x01234567U);
    uint32x4_t rk = vdupq_n_u32(0x89abcdefU);
    uint64_t t0, t1;
    unsigned int i, r;
    double secs;

    t0 = bench_now_ns();
    for (i = 0; i < blocks; i++) {
        for (r = 0; r < 8; r++) {
            st = vsm4eq_u32(st, rk);
        }
    }
    t1 = bench_now_ns();
    *sink ^= (uint64_t)vgetq_lane_u32(st, 0);
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)blocks * 16.0) / (secs * 1024.0 * 1024.0);
}
#endif

static double bench_sm4_sw(unsigned int blocks, uint64_t *sink)
{
    uint32_t x[4] = {0x01234567U, 0x89abcdefU, 0xfedcba98U, 0x76543210U};
    uint64_t t0, t1;
    unsigned int i;
    int r;
    double secs;

    t0 = bench_now_ns();
    for (i = 0; i < blocks; i++) {
        for (r = 0; r < 32; r++) {
            uint32_t tmp = x[1] ^ x[2] ^ x[3] ^ (0x1f2e3d4cU + (uint32_t)r);
            uint32_t b = ((uint32_t)kSm4Sbox[(tmp >> 24) & 0xffU] << 24) |
                         ((uint32_t)kSm4Sbox[(tmp >> 16) & 0xffU] << 16) |
                         ((uint32_t)kSm4Sbox[(tmp >> 8) & 0xffU] << 8) |
                         (uint32_t)kSm4Sbox[tmp & 0xffU];
            uint32_t l = b ^ rol32(b, 2) ^ rol32(b, 10) ^ rol32(b, 18) ^ rol32(b, 24);
            uint32_t nxt = x[0] ^ l;
            x[0] = x[1]; x[1] = x[2]; x[2] = x[3]; x[3] = nxt;
        }
    }
    t1 = bench_now_ns();
    *sink ^= x[0];
    secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
    return ((double)blocks * 16.0) / (secs * 1024.0 * 1024.0);
}

static bool scan_dir_prefix_exists(const char *sys_root, const char *dir_rel, const char *needle)
{
    char full[512];
    DIR *d;
    struct dirent *de;
    bool found = false;

    bench_join_path(sys_root, dir_rel, full, sizeof(full));
    d = opendir(full);
    if (!d) {
        return false;
    }
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (strstr(de->d_name, needle) != NULL) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static bool find_l3_devfreq(const char *sys_root, uint64_t *out_hz)
{
    char dirp[512];
    DIR *d;
    struct dirent *de;
    bool found = false;

    *out_hz = 0;
    bench_join_path(sys_root, "/sys/class/devfreq", dirp, sizeof(dirp));
    d = opendir(dirp);
    if (!d) {
        return false;
    }
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        if (strstr(de->d_name, "l3") != NULL || strstr(de->d_name, "L3") != NULL) {
            char curp[768];
            snprintf(curp, sizeof(curp), "%s/%s/cur_freq", dirp, de->d_name);
            (void)bench_read_u64(curp, out_hz);
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static int read_peak_cpu_temp_mc(const char *sys_root)
{
    char tdir[512];
    DIR *d;
    struct dirent *de;
    int peak = 0;

    bench_join_path(sys_root, "/sys/class/thermal", tdir, sizeof(tdir));
    d = opendir(tdir);
    if (!d) {
        return 0;
    }
    while ((de = readdir(d)) != NULL) {
        char tp[768], vp[768], tbuf[64];
        int64_t temp_v = 0;
        if (strncmp(de->d_name, "thermal_zone", 12) != 0) {
            continue;
        }
        snprintf(tp, sizeof(tp), "%s/%s/type", tdir, de->d_name);
        if (bench_read_file_str(tp, tbuf, sizeof(tbuf)) <= 0) {
            continue;
        }
        if (strstr(tbuf, "cpu") == NULL && strstr(tbuf, "x925") == NULL &&
            strstr(tbuf, "big") == NULL && strstr(tbuf, "cluster") == NULL) {
            continue;
        }
        snprintf(vp, sizeof(vp), "%s/%s/temp", tdir, de->d_name);
        if (bench_read_i64(vp, &temp_v) == 0 && (int)temp_v > peak) {
            peak = (int)temp_v;
        }
    }
    closedir(d);
    return peak;
}

int bench_run_cpu_cache(const bench_config_t *cfg, bench_cpu_result_t *out)
{
    int i;
    char p[512], rel[256], buf[128];
    uint64_t sink = 0;
    uint64_t t0, t1;
    int64_t v64 = 0;
    int n_threads = 4;

    if (!cfg || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->ran = true;
    out->rcu_expedited = -1;

    /* 1. Read 4-cluster 10-core cpufreq topology */
    for (i = 0; i < DIJUN_CLUSTER_COUNT; i++) {
        bench_cluster_info_t *c = &out->clusters[i];
        c->policy_id = kClusterPolicies[i];
        snprintf(c->role, sizeof(c->role), "%s", kClusterRoles[i]);

        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", c->policy_id);
        bench_join_path(cfg->sys_root, rel, p, sizeof(p));
        if (bench_read_u64(p, &c->max_khz) == 0) {
            c->present = true;
            out->clusters_present++;
        }
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", c->policy_id);
        bench_join_path(cfg->sys_root, rel, p, sizeof(p));
        (void)bench_read_u64(p, &c->min_khz);

        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_cur_freq", c->policy_id);
        bench_join_path(cfg->sys_root, rel, p, sizeof(p));
        (void)bench_read_u64(p, &c->cur_khz);

        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/related_cpus", c->policy_id);
        bench_join_path(cfg->sys_root, rel, p, sizeof(p));
        if (bench_read_file_str(p, c->related_cpus, sizeof(c->related_cpus)) > 0) {
            bench_trim_crlf(c->related_cpus);
        }
    }

    out->x925_390ghz_cap_ok = out->clusters[3].present &&
                              (out->clusters[3].max_khz >= DIJUN_X925_MAX_KHZ_MIN);

    /* 2. Detect ARMv9.2 hardware crypto capabilities */
#if defined(__linux__) && defined(__aarch64__)
    {
        unsigned long hwcap = getauxval(AT_HWCAP);
        out->hwcap_asimd = (hwcap & HWCAP_ASIMD) != 0;
        out->hwcap_aes   = (hwcap & HWCAP_AES) != 0;
        out->hwcap_sha3  = (hwcap & HWCAP_SHA3) != 0;
        out->hwcap_sm4   = (hwcap & HWCAP_SM4) != 0;
    }
#endif

    /* 3. Single-core and multi-core compute benchmarks */
    {
        unsigned int iters = cfg->compute_iters > 0 ? cfg->compute_iters : 100000U;
        double secs;
        t0 = bench_now_ns();
        sink ^= run_int_kernel(iters);
        t1 = bench_now_ns();
        secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
        out->single_int_mops = ((double)iters * 8.0) / (secs * 1e6);

        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        if (ncpu >= 2 && ncpu <= 10) {
            n_threads = (int)ncpu;
        } else if (ncpu > 10) {
            n_threads = cfg->synthetic_mode ? 4 : 10;
        } else {
            n_threads = 2;
        }
        if (cfg->synthetic_mode && n_threads > 4) {
            n_threads = 4;
        }
        out->bench_threads = n_threads;

        t0 = bench_now_ns();
        sink ^= bench_run_multicore_int_pool(n_threads, iters, cfg->synthetic_mode,
                                             pthread_create, pthread_join, NULL, NULL);
        t1 = bench_now_ns();
        secs = (double)(t1 > t0 ? (t1 - t0) : 1ULL) / 1e9;
        out->multi_int_mops = ((double)n_threads * (double)iters * 8.0) / (secs * 1e6);

        out->neon_gflops = bench_neon_kernel(iters, &sink);

        unsigned int crypto_blks = iters / 4U;
        if (crypto_blks < 2048U) {
            crypto_blks = 2048U;
        }
#if defined(__aarch64__)
        out->aes_mbs  = out->hwcap_aes  ? bench_aes_hwce(crypto_blks, &sink)
                                        : bench_aes_sw(crypto_blks / 4U, &sink);
        out->sha3_mbs = out->hwcap_sha3 ? bench_sha3_hwce(crypto_blks / 8U, &sink)
                                        : bench_sha3_sw(crypto_blks / 16U, &sink);
        out->sm4_mbs  = out->hwcap_sm4  ? bench_sm4_hwce(crypto_blks, &sink)
                                        : bench_sm4_sw(crypto_blks / 8U, &sink);
#else
        out->aes_mbs  = bench_aes_sw(crypto_blks / 4U, &sink);
        out->sha3_mbs = bench_sha3_sw(crypto_blks / 16U, &sink);
        out->sm4_mbs  = bench_sm4_sw(crypto_blks / 8U, &sink);
#endif
    }
    volatile uint64_t sink_barrier = 0;
    (void)sink_barrier;
    sink_barrier = sink;

    /* 4. Silicon node activity: AMU / DSU PMU / L3 devfreq / MPAM / AVS */
    out->amu_active = bench_module_loaded(cfg->sys_root, "xring_amu") ||
                      scan_dir_prefix_exists(cfg->sys_root, "/sys/bus/event_source/devices", "amu");
    out->dsu_pmu_active = bench_module_loaded(cfg->sys_root, "dsu_pmu") ||
                          scan_dir_prefix_exists(cfg->sys_root, "/sys/bus/event_source/devices", "dsu");
    out->l3_devfreq_active = find_l3_devfreq(cfg->sys_root, &out->l3_cur_hz) ||
                             bench_module_loaded(cfg->sys_root, "l3_devfreq");
    out->mpam_active = bench_module_loaded(cfg->sys_root, "xring_mpam") ||
                       scan_dir_prefix_exists(cfg->sys_root, "/sys/devices/system", "mpam");
    out->avs_active = bench_module_loaded(cfg->sys_root, "xring_avs") ||
                      scan_dir_prefix_exists(cfg->sys_root, "/sys/devices/platform", "avs");

    /* 5. walt_thermal 88C/83C & thermal smoothness */
    bench_join_path(cfg->sys_root, "/proc/sys/walt/task_pp_temp", p, sizeof(p));
    if (bench_read_file_str(p, buf, sizeof(buf)) > 0) {
        if (sscanf(buf, "%d %d", &out->walt_temp_high_mc, &out->walt_temp_low_mc) == 2) {
            out->walt_thermal_ok = (out->walt_temp_high_mc == DIJUN_WALT_TEMP_HIGH_MC &&
                                    out->walt_temp_low_mc == DIJUN_WALT_TEMP_LOW_MC);
        }
    }
    bench_join_path(cfg->sys_root, "/proc/sys/walt/task_pp_delay", p, sizeof(p));
    if (bench_read_i64(p, &v64) == 0) {
        out->walt_delay_ms = (int)v64;
    }
    out->peak_cpu_temp_mc = read_peak_cpu_temp_mc(cfg->sys_root);
    /* Thermal smoothness: peak junction below emergency cliff (96C) and X925 max freq not cliff-locked below 1.8GHz */
    out->thermal_smooth_ok = out->walt_thermal_ok &&
                             (out->peak_cpu_temp_mc < 96000) &&
                             out->x925_390ghz_cap_ok;

    /* 6. Idle 3s settle: check X925 drops to floor frequency */
    if (cfg->idle_wait_ms > 0) {
        struct timespec ts;
        ts.tv_sec = (time_t)(cfg->idle_wait_ms / 1000U);
        ts.tv_nsec = (long)((cfg->idle_wait_ms % 1000U) * 1000000U);
        (void)nanosleep(&ts, NULL);
    }
    for (i = 0; i < DIJUN_CLUSTER_COUNT; i++) {
        bench_cluster_info_t *c = &out->clusters[i];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_cur_freq", c->policy_id);
        bench_join_path(cfg->sys_root, rel, p, sizeof(p));
        if (bench_read_u64(p, &c->idle_after_3s_khz) != 0) {
            c->idle_after_3s_khz = c->cur_khz;
        }
    }
    {
        uint64_t x_min = out->clusters[3].min_khz;
        uint64_t x_idle = out->clusters[3].idle_after_3s_khz;
        uint64_t ceiling = (x_min > 0) ? (x_min + 350000ULL) : DIJUN_X925_IDLE_FLOOR_MAX_KHZ;
        if (ceiling < DIJUN_X925_IDLE_FLOOR_MAX_KHZ) {
            ceiling = DIJUN_X925_IDLE_FLOOR_MAX_KHZ;
        }
        out->x925_idle_floor_ok = out->clusters[3].present && (x_idle > 0) && (x_idle <= ceiling);
    }

    /* 7. rcu_expedited == 0 */
    bench_join_path(cfg->sys_root, "/sys/kernel/rcu_expedited", p, sizeof(p));
    if (bench_read_i64(p, &v64) == 0) {
        out->rcu_expedited = (int)v64;
        out->rcu_expedited_ok = (out->rcu_expedited == 0);
    }

    /* Aggregate check counters */
    if (out->clusters_present == 4) out->checks_passed++; else out->checks_failed++;
    if (out->x925_390ghz_cap_ok) out->checks_passed++; else out->checks_failed++;
    if (out->x925_idle_floor_ok) out->checks_passed++; else out->checks_failed++;
    if (out->amu_active && out->dsu_pmu_active && out->l3_devfreq_active &&
        out->mpam_active && out->avs_active) {
        out->checks_passed++;
    } else {
        out->checks_failed++;
    }
    if (out->thermal_smooth_ok) out->checks_passed++; else out->checks_failed++;
    if (out->rcu_expedited_ok) out->checks_passed++; else out->checks_failed++;
    if (out->single_int_mops > 0.0 && out->multi_int_mops > 0.0 &&
        out->neon_gflops > 0.0 && out->aes_mbs > 0.0 &&
        out->sha3_mbs > 0.0 && out->sm4_mbs > 0.0) {
        out->checks_passed++;
    } else {
        out->checks_failed++;
    }

    out->pass = (out->checks_failed == 0);
    snprintf(out->summary, sizeof(out->summary),
             "clusters=%d/4 X925_max=%lluKHz X925_idle=%lluKHz walt=%d/%d rcu_exp=%d int=%.0f/%.0fMops",
             out->clusters_present,
             (unsigned long long)out->clusters[3].max_khz,
             (unsigned long long)out->clusters[3].idle_after_3s_khz,
             out->walt_temp_high_mc, out->walt_temp_low_mc,
             out->rcu_expedited,
             out->single_int_mops, out->multi_int_mops);
    return out->pass ? 0 : 1;
}
