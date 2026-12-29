/* SPDX-License-Identifier: Apache-2.0
 * dijun_misound_dsp.h - Pure open-source, zero-allocation, zero-libm MiSound DSP (Track A).
 *
 * Implements the exact closed-form mathematics verified from OS 4.0.5.0 libmis6_legacyap.so:
 *   - High-order Orfanidis Butterworth lowshelf / highshelf SOS cascade (order 8 / order 4)
 *   - TGEQ: 10-band shelving graphic EQ (141..13875 Hz), clamp [-6, +6] dB then demean
 *   - TECP: Age preset 1/2/3 (4th-order highshelf) + independent L/R 6-band (250..8000 Hz)
 *           demean then clamp [-6, +6] dB
 *   - TSID: SoundID dual 3-band series shelving GEQ (xfreq [300,3000] Hz + [500,5000] Hz)
 *   - FPEQ: Speaker compensation profile 0 from mis_legacytuning_configs.bin
 *
 * Real-time contract:
 *   - ZERO malloc / free / locks / syscalls on the audio callback thread
 *   - ZERO libm dependency (pure IEEE-754 double-precision helpers, error < 1e-12)
 *   - Triple-buffered SOS coefficient banks + lock-free 64-sample linear crossfade
 *   - Direct Form II Transposed with FTZ and NaN/Inf state recovery
 *   - Hardware mandatory bit-exact bypass when USB_BIT_PERFECT / DOP / NATIVE_DSD / DP_BIT_EXACT set
 */
#ifndef DIJUN_MISOUND_DSP_H
#define DIJUN_MISOUND_DSP_H

#include "dijun_sidecar_protocol.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_MS_MAX_TGEQ_SOS       40u  /* 10 bands * 4 SOS (order 8) */
#define DIJUN_MS_MAX_TECP_AGE_SOS   2u   /* 1 shelf * 2 SOS (order 4) */
#define DIJUN_MS_MAX_TECP_BAND_SOS  24u  /* 6 bands * 4 SOS (order 8) */
#define DIJUN_MS_MAX_TSID_SOS       24u  /* 2 * (3 bands * 4 SOS) */
#define DIJUN_MS_MAX_FPEQ_L_SOS     4u   /* Profile 0 Left: 80Hz HPF + 3 PEQ */
#define DIJUN_MS_MAX_FPEQ_R_SOS     6u   /* Profile 0 Right: 80Hz HPF + 4 PEQ + 16kHz LPF */
#define DIJUN_MS_MAX_FPEQ_SOS       6u
#define DIJUN_MS_XFADE_SAMPLES      64u
#define DIJUN_MS_BANK_COUNT         3u   /* Triple-buffer for lock-free RT reads + safe updates */
#define DIJUN_MS_FTZ_EPS            1e-20f

#define DIJUN_MS_PI                 3.14159265358979323846
#define DIJUN_MS_HALF_PI            1.57079632679489661923
#define DIJUN_MS_LN2                0.69314718055994530942
#define DIJUN_MS_INV_LN2            1.44269504088896340736
#define DIJUN_MS_SQRT2              1.41421356237309504880
#define DIJUN_MS_INV_SQRT2          0.70710678118654752440

/* ---------- Pure IEEE-754 zero-libm math helpers ---------- */

static inline bool dijun_ms_isfinite_d(double x)
{
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    return ((u & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL);
}

static inline bool dijun_ms_isfinite_f(float x)
{
    uint32_t u = 0U;
    __builtin_memcpy(&u, &x, sizeof(u));
    return ((u & 0x7F800000U) != 0x7F800000U);
}

static inline double dijun_ms_fabs_d(double x) { return (x < 0.0) ? -x : x; }
static inline float  dijun_ms_fabs_f(float x)  { return (x < 0.0f) ? -x : x; }

static inline float dijun_ms_clamp_f(float x, float lo, float hi)
{
    if (!dijun_ms_isfinite_f(x)) return 0.0f;
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static inline double dijun_ms_clamp_d(double x, double lo, double hi)
{
    if (!dijun_ms_isfinite_d(x)) return 0.0;
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static inline float dijun_ms_ftz_f(float z)
{
    if (!dijun_ms_isfinite_f(z)) return 0.0f;
    return (dijun_ms_fabs_f(z) < DIJUN_MS_FTZ_EPS) ? 0.0f : z;
}

static inline double dijun_ms_sqrt_d(double x)
{
    if (!dijun_ms_isfinite_d(x) || x <= 0.0) return 0.0;
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    int raw_exp = (int)((u >> 52) & 0x7FFULL);
    int exp_bias = 0;
    if (raw_exp == 0) {
        /* Normalize IEEE-754 subnormal before exponent extraction */
        x *= 1.8014398509481984e16; /* 2^54 */
        __builtin_memcpy(&u, &x, sizeof(u));
        raw_exp = (int)((u >> 52) & 0x7FFULL);
        exp_bias = -54;
    }
    int exp = raw_exp - 1023 + exp_bias;
    uint64_t mant = (u & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = 0.0;
    __builtin_memcpy(&m, &mant, sizeof(m));
    if (exp & 1) {
        m *= 2.0;
        exp -= 1;
    }
    /* m in [1.0, 4.0) */
    double y = 0.41731 + 0.59016 * m;
    for (int i = 0; i < 6; i++) {
        y = 0.5 * (y + m / y);
    }
    int half_exp = exp / 2;
    uint64_t eu = (uint64_t)(half_exp + 1023) << 52;
    double scale = 1.0;
    __builtin_memcpy(&scale, &eu, sizeof(scale));
    return y * scale;
}

static inline void dijun_ms_sincos_d(double x, double *out_sin, double *out_cos)
{
    if (!dijun_ms_isfinite_d(x)) {
        if (out_sin) *out_sin = 0.0;
        if (out_cos) *out_cos = 1.0;
        return;
    }
    double qd = x / DIJUN_MS_HALF_PI;
    int64_t q = (qd >= 0.0) ? (int64_t)(qd + 0.5) : (int64_t)(qd - 0.5);
    double r = x - (double)q * DIJUN_MS_HALF_PI;
    double r2 = r * r;
    double s = r * (1.0 - r2 * ((1.0 / 6.0)
                  - r2 * ((1.0 / 120.0)
                  - r2 * ((1.0 / 5040.0)
                  - r2 * ((1.0 / 362880.0)
                  - r2 * ((1.0 / 39916800.0)
                  - r2 * (1.0 / 6227020800.0)))))));
    double c = 1.0 - r2 * (0.5
                  - r2 * ((1.0 / 24.0)
                  - r2 * ((1.0 / 720.0)
                  - r2 * ((1.0 / 40320.0)
                  - r2 * ((1.0 / 3628800.0)
                  - r2 * ((1.0 / 479001600.0)
                  - r2 * (1.0 / 87178291200.0)))))));
    switch ((int)(q & 3LL)) {
    case 0:  if (out_sin) *out_sin = s;  if (out_cos) *out_cos = c;  break;
    case 1:  if (out_sin) *out_sin = c;  if (out_cos) *out_cos = -s; break;
    case 2:  if (out_sin) *out_sin = -s; if (out_cos) *out_cos = -c; break;
    default: if (out_sin) *out_sin = -c; if (out_cos) *out_cos = s;  break;
    }
}

static inline double dijun_ms_tan_d(double x)
{
    double lim = DIJUN_MS_HALF_PI - 1e-7;
    double cx = dijun_ms_clamp_d(x, -lim, lim);
    double s = 0.0, c = 1.0;
    dijun_ms_sincos_d(cx, &s, &c);
    if (dijun_ms_fabs_d(c) < 1e-12) c = (c >= 0.0) ? 1e-12 : -1e-12;
    return s / c;
}

static inline double dijun_ms_log2_d(double x)
{
    if (!dijun_ms_isfinite_d(x) || x <= 0.0) return -1000.0;
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    int raw_exp = (int)((u >> 52) & 0x7FFULL);
    int exp_bias = 0;
    if (raw_exp == 0) {
        /* Normalize IEEE-754 subnormal before exponent extraction */
        x *= 1.8014398509481984e16; /* 2^54 */
        __builtin_memcpy(&u, &x, sizeof(u));
        raw_exp = (int)((u >> 52) & 0x7FFULL);
        exp_bias = -54;
    }
    int exp = raw_exp - 1023 + exp_bias;
    uint64_t mant = (u & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = 0.0;
    __builtin_memcpy(&m, &mant, sizeof(m));
    if (m > DIJUN_MS_SQRT2) {
        m *= 0.5;
        exp += 1;
    }
    /* m in [sqrt(0.5), sqrt(2)] => |t| <= 0.1716 */
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double ln_m = 2.0 * t * (1.0 + t2 * ((1.0 / 3.0)
                             + t2 * ((1.0 / 5.0)
                             + t2 * ((1.0 / 7.0)
                             + t2 * ((1.0 / 9.0)
                             + t2 * ((1.0 / 11.0)
                             + t2 * ((1.0 / 13.0)
                             + t2 * (1.0 / 15.0))))))));
    return (double)exp + ln_m * DIJUN_MS_INV_LN2;
}

static inline double dijun_ms_exp2_d(double x)
{
    if (!dijun_ms_isfinite_d(x)) return 1.0;
    x = dijun_ms_clamp_d(x, -64.0, 64.0);
    int n = (x >= 0.0) ? (int)(x + 0.5) : (int)(x - 0.5);
    double r = (x - (double)n) * DIJUN_MS_LN2;
    double term = 1.0;
    double sum = 1.0;
    for (int k = 1; k <= 16; k++) {
        term *= r / (double)k;
        sum += term;
    }
    uint64_t eu = (uint64_t)(n + 1023) << 52;
    double scale = 1.0;
    __builtin_memcpy(&scale, &eu, sizeof(scale));
    return sum * scale;
}

static inline double dijun_ms_pow_d(double base, double exp)
{
    if (base <= 0.0) return 0.0;
    return dijun_ms_exp2_d(exp * dijun_ms_log2_d(base));
}

static inline double dijun_ms_ftz_d(double z)
{
    if (!dijun_ms_isfinite_d(z)) return 0.0;
    return (dijun_ms_fabs_d(z) < 1e-30) ? 0.0 : z;
}

/* ---------- SOS structs (double precision prevents 192kHz/384kHz DC cancellation error) ---------- */

struct dijun_sos_biquad {
    float b0, b1, b2, a1, a2, z1, z2;
};

struct dijun_ms_sos_coeff {
    double b0, b1, b2, a1, a2;
};

struct dijun_ms_sos_state {
    double z1, z2;
};

struct dijun_ms_coeff_bank {
    uint32_t enable_mask;
    uint32_t sample_rate;
    uint32_t tgeq_count;
    uint32_t tecp_age_count;
    uint32_t tecp_l_count;
    uint32_t tecp_r_count;
    uint32_t tsid_count;
    uint32_t fpeq_l_count;
    uint32_t fpeq_r_count;
    struct dijun_ms_sos_coeff tgeq[DIJUN_MS_MAX_TGEQ_SOS];
    struct dijun_ms_sos_coeff tecp_age[DIJUN_MS_MAX_TECP_AGE_SOS];
    struct dijun_ms_sos_coeff tecp_l[DIJUN_MS_MAX_TECP_BAND_SOS];
    struct dijun_ms_sos_coeff tecp_r[DIJUN_MS_MAX_TECP_BAND_SOS];
    struct dijun_ms_sos_coeff tsid[DIJUN_MS_MAX_TSID_SOS];
    struct dijun_ms_sos_coeff fpeq_l[DIJUN_MS_MAX_FPEQ_L_SOS];
    struct dijun_ms_sos_coeff fpeq_r[DIJUN_MS_MAX_FPEQ_R_SOS];
};

struct dijun_ms_chan_state {
    struct dijun_ms_sos_state tgeq[DIJUN_MS_MAX_TGEQ_SOS];
    struct dijun_ms_sos_state tecp_age[DIJUN_MS_MAX_TECP_AGE_SOS];
    struct dijun_ms_sos_state tecp_band[DIJUN_MS_MAX_TECP_BAND_SOS];
    struct dijun_ms_sos_state tsid[DIJUN_MS_MAX_TSID_SOS];
    struct dijun_ms_sos_state fpeq[DIJUN_MS_MAX_FPEQ_SOS];
};

#define DIJUN_MS_COEFF_BANK_WORDS  (sizeof(struct dijun_ms_coeff_bank) / sizeof(uint32_t))

struct dijun_misound_ctx {
    /* RT-private coefficient banks & DF2T state (NEVER touched by control writer) */
    struct dijun_ms_coeff_bank rt_banks[2];
    struct dijun_ms_chan_state state[2][2]; /* [slot 0/1][ch 0=L,1=R] */
    uint32_t rt_seen_seq;                   /* RT-private last applied seqlock seq */
    uint32_t cur_state_slot;                /* RT-private 0 or 1 */
    uint32_t xfade_rem;                     /* RT-private remaining crossfade samples [0..64] */
    /* Wait-free control->RT seqlock staging (even=committed, odd=writing) */
    uint32_t staged_seq;
    uint32_t staged_words[sizeof(struct dijun_ms_coeff_bank) / sizeof(uint32_t)];
    uint32_t sample_rate;                   /* atomic */
    uint32_t config_gen;                    /* atomic: monotonic publish counter */
    uint64_t frames_processed;              /* atomic telemetry */
    uint64_t frames_bypassed;               /* atomic telemetry */
    struct dijun_misound_cfg_v1 last_cfg;   /* control-thread only */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert((sizeof(struct dijun_ms_coeff_bank) % sizeof(uint32_t)) == 0u,
               "dijun_ms_coeff_bank must be 32-bit word aligned in size");
#endif

/* ---------- Mandatory Bit-Perfect / DoP / Native DSD / DP Bit-Exact guard ---------- */

static inline bool dijun_misound_should_bypass(uint32_t stream_flags)
{
    return (stream_flags & DIJUN_AUDIO_BIT_EXACT_BYPASS_MASK) != 0u;
}

static inline void dijun_ms_set_passthrough(struct dijun_ms_sos_coeff *c)
{
    c->b0 = 1.0;
    c->b1 = 0.0;
    c->b2 = 0.0;
    c->a1 = 0.0;
    c->a2 = 0.0;
}

/* ---------- Exact Orfanidis high-order Butterworth shelf SOS design ---------- */

static inline uint32_t dijun_misound_design_shelf(bool is_high,
                                                  double fc_hz,
                                                  double fs_hz,
                                                  double gain_db,
                                                  uint32_t order,
                                                  double q,
                                                  struct dijun_ms_sos_coeff *out_sos,
                                                  uint32_t max_sos)
{
    if (!out_sos || max_sos == 0u) return 0u;
    if (!dijun_ms_isfinite_d(fs_hz) || fs_hz < 8000.0) fs_hz = 48000.0;
    if (fs_hz > 384000.0) fs_hz = 384000.0;
    if (!dijun_ms_isfinite_d(gain_db) || dijun_ms_fabs_d(gain_db) < 1e-4 || order == 0u) {
        dijun_ms_set_passthrough(&out_sos[0]);
        return 1u;
    }
    if (!dijun_ms_isfinite_d(q) || q <= 0.0) q = 1.0;
    fc_hz = dijun_ms_clamp_d(fc_hz, 5.0, 0.48 * fs_hz);
    gain_db = dijun_ms_clamp_d(gain_db, -24.0, 24.0);

    double N = (double)order;
    double G = dijun_ms_pow_d(10.0, gain_db / 20.0);
    double G_B = dijun_ms_pow_d(10.0, 0.5 * gain_db / 20.0);
    double wc = 2.0 * DIJUN_MS_PI * fc_hz / fs_hz;
    double g_root = dijun_ms_pow_d(G, 1.0 / N);
    double q_root = dijun_ms_pow_d(q, 1.0 / N);
    double denom_g = (G_B * G_B - 1.0);
    double g_fac;
    if (dijun_ms_fabs_d(denom_g) > 1e-7) {
        double ratio = (G * G - G_B * G_B) / denom_g;
        if (ratio > 0.0 && dijun_ms_isfinite_d(ratio)) {
            g_fac = dijun_ms_pow_d(dijun_ms_sqrt_d(ratio), -1.0 / N);
        } else {
            g_fac = dijun_ms_pow_d(G, -0.5 / N);
        }
    } else {
        g_fac = dijun_ms_pow_d(G, -0.5 / N);
    }

    double sh = 0.0, ch = 1.0;
    dijun_ms_sincos_d(0.5 * wc, &sh, &ch);
    double t_arg;
    if (is_high) {
        if (dijun_ms_fabs_d(sh) < 1e-12) sh = (sh >= 0.0) ? 1e-12 : -1e-12;
        t_arg = ch / sh; /* cot(wc/2) = tan(pi/2 - wc/2): exact down to sub-20Hz at 192kHz */
    } else {
        if (dijun_ms_fabs_d(ch) < 1e-12) ch = (ch >= 0.0) ? 1e-12 : -1e-12;
        t_arg = sh / ch;
    }
    double beta = t_arg * g_fac;
    double beta2 = beta * beta;
    double g_beta = g_root * beta;
    double g_beta2 = g_beta * g_beta;

    uint32_t pairs = order / 2u;
    uint32_t written = 0u;
    for (uint32_t k = 0u; k < pairs && written < max_sos; k++) {
        double ang = (double)(2u * k + 1u) * DIJUN_MS_PI / (2.0 * N);
        double sk = 0.0;
        dijun_ms_sincos_d(ang, &sk, NULL);
        double c_k = sk / q_root;
        double D = 1.0 + 2.0 * beta * c_k + beta2;
        if (dijun_ms_fabs_d(D) < 1e-18) D = 1e-18;
        double b0 = (1.0 + 2.0 * g_beta * c_k + g_beta2) / D;
        double b1 = (is_high ? (2.0 * (1.0 - g_beta2)) : (2.0 * (g_beta2 - 1.0))) / D;
        double b2 = (1.0 - 2.0 * g_beta * c_k + g_beta2) / D;
        double a1 = (is_high ? (2.0 * (1.0 - beta2)) : (2.0 * (beta2 - 1.0))) / D;
        double a2 = (1.0 - 2.0 * beta * c_k + beta2) / D;
        out_sos[written].b0 = b0;
        out_sos[written].b1 = b1;
        out_sos[written].b2 = b2;
        out_sos[written].a1 = a1;
        out_sos[written].a2 = a2;
        written++;
    }
    if ((order & 1u) != 0u && written < max_sos) {
        double D = beta + 1.0;
        if (dijun_ms_fabs_d(D) < 1e-18) D = 1e-18;
        out_sos[written].b0 = (g_beta + 1.0) / D;
        out_sos[written].b1 = (is_high ? (1.0 - g_beta) : (g_beta - 1.0)) / D;
        out_sos[written].b2 = 0.0;
        out_sos[written].a1 = (is_high ? (1.0 - beta) : (beta - 1.0)) / D;
        out_sos[written].a2 = 0.0;
        written++;
    }
    return written;
}

/* RBJ 2nd-order HPF / LPF / Peaking EQ for speaker FPEQ */
static inline void dijun_ms_design_rbj(int kind, double fc_hz, double fs_hz,
                                       double gain_db, double q,
                                       struct dijun_ms_sos_coeff *out)
{
    if (!out) return;
    if (fs_hz < 8000.0) fs_hz = 48000.0;
    if (fc_hz <= 1.0 || fc_hz >= 0.49 * fs_hz || q <= 0.0) {
        dijun_ms_set_passthrough(out);
        return;
    }
    double w0 = 2.0 * DIJUN_MS_PI * fc_hz / fs_hz;
    double sw = 0.0, cw = 1.0;
    dijun_ms_sincos_d(w0, &sw, &cw);
    double alpha = sw / (2.0 * q);
    double b0, b1, b2, a0, a1, a2;
    if (kind == 1) { /* HPF */
        b0 = (1.0 + cw) * 0.5;
        b1 = -(1.0 + cw);
        b2 = (1.0 + cw) * 0.5;
        a0 = 1.0 + alpha;
        a1 = -2.0 * cw;
        a2 = 1.0 - alpha;
    } else if (kind == 2) { /* LPF */
        b0 = (1.0 - cw) * 0.5;
        b1 = 1.0 - cw;
        b2 = (1.0 - cw) * 0.5;
        a0 = 1.0 + alpha;
        a1 = -2.0 * cw;
        a2 = 1.0 - alpha;
    } else { /* Peaking */
        if (dijun_ms_fabs_d(gain_db) < 1e-4) {
            dijun_ms_set_passthrough(out);
            return;
        }
        double A = dijun_ms_pow_d(10.0, gain_db / 40.0);
        b0 = 1.0 + alpha * A;
        b1 = -2.0 * cw;
        b2 = 1.0 - alpha * A;
        a0 = 1.0 + alpha / A;
        a1 = -2.0 * cw;
        a2 = 1.0 - alpha / A;
    }
    double inv_a0 = 1.0 / a0;
    out->b0 = b0 * inv_a0;
    out->b1 = b1 * inv_a0;
    out->b2 = b2 * inv_a0;
    out->a1 = a1 * inv_a0;
    out->a2 = a2 * inv_a0;
}

/* ---------- Normalization helpers (spec 3.3.2) ---------- */

static inline void dijun_misound_normalize_tgeq(const float in_db[10], float out_db[10])
{
    float sum = 0.0f;
    for (size_t i = 0u; i < 10u; i++) {
        out_db[i] = dijun_ms_clamp_f(in_db[i], -6.0f, 6.0f);
        sum += out_db[i];
    }
    float mean = sum * 0.1f;
    for (size_t i = 0u; i < 10u; i++) {
        out_db[i] -= mean;
    }
}

static inline void dijun_misound_normalize_tecp6(const float in_db[6], float out_db[6])
{
    float sum = 0.0f;
    float tmp[6];
    for (size_t i = 0u; i < 6u; i++) {
        tmp[i] = dijun_ms_isfinite_f(in_db[i]) ? in_db[i] : 0.0f;
        sum += tmp[i];
    }
    float mean = sum / 6.0f;
    for (size_t i = 0u; i < 6u; i++) {
        out_db[i] = dijun_ms_clamp_f(tmp[i] - mean, -6.0f, 6.0f);
    }
}

/* Build telescoping 8th-order shelving GEQ using explicit crossover frequencies */
static inline uint32_t dijun_misound_build_shelving_geq_xfreq(const float *gains_db,
                                                              uint32_t n_bands,
                                                              const double *xfreq_hz,
                                                              double fs_hz,
                                                              struct dijun_ms_sos_coeff *out_sos,
                                                              uint32_t max_sos)
{
    if (!gains_db || !xfreq_hz || n_bands < 2u || !out_sos) return 0u;
    uint32_t pos = 0u;
    /* Band 0: lowshelf at xfreq[0] with gain[0] */
    pos += dijun_misound_design_shelf(false, xfreq_hz[0], fs_hz, (double)gains_db[0],
                                      8u, 1.0, out_sos + pos, max_sos - pos);
    /* Band 1: highshelf at xfreq[0] with gain[1] */
    if (pos < max_sos) {
        pos += dijun_misound_design_shelf(true, xfreq_hz[0], fs_hz, (double)gains_db[1],
                                          8u, 1.0, out_sos + pos, max_sos - pos);
    }
    /* Bands 2..N-1: highshelf at xfreq[i-1] with delta (gain[i] - gain[i-1]) */
    for (uint32_t i = 2u; i < n_bands && pos < max_sos; i++) {
        double delta = (double)gains_db[i] - (double)gains_db[i - 1u];
        pos += dijun_misound_design_shelf(true, xfreq_hz[i - 1u], fs_hz, delta,
                                          8u, 1.0, out_sos + pos, max_sos - pos);
    }
    return pos;
}

static inline uint32_t dijun_misound_build_shelving_geq_log(const float *gains_db,
                                                            uint32_t n_bands,
                                                            double f_low,
                                                            double f_high,
                                                            double fs_hz,
                                                            struct dijun_ms_sos_coeff *out_sos,
                                                            uint32_t max_sos)
{
    if (n_bands < 2u || n_bands > 16u || f_low <= 0.0 || f_high <= f_low) return 0u;
    double c[16];
    double xfreq[15];
    double l0 = dijun_ms_log2_d(f_low);
    double l1 = dijun_ms_log2_d(f_high);
    double step = (l1 - l0) / (double)(n_bands - 1u);
    for (uint32_t i = 0u; i < n_bands; i++) {
        c[i] = l0 + (double)i * step;
    }
    for (uint32_t k = 0u; k < n_bands - 1u; k++) {
        xfreq[k] = dijun_ms_exp2_d(0.5 * (c[k] + c[k + 1u]));
    }
    return dijun_misound_build_shelving_geq_xfreq(gains_db, n_bands, xfreq, fs_hz, out_sos, max_sos);
}

/* ---------- Bank compilation (control thread only) ---------- */

static inline void dijun_misound_compile_bank(struct dijun_ms_coeff_bank *b,
                                              const struct dijun_misound_cfg_v1 *cfg,
                                              uint32_t sample_rate)
{
    memset(b, 0, sizeof(*b));
    if (sample_rate < 8000u || sample_rate > 384000u) sample_rate = 48000u;
    b->sample_rate = sample_rate;
    b->enable_mask = cfg ? cfg->enable_mask : 0u;
    if (!cfg || b->enable_mask == 0u) return;

    double fs = (double)sample_rate;

    if ((cfg->enable_mask & DIJUN_MISOUND_EN_TGEQ) != 0u) {
        float raw[10], norm[10];
        memcpy(raw, cfg->tgeq_db, sizeof(raw));
        dijun_misound_normalize_tgeq(raw, norm);
        b->tgeq_count = dijun_misound_build_shelving_geq_log(
            norm, 10u, 141.0, 13875.0, fs, b->tgeq, DIJUN_MS_MAX_TGEQ_SOS);
    }

    if ((cfg->enable_mask & DIJUN_MISOUND_EN_TECP_AGE) != 0u) {
        double fc = 0.0, gdb = 0.0;
        switch (cfg->age_preset) {
        case 1u: fc = 6500.0; gdb = 5.5; break; /* <30 */
        case 2u: fc = 6000.0; gdb = 6.0; break; /* 30-60 */
        case 3u: fc = 4000.0; gdb = 8.0; break; /* >60 */
        default: break;
        }
        if (fc > 0.0) {
            b->tecp_age_count = dijun_misound_design_shelf(
                true, fc, fs, gdb, 4u, 1.0, b->tecp_age, DIJUN_MS_MAX_TECP_AGE_SOS);
        }
    }

    if ((cfg->enable_mask & DIJUN_MISOUND_EN_TECP_CUSTOM) != 0u) {
        float raw_l[6], raw_r[6], norm_l[6], norm_r[6];
        memcpy(raw_l, cfg->tecp_left_db, sizeof(raw_l));
        memcpy(raw_r, cfg->tecp_right_db, sizeof(raw_r));
        dijun_misound_normalize_tecp6(raw_l, norm_l);
        dijun_misound_normalize_tecp6(raw_r, norm_r);
        b->tecp_l_count = dijun_misound_build_shelving_geq_log(
            norm_l, 6u, 250.0, 8000.0, fs, b->tecp_l, DIJUN_MS_MAX_TECP_BAND_SOS);
        b->tecp_r_count = dijun_misound_build_shelving_geq_log(
            norm_r, 6u, 250.0, 8000.0, fs, b->tecp_r, DIJUN_MS_MAX_TECP_BAND_SOS);
    }

    if ((cfg->enable_mask & DIJUN_MISOUND_EN_TSID) != 0u) {
        static const double k_tsid_xf1[2] = { 300.0, 3000.0 };
        static const double k_tsid_xf2[2] = { 500.0, 5000.0 };
        float g1[3], g2[3];
        for (size_t i = 0u; i < 3u; i++) {
            g1[i] = dijun_ms_clamp_f(cfg->tsid_db[i], -12.0f, 12.0f);
            g2[i] = dijun_ms_clamp_f(cfg->tsid_db[i + 3u], -12.0f, 12.0f);
        }
        uint32_t n1 = dijun_misound_build_shelving_geq_xfreq(
            g1, 3u, k_tsid_xf1, fs, b->tsid, DIJUN_MS_MAX_TSID_SOS);
        uint32_t n2 = dijun_misound_build_shelving_geq_xfreq(
            g2, 3u, k_tsid_xf2, fs, b->tsid + n1, DIJUN_MS_MAX_TSID_SOS - n1);
        b->tsid_count = n1 + n2;
    }

    if ((cfg->enable_mask & DIJUN_MISOUND_EN_SPK_PEQ) != 0u) {
        /* Profile 0 from mis_legacytuning_configs.bin */
        dijun_ms_design_rbj(1, 80.0, fs, 0.0, DIJUN_MS_INV_SQRT2, &b->fpeq_l[0]);
        dijun_ms_design_rbj(0, 840.0, fs, -10.0, 3.0, &b->fpeq_l[1]);
        dijun_ms_design_rbj(0, 1200.0, fs, -5.0, 4.0, &b->fpeq_l[2]);
        dijun_ms_design_rbj(0, 3900.0, fs, -3.0, 3.0, &b->fpeq_l[3]);
        b->fpeq_l_count = 4u;

        dijun_ms_design_rbj(1, 80.0, fs, 0.0, DIJUN_MS_INV_SQRT2, &b->fpeq_r[0]);
        dijun_ms_design_rbj(0, 460.0, fs, -4.0, 4.0, &b->fpeq_r[1]);
        dijun_ms_design_rbj(0, 790.0, fs, -5.0, 4.0, &b->fpeq_r[2]);
        dijun_ms_design_rbj(0, 1300.0, fs, -5.0, 5.0, &b->fpeq_r[3]);
        dijun_ms_design_rbj(0, 5600.0, fs, -4.0, 4.0, &b->fpeq_r[4]);
        dijun_ms_design_rbj(2, 16000.0, fs, 0.0, DIJUN_MS_INV_SQRT2, &b->fpeq_r[5]);
        b->fpeq_r_count = 6u;
    }
}

/* ---------- Init & Lock-free control publish ---------- */

static inline void dijun_misound_init(struct dijun_misound_ctx *ctx, uint32_t sample_rate)
{
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    uint32_t sr = (sample_rate >= 8000u && sample_rate <= 384000u) ? sample_rate : 48000u;
    __atomic_store_n(&ctx->sample_rate, sr, __ATOMIC_RELAXED);
    ctx->last_cfg.version = 1u;
}

static inline int dijun_misound_configure(struct dijun_misound_ctx *ctx,
                                          const struct dijun_misound_cfg_v1 *cfg,
                                          uint32_t sample_rate)
{
    if (!ctx || !cfg) return -22; /* -EINVAL */
    if (cfg->version != 0u && cfg->version != 1u) return -22;
    if (cfg->age_preset > 3u) return -22;

    uint32_t cur_sr = __atomic_load_n(&ctx->sample_rate, __ATOMIC_RELAXED);
    uint32_t sr = (sample_rate >= 8000u && sample_rate <= 384000u) ? sample_rate : cur_sr;
    struct dijun_ms_coeff_bank tmp;
    dijun_misound_compile_bank(&tmp, cfg, sr);

    const unsigned char *src_bytes = (const unsigned char *)&tmp;
    const size_t nwords = DIJUN_MS_COEFF_BANK_WORDS;
    uint32_t s = __atomic_load_n(&ctx->staged_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&ctx->staged_seq, s + 1u, __ATOMIC_RELEASE); /* odd = writing */
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (size_t i = 0u; i < nwords; i++) {
        uint32_t w = 0u;
        __builtin_memcpy(&w, src_bytes + i * sizeof(uint32_t), sizeof(w));
        __atomic_store_n(&ctx->staged_words[i], w, __ATOMIC_RELAXED);
    }
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&ctx->staged_seq, s + 2u, __ATOMIC_RELEASE); /* even = committed */

    ctx->last_cfg = *cfg;
    ctx->last_cfg.version = 1u;
    __atomic_store_n(&ctx->sample_rate, sr, __ATOMIC_RELEASE);
    __atomic_fetch_add(&ctx->config_gen, 1u, __ATOMIC_RELEASE);
    return 0;
}

static inline void dijun_misound_reset_states(struct dijun_misound_ctx *ctx)
{
    if (!ctx) return;
    memset(ctx->state, 0, sizeof(ctx->state));
    ctx->xfade_rem = 0u;
}

/* ---------- DF2T SOS chain execution (RT-safe: 0 malloc, 0 lock, double precision) ---------- */

static inline double dijun_ms_run_sos_chain(const struct dijun_ms_sos_coeff *coeffs,
                                            struct dijun_ms_sos_state *states,
                                            uint32_t count,
                                            double x)
{
    if (!dijun_ms_isfinite_d(x)) x = 0.0;
    for (uint32_t i = 0u; i < count; i++) {
        const struct dijun_ms_sos_coeff *c = &coeffs[i];
        struct dijun_ms_sos_state *s = &states[i];
        double y = c->b0 * x + s->z1;
        double nz1 = c->b1 * x - c->a1 * y + s->z2;
        double nz2 = c->b2 * x - c->a2 * y;
        if (!dijun_ms_isfinite_d(y) || !dijun_ms_isfinite_d(nz1) || !dijun_ms_isfinite_d(nz2)) {
            s->z1 = 0.0;
            s->z2 = 0.0;
            x = 0.0;
            continue;
        }
        s->z1 = dijun_ms_ftz_d(nz1);
        s->z2 = dijun_ms_ftz_d(nz2);
        x = y;
    }
    return x;
}

static inline float dijun_ms_eval_bank_sample(const struct dijun_ms_coeff_bank *b,
                                              struct dijun_ms_chan_state *st,
                                              uint32_t ch,
                                              float x_in)
{
    if (!b || b->enable_mask == 0u) {
        return dijun_ms_isfinite_f(x_in) ? x_in : 0.0f;
    }
    double x = dijun_ms_isfinite_f(x_in) ? (double)x_in : 0.0;
    if (b->tgeq_count > 0u) {
        x = dijun_ms_run_sos_chain(b->tgeq, st->tgeq, b->tgeq_count, x);
    }
    if (b->tecp_age_count > 0u) {
        x = dijun_ms_run_sos_chain(b->tecp_age, st->tecp_age, b->tecp_age_count, x);
    }
    if (ch == 0u && b->tecp_l_count > 0u) {
        x = dijun_ms_run_sos_chain(b->tecp_l, st->tecp_band, b->tecp_l_count, x);
    } else if (ch == 1u && b->tecp_r_count > 0u) {
        x = dijun_ms_run_sos_chain(b->tecp_r, st->tecp_band, b->tecp_r_count, x);
    }
    if (b->tsid_count > 0u) {
        x = dijun_ms_run_sos_chain(b->tsid, st->tsid, b->tsid_count, x);
    }
    if (ch == 0u && b->fpeq_l_count > 0u) {
        x = dijun_ms_run_sos_chain(b->fpeq_l, st->fpeq, b->fpeq_l_count, x);
    } else if (ch == 1u && b->fpeq_r_count > 0u) {
        x = dijun_ms_run_sos_chain(b->fpeq_r, st->fpeq, b->fpeq_r_count, x);
    }
    float out = (float)x;
    return dijun_ms_isfinite_f(out) ? out : 0.0f;
}

static inline void dijun_ms_rt_poll_bank(struct dijun_misound_ctx *ctx)
{
    uint32_t s1 = __atomic_load_n(&ctx->staged_seq, __ATOMIC_ACQUIRE);
    if (s1 == ctx->rt_seen_seq || (s1 & 1u) != 0u) return;

    uint32_t next_slot = ctx->cur_state_slot ^ 1u;
    struct dijun_ms_coeff_bank local;
    unsigned char *dst_bytes = (unsigned char *)&local;
    const size_t nwords = DIJUN_MS_COEFF_BANK_WORDS;
    for (size_t i = 0u; i < nwords; i++) {
        uint32_t w = __atomic_load_n(&ctx->staged_words[i], __ATOMIC_RELAXED);
        __builtin_memcpy(dst_bytes + i * sizeof(uint32_t), &w, sizeof(w));
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    uint32_t s2 = __atomic_load_n(&ctx->staged_seq, __ATOMIC_ACQUIRE);
    if (s2 != s1) {
        /* Writer updated mid-copy: stay on RT-private bank and retry next frame */
        return;
    }
    ctx->rt_banks[next_slot] = local;
    memset(ctx->state[next_slot], 0, sizeof(ctx->state[next_slot]));
    ctx->cur_state_slot = next_slot;
    ctx->xfade_rem = DIJUN_MS_XFADE_SAMPLES;
    ctx->rt_seen_seq = s1;
}

static inline void dijun_misound_process_f32(struct dijun_misound_ctx *ctx,
                                             float *samples,
                                             size_t frames,
                                             uint32_t channels,
                                             uint32_t stream_flags)
{
    if (!ctx || !samples || frames == 0u || channels == 0u || channels > 2u) return;
    if (dijun_misound_should_bypass(stream_flags)) {
        __atomic_fetch_add(&ctx->frames_bypassed, (uint64_t)frames, __ATOMIC_RELAXED);
        return;
    }
    dijun_ms_rt_poll_bank(ctx);
    uint32_t slot_cur = ctx->cur_state_slot;
    uint32_t slot_prev = slot_cur ^ 1u;
    const struct dijun_ms_coeff_bank *b_cur = &ctx->rt_banks[slot_cur];
    if (b_cur->enable_mask == 0u && ctx->xfade_rem == 0u) {
        __atomic_fetch_add(&ctx->frames_bypassed, (uint64_t)frames, __ATOMIC_RELAXED);
        return;
    }
    const struct dijun_ms_coeff_bank *b_prev = &ctx->rt_banks[slot_prev];

    for (size_t f = 0u; f < frames; f++) {
        bool xfade = (ctx->xfade_rem > 0u);
        float w_new = 1.0f;
        if (xfade) {
            uint32_t step = (DIJUN_MS_XFADE_SAMPLES - ctx->xfade_rem) + 1u;
            w_new = (float)step / (float)DIJUN_MS_XFADE_SAMPLES;
            ctx->xfade_rem--;
        }
        float w_old = 1.0f - w_new;
        for (uint32_t ch = 0u; ch < channels; ch++) {
            float x = samples[f * channels + ch];
            if (!dijun_ms_isfinite_f(x)) x = 0.0f;
            float y_new = dijun_ms_eval_bank_sample(b_cur, &ctx->state[slot_cur][ch], ch, x);
            float y = y_new;
            if (xfade) {
                float y_old = dijun_ms_eval_bank_sample(b_prev, &ctx->state[slot_prev][ch], ch, x);
                y = w_old * y_old + w_new * y_new;
            }
            samples[f * channels + ch] = dijun_ms_isfinite_f(y) ? y : 0.0f;
        }
    }
    __atomic_fetch_add(&ctx->frames_processed, (uint64_t)frames, __ATOMIC_RELAXED);
}

static inline void dijun_misound_process_s16(struct dijun_misound_ctx *ctx,
                                             int16_t *samples,
                                             size_t frames,
                                             uint32_t channels,
                                             uint32_t stream_flags)
{
    if (!ctx || !samples || frames == 0u || channels == 0u || channels > 2u) return;
    if (dijun_misound_should_bypass(stream_flags)) {
        __atomic_fetch_add(&ctx->frames_bypassed, (uint64_t)frames, __ATOMIC_RELAXED);
        return;
    }
    dijun_ms_rt_poll_bank(ctx);
    uint32_t slot_cur = ctx->cur_state_slot;
    uint32_t slot_prev = slot_cur ^ 1u;
    const struct dijun_ms_coeff_bank *b_cur = &ctx->rt_banks[slot_cur];
    if (b_cur->enable_mask == 0u && ctx->xfade_rem == 0u) {
        __atomic_fetch_add(&ctx->frames_bypassed, (uint64_t)frames, __ATOMIC_RELAXED);
        return;
    }
    const struct dijun_ms_coeff_bank *b_prev = &ctx->rt_banks[slot_prev];

    for (size_t f = 0u; f < frames; f++) {
        bool xfade = (ctx->xfade_rem > 0u);
        float w_new = 1.0f;
        if (xfade) {
            uint32_t step = (DIJUN_MS_XFADE_SAMPLES - ctx->xfade_rem) + 1u;
            w_new = (float)step / (float)DIJUN_MS_XFADE_SAMPLES;
            ctx->xfade_rem--;
        }
        float w_old = 1.0f - w_new;
        for (uint32_t ch = 0u; ch < channels; ch++) {
            float x = (float)samples[f * channels + ch] / 32768.0f;
            float y_new = dijun_ms_eval_bank_sample(b_cur, &ctx->state[slot_cur][ch], ch, x);
            float y = y_new;
            if (xfade) {
                float y_old = dijun_ms_eval_bank_sample(b_prev, &ctx->state[slot_prev][ch], ch, x);
                y = w_old * y_old + w_new * y_new;
            }
            if (!dijun_ms_isfinite_f(y)) y = 0.0f;
            float scaled = y * 32768.0f;
            if (scaled > 32767.0f) scaled = 32767.0f;
            if (scaled < -32768.0f) scaled = -32768.0f;
            samples[f * channels + ch] = (int16_t)(scaled >= 0.0f ? (scaled + 0.5f) : (scaled - 0.5f));
        }
    }
    __atomic_fetch_add(&ctx->frames_processed, (uint64_t)frames, __ATOMIC_RELAXED);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MISOUND_DSP_H */
