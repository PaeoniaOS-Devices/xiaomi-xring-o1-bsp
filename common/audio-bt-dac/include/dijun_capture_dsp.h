/* SPDX-License-Identifier: Apache-2.0
 * dijun_capture_dsp.h - Pure open-source, zero-allocation, zero-libm Capture DSP (Track A).
 *
 * Implements Track A uplink DSP for Wave H4 B-11:
 *   1. OZO classical sub-band beamformer (2-mic baseline d = 0.14257 m from microphone_characteristics.xml):
 *      - 3rd-order Lagrange Farrow fractional delay line
 *      - Low-band (<= 1203 Hz): differential cardioid/supercardioid nulling with 6 dB/oct pre-EQ (120 Hz floor)
 *      - High-band (> 1203 Hz): anti-aliasing delay-and-sum + M/S side attenuation
 *      - Dual-mic coherence wind-noise detector (20..300 Hz gamma_12) + adaptive 4th-order Butterworth HPF (80->280 Hz)
 *   2. seaaudio classical fallback denoiser (for CLEAN builds or Track B worker offline fallback):
 *      - Static 512-pt Radix-2 FFT + sqrt-Hann 50% overlap-add (ZERO malloc)
 *      - Minimum Statistics noise PSD tracker (8 sub-windows)
 *      - Ephraim-Malah decision-directed Wiener gain (alpha=0.96, floor -18 dB)
 *      - Soft-knee DRC (-26 dB threshold, 6 dB knee) + 10% comfort noise blend + [-0.999, +0.999] limiter
 */
#ifndef DIJUN_CAPTURE_DSP_H
#define DIJUN_CAPTURE_DSP_H

#include "dijun_sidecar_protocol.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_CAP_MIC_BASELINE_M   0.14257
#define DIJUN_CAP_SOUND_SPEED_MPS  343.0
#define DIJUN_CAP_TAU_MAX_S        (DIJUN_CAP_MIC_BASELINE_M / DIJUN_CAP_SOUND_SPEED_MPS)
#define DIJUN_CAP_F_ALIAS_HZ       1203.0
#define DIJUN_CAP_DELAY_LINE_LEN   64u
#define DIJUN_CAP_PI               3.14159265358979323846
#define DIJUN_CAP_HALF_PI          1.57079632679489661923
#define DIJUN_CAP_LN2              0.69314718055994530942
#define DIJUN_CAP_INV_LN2          1.44269504088896340736
#define DIJUN_CAP_SQRT2            1.41421356237309504880
#define DIJUN_CAP_INV_SQRT2        0.70710678118654752440

/* Classic denoiser FFT parameters (static, zero malloc) */
#define DIJUN_CAP_FFT_N            512u
#define DIJUN_CAP_FFT_HOP          256u
#define DIJUN_CAP_FFT_BINS         (DIJUN_CAP_FFT_N / 2u + 1u)
#define DIJUN_CAP_MS_SUBWINS       8u
#define DIJUN_CAP_MS_SUBWIN_LEN    16u
#define DIJUN_CAP_DENOISE_FLOOR    0.12589254f /* -18.0 dB */
#define DIJUN_CAP_COMFORT_MIX      0.10f       /* 10% original blend */
#define DIJUN_CAP_HARD_LIMIT       0.999f

/* ---------- Pure IEEE-754 zero-libm math helpers ---------- */

static inline bool dijun_cd_isfinite_f(float x)
{
    uint32_t u = 0U;
    __builtin_memcpy(&u, &x, sizeof(u));
    return ((u & 0x7F800000U) != 0x7F800000U);
}

static inline bool dijun_cd_isfinite_d(double x)
{
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    return ((u & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL);
}

static inline float  dijun_cd_fabs_f(float x)  { return (x < 0.0f) ? -x : x; }
static inline double dijun_cd_fabs_d(double x) { return (x < 0.0) ? -x : x; }

static inline float dijun_cd_clamp_f(float x, float lo, float hi)
{
    if (!dijun_cd_isfinite_f(x)) return lo;
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static inline double dijun_cd_clamp_d(double x, double lo, double hi)
{
    if (!dijun_cd_isfinite_d(x)) return lo;
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static inline float dijun_cd_ftz_f(float x)
{
    if (!dijun_cd_isfinite_f(x)) return 0.0f;
    return (dijun_cd_fabs_f(x) < 1e-20f) ? 0.0f : x;
}

static inline double dijun_cd_sqrt_d(double x)
{
    if (!dijun_cd_isfinite_d(x) || x <= 0.0) return 0.0;
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    int exp = (int)((u >> 52) & 0x7FFULL) - 1023;
    uint64_t mant = (u & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = 0.0;
    __builtin_memcpy(&m, &mant, sizeof(m));
    if (exp & 1) { m *= 2.0; exp -= 1; }
    double y = 0.41731 + 0.59016 * m;
    for (int i = 0; i < 5; i++) y = 0.5 * (y + m / y);
    uint64_t eu = (uint64_t)((exp / 2) + 1023) << 52;
    double scale = 1.0;
    __builtin_memcpy(&scale, &eu, sizeof(scale));
    return y * scale;
}

static inline float dijun_cd_sqrt_f(float x)
{
    return (float)dijun_cd_sqrt_d((double)x);
}

static inline void dijun_cd_sincos_d(double x, double *out_sin, double *out_cos)
{
    if (!dijun_cd_isfinite_d(x)) {
        if (out_sin) *out_sin = 0.0;
        if (out_cos) *out_cos = 1.0;
        return;
    }
    double qd = x / DIJUN_CAP_HALF_PI;
    int64_t q = (qd >= 0.0) ? (int64_t)(qd + 0.5) : (int64_t)(qd - 0.5);
    double r = x - (double)q * DIJUN_CAP_HALF_PI;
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

static inline double dijun_cd_log2_d(double x)
{
    if (!dijun_cd_isfinite_d(x) || x <= 0.0) return -1000.0;
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    int exp = (int)((u >> 52) & 0x7FFULL) - 1023;
    uint64_t mant = (u & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL;
    double m = 0.0;
    __builtin_memcpy(&m, &mant, sizeof(m));
    if (m > DIJUN_CAP_SQRT2) { m *= 0.5; exp += 1; }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double ln_m = 2.0 * t * (1.0 + t2 * ((1.0 / 3.0)
                             + t2 * ((1.0 / 5.0)
                             + t2 * ((1.0 / 7.0)
                             + t2 * ((1.0 / 9.0)
                             + t2 * ((1.0 / 11.0)
                             + t2 * ((1.0 / 13.0)
                             + t2 * (1.0 / 15.0))))))));
    return (double)exp + ln_m * DIJUN_CAP_INV_LN2;
}

static inline double dijun_cd_exp2_d(double x)
{
    if (!dijun_cd_isfinite_d(x)) return 1.0;
    x = dijun_cd_clamp_d(x, -64.0, 64.0);
    int n = (x >= 0.0) ? (int)(x + 0.5) : (int)(x - 0.5);
    double r = (x - (double)n) * DIJUN_CAP_LN2;
    double term = 1.0, sum = 1.0;
    for (int k = 1; k <= 14; k++) {
        term *= r / (double)k;
        sum += term;
    }
    uint64_t eu = (uint64_t)(n + 1023) << 52;
    double scale = 1.0;
    __builtin_memcpy(&scale, &eu, sizeof(scale));
    return sum * scale;
}

static inline double dijun_cd_pow10_d(double x)
{
    return dijun_cd_exp2_d(x * 3.32192809488736234787);
}

static inline double dijun_cd_log10_d(double x)
{
    return dijun_cd_log2_d(x) * 0.30102999566398119521;
}

/* ---------- Biquad helper ---------- */

struct dijun_cd_biquad {
    float b0, b1, b2, a1, a2, z1, z2;
};

static inline void dijun_cd_bq_design(struct dijun_cd_biquad *bq,
                                      int kind, double fc_hz, double fs_hz, double q)
{
    if (fs_hz < 8000.0) fs_hz = 48000.0;
    fc_hz = dijun_cd_clamp_d(fc_hz, 5.0, 0.48 * fs_hz);
    if (q <= 0.0) q = DIJUN_CAP_INV_SQRT2;
    double w0 = 2.0 * DIJUN_CAP_PI * fc_hz / fs_hz;
    double sw = 0.0, cw = 1.0;
    dijun_cd_sincos_d(w0, &sw, &cw);
    double alpha = sw / (2.0 * q);
    double b0, b1, b2, a0, a1, a2;
    if (kind == 1) { /* HPF */
        b0 = (1.0 + cw) * 0.5;
        b1 = -(1.0 + cw);
        b2 = (1.0 + cw) * 0.5;
    } else { /* LPF */
        b0 = (1.0 - cw) * 0.5;
        b1 = 1.0 - cw;
        b2 = (1.0 - cw) * 0.5;
    }
    a0 = 1.0 + alpha;
    a1 = -2.0 * cw;
    a2 = 1.0 - alpha;
    double inv_a0 = 1.0 / a0;
    bq->b0 = (float)(b0 * inv_a0);
    bq->b1 = (float)(b1 * inv_a0);
    bq->b2 = (float)(b2 * inv_a0);
    bq->a1 = (float)(a1 * inv_a0);
    bq->a2 = (float)(a2 * inv_a0);
}

static inline void dijun_cd_bq_lowshelf_eq(struct dijun_cd_biquad *bq,
                                           double fc_hz, double fs_hz, double gain_db)
{
    if (fs_hz < 8000.0) fs_hz = 48000.0;
    fc_hz = dijun_cd_clamp_d(fc_hz, 20.0, 0.45 * fs_hz);
    double A = dijun_cd_pow10_d(gain_db / 40.0);
    double w0 = 2.0 * DIJUN_CAP_PI * fc_hz / fs_hz;
    double sw = 0.0, cw = 1.0;
    dijun_cd_sincos_d(w0, &sw, &cw);
    double alpha = sw * DIJUN_CAP_INV_SQRT2;
    double sqA = dijun_cd_sqrt_d(A);
    double t = 2.0 * sqA * alpha;
    double b0 = A * ((A + 1.0) - (A - 1.0) * cw + t);
    double b1 = 2.0 * A * ((A - 1.0) - (A + 1.0) * cw);
    double b2 = A * ((A + 1.0) - (A - 1.0) * cw - t);
    double a0 = (A + 1.0) + (A - 1.0) * cw + t;
    double a1 = -2.0 * ((A - 1.0) + (A + 1.0) * cw);
    double a2 = (A + 1.0) + (A - 1.0) * cw - t;
    double inv_a0 = 1.0 / a0;
    bq->b0 = (float)(b0 * inv_a0);
    bq->b1 = (float)(b1 * inv_a0);
    bq->b2 = (float)(b2 * inv_a0);
    bq->a1 = (float)(a1 * inv_a0);
    bq->a2 = (float)(a2 * inv_a0);
}

static inline float dijun_cd_bq_step(struct dijun_cd_biquad *bq, float x)
{
    if (!dijun_cd_isfinite_f(x)) x = 0.0f;
    float y = bq->b0 * x + bq->z1;
    float nz1 = bq->b1 * x - bq->a1 * y + bq->z2;
    float nz2 = bq->b2 * x - bq->a2 * y;
    if (!dijun_cd_isfinite_f(y) || !dijun_cd_isfinite_f(nz1) || !dijun_cd_isfinite_f(nz2)) {
        bq->z1 = 0.0f;
        bq->z2 = 0.0f;
        return 0.0f;
    }
    bq->z1 = dijun_cd_ftz_f(nz1);
    bq->z2 = dijun_cd_ftz_f(nz2);
    return y;
}

/* ---------- 3rd-order Lagrange Farrow fractional delay ---------- */

static inline float dijun_cd_farrow_read(const float line[DIJUN_CAP_DELAY_LINE_LEN],
                                         uint32_t wr_idx, float delay_samples)
{
    delay_samples = dijun_cd_clamp_f(delay_samples, 1.0f, (float)(DIJUN_CAP_DELAY_LINE_LEN - 4u));
    uint32_t d_int = (uint32_t)delay_samples;
    float mu = delay_samples - (float)d_int; /* [0, 1) */
    uint32_t mask = DIJUN_CAP_DELAY_LINE_LEN - 1u;
    float x0 = line[(wr_idx - d_int + 1u) & mask];
    float x1 = line[(wr_idx - d_int) & mask];
    float x2 = line[(wr_idx - d_int - 1u) & mask];
    float x3 = line[(wr_idx - d_int - 2u) & mask];
    /* Cubic Lagrange interpolation centered around [x1, x2] */
    float c0 = x1;
    float c1 = -x0 * (1.0f / 3.0f) - x1 * 0.5f + x2 - x3 * (1.0f / 6.0f);
    float c2 = x0 * 0.5f - x1 + x2 * 0.5f;
    float c3 = -x0 * (1.0f / 6.0f) + x1 * 0.5f - x2 * 0.5f + x3 * (1.0f / 6.0f);
    float y = ((c3 * mu + c2) * mu + c1) * mu + c0;
    return dijun_cd_isfinite_f(y) ? y : 0.0f;
}

/* ---------- Capture DSP context (OZO Track A + seaaudio Track A) ---------- */

struct dijun_ozo_track_a_ctx {
    uint32_t sample_rate;
    bool     enabled;
    bool     wnr_enabled;
    bool     focus_enabled;
    float    zoom_gain;       /* [0.0, 5.0] */
    float    focus_azimuth;   /* [-180, +180] deg */
    float    delay_l[DIJUN_CAP_DELAY_LINE_LEN];
    float    delay_r[DIJUN_CAP_DELAY_LINE_LEN];
    uint32_t delay_wr;
    /* Split-band crossover @ 1203 Hz (f_alias = c / (2 * 0.14257)) */
    struct dijun_cd_biquad xover_lp[2];
    struct dijun_cd_biquad xover_hp[2];
    /* Low-frequency pre-EQ compensation for differential dipole (~6 dB/oct, floor 120 Hz) */
    struct dijun_cd_biquad diff_preeq;
    /* Wind noise coherence detector (20..300 Hz) */
    struct dijun_cd_biquad wnr_det_lp[2];
    struct dijun_cd_biquad wnr_det_hp[2];
    float    p11, p22, p12, phf;
    float    wind_conf;
    float    cur_hpf_fc;
    uint32_t wnr_update_cnt;
    /* Adaptive 4th-order Butterworth HPF (80 -> 280 Hz) */
    struct dijun_cd_biquad wnr_hpf[2][2];
    /* Output safety soft-clip / stats */
    uint64_t frames_processed;
};

struct dijun_sea_track_a_ctx {
    uint32_t sample_rate;
    bool     enabled;
    bool     tables_ready;
    float    win[DIJUN_CAP_FFT_N];
    float    tw_re[DIJUN_CAP_FFT_N / 2u];
    float    tw_im[DIJUN_CAP_FFT_N / 2u];
    float    in_fifo[DIJUN_CAP_FFT_N];
    float    out_ola[DIJUN_CAP_FFT_N];
    float    orig_fifo[DIJUN_CAP_FFT_N];
    float    out_ready[DIJUN_CAP_FFT_HOP];
    uint32_t fifo_pos;
    uint32_t out_pos;
    uint32_t out_avail;
    float    fft_re[DIJUN_CAP_FFT_N];
    float    fft_im[DIJUN_CAP_FFT_N];
    /* Minimum statistics noise tracker */
    float    smooth_psd[DIJUN_CAP_FFT_BINS];
    float    noise_psd[DIJUN_CAP_FFT_BINS];
    float    subwin_min[DIJUN_CAP_MS_SUBWINS][DIJUN_CAP_FFT_BINS];
    float    cur_min[DIJUN_CAP_FFT_BINS];
    float    prev_gain[DIJUN_CAP_FFT_BINS];
    float    prev_gamma[DIJUN_CAP_FFT_BINS];
    uint32_t frame_idx;
    uint32_t subwin_idx;
    uint32_t subwin_pos;
    float    drc_env;
    uint64_t frames_processed;
};

struct dijun_capture_dsp_ctx {
    uint32_t sample_rate;
    struct dijun_ozo_track_a_ctx ozo;
    struct dijun_sea_track_a_ctx sea;
};

/* ---------- Radix-2 iterative FFT (zero malloc) ---------- */

static inline void dijun_cd_sea_init_tables(struct dijun_sea_track_a_ctx *s)
{
    if (s->tables_ready) return;
    for (uint32_t i = 0u; i < DIJUN_CAP_FFT_N; i++) {
        double sc = 0.0;
        dijun_cd_sincos_d(DIJUN_CAP_PI * (double)i / (double)DIJUN_CAP_FFT_N, &sc, NULL);
        s->win[i] = (float)sc; /* sqrt-Hann = sin(pi * i / N) */
    }
    for (uint32_t k = 0u; k < DIJUN_CAP_FFT_N / 2u; k++) {
        double sv = 0.0, cv = 1.0;
        dijun_cd_sincos_d(-2.0 * DIJUN_CAP_PI * (double)k / (double)DIJUN_CAP_FFT_N, &sv, &cv);
        s->tw_re[k] = (float)cv;
        s->tw_im[k] = (float)sv;
    }
    s->tables_ready = true;
}

static inline void dijun_cd_fft_radix2(float re[DIJUN_CAP_FFT_N],
                                       float im[DIJUN_CAP_FFT_N],
                                       const float tw_re[DIJUN_CAP_FFT_N / 2u],
                                       const float tw_im[DIJUN_CAP_FFT_N / 2u],
                                       bool inverse)
{
    /* Bit-reversal permutation */
    for (uint32_t i = 1u, j = 0u; i < DIJUN_CAP_FFT_N; i++) {
        uint32_t bit = DIJUN_CAP_FFT_N >> 1u;
        while ((j & bit) != 0u) { j ^= bit; bit >>= 1u; }
        j ^= bit;
        if (i < j) {
            float tr = re[i]; re[i] = re[j]; re[j] = tr;
            float ti = im[i]; im[i] = im[j]; im[j] = ti;
        }
    }
    for (uint32_t len = 2u; len <= DIJUN_CAP_FFT_N; len <<= 1u) {
        uint32_t half = len >> 1u;
        uint32_t step = DIJUN_CAP_FFT_N / len;
        for (uint32_t i = 0u; i < DIJUN_CAP_FFT_N; i += len) {
            uint32_t tidx = 0u;
            for (uint32_t j = 0u; j < half; j++) {
                float wr = tw_re[tidx];
                float wi = inverse ? -tw_im[tidx] : tw_im[tidx];
                tidx += step;
                uint32_t u = i + j;
                uint32_t v = u + half;
                float vr = re[v] * wr - im[v] * wi;
                float vi = re[v] * wi + im[v] * wr;
                re[v] = re[u] - vr;
                im[v] = im[u] - vi;
                re[u] += vr;
                im[u] += vi;
            }
        }
    }
    if (inverse) {
        float inv_n = 1.0f / (float)DIJUN_CAP_FFT_N;
        for (uint32_t i = 0u; i < DIJUN_CAP_FFT_N; i++) {
            re[i] *= inv_n;
            im[i] *= inv_n;
        }
    }
}

/* ---------- Init & Config ---------- */

static inline void dijun_ozo_track_a_update_hpf(struct dijun_ozo_track_a_ctx *o, double fc_hz)
{
    double fs = (double)(o->sample_rate ? o->sample_rate : 48000u);
    /* 4th-order Butterworth HPF Q factors */
    const double q1 = 0.541196100146197;
    const double q2 = 1.3065629648763766;
    for (uint32_t ch = 0u; ch < 2u; ch++) {
        dijun_cd_bq_design(&o->wnr_hpf[ch][0], 1, fc_hz, fs, q1);
        dijun_cd_bq_design(&o->wnr_hpf[ch][1], 1, fc_hz, fs, q2);
    }
    o->cur_hpf_fc = (float)fc_hz;
}

static inline void dijun_ozo_track_a_init(struct dijun_ozo_track_a_ctx *o, uint32_t sample_rate)
{
    memset(o, 0, sizeof(*o));
    o->sample_rate = (sample_rate >= 8000u && sample_rate <= 96000u) ? sample_rate : 48000u;
    double fs = (double)o->sample_rate;
    for (uint32_t ch = 0u; ch < 2u; ch++) {
        dijun_cd_bq_design(&o->xover_lp[ch], 0, DIJUN_CAP_F_ALIAS_HZ, fs, DIJUN_CAP_INV_SQRT2);
        dijun_cd_bq_design(&o->xover_hp[ch], 1, DIJUN_CAP_F_ALIAS_HZ, fs, DIJUN_CAP_INV_SQRT2);
        dijun_cd_bq_design(&o->wnr_det_lp[ch], 0, 300.0, fs, DIJUN_CAP_INV_SQRT2);
        dijun_cd_bq_design(&o->wnr_det_hp[ch], 1, 300.0, fs, DIJUN_CAP_INV_SQRT2);
    }
    /* Pre-EQ boosts < 600 Hz to compensate differential mic roll-off */
    dijun_cd_bq_lowshelf_eq(&o->diff_preeq, 320.0, fs, 9.0);
    dijun_ozo_track_a_update_hpf(o, 80.0);
}

static inline void dijun_sea_track_a_init(struct dijun_sea_track_a_ctx *s, uint32_t sample_rate)
{
    memset(s, 0, sizeof(*s));
    s->sample_rate = (sample_rate >= 8000u && sample_rate <= 96000u) ? sample_rate : 48000u;
    dijun_cd_sea_init_tables(s);
    for (uint32_t k = 0u; k < DIJUN_CAP_FFT_BINS; k++) {
        s->prev_gain[k] = 1.0f;
        s->prev_gamma[k] = 1.0f;
        s->cur_min[k] = 1e6f;
        for (uint32_t w = 0u; w < DIJUN_CAP_MS_SUBWINS; w++) {
            s->subwin_min[w][k] = 1e6f;
        }
    }
}

static inline void dijun_capture_dsp_init(struct dijun_capture_dsp_ctx *ctx, uint32_t sample_rate)
{
    if (!ctx) return;
    uint32_t sr = (sample_rate >= 8000u && sample_rate <= 96000u) ? sample_rate : 48000u;
    ctx->sample_rate = sr;
    dijun_ozo_track_a_init(&ctx->ozo, sr);
    dijun_sea_track_a_init(&ctx->sea, sr);
}

static inline void dijun_capture_dsp_apply_ozo_cfg(struct dijun_capture_dsp_ctx *ctx,
                                                   const struct dijun_ozo_cfg_v1 *cfg)
{
    if (!ctx || !cfg) return;
    struct dijun_ozo_track_a_ctx *o = &ctx->ozo;
    bool en = ((cfg->flags & DIJUN_OZO_FLAG_ENABLE) != 0u) &&
              ((cfg->flags & DIJUN_OZO_FLAG_BYPASS) == 0u);
    o->enabled = en;
    o->wnr_enabled = en && ((cfg->flags & DIJUN_OZO_FLAG_WNR) != 0u);
    o->focus_enabled = en && ((cfg->flags & DIJUN_OZO_FLAG_FOCUS) != 0u || cfg->zoom_gain > 0.01f);
    o->zoom_gain = dijun_cd_clamp_f(cfg->zoom_gain, 0.0f, 5.0f);
    o->focus_azimuth = dijun_cd_clamp_f(cfg->focus_azimuth, -180.0f, 180.0f);
}

/* ---------- Track A OZO beamformer + coherence WNR ---------- */

static inline void dijun_ozo_track_a_process_f32(struct dijun_ozo_track_a_ctx *o,
                                                 float *pcm,
                                                 size_t frames,
                                                 uint32_t channels)
{
    if (!o || !pcm || frames == 0u || channels == 0u || channels > 2u || !o->enabled) return;

    float fs = (float)o->sample_rate;
    float max_tau_samp = (float)(DIJUN_CAP_TAU_MAX_S * (double)fs);
    float az_rad = o->focus_azimuth * (float)(DIJUN_CAP_PI / 180.0);
    double cos_az = 1.0, sin_az = 0.0;
    dijun_cd_sincos_d((double)az_rad, &sin_az, &cos_az);
    /* Null perpendicular to focus axis: az_null = az + 90 deg -> cos(az + pi/2) = -sin(az) */
    float tau_target = max_tau_samp * (float)cos_az;
    float tau_null = max_tau_samp * (float)(-sin_az);
    float base_d = 4.0f; /* causal margin >= 1 */
    float d_l_tgt = base_d + (tau_target > 0.0f ? tau_target : 0.0f);
    float d_r_tgt = base_d + (tau_target < 0.0f ? -tau_target : 0.0f);
    float d_l_null = base_d + (tau_null > 0.0f ? tau_null : 0.0f);
    float d_r_null = base_d + (tau_null < 0.0f ? -tau_null : 0.0f);

    float alpha = o->focus_enabled ? dijun_cd_clamp_f(o->zoom_gain / 3.0f, 0.0f, 1.0f) : 0.0f;
    float side_g = o->focus_enabled ? dijun_cd_clamp_f(1.0f - 0.18f * o->zoom_gain, 0.10f, 1.0f) : 1.0f;
    float ema_a = 1.0f / (0.015f * fs + 1.0f);
    float ema_keep = 1.0f - ema_a;
    uint32_t mask = DIJUN_CAP_DELAY_LINE_LEN - 1u;

    for (size_t f = 0u; f < frames; f++) {
        float x1 = dijun_cd_isfinite_f(pcm[f * channels]) ? pcm[f * channels] : 0.0f;
        float x2 = (channels == 2u)
                       ? (dijun_cd_isfinite_f(pcm[f * channels + 1u]) ? pcm[f * channels + 1u] : 0.0f)
                       : x1;

        /* 1. Coherence-based wind noise detection (20..300 Hz) */
        if (o->wnr_enabled) {
            if (channels == 2u) {
                float l1 = dijun_cd_bq_step(&o->wnr_det_lp[0], x1);
                float l2 = dijun_cd_bq_step(&o->wnr_det_lp[1], x2);
                float h1 = dijun_cd_bq_step(&o->wnr_det_hp[0], x1);
                float h2 = dijun_cd_bq_step(&o->wnr_det_hp[1], x2);
                o->p11 = dijun_cd_ftz_f(ema_keep * o->p11 + ema_a * (l1 * l1));
                o->p22 = dijun_cd_ftz_f(ema_keep * o->p22 + ema_a * (l2 * l2));
                o->p12 = dijun_cd_ftz_f(ema_keep * o->p12 + ema_a * (l1 * l2));
                o->phf = dijun_cd_ftz_f(ema_keep * o->phf + ema_a * (h1 * h1 + h2 * h2));

                float denom = dijun_cd_sqrt_f(o->p11 * o->p22 + 1e-12f);
                float gamma12 = dijun_cd_clamp_f(dijun_cd_fabs_f(o->p12) / denom, 0.0f, 1.0f);
                float lf_tot = o->p11 + o->p22;
                float target_wc = 0.0f;
                if (lf_tot > 1e-5f) {
                    float lf_ratio = lf_tot / (o->phf + 1e-6f);
                    if (gamma12 < 0.45f) {
                        float c_g = dijun_cd_clamp_f((0.50f - gamma12) / 0.30f, 0.0f, 1.0f);
                        float c_r = dijun_cd_clamp_f(lf_ratio / 2.0f, 0.25f, 1.0f);
                        target_wc = dijun_cd_clamp_f(c_g * c_r, 0.0f, 1.0f);
                    } else if (gamma12 > 0.65f) {
                        target_wc = 0.0f;
                    } else {
                        target_wc = o->wind_conf * 0.9f;
                    }
                }
                o->wind_conf = o->wind_conf * 0.995f + target_wc * 0.005f;
            } else {
                o->wind_conf = 0.5f;
            }
            if ((o->wnr_update_cnt++ & 63u) == 0u) {
                double target_fc = 80.0 + (double)o->wind_conf * 200.0; /* 80..280 Hz */
                if (dijun_cd_fabs_d(target_fc - (double)o->cur_hpf_fc) > 2.0) {
                    dijun_ozo_track_a_update_hpf(o, target_fc);
                }
            }
            x1 = dijun_cd_bq_step(&o->wnr_hpf[0][0], x1);
            x1 = dijun_cd_bq_step(&o->wnr_hpf[0][1], x1);
            x2 = dijun_cd_bq_step(&o->wnr_hpf[1][0], x2);
            x2 = dijun_cd_bq_step(&o->wnr_hpf[1][1], x2);
            /* If heavy wind hits one mic harder, bias toward quieter mic */
            if (channels == 2u && o->wind_conf > 0.7f && !o->focus_enabled) {
                if (o->p11 > o->p22 * 2.5f) x1 = x2;
                else if (o->p22 > o->p11 * 2.5f) x2 = x1;
            }
        }

        /* 2. Push into fractional delay lines */
        o->delay_wr = (o->delay_wr + 1u) & mask;
        o->delay_l[o->delay_wr] = x1;
        o->delay_r[o->delay_wr] = x2;

        float y1 = x1;
        float y2 = x2;
        if (channels == 2u && o->focus_enabled) {
            float l_tgt = dijun_cd_farrow_read(o->delay_l, o->delay_wr, d_l_tgt);
            float r_tgt = dijun_cd_farrow_read(o->delay_r, o->delay_wr, d_r_tgt);
            float l_nul = dijun_cd_farrow_read(o->delay_l, o->delay_wr, d_l_null);
            float r_nul = dijun_cd_farrow_read(o->delay_r, o->delay_wr, d_r_null);

            /* Low band (<= 1203 Hz): differential nulling beamformer */
            float lf_l = dijun_cd_bq_step(&o->xover_lp[0], l_nul);
            float lf_r = dijun_cd_bq_step(&o->xover_lp[1], r_nul);
            float lf_omni = 0.5f * (lf_l + lf_r);
            float lf_diff = dijun_cd_bq_step(&o->diff_preeq, 0.5f * (lf_l - lf_r));
            float lf_out = (1.0f - alpha) * lf_omni + alpha * lf_diff;

            /* High band (> 1203 Hz): delay-and-sum + M/S side attenuation */
            float hf_l = dijun_cd_bq_step(&o->xover_hp[0], l_tgt);
            float hf_r = dijun_cd_bq_step(&o->xover_hp[1], r_tgt);
            float hf_mid = 0.5f * (hf_l + hf_r);
            float hf_side = 0.5f * (hf_l - hf_r) * side_g;
            float hf_out_l = hf_mid + hf_side;
            float hf_out_r = hf_mid - hf_side;

            y1 = lf_out + hf_out_l;
            y2 = lf_out + hf_out_r;
        }

        pcm[f * channels] = dijun_cd_clamp_f(y1, -DIJUN_CAP_HARD_LIMIT, DIJUN_CAP_HARD_LIMIT);
        if (channels == 2u) {
            pcm[f * channels + 1u] = dijun_cd_clamp_f(y2, -DIJUN_CAP_HARD_LIMIT, DIJUN_CAP_HARD_LIMIT);
        }
    }
    o->frames_processed += (uint64_t)frames;
}

/* ---------- Track A seaaudio fallback (Minimum Statistics + Wiener + soft-knee DRC) ---------- */

static inline float dijun_cd_soft_knee_drc_gain(float rms_lin)
{
    if (rms_lin <= 1e-6f) return 1.0f;
    float db = 20.0f * (float)dijun_cd_log10_d((double)rms_lin);
    const float thr = -26.0f;
    const float knee = 6.0f;
    const float ratio = 1.4f; /* gentle soft-knee compression preserving SNR gain */
    float gain_db = 0.0f;
    if (db <= thr - knee * 0.5f) {
        gain_db = 0.0f;
    } else if (db >= thr + knee * 0.5f) {
        gain_db = (thr - db) * (1.0f - 1.0f / ratio);
    } else {
        float d = db - thr + knee * 0.5f;
        gain_db = -(d * d) / (2.0f * knee) * (1.0f - 1.0f / ratio);
    }
    return (float)dijun_cd_pow10_d((double)(gain_db / 20.0f));
}

static inline void dijun_cd_sea_process_block(struct dijun_sea_track_a_ctx *s)
{
    float orig_hop[DIJUN_CAP_FFT_HOP];
    for (uint32_t i = 0u; i < DIJUN_CAP_FFT_HOP; i++) {
        orig_hop[i] = s->in_fifo[i];
    }
    for (uint32_t i = 0u; i < DIJUN_CAP_FFT_N; i++) {
        s->fft_re[i] = s->in_fifo[i] * s->win[i];
        s->fft_im[i] = 0.0f;
    }
    dijun_cd_fft_radix2(s->fft_re, s->fft_im, s->tw_re, s->tw_im, false);

    /* Minimum Statistics + Ephraim-Malah DD Wiener */
    const float alpha_dd = 0.96f;
    float sq_sum = 0.0f;
    for (uint32_t k = 0u; k < DIJUN_CAP_FFT_BINS; k++) {
        float re = s->fft_re[k];
        float im = s->fft_im[k];
        float psd = re * re + im * im;
        if (s->frame_idx == 0u) {
            s->smooth_psd[k] = psd;
        } else {
            s->smooth_psd[k] = 0.80f * s->smooth_psd[k] + 0.20f * psd;
        }
        if (s->frame_idx < 12u) {
            float n0 = (s->noise_psd[k] * (float)s->frame_idx + psd) / (float)(s->frame_idx + 1u);
            s->noise_psd[k] = (n0 > 1e-10f) ? n0 : 1e-10f;
            s->cur_min[k] = s->smooth_psd[k];
        } else {
            if (s->smooth_psd[k] < s->cur_min[k]) s->cur_min[k] = s->smooth_psd[k];
            float global_min = s->cur_min[k];
            for (uint32_t w = 0u; w < DIJUN_CAP_MS_SUBWINS; w++) {
                if (s->subwin_min[w][k] < global_min) global_min = s->subwin_min[w][k];
            }
            /* Bias factor 2.2 compensates minimum-statistics downward bias after 0.8/0.2 PSD smoothing */
            float target_n = global_min * 2.2f;
            if (target_n < 1e-10f) target_n = 1e-10f;
            if (target_n < s->noise_psd[k]) {
                s->noise_psd[k] = 0.80f * s->noise_psd[k] + 0.20f * target_n;
            } else {
                s->noise_psd[k] = 0.95f * s->noise_psd[k] + 0.05f * target_n;
            }
        }
        float n_est = (s->noise_psd[k] > 1e-10f) ? s->noise_psd[k] : 1e-10f;
        float gamma = dijun_cd_clamp_f(psd / n_est, 0.0f, 1000.0f);
        float gm_minus1 = (gamma > 1.0f) ? (gamma - 1.0f) : 0.0f;
        float pg = s->prev_gain[k];
        float xi = alpha_dd * (pg * pg * s->prev_gamma[k]) + (1.0f - alpha_dd) * gm_minus1;
        if (xi < 0.0f) xi = 0.0f;
        float gain = xi / (1.0f + xi);
        if (gain < DIJUN_CAP_DENOISE_FLOOR) gain = DIJUN_CAP_DENOISE_FLOOR;
        if (gain > 1.0f) gain = 1.0f;
        gain = 0.65f * pg + 0.35f * gain; /* smooth residual musical noise */
        s->prev_gain[k] = gain;
        s->prev_gamma[k] = gamma;

        s->fft_re[k] = re * gain;
        s->fft_im[k] = im * gain;
        if (k > 0u && k < DIJUN_CAP_FFT_N / 2u) {
            uint32_t m = DIJUN_CAP_FFT_N - k;
            s->fft_re[m] = s->fft_re[k];
            s->fft_im[m] = -s->fft_im[k];
        }
        sq_sum += (s->fft_re[k] * s->fft_re[k] + s->fft_im[k] * s->fft_im[k]);
    }

    s->frame_idx++;
    s->subwin_pos++;
    if (s->subwin_pos >= DIJUN_CAP_MS_SUBWIN_LEN) {
        s->subwin_pos = 0u;
        for (uint32_t k = 0u; k < DIJUN_CAP_FFT_BINS; k++) {
            s->subwin_min[s->subwin_idx][k] = s->cur_min[k];
            s->cur_min[k] = 1e6f;
        }
        s->subwin_idx = (s->subwin_idx + 1u) % DIJUN_CAP_MS_SUBWINS;
    }

    /* Soft-knee DRC (-26 dB, 6 dB knee) */
    float frame_rms = dijun_cd_sqrt_f(sq_sum / (float)(DIJUN_CAP_FFT_N * DIJUN_CAP_FFT_N));
    s->drc_env = 0.8f * s->drc_env + 0.2f * frame_rms;
    float drc_g = dijun_cd_soft_knee_drc_gain(s->drc_env);
    for (uint32_t k = 0u; k < DIJUN_CAP_FFT_N; k++) {
        s->fft_re[k] *= drc_g;
        s->fft_im[k] *= drc_g;
    }

    dijun_cd_fft_radix2(s->fft_re, s->fft_im, s->tw_re, s->tw_im, true);

    /* sqrt-Hann OLA + 10% comfort noise blend + [-0.999, +0.999] limiter */
    for (uint32_t i = 0u; i < DIJUN_CAP_FFT_N; i++) {
        s->out_ola[i] += s->fft_re[i] * s->win[i];
    }
    for (uint32_t i = 0u; i < DIJUN_CAP_FFT_HOP; i++) {
        float clean = s->out_ola[i];
        float blended = (1.0f - DIJUN_CAP_COMFORT_MIX) * clean + DIJUN_CAP_COMFORT_MIX * orig_hop[i];
        s->out_ready[i] = dijun_cd_clamp_f(blended, -DIJUN_CAP_HARD_LIMIT, DIJUN_CAP_HARD_LIMIT);
    }
    memmove(s->out_ola, s->out_ola + DIJUN_CAP_FFT_HOP, DIJUN_CAP_FFT_HOP * sizeof(float));
    memset(s->out_ola + DIJUN_CAP_FFT_HOP, 0, DIJUN_CAP_FFT_HOP * sizeof(float));
    memmove(s->in_fifo, s->in_fifo + DIJUN_CAP_FFT_HOP, DIJUN_CAP_FFT_HOP * sizeof(float));
    s->out_pos = 0u;
    s->out_avail = DIJUN_CAP_FFT_HOP;
}

static inline void dijun_sea_track_a_process_f32(struct dijun_sea_track_a_ctx *s,
                                                 const float *in_pcm,
                                                 float *out_pcm,
                                                 size_t frames,
                                                 uint32_t channels)
{
    if (!s || !in_pcm || !out_pcm || frames == 0u || channels == 0u || channels > 2u) return;
    if (!s->enabled) {
        if (in_pcm != out_pcm) memcpy(out_pcm, in_pcm, frames * channels * sizeof(float));
        return;
    }
    dijun_cd_sea_init_tables(s);

    for (size_t f = 0u; f < frames; f++) {
        float mono;
        if (channels == 2u) {
            float l = dijun_cd_isfinite_f(in_pcm[f * 2u]) ? in_pcm[f * 2u] : 0.0f;
            float r = dijun_cd_isfinite_f(in_pcm[f * 2u + 1u]) ? in_pcm[f * 2u + 1u] : 0.0f;
            mono = 0.5f * (l + r);
        } else {
            mono = dijun_cd_isfinite_f(in_pcm[f]) ? in_pcm[f] : 0.0f;
        }
        s->in_fifo[DIJUN_CAP_FFT_HOP + s->fifo_pos] = mono;
        s->fifo_pos++;
        float y = 0.0f;
        if (s->out_avail > 0u) {
            y = s->out_ready[s->out_pos++];
            s->out_avail--;
        }
        if (s->fifo_pos >= DIJUN_CAP_FFT_HOP) {
            dijun_cd_sea_process_block(s);
            s->fifo_pos = 0u;
        }
        out_pcm[f * channels] = y;
        if (channels == 2u) out_pcm[f * channels + 1u] = y;
    }
    s->frames_processed += (uint64_t)frames;
}

static inline void dijun_capture_dsp_process_s16(struct dijun_capture_dsp_ctx *ctx,
                                                 int16_t *pcm,
                                                 size_t frames,
                                                 uint32_t channels)
{
    if (!ctx || !pcm || frames == 0u || channels == 0u || channels > 2u) return;
    if (!ctx->ozo.enabled && !ctx->sea.enabled) return;

    float stage[512 * 2];
    size_t done = 0u;
    while (done < frames) {
        size_t chunk = frames - done;
        if (chunk > 512u) chunk = 512u;
        for (size_t i = 0u; i < chunk * channels; i++) {
            stage[i] = (float)pcm[done * channels + i] / 32768.0f;
        }
        if (ctx->ozo.enabled) {
            dijun_ozo_track_a_process_f32(&ctx->ozo, stage, chunk, channels);
        }
        if (ctx->sea.enabled) {
            dijun_sea_track_a_process_f32(&ctx->sea, stage, stage, chunk, channels);
        }
        for (size_t i = 0u; i < chunk * channels; i++) {
            float v = dijun_cd_clamp_f(stage[i], -1.0f, 1.0f) * 32768.0f;
            if (v > 32767.0f) v = 32767.0f;
            if (v < -32768.0f) v = -32768.0f;
            pcm[done * channels + i] = (int16_t)(v >= 0.0f ? (v + 0.5f) : (v - 0.5f));
        }
        done += chunk;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CAPTURE_DSP_H */
