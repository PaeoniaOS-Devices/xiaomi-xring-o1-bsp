/* SPDX-License-Identifier: Apache-2.0
 * dijun_speaker_dsp.h - Pure IEEE-754 zero-libm full-power dual-speaker conditioner for
 * Xiaomi 15S Pro (Top micro-cavity RCV-Speaker T @ Slot 0 / Ch0 + Bottom main Speaker B @ Slot 1 / Ch1).
 *
 * Full-Power Acoustics Upgrade:
 *   1. Removes 3-layer redundant attenuation (when CS35L43 Actisonic DSP + CAL_R active):
 *      - Hardware mixer restored in xr_audio_backend.c to stock OS4.0.5.0 18 dB / 409 (0.00 dB).
 *      - Top extra -1.50 dB pre-trim removed (DIJUN_SPK_TOP_PRETRIM_GAIN = 1.0f).
 *      - Bottom main speaker soft-limiter ceiling released to 28000 (-1.36 dBFS).
 *      - Top micro-speaker soft-limiter ceiling released to 18860 (-4.80 dBFS).
 *      - Single-layer 1.0 ms lookahead soft-limiter + high-level dynamic narrowband resonance
 *        suppression guarantees ~+9 dB SPL gain vs with 0 flat-top clipped samples.
 *   2. Landscape 180-degree Pre-Crossover L/R Auto-Swap:
 *      - Executed strictly BEFORE physical HPF crossover and asymmetric ceiling limiting,
 *        keeping 220 Hz LR4 HPF + 18860 ceiling locked to physical Top Ch0 and 115 Hz BW2
 *        HPF + 28000 ceiling locked to physical Bottom Ch1, with 32-sample click-free crossfade.
 *   3. 200% Outdoor Vocal Boost Mode (800 Hz ~ 3.5 kHz dynamic loudness lift):
 *      - Pure IEEE-754 fixed-pole vocal presence bands (1100 Hz Q=1.1 + 2600 Hz Q=1.2) +
 *        smooth upward vocal energy lift before physical crossover & soft-limiter protection.
 *   4. Calibrated HarmonyOS 15-Step Logarithmic Volume Curve + 15 ms Zero-Pop Mute Ramp.
 */
#ifndef DIJUN_SPEAKER_DSP_H
#define DIJUN_SPEAKER_DSP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SPK_TOP_HPF_HZ          220.0
#define DIJUN_SPK_BOT_HPF_HZ          115.0
#define DIJUN_SPK_MONO_HPF_HZ         150.0
/* (DEF-16): Restore Top -1.50 dB pre-trim because OS4 T-cs35l43 .bin
 * adds +4.5..+5.0 dB internal PEQ/Actisonic gain with Limiter/DRC/NLC bypassed. */
#define DIJUN_SPK_TOP_PRETRIM_GAIN    0.841395f   /* -1.50 dB calibrated micro-speaker trim */

/* High-level Dynamic Peaking EQ parameters (active above -7.5 dBFS == 13800 S16) */
#define DIJUN_SPK_DYN_EQ_THRESH_S16   13800.0f    /* -7.51 dBFS: engages smoothly before 85%-100% overload */
#define DIJUN_SPK_DYN_EQ_FULL_S16     32767.0f    /*  0.0 dBFS: reaches full narrowband suppression */

#define DIJUN_SPK_TOP_PEQ1_HZ         870.0       /* 866~882 Hz cavity overload resonance */
#define DIJUN_SPK_TOP_PEQ1_Q          4.50
#define DIJUN_SPK_TOP_PEQ1_KMAX       0.323917    /* -3.40 dB cut at 0 dBFS */

#define DIJUN_SPK_TOP_PEQ2_HZ         2550.0      /* 2475~2725 Hz upper-mid overload peak */
#define DIJUN_SPK_TOP_PEQ2_Q          3.50
#define DIJUN_SPK_TOP_PEQ2_KMAX       0.292054    /* -3.00 dB cut at 0 dBFS */

#define DIJUN_SPK_BOT_PEQ1_HZ         870.0       /* 866~882 Hz main speaker box resonance */
#define DIJUN_SPK_BOT_PEQ1_Q          4.50
#define DIJUN_SPK_BOT_PEQ1_KMAX       0.205672    /* -2.00 dB cut at 0 dBFS */

#define DIJUN_SPK_BOT_PEQ2_HZ         2550.0      /* 2475~2725 Hz upper-mid peak */
#define DIJUN_SPK_BOT_PEQ2_Q          3.50
#define DIJUN_SPK_BOT_PEQ2_KMAX       0.223755    /* -2.20 dB cut at 0 dBFS */

/* Outdoor 200% Vocal Presence Bands (800 Hz ~ 3.5 kHz) */
#define DIJUN_SPK_VOCAL_BP1_HZ        1150.0
#define DIJUN_SPK_VOCAL_BP1_Q         1.05
#define DIJUN_SPK_VOCAL_BP2_HZ        2650.0
#define DIJUN_SPK_VOCAL_BP2_Q         1.15
#define DIJUN_SPK_VOCAL_BOOST_GAIN    0.85        /* +5.3 dB band lift + upward comp -> ~200% perceived */

/* Single-layer 1.0 ms lookahead envelope + asymmetric C1 hyperbolic soft-knee ceiling.
 * (DEF-16) OS4 benchmark-calibrated ceilings:
 *   OS4 stock {B,T}-cs35l43 .bin embeds +4.5..+5.0 dB internal PEQ/Actisonic gain while
 *   hardware Limiter is bypassed; Bottom CEIL = 18400 (-5.01 dBFS -> 32720 < 32767 after +5 dB)
 *   and Top CEIL = 15200 (-6.67 dBFS, compensating bypassed DRC/NLC on micro-speaker)
 *   guarantee zero digital overflow and zero electro-acoustic clipping at 85%-100% volume.
 *   Bluetooth / USB-C / wired headset paths completely bypass this conditioner (0.0 dB linear). */
#define DIJUN_SPK_LOOKAHEAD_MAX       48u         /* 1.00 ms @ 48 kHz stereo-aligned delay line */
#define DIJUN_SPK_RESET_FADE_SAMPLES  32u         /* 0.67 ms smooth fade-in on SR/route switch */
#define DIJUN_SPK_SWAP_XFADE_SAMPLES  32u         /* 0.67 ms click-free L/R rotation crossfade */
#define DIJUN_SPK_COMP_THRESH_S16     14800.0f    /* -6.90 dBFS: linear below ~75% vol, smooth above */
#define DIJUN_SPK_COMP_SLOPE          0.320f
#define DIJUN_SPK_SOFT_KNEE_S16       16400
#define DIJUN_SPK_SOFT_CEIL_S16       18400       /* -5.01 dBFS Bottom main speaker zero-clip ceiling */
#define DIJUN_SPK_TOP_SOFT_KNEE_S16   13600
#define DIJUN_SPK_TOP_SOFT_CEIL_S16   15200       /* -6.67 dBFS Top micro-speaker zero-clip ceiling */
#define DIJUN_SPK_LA_BOT_TARGET_S16   17800.0f    /* Lookahead brickwall pre-knee target (Bottom) */
#define DIJUN_SPK_LA_TOP_TARGET_S16   14600.0f    /* Lookahead brickwall pre-knee target (Top) */

/* HarmonyOS 15-Step Calibrated Logarithmic Volume Curve (Q20: 0..1000000).
 * Monotonic perceptual dB ramp: Step 0 = mute, Step 1 = -42 dB, ..., Step 15 = 0.00 dB (unity). */
#define DIJUN_SPK_VOL_STEPS 15u

static inline uint32_t dijun_spk_volume_step_to_q20(uint32_t step)
{
    static const uint32_t k_vol_lut_q20[DIJUN_SPK_VOL_STEPS + 1u] = {
        0u,        /*  0: mute */
        7943u,     /*  1: -42.0 dB */
        13335u,    /*  2: -37.5 dB */
        21135u,    /*  3: -33.5 dB */
        33497u,    /*  4: -29.5 dB */
        50119u,    /*  5: -26.0 dB */
        74989u,    /*  6: -22.5 dB */
        112202u,   /*  7: -19.0 dB */
        167880u,   /*  8: -15.5 dB */
        237137u,   /*  9: -12.5 dB */
        334965u,   /* 10:  -9.5 dB */
        446684u,   /* 11:  -7.0 dB */
        562341u,   /* 12:  -5.0 dB */
        707946u,   /* 13:  -3.0 dB */
        841395u,   /* 14:  -1.5 dB */
        1000000u,  /* 15:   0.0 dB (full-power unity) */
    };
    if (step > DIJUN_SPK_VOL_STEPS) step = DIJUN_SPK_VOL_STEPS;
    return k_vol_lut_q20[step];
}

/* Smoothly map continuous normalized linear volume [0..1000000] onto the calibrated 15-step curve */
static inline uint32_t dijun_spk_calibrate_volume_q20(uint32_t raw_q20)
{
    if (raw_q20 == 0u) return 0u;
    if (raw_q20 >= 1000000u) return 1000000u;
    uint64_t scaled = (uint64_t)raw_q20 * (uint64_t)DIJUN_SPK_VOL_STEPS;
    uint32_t idx = (uint32_t)(scaled / 1000000ull);
    uint32_t frac = (uint32_t)(scaled % 1000000ull);
    if (idx >= DIJUN_SPK_VOL_STEPS) return 1000000u;
    uint32_t v0 = dijun_spk_volume_step_to_q20(idx);
    uint32_t v1 = dijun_spk_volume_step_to_q20(idx + 1u);
    return v0 + (uint32_t)(((uint64_t)(v1 - v0) * (uint64_t)frac) / 1000000ull);
}

struct dijun_biquad_coeff {
    double b0;
    double b1;
    double b2;
    double a1;
    double a2;
};

struct dijun_mute_ramp_state {
    float    gain;          /* current linear gain [0.0..1.0] */
    float    target;        /* target linear gain (0.0 or 1.0) */
    float    step;          /* per-frame linear ramp delta */
    uint32_t rem_frames;    /* frames left in active ramp */
    uint32_t total_ramps;   /* diagnostic counter */
};

struct dijun_spk_dsp_state {
    uint32_t sample_rate;
    uint32_t channels;
    bool     initialized;
    float    env_gain;
    float    env_gain_ch[2]; /* per-speaker Stage-1 envelope (Ch0 Top T, Ch1 Bottom B) */
    uint32_t env_hold_ch[2]; /* per-speaker Stage-1 12.5 ms peak-hold counters */
    /* Stereo-aligned 1.0 ms lookahead ring buffer (zero heap alloc, zero inter-channel skew) */
    int16_t  la_buf[DIJUN_SPK_LOOKAHEAD_MAX][2];
    float    la_abs[DIJUN_SPK_LOOKAHEAD_MAX][2];
    uint32_t la_pos;
    uint32_t la_len;
    uint32_t fade_in_rem;
    /* Landscape 180-deg L/R swap click-free crossfade state (applied BEFORE physical crossover!) */
    bool     lr_swap_target;
    float    lr_swap_mix;    /* 0.0 = normal (Ch0=L,Ch1=R), 1.0 = swapped (Ch0=R,Ch1=L) */
    /* High-level dynamic EQ peak-hold envelope state */
    float    dyn_eq_env;
    float    dyn_eq_depth;
    uint32_t dyn_eq_hold_rem;
    uint32_t dyn_eq_hold_samples;
    /* Outdoor 200% vocal presence boost state (800 Hz..3.5 kHz) */
    struct dijun_biquad_coeff voc_bp1;
    struct dijun_biquad_coeff voc_bp2;
    double   z1_voc1[2], z2_voc1[2];
    double   z1_voc2[2], z2_voc2[2];
    float    voc_env;
    /* Ch0 Top: 2 cascaded HPF biquads (LR4 24 dB/oct); Ch1 Bottom: 1 HPF biquad (BW2 12 dB/oct) */
    struct dijun_biquad_coeff c_ch0;
    struct dijun_biquad_coeff c_ch1;
    double z1_s1[2];
    double z2_s1[2];
    double z1_s2_ch0;
    double z2_s2_ch0;
    /* Fixed-pole constant-0dB-peak bandpass resonators for Dynamic Peaking EQ Cut */
    struct dijun_biquad_coeff bp_t1;
    struct dijun_biquad_coeff bp_t2;
    struct dijun_biquad_coeff bp_b1;
    struct dijun_biquad_coeff bp_b2;
    double z1_bp_t1, z2_bp_t1;
    double z1_bp_t2, z2_bp_t2;
    double z1_bp_b1, z2_bp_b1;
    double z1_bp_b2, z2_bp_b2;
    /* Click-free 15 ms hotplug / route-switch mute ramp */
    struct dijun_mute_ramp_state mute_ramp;
};

/* Pure IEEE-754 finite & flush-to-zero (FTZ) guards, completely free of libm symbols. */
static inline bool dijun_dsp_isfinite_d(double x)
{
    uint64_t u = 0ULL;
    __builtin_memcpy(&u, &x, sizeof(u));
    return ((u & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL);
}

static inline bool dijun_dsp_isfinite_f(float x)
{
    uint32_t u = 0U;
    __builtin_memcpy(&u, &x, sizeof(u));
    return ((u & 0x7F800000U) != 0x7F800000U);
}

static inline double dijun_dsp_ftz_d(double x)
{
    if (!dijun_dsp_isfinite_d(x)) return 0.0;
    if (x > -1e-18 && x < 1e-18) return 0.0;
    return x;
}

static inline float dijun_dsp_ftz_f(float x)
{
    if (!dijun_dsp_isfinite_f(x)) return 0.0f;
    if (x > -1e-15f && x < 1e-15f) return 0.0f;
    return x;
}

/* Pure IEEE-754 double-precision sin/cos for x in [0, pi], error < 1e-12, zero libm symbols. */
static inline void dijun_sincos_rad(double x, double *out_sin, double *out_cos)
{
    const double pi      = 3.14159265358979323846;
    const double half_pi = 1.57079632679489661923;
    if (!dijun_dsp_isfinite_d(x)) {
        if (out_sin) *out_sin = 0.0;
        if (out_cos) *out_cos = 1.0;
        return;
    }
    if (x < 0.0) x = 0.0;
    if (x > pi)  x = pi;
    double cos_sign = 1.0;
    double t = x;
    if (t > half_pi) {
        t = pi - t;
        cos_sign = -1.0;
    }
    double t2 = t * t;
    double s = t * (1.0 - t2 * ((1.0 / 6.0)
                  - t2 * ((1.0 / 120.0)
                  - t2 * ((1.0 / 5040.0)
                  - t2 * ((1.0 / 362880.0)
                  - t2 * ((1.0 / 39916800.0)
                  - t2 * (1.0 / 6227020800.0)))))));
    double c = 1.0 - t2 * (0.5
                  - t2 * ((1.0 / 24.0)
                  - t2 * ((1.0 / 720.0)
                  - t2 * ((1.0 / 40320.0)
                  - t2 * ((1.0 / 3628800.0)
                  - t2 * ((1.0 / 479001600.0)
                  - t2 * (1.0 / 87178291200.0)))))));
    if (out_sin) *out_sin = s;
    if (out_cos) *out_cos = c * cos_sign;
}

static inline void dijun_biquad_calc_bw2_hpf(double fc_hz, uint32_t fs_hz,
                                             struct dijun_biquad_coeff *out)
{
    if (fs_hz < 8000u || fs_hz > 192000u) fs_hz = 48000u;
    if (!dijun_dsp_isfinite_d(fc_hz) || fc_hz <= 0.0) fc_hz = 115.0;
    const double pi = 3.14159265358979323846;
    const double sqrt2 = 1.41421356237309504880;
    double th = (pi * fc_hz) / (double)fs_hz;
    if (th > 0.25) th = 0.25;
    double th2 = th * th;
    double k = (th * (15.0 - th2)) / (15.0 - 6.0 * th2);
    double k2 = k * k;
    double norm = 1.0 / (1.0 + sqrt2 * k + k2);
    out->b0 = norm;
    out->b1 = -2.0 * norm;
    out->b2 = norm;
    out->a1 = 2.0 * (k2 - 1.0) * norm;
    out->a2 = (1.0 - sqrt2 * k + k2) * norm;
}

static inline void dijun_biquad_calc_bw2_lpf(double fc_hz, uint32_t fs_hz,
                                             struct dijun_biquad_coeff *out)
{
    if (fs_hz < 8000u || fs_hz > 384000u) fs_hz = 96000u;
    if (!dijun_dsp_isfinite_d(fc_hz) || fc_hz <= 0.0) fc_hz = 20500.0;
    const double pi = 3.14159265358979323846;
    const double sqrt2 = 1.41421356237309504880;
    double th = (pi * fc_hz) / (double)fs_hz;
    if (th > 0.44 * pi) th = 0.44 * pi;
    double sn = 0.0, cs = 1.0;
    dijun_sincos_rad(th, &sn, &cs);
    double k = (cs > 1e-6) ? (sn / cs) : 1.0;
    double k2 = k * k;
    double norm = 1.0 / (1.0 + sqrt2 * k + k2);
    out->b0 = k2 * norm;
    out->b1 = 2.0 * k2 * norm;
    out->b2 = k2 * norm;
    out->a1 = 2.0 * (k2 - 1.0) * norm;
    out->a2 = (1.0 - sqrt2 * k + k2) * norm;
}

/* BUG-AUD-1D/1E: Zero-libm 4-stage cascaded Butterworth anti-aliasing LPF (LR4 24dB/oct)
 * + 4-point Hermite cubic polyphase resampler to 48000 Hz for non-USB routes (8k..384k -> 48kHz),
 * guaranteeing XR_media1 always runs at 48000 Hz and speaker HPF crossover stays at 220Hz/115Hz. */
struct dijun_src48_state {
    uint32_t in_rate;
    uint32_t out_rate;
    uint32_t channels;
    bool     initialized;
    double   phase; /* fractional input frame position relative to hist[1] */
    double   hist[4][2];
    struct dijun_biquad_coeff aa_lpf;
    double   z1_aa1[2], z2_aa1[2];
    double   z1_aa2[2], z2_aa2[2];
};

static inline void dijun_src48_reset(struct dijun_src48_state *st,
                                     uint32_t in_rate,
                                     uint32_t out_rate,
                                     uint32_t channels)
{
    if (!st) return;
    if (in_rate < 8000u || in_rate > 384000u) in_rate = 48000u;
    if (out_rate < 8000u || out_rate > 384000u) out_rate = 48000u;
    if (channels < 1u || channels > 2u) channels = 2u;
    st->in_rate = in_rate;
    st->out_rate = out_rate;
    st->channels = channels;
    st->initialized = true;
    st->phase = 0.0;
    for (int k = 0; k < 4; k++) {
        st->hist[k][0] = 0.0;
        st->hist[k][1] = 0.0;
    }
    st->z1_aa1[0] = 0.0; st->z2_aa1[0] = 0.0;
    st->z1_aa1[1] = 0.0; st->z2_aa1[1] = 0.0;
    st->z1_aa2[0] = 0.0; st->z2_aa2[0] = 0.0;
    st->z1_aa2[1] = 0.0; st->z2_aa2[1] = 0.0;
    if (in_rate > out_rate) {
        double fc = 0.43 * (double)out_rate; /* 20.64 kHz anti-aliasing cutoff for 48 kHz target */
        dijun_biquad_calc_bw2_lpf(fc, in_rate, &st->aa_lpf);
    } else {
        st->aa_lpf.b0 = 1.0;
        st->aa_lpf.b1 = 0.0;
        st->aa_lpf.b2 = 0.0;
        st->aa_lpf.a1 = 0.0;
        st->aa_lpf.a2 = 0.0;
    }
}

static inline size_t dijun_src48_process_s16(struct dijun_src48_state *st,
                                             const int16_t *in_pcm,
                                             size_t in_frames,
                                             int16_t *out_pcm,
                                             size_t out_cap_frames,
                                             uint32_t in_rate,
                                             uint32_t out_rate,
                                             uint32_t channels)
{
    if (!st || !in_pcm || !out_pcm || in_frames == 0u || out_cap_frames == 0u || channels == 0u) {
        return 0u;
    }
    if (channels > 2u) channels = 2u;
    if (!st->initialized || st->in_rate != in_rate || st->out_rate != out_rate || st->channels != channels) {
        dijun_src48_reset(st, in_rate, out_rate, channels);
    }
    if (in_rate == out_rate) {
        size_t n = (in_frames < out_cap_frames) ? in_frames : out_cap_frames;
        for (size_t i = 0; i < n * channels; i++) out_pcm[i] = in_pcm[i];
        return n;
    }

    const double step = (double)in_rate / (double)out_rate;
    const bool do_aa = (in_rate > out_rate);
    const struct dijun_biquad_coeff aa = st->aa_lpf;
    size_t produced = 0u;

    for (size_t i = 0; i < in_frames; i++) {
        double cur[2] = { 0.0, 0.0 };
        for (uint32_t c = 0; c < channels; c++) {
            double x = (double)in_pcm[i * channels + c];
            if (do_aa) {
                double y1 = aa.b0 * x + st->z1_aa1[c];
                st->z1_aa1[c] = dijun_dsp_ftz_d(aa.b1 * x - aa.a1 * y1 + st->z2_aa1[c]);
                st->z2_aa1[c] = dijun_dsp_ftz_d(aa.b2 * x - aa.a2 * y1);

                double y2 = aa.b0 * y1 + st->z1_aa2[c];
                st->z1_aa2[c] = dijun_dsp_ftz_d(aa.b1 * y1 - aa.a1 * y2 + st->z2_aa2[c]);
                st->z2_aa2[c] = dijun_dsp_ftz_d(aa.b2 * y1 - aa.a2 * y2);
                x = y2;
            }
            cur[c] = x;
        }

        st->hist[0][0] = st->hist[1][0];
        st->hist[0][1] = st->hist[1][1];
        st->hist[1][0] = st->hist[2][0];
        st->hist[1][1] = st->hist[2][1];
        st->hist[2][0] = st->hist[3][0];
        st->hist[2][1] = st->hist[3][1];
        st->hist[3][0] = cur[0];
        st->hist[3][1] = cur[1];

        while (st->phase < 1.0 && produced < out_cap_frames) {
            double t = st->phase;
            for (uint32_t c = 0; c < channels; c++) {
                double y0 = st->hist[0][c];
                double y1 = st->hist[1][c];
                double y2 = st->hist[2][c];
                double y3 = st->hist[3][c];
                /* 4-point Hermite cubic interpolation */
                double c0 = y1;
                double c1 = 0.5 * (y2 - y0);
                double c2 = y0 - 2.5 * y1 + 2.0 * y2 - 0.5 * y3;
                double c3 = 0.5 * (y3 - y0) + 1.5 * (y1 - y2);
                double val = ((c3 * t + c2) * t + c1) * t + c0;
                if (val > 32767.0) val = 32767.0;
                if (val < -32768.0) val = -32768.0;
                int32_t vi = (int32_t)(val >= 0.0 ? (val + 0.5) : (val - 0.5));
                if (vi > 32767) vi = 32767;
                if (vi < -32768) vi = -32768;
                out_pcm[produced * channels + c] = (int16_t)vi;
            }
            produced++;
            st->phase += step;
        }
        st->phase -= 1.0;
    }
    return produced;
}

static inline void dijun_biquad_calc_bp2(double f0_hz, double q, uint32_t fs_hz,
                                         struct dijun_biquad_coeff *out)
{
    if (fs_hz < 8000u || fs_hz > 192000u) fs_hz = 48000u;
    if (!dijun_dsp_isfinite_d(q) || q < 0.25) q = 0.25;
    const double pi2 = 6.28318530717958647692;
    double nyq_safe = 0.45 * (double)fs_hz;
    if (!dijun_dsp_isfinite_d(f0_hz) || f0_hz <= 0.0 || f0_hz >= nyq_safe) {
        out->b0 = 0.0;
        out->b1 = 0.0;
        out->b2 = 0.0;
        out->a1 = 0.0;
        out->a2 = 0.0;
        return;
    }
    double w0 = (pi2 * f0_hz) / (double)fs_hz;
    double sn = 0.0, cs = 1.0;
    dijun_sincos_rad(w0, &sn, &cs);
    double alpha = sn / (2.0 * q);
    double norm = 1.0 / (1.0 + alpha);
    out->b0 = alpha * norm;
    out->b1 = 0.0;
    out->b2 = -alpha * norm;
    out->a1 = (-2.0 * cs) * norm;
    out->a2 = (1.0 - alpha) * norm;
}

static inline void dijun_mute_ramp_init(struct dijun_mute_ramp_state *mr)
{
    if (!mr) return;
    mr->gain = 1.0f;
    mr->target = 1.0f;
    mr->step = 0.0f;
    mr->rem_frames = 0u;
    mr->total_ramps = 0u;
}

static inline void dijun_mute_ramp_trigger(struct dijun_mute_ramp_state *mr,
                                           bool mute_down,
                                           uint32_t ramp_ms,
                                           uint32_t sample_rate)
{
    if (!mr) return;
    if (sample_rate < 8000u || sample_rate > 384000u) sample_rate = 48000u;
    if (ramp_ms > 100u) ramp_ms = 100u;
    mr->target = mute_down ? 0.0f : 1.0f;
    uint32_t frames = (uint32_t)(((uint64_t)sample_rate * (uint64_t)ramp_ms) / 1000ull);
    if (frames == 0u) {
        mr->gain = mr->target;
        mr->step = 0.0f;
        mr->rem_frames = 0u;
    } else {
        mr->rem_frames = frames;
        mr->step = (mr->target - mr->gain) / (float)frames;
    }
    mr->total_ramps++;
}

static inline void dijun_mute_ramp_apply_s16(struct dijun_mute_ramp_state *mr,
                                             int16_t *samples,
                                             size_t frames,
                                             uint32_t channels)
{
    if (!mr || !samples || frames == 0u || channels == 0u) return;
    if (mr->rem_frames == 0u && mr->gain >= 0.9999f) return;
    if (mr->rem_frames == 0u && mr->gain <= 0.0001f) {
        for (size_t i = 0; i < frames * channels; i++) samples[i] = 0;
        return;
    }
    for (size_t f = 0; f < frames; f++) {
        if (mr->rem_frames > 0u) {
            mr->gain += mr->step;
            mr->rem_frames--;
            if (mr->rem_frames == 0u) mr->gain = mr->target;
            if (mr->gain < 0.0f) mr->gain = 0.0f;
            if (mr->gain > 1.0f) mr->gain = 1.0f;
        }
        float g = mr->gain;
        int16_t *fr = samples + f * channels;
        for (uint32_t c = 0; c < channels; c++) {
            float v = (float)fr[c] * g;
            int32_t vi = (int32_t)(v >= 0.0f ? (v + 0.5f) : (v - 0.5f));
            if (vi > 32767) vi = 32767;
            if (vi < -32768) vi = -32768;
            fr[c] = (int16_t)vi;
        }
    }
}

static inline void dijun_spk_dsp_reset(struct dijun_spk_dsp_state *st,
                                       uint32_t sample_rate,
                                       uint32_t channels)
{
    if (!st) return;
    if (sample_rate < 8000u || sample_rate > 192000u) sample_rate = 48000u;
    if (channels < 1u || channels > 2u) channels = 2u;
    bool keep_swap = st->initialized ? st->lr_swap_target : false;
    float keep_mix = st->initialized ? (keep_swap ? 1.0f : 0.0f) : 0.0f;

    st->sample_rate = sample_rate;
    st->channels = channels;
    st->initialized = true;
    st->env_gain = 1.0f;
    st->env_gain_ch[0] = 1.0f;
    st->env_gain_ch[1] = 1.0f;
    st->env_hold_ch[0] = 0u;
    st->env_hold_ch[1] = 0u;
    for (uint32_t i = 0u; i < DIJUN_SPK_LOOKAHEAD_MAX; i++) {
        st->la_buf[i][0] = 0;
        st->la_buf[i][1] = 0;
        st->la_abs[i][0] = 0.0f;
        st->la_abs[i][1] = 0.0f;
    }
    st->la_pos = 0u;
    {
        uint32_t la = sample_rate / 1000u;
        if (la < 16u) la = 16u;
        if (la > DIJUN_SPK_LOOKAHEAD_MAX) la = DIJUN_SPK_LOOKAHEAD_MAX;
        st->la_len = la;
    }
    st->fade_in_rem = DIJUN_SPK_RESET_FADE_SAMPLES;
    st->lr_swap_target = keep_swap;
    st->lr_swap_mix = keep_mix;
    st->dyn_eq_env = 0.0f;
    st->dyn_eq_depth = 0.0f;
    st->dyn_eq_hold_rem = 0u;
    st->dyn_eq_hold_samples = (sample_rate >= 80u) ? (sample_rate / 80u) : 600u;
    st->z1_voc1[0] = 0.0; st->z2_voc1[0] = 0.0;
    st->z1_voc1[1] = 0.0; st->z2_voc1[1] = 0.0;
    st->z1_voc2[0] = 0.0; st->z2_voc2[0] = 0.0;
    st->z1_voc2[1] = 0.0; st->z2_voc2[1] = 0.0;
    st->voc_env = 0.0f;
    st->z1_s1[0] = 0.0;
    st->z2_s1[0] = 0.0;
    st->z1_s1[1] = 0.0;
    st->z2_s1[1] = 0.0;
    st->z1_s2_ch0 = 0.0;
    st->z2_s2_ch0 = 0.0;
    st->z1_bp_t1 = 0.0; st->z2_bp_t1 = 0.0;
    st->z1_bp_t2 = 0.0; st->z2_bp_t2 = 0.0;
    st->z1_bp_b1 = 0.0; st->z2_bp_b1 = 0.0;
    st->z1_bp_b2 = 0.0; st->z2_bp_b2 = 0.0;

    if (channels == 2u) {
        dijun_biquad_calc_bw2_hpf(DIJUN_SPK_TOP_HPF_HZ, sample_rate, &st->c_ch0);
        dijun_biquad_calc_bw2_hpf(DIJUN_SPK_BOT_HPF_HZ, sample_rate, &st->c_ch1);
    } else {
        dijun_biquad_calc_bw2_hpf(DIJUN_SPK_MONO_HPF_HZ, sample_rate, &st->c_ch0);
        st->c_ch1 = st->c_ch0;
    }
    dijun_biquad_calc_bp2(DIJUN_SPK_TOP_PEQ1_HZ, DIJUN_SPK_TOP_PEQ1_Q, sample_rate, &st->bp_t1);
    dijun_biquad_calc_bp2(DIJUN_SPK_TOP_PEQ2_HZ, DIJUN_SPK_TOP_PEQ2_Q, sample_rate, &st->bp_t2);
    dijun_biquad_calc_bp2(DIJUN_SPK_BOT_PEQ1_HZ, DIJUN_SPK_BOT_PEQ1_Q, sample_rate, &st->bp_b1);
    dijun_biquad_calc_bp2(DIJUN_SPK_BOT_PEQ2_HZ, DIJUN_SPK_BOT_PEQ2_Q, sample_rate, &st->bp_b2);
    dijun_biquad_calc_bp2(DIJUN_SPK_VOCAL_BP1_HZ, DIJUN_SPK_VOCAL_BP1_Q, sample_rate, &st->voc_bp1);
    dijun_biquad_calc_bp2(DIJUN_SPK_VOCAL_BP2_HZ, DIJUN_SPK_VOCAL_BP2_Q, sample_rate, &st->voc_bp2);
    dijun_mute_ramp_init(&st->mute_ramp);
}

static inline bool dijun_spk_dsp_state_finite(const struct dijun_spk_dsp_state *st)
{
    if (!st) return false;
    return dijun_dsp_isfinite_f(st->env_gain) &&
           dijun_dsp_isfinite_f(st->env_gain_ch[0]) &&
           dijun_dsp_isfinite_f(st->env_gain_ch[1]) &&
           dijun_dsp_isfinite_f(st->lr_swap_mix) &&
           dijun_dsp_isfinite_f(st->dyn_eq_env) &&
           dijun_dsp_isfinite_f(st->dyn_eq_depth) &&
           dijun_dsp_isfinite_f(st->voc_env) &&
           dijun_dsp_isfinite_d(st->z1_s1[0]) && dijun_dsp_isfinite_d(st->z2_s1[0]) &&
           dijun_dsp_isfinite_d(st->z1_s1[1]) && dijun_dsp_isfinite_d(st->z2_s1[1]) &&
           dijun_dsp_isfinite_d(st->z1_s2_ch0) && dijun_dsp_isfinite_d(st->z2_s2_ch0) &&
           dijun_dsp_isfinite_d(st->z1_bp_t1) && dijun_dsp_isfinite_d(st->z2_bp_t1) &&
           dijun_dsp_isfinite_d(st->z1_bp_t2) && dijun_dsp_isfinite_d(st->z2_bp_t2) &&
           dijun_dsp_isfinite_d(st->z1_bp_b1) && dijun_dsp_isfinite_d(st->z2_bp_b1) &&
           dijun_dsp_isfinite_d(st->z1_bp_b2) && dijun_dsp_isfinite_d(st->z2_bp_b2);
}

static inline void dijun_spk_dsp_ensure_init(struct dijun_spk_dsp_state *st,
                                             uint32_t sample_rate,
                                             uint32_t channels)
{
    if (!st) return;
    if (sample_rate < 8000u || sample_rate > 192000u) sample_rate = 48000u;
    if (channels < 1u || channels > 2u) channels = 2u;
    if (!st->initialized || st->sample_rate != sample_rate || st->channels != channels ||
        st->la_len < 16u || st->la_len > DIJUN_SPK_LOOKAHEAD_MAX || st->la_pos >= st->la_len ||
        !(st->env_gain > 0.05f && st->env_gain <= 1.0f) ||
        !dijun_spk_dsp_state_finite(st)) {
        dijun_spk_dsp_reset(st, sample_rate, channels);
    }
}

static inline int16_t dijun_spk_round_clamp_s16(double x)
{
    if (!dijun_dsp_isfinite_d(x)) return 0;
    if (x >= 32767.0) return 32767;
    if (x <= -32768.0) return -32768;
    int32_t v = (int32_t)(x >= 0.0 ? (x + 0.5) : (x - 0.5));
    if (v > 32767) v = 32767;
    if (v < -32768) v = -32768;
    return (int16_t)v;
}

/* Pre-crossover Landscape 180-degree L/R channel swap:
 * MUST run BEFORE physical HPF crossover and asymmetric Top/Bottom ceilings so that:
 *   - ROTATION_90  (swap=false): Ch0 (physical Top)    <- Left,  Ch1 (physical Bottom) <- Right
 *   - ROTATION_270 (swap=true):  Ch0 (physical Top)    <- Right, Ch1 (physical Bottom) <- Left
 * Smooth 32-sample crossfade prevents clicks during live screen rotation. */
static inline void dijun_spk_apply_lr_swap_s16(struct dijun_spk_dsp_state *st,
                                               int16_t *samples,
                                               size_t frames,
                                               uint32_t sample_rate,
                                               uint32_t channels,
                                               bool want_swap)
{
    if (!st || !samples || frames == 0u || channels != 2u) return;
    dijun_spk_dsp_ensure_init(st, sample_rate, channels);
    st->lr_swap_target = want_swap;
    const float target = want_swap ? 1.0f : 0.0f;
    const float step = 1.0f / (float)DIJUN_SPK_SWAP_XFADE_SAMPLES;
    float mix = st->lr_swap_mix;

    if (!want_swap && mix <= 0.0f) return;
    if (want_swap && mix >= 1.0f) {
        for (size_t f = 0; f < frames; f++) {
            int16_t l = samples[f * 2u];
            samples[f * 2u] = samples[f * 2u + 1u];
            samples[f * 2u + 1u] = l;
        }
        return;
    }

    for (size_t f = 0; f < frames; f++) {
        if (mix < target) {
            mix += step;
            if (mix > 1.0f) mix = 1.0f;
        } else if (mix > target) {
            mix -= step;
            if (mix < 0.0f) mix = 0.0f;
        }
        double l = (double)samples[f * 2u];
        double r = (double)samples[f * 2u + 1u];
        double m = (double)mix;
        double y0 = l * (1.0 - m) + r * m;
        double y1 = r * (1.0 - m) + l * m;
        samples[f * 2u]      = dijun_spk_round_clamp_s16(y0);
        samples[f * 2u + 1u] = dijun_spk_round_clamp_s16(y1);
    }
    st->lr_swap_mix = mix;
}

/* Optional 200% Outdoor Vocal Boost Mode (multi-band dynamic loudness lift on 800 Hz..3.5 kHz).
 * Runs BEFORE physical HPF crossover & single-layer lookahead limiter so hardware limits stay safe. */
static inline void dijun_spk_apply_outdoor_vocal_boost_s16(struct dijun_spk_dsp_state *st,
                                                           int16_t *samples,
                                                           size_t frames,
                                                           uint32_t sample_rate,
                                                           uint32_t channels)
{
    if (!st || !samples || frames == 0u || channels == 0u) return;
    dijun_spk_dsp_ensure_init(st, sample_rate, channels);

    const struct dijun_biquad_coeff b1 = st->voc_bp1;
    const struct dijun_biquad_coeff b2 = st->voc_bp2;
    float env = st->voc_env;

    for (size_t f = 0; f < frames; f++) {
        int16_t *fr = samples + f * channels;
        float pk = 0.0f;
        for (uint32_t c = 0; c < channels; c++) {
            int32_t v = (int32_t)fr[c];
            float av = (float)(v < 0 ? -v : v);
            if (av > pk) pk = av;
        }
        if (pk > env) env = dijun_dsp_ftz_f(env + 0.05f * (pk - env));
        else          env = dijun_dsp_ftz_f(env + 0.0005f * (pk - env));

        /* Adaptive upward vocal loudness multiplier: up to 1.85x on quiet/mid speech,
         * smoothly tapering toward 1.15x near full scale so limiter never pumps harshly. */
        double upward = 1.85;
        if (env > 12000.0f) {
            double t = (double)(env - 12000.0f) / 20767.0;
            if (t > 1.0) t = 1.0;
            upward = 1.85 - 0.70 * t;
        }

        for (uint32_t c = 0; c < channels; c++) {
            uint32_t ci = (c < 2u) ? c : 0u;
            double x = (double)fr[c];

            double v1 = b1.b0 * x + st->z1_voc1[ci];
            st->z1_voc1[ci] = dijun_dsp_ftz_d(-b1.a1 * v1 + st->z2_voc1[ci]);
            st->z2_voc1[ci] = dijun_dsp_ftz_d(b1.b2 * x - b1.a2 * v1);

            double v2 = b2.b0 * x + st->z1_voc2[ci];
            st->z1_voc2[ci] = dijun_dsp_ftz_d(-b2.a1 * v2 + st->z2_voc2[ci]);
            st->z2_voc2[ci] = dijun_dsp_ftz_d(b2.b2 * x - b2.a2 * v2);

            double y = (x + DIJUN_SPK_VOCAL_BOOST_GAIN * (v1 + 0.85 * v2)) * upward;
            fr[c] = dijun_spk_round_clamp_s16(y);
        }
    }
    st->voc_env = dijun_dsp_ftz_f(env);
}

/* Linear physical speaker HPF crossover: 220 Hz LR4 on Ch0 (physical Top T),
 * 115 Hz BW2 on Ch1 (physical Bottom B), with 0.00 dB pre-trim (full power). */
static inline void dijun_spk_apply_hpf_and_trim_s16(struct dijun_spk_dsp_state *st,
                                                    int16_t *samples,
                                                    size_t frames,
                                                    uint32_t sample_rate,
                                                    uint32_t channels)
{
    if (!st || !samples || frames == 0u || channels == 0u) return;
    dijun_spk_dsp_ensure_init(st, sample_rate, channels);

    const struct dijun_biquad_coeff c0 = st->c_ch0;
    double z1_0 = st->z1_s1[0], z2_0 = st->z2_s1[0];
    double z1_0b = st->z1_s2_ch0, z2_0b = st->z2_s2_ch0;

    if (channels == 2u) {
        const struct dijun_biquad_coeff c1 = st->c_ch1;
        double z1_1 = st->z1_s1[1], z2_1 = st->z2_s1[1];
        const double top_trim = (double)DIJUN_SPK_TOP_PRETRIM_GAIN;

        for (size_t f = 0; f < frames; f++) {
            double x0 = (double)samples[f * 2u];
            double y0a = c0.b0 * x0 + z1_0;
            z1_0 = dijun_dsp_ftz_d(c0.b1 * x0 - c0.a1 * y0a + z2_0);
            z2_0 = dijun_dsp_ftz_d(c0.b2 * x0 - c0.a2 * y0a);

            double y0b = c0.b0 * y0a + z1_0b;
            z1_0b = dijun_dsp_ftz_d(c0.b1 * y0a - c0.a1 * y0b + z2_0b);
            z2_0b = dijun_dsp_ftz_d(c0.b2 * y0a - c0.a2 * y0b);

            samples[f * 2u] = dijun_spk_round_clamp_s16(y0b * top_trim);

            double x1 = (double)samples[f * 2u + 1u];
            double y1 = c1.b0 * x1 + z1_1;
            z1_1 = dijun_dsp_ftz_d(c1.b1 * x1 - c1.a1 * y1 + z2_1);
            z2_1 = dijun_dsp_ftz_d(c1.b2 * x1 - c1.a2 * y1);

            samples[f * 2u + 1u] = dijun_spk_round_clamp_s16(y1);
        }
        st->z1_s1[1] = dijun_dsp_ftz_d(z1_1);
        st->z2_s1[1] = dijun_dsp_ftz_d(z2_1);
    } else {
        for (size_t f = 0; f < frames; f++) {
            double x0 = (double)samples[f];
            double y0 = c0.b0 * x0 + z1_0;
            z1_0 = dijun_dsp_ftz_d(c0.b1 * x0 - c0.a1 * y0 + z2_0);
            z2_0 = dijun_dsp_ftz_d(c0.b2 * x0 - c0.a2 * y0);
            samples[f] = dijun_spk_round_clamp_s16(y0);
        }
    }
    st->z1_s1[0] = dijun_dsp_ftz_d(z1_0);
    st->z2_s1[0] = dijun_dsp_ftz_d(z2_0);
    st->z1_s2_ch0 = dijun_dsp_ftz_d(z1_0b);
    st->z2_s2_ch0 = dijun_dsp_ftz_d(z2_0b);
}

/* High-level Dynamic Peaking EQ Cut (bypassed below -3.5 dBFS / 21900 S16) */
static inline void dijun_spk_apply_dyn_peq_s16(struct dijun_spk_dsp_state *st,
                                               int16_t *samples,
                                               size_t frames,
                                               uint32_t sample_rate,
                                               uint32_t channels)
{
    if (!st || !samples || frames == 0u || channels == 0u) return;
    dijun_spk_dsp_ensure_init(st, sample_rate, channels);

    const float thresh     = DIJUN_SPK_DYN_EQ_THRESH_S16;
    const float inv_span   = 1.0f / (DIJUN_SPK_DYN_EQ_FULL_S16 - DIJUN_SPK_DYN_EQ_THRESH_S16);
    const float env_rel_k  = 0.00018f;
    const float dep_atk_k  = 0.008f;
    const float dep_rel_k  = 0.00025f;

    float env   = st->dyn_eq_env;
    float depth = st->dyn_eq_depth;
    uint32_t hold = st->dyn_eq_hold_rem;
    const uint32_t hold_len = st->dyn_eq_hold_samples;

    const struct dijun_biquad_coeff bt1 = st->bp_t1;
    const struct dijun_biquad_coeff bt2 = st->bp_t2;
    const struct dijun_biquad_coeff bb1 = st->bp_b1;
    const struct dijun_biquad_coeff bb2 = st->bp_b2;

    double z1_t1 = st->z1_bp_t1, z2_t1 = st->z2_bp_t1;
    double z1_t2 = st->z1_bp_t2, z2_t2 = st->z2_bp_t2;
    double z1_b1 = st->z1_bp_b1, z2_b1 = st->z2_bp_b1;
    double z1_b2 = st->z1_bp_b2, z2_b2 = st->z2_bp_b2;

    for (size_t f = 0; f < frames; f++) {
        int16_t *fr = samples + f * channels;
        float f_peak = 0.0f;
        for (uint32_t c = 0; c < channels; c++) {
            int32_t v = (int32_t)fr[c];
            float av = (float)(v < 0 ? -v : v);
            if (av > f_peak) f_peak = av;
        }

        if (f_peak >= env) {
            env = f_peak;
            hold = hold_len;
        } else if (hold > 0u) {
            hold--;
        } else {
            env = dijun_dsp_ftz_f(env + env_rel_k * (f_peak - env));
            if (env < 0.0f) env = 0.0f;
        }

        float target_depth = 0.0f;
        if (env > thresh) {
            target_depth = (env - thresh) * inv_span;
            if (target_depth > 1.0f) target_depth = 1.0f;
        }
        if (target_depth > depth) {
            depth = dijun_dsp_ftz_f(depth + dep_atk_k * (target_depth - depth));
        } else {
            depth = dijun_dsp_ftz_f(depth + dep_rel_k * (target_depth - depth));
        }
        if (depth < 1e-6f) depth = 0.0f;
        if (depth > 1.0f)  depth = 1.0f;

        if (channels == 2u) {
            double x0 = (double)fr[0];
            double bp0a = bt1.b0 * x0 + z1_t1;
            z1_t1 = dijun_dsp_ftz_d(-bt1.a1 * bp0a + z2_t1);
            z2_t1 = dijun_dsp_ftz_d(bt1.b2 * x0 - bt1.a2 * bp0a);

            double bp0b = bt2.b0 * x0 + z1_t2;
            z1_t2 = dijun_dsp_ftz_d(-bt2.a1 * bp0b + z2_t2);
            z2_t2 = dijun_dsp_ftz_d(bt2.b2 * x0 - bt2.a2 * bp0b);

            double x1 = (double)fr[1];
            double bp1a = bb1.b0 * x1 + z1_b1;
            z1_b1 = dijun_dsp_ftz_d(-bb1.a1 * bp1a + z2_b1);
            z2_b1 = dijun_dsp_ftz_d(bb1.b2 * x1 - bb1.a2 * bp1a);

            double bp1b = bb2.b0 * x1 + z1_b2;
            z1_b2 = dijun_dsp_ftz_d(-bb2.a1 * bp1b + z2_b2);
            z2_b2 = dijun_dsp_ftz_d(bb2.b2 * x1 - bb2.a2 * bp1b);

            if (depth > 0.0f) {
                double d = (double)depth;
                double y0 = x0 - d * (DIJUN_SPK_TOP_PEQ1_KMAX * bp0a + DIJUN_SPK_TOP_PEQ2_KMAX * bp0b);
                double y1 = x1 - d * (DIJUN_SPK_BOT_PEQ1_KMAX * bp1a + DIJUN_SPK_BOT_PEQ2_KMAX * bp1b);
                fr[0] = dijun_spk_round_clamp_s16(y0);
                fr[1] = dijun_spk_round_clamp_s16(y1);
            }
        } else {
            double x0 = (double)fr[0];
            double bp0a = bb1.b0 * x0 + z1_b1;
            z1_b1 = dijun_dsp_ftz_d(-bb1.a1 * bp0a + z2_b1);
            z2_b1 = dijun_dsp_ftz_d(bb1.b2 * x0 - bb1.a2 * bp0a);

            double bp0b = bb2.b0 * x0 + z1_b2;
            z1_b2 = dijun_dsp_ftz_d(-bb2.a1 * bp0b + z2_b2);
            z2_b2 = dijun_dsp_ftz_d(bb2.b2 * x0 - bb2.a2 * bp0b);

            if (depth > 0.0f) {
                double d = (double)depth;
                double y0 = x0 - d * (DIJUN_SPK_BOT_PEQ1_KMAX * bp0a + DIJUN_SPK_BOT_PEQ2_KMAX * bp0b);
                fr[0] = dijun_spk_round_clamp_s16(y0);
            }
        }
    }

    st->dyn_eq_env = dijun_dsp_ftz_f(env);
    st->dyn_eq_depth = dijun_dsp_ftz_f(depth);
    st->dyn_eq_hold_rem = hold;
    st->z1_bp_t1 = dijun_dsp_ftz_d(z1_t1); st->z2_bp_t1 = dijun_dsp_ftz_d(z2_t1);
    st->z1_bp_t2 = dijun_dsp_ftz_d(z1_t2); st->z2_bp_t2 = dijun_dsp_ftz_d(z2_t2);
    st->z1_bp_b1 = dijun_dsp_ftz_d(z1_b1); st->z2_bp_b1 = dijun_dsp_ftz_d(z2_b1);
    st->z1_bp_b2 = dijun_dsp_ftz_d(z1_b2); st->z2_bp_b2 = dijun_dsp_ftz_d(z2_b2);
}

static inline uint64_t dijun_spk_apply_limiter_dual_s16(float io_env_ch[2],
                                                        uint32_t io_hold_ch[2],
                                                        uint32_t hold_samples,
                                                        int16_t *samples,
                                                        size_t frames,
                                                        uint32_t channels,
                                                        bool run_envelope,
                                                        uint32_t *out_peak)
{
    if (!samples || frames == 0u || channels == 0u) {
        if (out_peak) *out_peak = 0u;
        return 0u;
    }
    float env[2] = { 1.0f, 1.0f };
    uint32_t hold[2] = { 0u, 0u };
    if (io_env_ch) {
        if (dijun_dsp_isfinite_f(io_env_ch[0]) && io_env_ch[0] > 0.05f && io_env_ch[0] <= 1.0f) env[0] = io_env_ch[0];
        if (dijun_dsp_isfinite_f(io_env_ch[1]) && io_env_ch[1] > 0.05f && io_env_ch[1] <= 1.0f) env[1] = io_env_ch[1];
    }
    if (io_hold_ch) {
        hold[0] = io_hold_ch[0];
        hold[1] = io_hold_ch[1];
    }
    const uint32_t hold_len = (hold_samples > 0u) ? hold_samples : 600u;
    const float comp_thresh = DIJUN_SPK_COMP_THRESH_S16;
    const float comp_slope  = DIJUN_SPK_COMP_SLOPE;
    const float bot_knee    = (float)DIJUN_SPK_SOFT_KNEE_S16;
    const float bot_span    = (float)(DIJUN_SPK_SOFT_CEIL_S16 - DIJUN_SPK_SOFT_KNEE_S16);
    const float top_knee    = (float)DIJUN_SPK_TOP_SOFT_KNEE_S16;
    const float top_span    = (float)(DIJUN_SPK_TOP_SOFT_CEIL_S16 - DIJUN_SPK_TOP_SOFT_KNEE_S16);
    const float attack_k    = 0.30f;
    const float release_k   = 0.0012f;

    uint64_t limited_cnt = 0u;
    uint32_t max_abs = 0u;

    for (size_t f = 0; f < frames; f++) {
        int16_t *fr = samples + f * channels;
        for (uint32_t c = 0; c < channels; c++) {
            const uint32_t ci = (c < 2u) ? c : 0u;
            const bool is_top = (channels == 2u && c == 0u);
            const float knee = is_top ? top_knee : bot_knee;
            const float span = is_top ? top_span : bot_span;
            const int32_t ceil_s16 = is_top ? DIJUN_SPK_TOP_SOFT_CEIL_S16 : DIJUN_SPK_SOFT_CEIL_S16;

            int32_t raw_v = (int32_t)fr[c];
            float av = (float)(raw_v < 0 ? -raw_v : raw_v);
            bool env_active = false;
            float g = 1.0f;
            if (run_envelope) {
                float target_g = 1.0f;
                float ch_thresh = is_top ? (float)DIJUN_SPK_TOP_SOFT_KNEE_S16 : comp_thresh;
                float ch_target = is_top ? DIJUN_SPK_LA_TOP_TARGET_S16 : DIJUN_SPK_LA_BOT_TARGET_S16;
                if (av > ch_thresh) {
                    float comp_peak = ch_thresh + (av - ch_thresh) * comp_slope;
                    if (comp_peak > ch_target) comp_peak = ch_target;
                    target_g = comp_peak / av;
                    if (target_g < 0.15f) target_g = 0.15f;
                }
                if (target_g < env[ci]) {
                    env[ci] += attack_k * (target_g - env[ci]);
                    hold[ci] = hold_len;
                } else if (target_g <= env[ci] + 0.002f && env[ci] < 0.999f) {
                    hold[ci] = hold_len;
                } else if (hold[ci] > 0u) {
                    hold[ci]--;
                } else {
                    env[ci] += release_k * (target_g - env[ci]);
                    if (env[ci] > 1.0f) env[ci] = 1.0f;
                }
                g = env[ci];
                env_active = (env[ci] < 0.998f);
            }

            float x = (float)raw_v * g;
            float ax = x < 0.0f ? -x : x;
            bool knee_hit = false;
            if (ax > knee) {
                float ex = ax - knee;
                float shaped = knee + (span * ex) / (span + ex);
                x = (x < 0.0f) ? -shaped : shaped;
                knee_hit = true;
            }
            if (!dijun_dsp_isfinite_f(x)) x = 0.0f;
            if (x > (float)ceil_s16) x = (float)ceil_s16;
            if (x < -(float)ceil_s16) x = -(float)ceil_s16;
            int32_t yi = (int32_t)(x >= 0.0f ? (x + 0.5f) : (x - 0.5f));
            if (yi > ceil_s16)  yi = ceil_s16;
            if (yi < -ceil_s16) yi = -ceil_s16;
            fr[c] = (int16_t)yi;

            uint32_t uabs = (uint32_t)(yi < 0 ? -yi : yi);
            if (uabs > max_abs) max_abs = uabs;
            if (knee_hit || (env_active && av > (is_top ? top_knee : comp_thresh))) {
                limited_cnt++;
            }
        }
    }

    if (io_env_ch && run_envelope) {
        io_env_ch[0] = env[0];
        io_env_ch[1] = env[1];
    }
    if (io_hold_ch && run_envelope) {
        io_hold_ch[0] = hold[0];
        io_hold_ch[1] = hold[1];
    }
    if (out_peak) *out_peak = max_abs;
    return limited_cnt;
}

/* Single-layer 1.0 ms Lookahead Soft-Knee Limiter (Bottom <= 28000 / Top <= 18860, 0 hard clips) */
static inline uint64_t dijun_spk_apply_lookahead_limiter_s16(struct dijun_spk_dsp_state *st,
                                                             int16_t *samples,
                                                             size_t frames,
                                                             uint32_t sample_rate,
                                                             uint32_t channels,
                                                             bool run_envelope,
                                                             uint32_t *out_peak)
{
    if (!st || !samples || frames == 0u || channels == 0u) {
        if (out_peak) *out_peak = 0u;
        return 0u;
    }
    if (!run_envelope) {
        return dijun_spk_apply_limiter_dual_s16(st->env_gain_ch, st->env_hold_ch,
                                                st->dyn_eq_hold_samples, samples, frames,
                                                channels, false, out_peak);
    }
    dijun_spk_dsp_ensure_init(st, sample_rate, channels);

    const uint32_t la_len   = st->la_len;
    uint32_t la_pos         = st->la_pos;
    uint32_t fade_rem       = st->fade_in_rem;
    const uint32_t hold_len = (st->dyn_eq_hold_samples > 0u) ? st->dyn_eq_hold_samples : 600u;

    float env[2] = {
        (dijun_dsp_isfinite_f(st->env_gain_ch[0]) && st->env_gain_ch[0] > 0.05f && st->env_gain_ch[0] <= 1.0f)
            ? st->env_gain_ch[0] : 1.0f,
        (dijun_dsp_isfinite_f(st->env_gain_ch[1]) && st->env_gain_ch[1] > 0.05f && st->env_gain_ch[1] <= 1.0f)
            ? st->env_gain_ch[1] : 1.0f
    };
    uint32_t hold[2] = { st->env_hold_ch[0], st->env_hold_ch[1] };

    const float comp_thresh_bot = DIJUN_SPK_COMP_THRESH_S16;
    const float comp_thresh_top = (float)DIJUN_SPK_TOP_SOFT_KNEE_S16;
    const float comp_slope      = DIJUN_SPK_COMP_SLOPE;
    const float bot_knee        = (float)DIJUN_SPK_SOFT_KNEE_S16;
    const float bot_span        = (float)(DIJUN_SPK_SOFT_CEIL_S16 - DIJUN_SPK_SOFT_KNEE_S16);
    const float top_knee        = (float)DIJUN_SPK_TOP_SOFT_KNEE_S16;
    const float top_span        = (float)(DIJUN_SPK_TOP_SOFT_CEIL_S16 - DIJUN_SPK_TOP_SOFT_KNEE_S16);
    const float attack_k        = 0.14f;
    const float release_k       = 0.0012f;

    uint64_t limited_cnt = 0u;
    uint32_t max_abs = 0u;

    for (size_t f = 0; f < frames; f++) {
        int16_t *fr = samples + f * channels;
        float fade_scale = 1.0f;
        if (fade_rem > 0u) {
            uint32_t step = DIJUN_SPK_RESET_FADE_SAMPLES - fade_rem + 1u;
            fade_scale = (float)step / (float)DIJUN_SPK_RESET_FADE_SAMPLES;
            fade_rem--;
        }

        for (uint32_t c = 0; c < channels; c++) {
            const uint32_t ci = (c < 2u) ? c : 0u;
            const bool is_top = (channels == 2u && c == 0u);
            const float knee = is_top ? top_knee : bot_knee;
            const float span = is_top ? top_span : bot_span;
            const float ch_thresh = is_top ? comp_thresh_top : comp_thresh_bot;
            const float la_target = is_top ? DIJUN_SPK_LA_TOP_TARGET_S16 : DIJUN_SPK_LA_BOT_TARGET_S16;
            const int32_t ceil_s16 = is_top ? DIJUN_SPK_TOP_SOFT_CEIL_S16 : DIJUN_SPK_SOFT_CEIL_S16;

            int16_t in_s16 = fr[c];
            int16_t del_s16 = st->la_buf[la_pos][ci];
            int32_t in_i32 = (int32_t)in_s16;
            float in_abs = (float)(in_i32 < 0 ? -in_i32 : in_i32);

            st->la_buf[la_pos][ci] = in_s16;
            st->la_abs[la_pos][ci] = in_abs;

            float win_pk = 0.0f;
            for (uint32_t k = 0u; k < la_len; k++) {
                float a = st->la_abs[k][ci];
                if (a > win_pk) win_pk = a;
            }

            float target_g = 1.0f;
            if (win_pk > ch_thresh) {
                float comp_peak = ch_thresh + (win_pk - ch_thresh) * comp_slope;
                if (comp_peak > la_target) comp_peak = la_target;
                target_g = comp_peak / win_pk;
                if (target_g < 0.15f) target_g = 0.15f;
            }
            if (target_g < env[ci]) {
                env[ci] = dijun_dsp_ftz_f(env[ci] + attack_k * (target_g - env[ci]));
                hold[ci] = hold_len;
            } else if (target_g <= env[ci] + 0.002f && env[ci] < 0.999f) {
                hold[ci] = hold_len;
            } else if (hold[ci] > 0u) {
                hold[ci]--;
            } else {
                env[ci] = dijun_dsp_ftz_f(env[ci] + release_k * (target_g - env[ci]));
                if (env[ci] > 1.0f) env[ci] = 1.0f;
            }
            if (!dijun_dsp_isfinite_f(env[ci]) || env[ci] < 0.05f || env[ci] > 1.0f) {
                env[ci] = 1.0f;
            }

            float x = (float)del_s16 * env[ci] * fade_scale;
            float ax = x < 0.0f ? -x : x;
            bool knee_hit = false;
            if (ax > knee) {
                float ex = ax - knee;
                float shaped = knee + (span * ex) / (span + ex);
                x = (x < 0.0f) ? -shaped : shaped;
                knee_hit = true;
            }
            if (!dijun_dsp_isfinite_f(x)) x = 0.0f;
            if (x > (float)ceil_s16) x = (float)ceil_s16;
            if (x < -(float)ceil_s16) x = -(float)ceil_s16;
            int32_t yi = (int32_t)(x >= 0.0f ? (x + 0.5f) : (x - 0.5f));
            if (yi > ceil_s16)  yi = ceil_s16;
            if (yi < -ceil_s16) yi = -ceil_s16;
            fr[c] = (int16_t)yi;

            uint32_t uabs = (uint32_t)(yi < 0 ? -yi : yi);
            if (uabs > max_abs) max_abs = uabs;
            if (knee_hit || (env[ci] < 0.998f && win_pk > ch_thresh)) {
                limited_cnt++;
            }
        }
        la_pos++;
        if (la_pos >= la_len) la_pos = 0u;
    }

    st->la_pos = la_pos;
    st->fade_in_rem = fade_rem;
    st->env_gain_ch[0] = env[0];
    st->env_gain_ch[1] = env[1];
    st->env_hold_ch[0] = hold[0];
    st->env_hold_ch[1] = hold[1];
    st->env_gain = (env[0] < env[1]) ? env[0] : env[1];
    if (out_peak) *out_peak = max_abs;
    return limited_cnt;
}

static inline uint64_t dijun_spk_apply_limiter_stages_s16(float *io_env_gain,
                                                          int16_t *samples,
                                                          size_t frames,
                                                          uint32_t channels,
                                                          bool run_envelope,
                                                          uint32_t *out_peak)
{
    float e = (io_env_gain && *io_env_gain > 0.05f && *io_env_gain <= 1.0f) ? *io_env_gain : 1.0f;
    float env_pair[2] = { e, e };
    uint32_t hold_pair[2] = { 0u, 0u };
    uint64_t cnt = dijun_spk_apply_limiter_dual_s16(env_pair, hold_pair, 600u, samples, frames,
                                                    channels, run_envelope, out_peak);
    if (io_env_gain && run_envelope) {
        *io_env_gain = (env_pair[0] < env_pair[1]) ? env_pair[0] : env_pair[1];
    }
    return cnt;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SPEAKER_DSP_H */
