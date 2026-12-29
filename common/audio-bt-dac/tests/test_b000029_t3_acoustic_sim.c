/* SPDX-License-Identifier: Apache-2.0
 * test_b000029_t3_acoustic_sim.c - Acoustic gain-staging, permanent cavity anti-resonance EQ,
 * and worst-case CS35L43 DSP1 (+8.0 dB peak) clipping simulation gate for b000030 T3:
 *   1. Models full signal chain: OS4-aligned XML vol (-11.50/-8.50/-5.75/-2.75/0.00 dB)
 *      -> HPF + PreTrim (-4.5/-6.0 dB) + Permanent Cavity Anti-Resonance EQ
 *         (Top: 520/950/3000 Hz -3.5/-5.5/-5.0 dB; Bottom: 550/850 Hz -5.5/-2.5 dB)
 *      -> Dynamic PEQ (thresh 8230 / -12.00 dBFS; -2.0/-3.0 dB @ 870 & 2550 Hz)
 *      -> Dual 1.0 ms Lookahead Soft Limiter (Bot knee 11626 / ceil 13819; Top knee 8719 / ceil 10362)
 *      -> CS35L43 DSP1 worst-case +8.0 dB peak -> Digital PCM Vol (397 / 389).
 *   2. Tests 469/550/870/1000/2550/3000 Hz tones, multitone chord, white noise, transient impulse,
 *      and 20 Hz..20 kHz log sweep across 73%/80%/86%/93%/100% volume steps (48 kHz & 16 kHz).
 *   3. Asserts strict 0/0 clipping across all levels under +8.0 dB DSP1, 100% sine THD < 0.5%,
 *      active lookahead limiter engagement (lim_hits > 0) at 80% and 100%, permanent cavity EQ
 *      exact notch response, and b000028 unity-trim clipping contrast.
 */
#include "dijun_speaker_dsp.h"
#include "xr_audio_backend.h"

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PI_D 3.14159265358979323846
#define CS35L43_DSP1_WORST_PEAK_GAIN 2.5118864315095801 /* +8.00 dB worst-case DSP1 peak */

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static double s16_to_dbfs(double amp) {
    if (amp <= 0.5) return -96.0;
    return 20.0 * log10(amp / 32767.0);
}

static double db_to_lin(double db) {
    return pow(10.0, db / 20.0);
}

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static double calc_thd_pct(const int16_t *buf, size_t start, size_t frames,
                           uint32_t ch, uint32_t sr, double f0_hz) {
    double re1 = 0.0, im1 = 0.0;
    double harm_pow = 0.0;
    double inv_n = 1.0 / (double)frames;
    for (size_t i = 0; i < frames; i++) {
        double w = 0.5 * (1.0 - cos(2.0 * PI_D * (double)i / (double)(frames - 1u)));
        double x = (double)buf[(start + i) * 2u + ch] * w;
        double ang = 2.0 * PI_D * f0_hz * (double)i / (double)sr;
        re1 += x * cos(ang);
        im1 -= x * sin(ang);
    }
    double p1 = (re1 * re1 + im1 * im1) * inv_n * inv_n;
    if (p1 <= 1e-6) return 0.0;

    for (int h = 2; h <= 7; h++) {
        double fh = f0_hz * (double)h;
        if (fh >= 0.48 * (double)sr) break;
        double re = 0.0, im = 0.0;
        for (size_t i = 0; i < frames; i++) {
            double w = 0.5 * (1.0 - cos(2.0 * PI_D * (double)i / (double)(frames - 1u)));
            double x = (double)buf[(start + i) * 2u + ch] * w;
            double ang = 2.0 * PI_D * fh * (double)i / (double)sr;
            re += x * cos(ang);
            im -= x * sin(ang);
        }
        harm_pow += (re * re + im * im) * inv_n * inv_n;
    }
    return 100.0 * sqrt(harm_pow / p1);
}

static double signal_freq_hz(const char *kind) {
    if (strcmp(kind, "sine_469") == 0)  return 469.0;
    if (strcmp(kind, "sine_550") == 0)  return 550.0;
    if (strcmp(kind, "sine_870") == 0)  return 870.0;
    if (strcmp(kind, "sine_1k") == 0)   return 1000.0;
    if (strcmp(kind, "sine_2550") == 0) return 2550.0;
    if (strcmp(kind, "sine_3000") == 0) return 3000.0;
    return 0.0;
}

static void gen_signal(const char *kind, int16_t *dst, size_t frames, uint32_t sr, double vol_lin) {
    uint32_t rng = 0x20261221u;
    double phase = 0.0;
    double tone_hz = signal_freq_hz(kind);
    for (size_t i = 0; i < frames; i++) {
        double s = 0.0;
        if (tone_hz > 0.0) {
            s = sin(2.0 * PI_D * tone_hz * (double)i / (double)sr);
        } else if (strcmp(kind, "multitone") == 0) {
            double t = (double)i / (double)sr;
            s = 0.22 * sin(2.0 * PI_D * 469.0 * t)
              + 0.20 * sin(2.0 * PI_D * 550.0 * t)
              + 0.20 * sin(2.0 * PI_D * 870.0 * t)
              + 0.20 * sin(2.0 * PI_D * 2550.0 * t)
              + 0.18 * sin(2.0 * PI_D * 3000.0 * t);
        } else if (strcmp(kind, "white_noise") == 0) {
            uint32_t r = xorshift32(&rng);
            s = ((double)r / 2147483647.5) - 1.0;
        } else if (strcmp(kind, "impulse") == 0) {
            if ((i >= 300u && i < 360u) || (i >= 1200u && i < 1260u)) {
                s = 1.0;
            } else if (i == 700u || i == 702u || i == 1800u) {
                s = 1.0;
            } else if (i == 701u || i == 703u || i == 1801u) {
                s = -1.0;
            } else {
                s = 0.0;
            }
        } else if (strcmp(kind, "log_sweep") == 0) {
            double t = (double)i / (double)frames;
            double freq = 20.0 * pow(1000.0, t);
            phase += 2.0 * PI_D * freq / (double)sr;
            s = sin(phase);
        }
        double scaled = s * 32767.0 * vol_lin;
        if (scaled > 32767.0) scaled = 32767.0;
        if (scaled < -32768.0) scaled = -32768.0;
        int16_t v = (int16_t)lrint(scaled);
        dst[i * 2u]      = v;
        dst[i * 2u + 1u] = v;
    }
}

static void test_hw_and_dsp_header_sync(void) {
    CHECK(XR_SPEAKER_B_AMP_GAIN_PROTECTED == 18 && XR_SPEAKER_T_AMP_GAIN_MEDIA == 18,
          "backend.h Amp Gain == 18/18 (no hardware downgrade)");
    CHECK(XR_SPEAKER_B_DIG_VOL_PROTECTED == 397 && XR_SPEAKER_T_DIG_VOL_PROTECTED == 389,
          "backend.h Digital PCM Volume == 397 (-3.00 dB) / 389 (-5.00 dB)");
    CHECK(XR_SPEAKER_CAL_AMBIENT_DEFAULT == 25,
          "backend.h CAL_AMBIENT default == 25 degC");
    CHECK(DIJUN_SPK_HW_DIG_VOL_BOT_TARGET == (uint32_t)XR_SPEAKER_B_DIG_VOL_PROTECTED &&
          DIJUN_SPK_HW_DIG_VOL_TOP_TARGET == (uint32_t)XR_SPEAKER_T_DIG_VOL_PROTECTED,
          "dijun_speaker_dsp.h synced with xr_audio_backend.h 397/389");
    CHECK(fabs(20.0 * log10((double)DIJUN_SPK_BOT_PRETRIM_GAIN) - (-4.50)) < 0.01,
          "Bottom pre-trim == -4.50 dB");
    CHECK(fabs(20.0 * log10((double)DIJUN_SPK_TOP_PRETRIM_GAIN) - (-6.00)) < 0.01,
          "Top pre-trim == -6.00 dB");
    CHECK(fabsf(DIJUN_SPK_DYN_EQ_THRESH_S16 - 8230.0f) < 0.5f,
          "DIJUN_SPK_DYN_EQ_THRESH_S16 == 8230 (-12.00 dBFS)");
    CHECK(DIJUN_SPK_SOFT_KNEE_S16 == 11626 && DIJUN_SPK_SOFT_CEIL_S16 == 13819,
          "Bottom soft limiter knee=11626 (-9.00 dBFS) / ceil=13819 (-7.50 dBFS)");
    CHECK(DIJUN_SPK_TOP_SOFT_KNEE_S16 == 8719 && DIJUN_SPK_TOP_SOFT_CEIL_S16 == 10362,
          "Top soft limiter knee=8719 (-11.50 dBFS) / ceil=10362 (-10.00 dBFS)");
    CHECK(fabs(s16_to_dbfs((double)DIJUN_SPK_SOFT_KNEE_S16) - (-9.00)) < 0.02,
          "Bottom knee == -9.00 dBFS");
    CHECK(fabs(s16_to_dbfs((double)DIJUN_SPK_SOFT_CEIL_S16) - (-7.50)) < 0.02,
          "Bottom ceiling == -7.50 dBFS");
    CHECK(fabs(s16_to_dbfs((double)DIJUN_SPK_TOP_SOFT_KNEE_S16) - (-11.50)) < 0.02,
          "Top knee == -11.50 dBFS");
    CHECK(fabs(s16_to_dbfs((double)DIJUN_SPK_TOP_SOFT_CEIL_S16) - (-10.00)) < 0.02,
          "Top ceiling == -10.00 dBFS");
    CHECK((double)DIJUN_SPK_LA_BOT_TARGET_S16 * CS35L43_DSP1_WORST_PEAK_GAIN < 32767.0,
          "Bottom lookahead target + 8.0 dB worst-case DSP1 < 32767");
    CHECK((double)DIJUN_SPK_TOP_SOFT_CEIL_S16 * CS35L43_DSP1_WORST_PEAK_GAIN < 32767.0,
          "Top ceiling + 8.0 dB worst-case DSP1 < 32767");
}

static void test_permanent_cavity_eq_response(void) {
    const uint32_t sr = 48000u;
    const size_t N = 16000u;
    int16_t *in_buf = calloc(N * 2u, sizeof(int16_t));
    int16_t *out_buf = calloc(N * 2u, sizeof(int16_t));
    CHECK(in_buf && out_buf, "alloc cavity EQ buffers");
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        return;
    }

    struct cav_pt { double hz; double want_top_tot_db; double want_bot_tot_db; };
    const struct cav_pt pts[] = {
        {  469.0, -10.13,  -9.22 },
        {  520.0, -10.90, -10.25 },
        {  550.0, -10.99, -10.51 },
        {  850.0, -11.97,  -8.97 },
        {  950.0, -12.30,  -7.93 },
        { 3000.0, -11.37,  -4.64 },
        { 10000.0, -6.18,  -4.51 },
    };

    printf("CAVITY_EQ_RESPONSE_BEGIN\n");
    printf("freq_hz,top_total_db,bot_total_db\n");
    for (size_t pi = 0; pi < sizeof(pts) / sizeof(pts[0]); pi++) {
        double f = pts[pi].hz;
        for (size_t i = 0; i < N; i++) {
            int16_t v = (int16_t)lrint(16000.0 * sin(2.0 * PI_D * f * (double)i / (double)sr));
            in_buf[i * 2u] = v;
            in_buf[i * 2u + 1u] = v;
        }
        memcpy(out_buf, in_buf, N * 2u * sizeof(int16_t));
        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, sr, 2u);
        dijun_spk_apply_hpf_and_trim_s16(&st, out_buf, N, sr, 2u);

        double in_p0 = 0.0, in_p1 = 0.0, out_p0 = 0.0, out_p1 = 0.0;
        for (size_t i = 8000u; i < N; i++) {
            double a0 = (double)in_buf[i * 2u];
            double a1 = (double)in_buf[i * 2u + 1u];
            double b0 = (double)out_buf[i * 2u];
            double b1 = (double)out_buf[i * 2u + 1u];
            in_p0 += a0 * a0;
            in_p1 += a1 * a1;
            out_p0 += b0 * b0;
            out_p1 += b1 * b1;
        }
        double top_db = 10.0 * log10(out_p0 / in_p0);
        double bot_db = 10.0 * log10(out_p1 / in_p1);
        printf("%.0f,%.2f,%.2f\n", f, top_db, bot_db);
        CHECK(fabs(top_db - pts[pi].want_top_tot_db) < 0.65, "Top HPF+trim+3-band cavity EQ matches exact target");
        CHECK(fabs(bot_db - pts[pi].want_bot_tot_db) < 0.65, "Bottom HPF+trim+2-band cavity EQ matches exact target");
    }
    printf("CAVITY_EQ_RESPONSE_END\n");
    free(in_buf);
    free(out_buf);
}

static void test_acoustic_matrix(void) {
    struct vol_pt { const char *label; double db; };
    const struct vol_pt vols[] = {
        { "73%_step11", -11.50 },
        { "80%_step12",  -8.50 },
        { "86%_step13",  -5.75 },
        { "93%_step14",  -2.75 },
        { "100%_step15",  0.00 },
    };
    const char *signals[] = {
        "sine_469", "sine_550", "sine_870", "sine_1k", "sine_2550", "sine_3000",
        "multitone", "white_noise", "impulse", "log_sweep"
    };
    const size_t N = 4800u;
    int16_t *pcm = calloc(N * 2u, sizeof(int16_t));
    CHECK(pcm != NULL, "alloc acoustic buffer");
    if (!pcm) return;

    const double bot_vol_lin = db_to_lin(-(409.0 - (double)XR_SPEAKER_B_DIG_VOL_PROTECTED) * 0.25);
    const double top_vol_lin = db_to_lin(-(409.0 - (double)XR_SPEAKER_T_DIG_VOL_PROTECTED) * 0.25);

    printf("ACOUSTIC_SIM_TABLE_BEGIN\n");
    printf("signal,vol,sr,top_pre_pk,top_pre_dbfs,top_dsp1_8db_pk,top_dsp1_8db_dbfs,top_out_dbfs,top_clips,bot_pre_pk,bot_pre_dbfs,bot_dsp1_8db_pk,bot_dsp1_8db_dbfs,bot_out_dbfs,bot_clips,lim_hits,bot_thd_pct,top_thd_pct\n");

    const uint32_t srs[] = { 48000u, 16000u };
    for (size_t si_r = 0; si_r < 2u; si_r++) {
        uint32_t sr = srs[si_r];
        for (size_t sg = 0; sg < sizeof(signals) / sizeof(signals[0]); sg++) {
            for (size_t vi = 0; vi < sizeof(vols) / sizeof(vols[0]); vi++) {
                if (sr == 16000u && !(vi == 1u || vi == 4u)) continue; /* 80% & 100% @ 16 kHz */
                double vol_lin = db_to_lin(vols[vi].db);
                gen_signal(signals[sg], pcm, N, sr, vol_lin);

                struct dijun_spk_dsp_state st;
                memset(&st, 0, sizeof(st));
                dijun_spk_dsp_reset(&st, sr, 2u);

                dijun_spk_apply_hpf_and_trim_s16(&st, pcm, N, sr, 2u);
                dijun_spk_apply_dyn_peq_s16(&st, pcm, N, sr, 2u);
                uint32_t peak = 0u;
                uint64_t lim_hits = dijun_spk_apply_lookahead_limiter_s16(&st, pcm, N, sr, 2u, true, &peak);
                CHECK(dijun_spk_dsp_state_finite(&st), "DSP state finite (zero NaN/Inf)");

                uint32_t top_pre_pk = 0u, bot_pre_pk = 0u;
                uint32_t top_clips = 0u, bot_clips = 0u;
                double top_dsp1_pk = 0.0, bot_dsp1_pk = 0.0;
                for (size_t i = 0; i < N; i++) {
                    uint32_t a0 = (uint32_t)abs((int)pcm[i * 2u]);
                    uint32_t a1 = (uint32_t)abs((int)pcm[i * 2u + 1u]);
                    if (a0 > top_pre_pk) top_pre_pk = a0;
                    if (a1 > bot_pre_pk) bot_pre_pk = a1;
                    double d0 = (double)a0 * CS35L43_DSP1_WORST_PEAK_GAIN;
                    double d1 = (double)a1 * CS35L43_DSP1_WORST_PEAK_GAIN;
                    if (d0 > top_dsp1_pk) top_dsp1_pk = d0;
                    if (d1 > bot_dsp1_pk) bot_dsp1_pk = d1;
                    if (d0 >= 32767.0) top_clips++;
                    if (d1 >= 32767.0) bot_clips++;
                }

                double bot_thd = 0.0, top_thd = 0.0;
                double tone_hz = signal_freq_hz(signals[sg]);
                if (tone_hz > 0.0 && sr == 48000u) {
                    bot_thd = calc_thd_pct(pcm, 1200u, 2400u, 1u, sr, tone_hz);
                    top_thd = calc_thd_pct(pcm, 1200u, 2400u, 0u, sr, tone_hz);
                    if (vi == 4u) {
                        CHECK(bot_thd < 0.5 && top_thd < 0.5,
                              "100% sine THD strictly < 0.5% on both Bottom and Top");
                    }
                }

                /* Prove 80% and 100% lookahead limiter is actively guarding (not dormant!) on ALL signals */
                if (vi == 1u || vi == 4u) {
                    CHECK(lim_hits > 0u, "80%/100% lookahead limiter actively engages (lim_hits > 0)");
                }

                printf("%s,%s,%u,%u,%.2f,%.0f,%.2f,%.2f,%u,%u,%.2f,%.0f,%.2f,%.2f,%u,%llu,%.3f,%.3f\n",
                       signals[sg], vols[vi].label, sr,
                       top_pre_pk, s16_to_dbfs((double)top_pre_pk),
                       top_dsp1_pk, s16_to_dbfs(top_dsp1_pk),
                       s16_to_dbfs(top_dsp1_pk * top_vol_lin), top_clips,
                       bot_pre_pk, s16_to_dbfs((double)bot_pre_pk),
                       bot_dsp1_pk, s16_to_dbfs(bot_dsp1_pk),
                       s16_to_dbfs(bot_dsp1_pk * bot_vol_lin), bot_clips,
                       (unsigned long long)lim_hits, bot_thd, top_thd);

                CHECK(top_pre_pk <= (uint32_t)DIJUN_SPK_TOP_SOFT_CEIL_S16,
                      "Top pre-DSP1 peak <= 10362 (-10.00 dBFS)");
                CHECK(bot_pre_pk <= (uint32_t)DIJUN_SPK_SOFT_CEIL_S16,
                      "Bottom pre-DSP1 peak <= 13819 (-7.50 dBFS)");
                CHECK(top_clips == 0u && bot_clips == 0u,
                      "Zero hard clipping after CS35L43 DSP1 +8.0 dB worst-case peak");
                CHECK(top_dsp1_pk < 32767.0 && bot_dsp1_pk < 32767.0,
                      "DSP1 post-+8dB peak strictly < 32767");
            }
        }
    }
    printf("ACOUSTIC_SIM_TABLE_END\n");

    /* Contrast check: emulate b000028 unity trim (0 dB pre-DSP1) at 100% 0 dBFS 1 kHz */
    gen_signal("sine_1k", pcm, N, 48000u, 1.0);
    uint32_t b28_clips = 0u;
    for (size_t i = 0; i < N; i++) {
        if ((double)abs((int)pcm[i * 2u + 1u]) * CS35L43_DSP1_WORST_PEAK_GAIN >= 32767.0) b28_clips++;
    }
    CHECK(b28_clips >= 3300u, "b000028 unity-trim control clips severely inside +8 dB DSP1");
    printf("B000028_UNITY_CONTROL_CLIPS=%u/%zu\n", b28_clips, N);

    free(pcm);
}

static void test_peq_freq_response_and_selectivity(void) {
    const uint32_t sr = 48000u;
    const size_t N = 16000u;
    int16_t *in_buf = calloc(N * 2u, sizeof(int16_t));
    int16_t *out_buf = calloc(N * 2u, sizeof(int16_t));
    CHECK(in_buf && out_buf, "alloc PEQ buffers");
    if (!in_buf || !out_buf) {
        free(in_buf);
        free(out_buf);
        return;
    }

    const double freqs[] = { 870.0, 1500.0, 2550.0, 5000.0 };
    printf("PEQ_RESPONSE_BEGIN\n");
    printf("freq_hz,dyn_depth,top_cut_db,bot_cut_db\n");
    for (size_t fi = 0; fi < sizeof(freqs) / sizeof(freqs[0]); fi++) {
        double f = freqs[fi];
        for (size_t i = 0; i < N; i++) {
            double sn = sin(2.0 * PI_D * f * (double)i / (double)sr);
            in_buf[i * 2u]      = (int16_t)lrint(32700.0 * DIJUN_SPK_TOP_PRETRIM_GAIN * sn);
            in_buf[i * 2u + 1u] = (int16_t)lrint(32700.0 * DIJUN_SPK_BOT_PRETRIM_GAIN * sn);
        }
        memcpy(out_buf, in_buf, N * 2u * sizeof(int16_t));

        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, sr, 2u);
        dijun_spk_apply_dyn_peq_s16(&st, out_buf, N, sr, 2u);

        double in_p0 = 0.0, in_p1 = 0.0, out_p0 = 0.0, out_p1 = 0.0;
        for (size_t i = 10000u; i < N; i++) {
            double a0 = (double)in_buf[i * 2u];
            double a1 = (double)in_buf[i * 2u + 1u];
            double b0 = (double)out_buf[i * 2u];
            double b1 = (double)out_buf[i * 2u + 1u];
            in_p0 += a0 * a0;
            in_p1 += a1 * a1;
            out_p0 += b0 * b0;
            out_p1 += b1 * b1;
        }
        double cut_top_db = 10.0 * log10(out_p0 / in_p0);
        double cut_bot_db = 10.0 * log10(out_p1 / in_p1);
        printf("%.0f,%.3f,%.2f,%.2f\n", f, st.dyn_eq_depth, cut_top_db, cut_bot_db);

        CHECK(st.dyn_eq_depth > 0.95f, "PEQ reaches full depth > 0.95 at 0 dBFS");
        if (f == 870.0 || f == 2550.0) {
            CHECK(cut_top_db <= -2.65 && cut_top_db >= -3.35, "Top PEQ notch == -3.00 dB +/- 0.35 dB");
            CHECK(cut_bot_db <= -1.65 && cut_bot_db >= -2.35, "Bottom PEQ notch == -2.00 dB +/- 0.35 dB");
        } else {
            CHECK(cut_top_db > -0.60 && cut_top_db < 0.15, "Top PEQ off-band cut < 0.60 dB");
            CHECK(cut_bot_db > -0.45 && cut_bot_db < 0.15, "Bottom PEQ off-band cut < 0.45 dB");
        }
    }
    printf("PEQ_RESPONSE_END\n");

    /* Verify dyn_peq wakes up at 80% (-8.50 dB, in=12315 > 8230 thresh) instead of staying 0 */
    {
        double vol80 = db_to_lin(-8.50);
        for (size_t i = 0; i < N; i++) {
            double sn = sin(2.0 * PI_D * 870.0 * (double)i / (double)sr);
            in_buf[i * 2u]      = (int16_t)lrint(32767.0 * vol80 * DIJUN_SPK_TOP_PRETRIM_GAIN * sn);
            in_buf[i * 2u + 1u] = (int16_t)lrint(32767.0 * vol80 * DIJUN_SPK_BOT_PRETRIM_GAIN * sn);
        }
        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, sr, 2u);
        dijun_spk_apply_dyn_peq_s16(&st, in_buf, N, sr, 2u);
        CHECK(st.dyn_eq_depth > 0.10f, "dyn_peq actively engages at 80% (-8.50 dB) with 8230 thresh");
    }

    free(in_buf);
    free(out_buf);
}

static void test_soft_limiter_knee_curve(void) {
    int32_t prev_t = 0, prev_b = 0;
    for (int32_t x = 0; x <= 32767; x += 512) {
        float env[2] = { 1.0f, 1.0f };
        uint32_t hold[2] = { 0u, 0u };
        int16_t pair[2] = { (int16_t)x, (int16_t)x };
        (void)dijun_spk_apply_limiter_dual_s16(env, hold, 600u, pair, 1u, 2u, false, NULL);
        CHECK(pair[0] >= prev_t && pair[0] <= DIJUN_SPK_TOP_SOFT_CEIL_S16,
              "Top soft-knee curve monotonically non-decreasing & bounded <= 10362");
        CHECK(pair[1] >= prev_b && pair[1] <= DIJUN_SPK_SOFT_CEIL_S16,
              "Bottom soft-knee curve monotonically non-decreasing & bounded <= 13819");
        if (x <= DIJUN_SPK_TOP_SOFT_KNEE_S16) CHECK(pair[0] == x, "Top exact linear below 8719 knee");
        if (x <= DIJUN_SPK_SOFT_KNEE_S16)     CHECK(pair[1] == x, "Bottom exact linear below 11626 knee");
        prev_t = pair[0];
        prev_b = pair[1];
    }
    CHECK(prev_t <= DIJUN_SPK_TOP_SOFT_CEIL_S16 && prev_t >= DIJUN_SPK_TOP_SOFT_CEIL_S16 - 250,
          "Top knee approaches 10362 ceiling smoothly at 32767");
    CHECK(prev_b <= DIJUN_SPK_SOFT_CEIL_S16 && prev_b >= DIJUN_SPK_SOFT_CEIL_S16 - 250,
          "Bottom knee approaches 13819 ceiling smoothly at 32767");
}

int main(void) {
    test_hw_and_dsp_header_sync();
    test_permanent_cavity_eq_response();
    test_acoustic_matrix();
    test_peq_freq_response_and_selectivity();
    test_soft_limiter_knee_curve();
    printf("SUMMARY_B000030_T3_ACOUSTIC_SIM pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
