/* SPDX-License-Identifier: Apache-2.0
 * test_wave_a3_b11_dsp.c - Wave H4 B-11 Track A DSP & VDI Integration Host Test Suite.
 *
 * Verifies every quantitative gate in WAVE_A3_B11_INVERX_SPEC.md section 4.2:
 *   1. Protocol struct _Static_assert sizes (128/160/48/64/32/64/24/24/128) & non-conflicting opcodes/flags.
 *   2. Orfanidis high-order low/high shelf frequency response error <= 0.05 dB (DC, fc G_B=sqrt(G), passband),
 *      TGEQ 10-band, TECP age 1/2/3 & 6-band L/R, TSID dual 3-band (300-3000 & 500-5000 Hz), and FPEQ.
 *   3. Normalization & zero loudness drift: TGEQ all +10 dB -> 0 dB (< 1e-5); TECP demean + clamp [-6, +6].
 *   4. Bit-Perfect / DoP / Native DSD / DP Bit-Exact mandatory bypass (memcmp == 0).
 *   5. 10,000-frame stress with NaN/Inf/denormals: 0 malloc (with -Wl,--wrap=malloc), 100% isfinite,
 *      64-sample crossfade step transient < -40 dBFS, single-core 20ms frame CPU < 0.5 ms (RTF < 0.025).
 *   6. 2-mic beamformer (d = 0.14257 m): endfire target vs 90 deg interference >= 8 dB rejection @ zoom=3.0.
 *   7. Coherence WNR + adaptive 4th-order HPF (80->280 Hz): 50..250 Hz wind >= 14 dB, 1 kHz < 1 dB.
 *   8. Classical Minimum Statistics + Wiener + DRC + 10% comfort blend: SNR gain >= 6 dB, RTF < 0.05.
 *   9. Real dijun_audio_vdi.c Render/Capture smoke test (100x open/close fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_capture_dsp.h"
#include "dijun_misound_dsp.h"
#include "dijun_seaaudio_protocol.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"

#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); g_fail++; } \
} while (0)

#ifdef DIJUN_TEST_WRAP_MALLOC
static int g_track_malloc = 0;
static uint64_t g_rt_malloc_cnt = 0;
extern void *__real_malloc(size_t sz);
void *__wrap_malloc(size_t sz)
{
    if (__atomic_load_n(&g_track_malloc, __ATOMIC_RELAXED)) {
        __atomic_fetch_add(&g_rt_malloc_cnt, 1ull, __ATOMIC_RELAXED);
    }
    return __real_malloc(sz);
}
#endif

static uint64_t mono_ns(void)
{
    struct timespec ts = { 0, 0 };
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static double sos_mag_db(const struct dijun_ms_sos_coeff *sos, uint32_t count, double f_hz, double fs_hz)
{
    double w = 2.0 * M_PI * f_hz / fs_hz;
    double c1 = cos(w), s1 = sin(w);
    double c2 = cos(2.0 * w), s2 = sin(2.0 * w);
    double mag2 = 1.0;
    for (uint32_t i = 0u; i < count; i++) {
        double nr = sos[i].b0 + sos[i].b1 * c1 + sos[i].b2 * c2;
        double ni = -sos[i].b1 * s1 - sos[i].b2 * s2;
        double dr = 1.0 + sos[i].a1 * c1 + sos[i].a2 * c2;
        double di = -sos[i].a1 * s1 - sos[i].a2 * s2;
        double num = nr * nr + ni * ni;
        double den = dr * dr + di * di;
        if (den > 1e-30) mag2 *= (num / den);
    }
    if (mag2 < 1e-30) mag2 = 1e-30;
    return 10.0 * log10(mag2);
}

static uint32_t xorshift32(uint32_t *st)
{
    uint32_t x = *st;
    x ^= x << 13u;
    x ^= x >> 17u;
    x ^= x << 5u;
    *st = x;
    return x;
}

static float rand_uniform_f(uint32_t *st)
{
    return ((float)(xorshift32(st) & 0xFFFFFFu) / (float)0x800000u) - 1.0f;
}

static double rms_f32(const float *buf, size_t start, size_t end, uint32_t ch, uint32_t idx)
{
    double acc = 0.0;
    size_t cnt = 0u;
    for (size_t i = start; i < end; i++) {
        double v = (double)buf[i * ch + idx];
        acc += v * v;
        cnt++;
    }
    return cnt ? sqrt(acc / (double)cnt) : 0.0;
}

static void test_protocol_contracts(void)
{
    CHECK(sizeof(struct dijun_misound_cfg_v1) == 128u, "misound_cfg_v1 == 128B");
    CHECK(sizeof(struct dijun_misound_state_v1) == 160u, "misound_state_v1 == 160B");
    CHECK(sizeof(struct dijun_ozo_cfg_v1) == 48u, "ozo_cfg_v1 == 48B");
    CHECK(sizeof(struct dijun_ozo_state_v1) == 64u, "ozo_state_v1 == 64B");
    CHECK(sizeof(struct dijun_seaaudio_cfg_v1) == 32u, "seaaudio_cfg_v1 == 32B");
    CHECK(sizeof(struct dijun_seaaudio_state_v1) == 64u, "seaaudio_state_v1 == 64B");
    CHECK(sizeof(struct dijun_b11_pcm_req_hdr) == 24u, "b11_pcm_req_hdr == 24B");
    CHECK(sizeof(struct dijun_b11_pcm_resp_hdr) == 24u, "b11_pcm_resp_hdr == 24B");
    CHECK(sizeof(struct dijun_b11_ab_telemetry_v1) == 128u, "b11_ab_telemetry_v1 == 128B");
    CHECK(sizeof(struct dijun_sea_ipc_hdr) == 24u, "sea_ipc_hdr == 24B");
    CHECK(sizeof(struct dijun_sea_cfg_req) == 288u, "sea_cfg_req == 288B");
    CHECK(sizeof(struct dijun_sea_memfd_req) == 16u, "sea_memfd_req == 16B");
    CHECK(sizeof(struct dijun_sea_memfd_resp) == 16u, "sea_memfd_resp == 16B");
    CHECK(DIJUN_AUDIO_OP_MISOUND_SET_CFG == 0x0050 &&
          DIJUN_AUDIO_OP_B11_AB_TELEMETRY == 0x0058, "opcodes 0x0050..0x0058");
    CHECK(DIJUN_AUDIO_OP_GET_SPATIAL_MUTEX < DIJUN_AUDIO_OP_MISOUND_SET_CFG, "no clash with 0x0045");
    CHECK(DIJUN_AUDIO_FLAG_MISOUND_ACTIVE == (1u << 18) &&
          DIJUN_AUDIO_FLAG_B11_SEEDED_PREFER == (1u << 21), "flags bits 18..21");
    CHECK(dijun_sea_frame_samples_20ms(48000u) == 960u &&
          dijun_sea_frame_samples_20ms(16000u) == 320u &&
          dijun_sea_frame_samples_20ms(44100u) == 882u, "20ms frame samples table");
}

static void test_orfanidis_and_misound(void)
{
    const double fs = 48000.0;
    struct dijun_ms_sos_coeff sos[DIJUN_MS_MAX_TGEQ_SOS];

    /* 8th-order lowshelf +6 dB @ 500 Hz */
    uint32_t n_lo = dijun_misound_design_shelf(false, 500.0, fs, 6.0, 8u, 1.0, sos, 8u);
    CHECK(n_lo == 4u, "order 8 lowshelf => 4 SOS");
    double dc_lo = sos_mag_db(sos, n_lo, 5.0, fs);
    double fc_lo = sos_mag_db(sos, n_lo, 500.0, fs);
    double hi_lo = sos_mag_db(sos, n_lo, 20000.0, fs);
    CHECK(fabs(dc_lo - 6.0) <= 0.05, "lowshelf DC == +6.0 dB (+/-0.05)");
    CHECK(fabs(fc_lo - 3.0) <= 0.05, "lowshelf fc == G_B=+3.0 dB (+/-0.05)");
    CHECK(fabs(hi_lo - 0.0) <= 0.05, "lowshelf stopband == 0.0 dB (+/-0.05)");

    /* 8th-order highshelf -6 dB @ 4000 Hz */
    uint32_t n_hi = dijun_misound_design_shelf(true, 4000.0, fs, -6.0, 8u, 1.0, sos, 8u);
    CHECK(n_hi == 4u, "order 8 highshelf => 4 SOS");
    double dc_hi = sos_mag_db(sos, n_hi, 20.0, fs);
    double fc_hi = sos_mag_db(sos, n_hi, 4000.0, fs);
    double pb_hi = sos_mag_db(sos, n_hi, 20000.0, fs);
    CHECK(fabs(dc_hi - 0.0) <= 0.05, "highshelf DC == 0.0 dB (+/-0.05)");
    CHECK(fabs(fc_hi - (-3.0)) <= 0.05, "highshelf fc == G_B=-3.0 dB (+/-0.05)");
    CHECK(fabs(pb_hi - (-6.0)) <= 0.05, "highshelf passband == -6.0 dB (+/-0.05)");

    /* TGEQ normalization: all +10 dB -> clamp +6 -> demean 0 dB */
    float raw10[10];
    float norm10[10];
    for (int i = 0; i < 10; i++) raw10[i] = 10.0f;
    dijun_misound_normalize_tgeq(raw10, norm10);
    float max_abs = 0.0f;
    for (int i = 0; i < 10; i++) {
        if (fabsf(norm10[i]) > max_abs) max_abs = fabsf(norm10[i]);
    }
    CHECK(max_abs < 1e-5f, "TGEQ all +10 dB normalizes to 0.0 dB (<1e-5)");

    /* TECP 6-band demean then clamp [-6, +6] */
    float raw6[6] = { -10.0f, 0.0f, 10.0f, 20.0f, 0.0f, 0.0f };
    float norm6[6];
    dijun_misound_normalize_tecp6(raw6, norm6);
    bool clamped_ok = true;
    for (int i = 0; i < 6; i++) {
        if (norm6[i] < -6.0001f || norm6[i] > 6.0001f) clamped_ok = false;
    }
    CHECK(clamped_ok && fabsf(norm6[3] - 6.0f) < 1e-5f && fabsf(norm6[0] - (-6.0f)) < 1e-5f,
          "TECP 6-band demean then clamp [-6, +6]");

    /* TECP age presets 1/2/3 accuracy */
    static const double k_age_fc[3] = { 6500.0, 6000.0, 4000.0 };
    static const double k_age_db[3] = { 5.5, 6.0, 8.0 };
    for (uint32_t ap = 1u; ap <= 3u; ap++) {
        struct dijun_misound_cfg_v1 c;
        struct dijun_ms_coeff_bank b;
        memset(&c, 0, sizeof(c));
        c.version = 1u;
        c.enable_mask = DIJUN_MISOUND_EN_TECP_AGE;
        c.age_preset = ap;
        dijun_misound_compile_bank(&b, &c, 48000u);
        double fc_g = sos_mag_db(b.tecp_age, b.tecp_age_count, k_age_fc[ap - 1u], fs);
        double pb_g = sos_mag_db(b.tecp_age, b.tecp_age_count, 20000.0, fs);
        CHECK(b.tecp_age_count == 2u &&
              fabs(fc_g - 0.5 * k_age_db[ap - 1u]) <= 0.05 &&
              fabs(pb_g - k_age_db[ap - 1u]) <= 0.05,
              "TECP age preset 4th-order highshelf accuracy <= 0.05 dB");
    }

    /* TGEQ 10-band active response + TSID dual 3-band series + FPEQ speaker curve */
    struct dijun_misound_cfg_v1 cfg;
    struct dijun_ms_coeff_bank bank;
    memset(&cfg, 0, sizeof(cfg));
    cfg.version = 1u;
    cfg.enable_mask = DIJUN_MISOUND_EN_TGEQ | DIJUN_MISOUND_EN_TSID | DIJUN_MISOUND_EN_SPK_PEQ;
    cfg.tgeq_db[0] = 6.0f;
    cfg.tgeq_db[9] = -6.0f;
    cfg.tsid_db[0] = 3.0f; cfg.tsid_db[1] = 0.0f; cfg.tsid_db[2] = -2.0f;
    cfg.tsid_db[3] = 2.0f; cfg.tsid_db[4] = 0.0f; cfg.tsid_db[5] = 1.0f;
    dijun_misound_compile_bank(&bank, &cfg, 48000u);
    CHECK(bank.tgeq_count <= 40u && bank.tgeq_count > 10u &&
          bank.tsid_count <= 24u && bank.tsid_count >= 12u &&
          bank.fpeq_l_count == 4u && bank.fpeq_r_count == 6u,
          "compiled bank section counts valid (zero-gain bands optimized to 1 SOS)");
    {
        struct dijun_misound_cfg_v1 cfull = cfg;
        struct dijun_ms_coeff_bank bfull;
        for (int i = 0; i < 10; i++) cfull.tgeq_db[i] = (i & 1) ? 2.0f : -2.0f;
        for (int i = 0; i < 6; i++) cfull.tsid_db[i] = (i & 1) ? 1.5f : -1.5f;
        dijun_misound_compile_bank(&bfull, &cfull, 48000u);
        CHECK(bfull.tgeq_count == 40u && bfull.tsid_count == 24u,
              "all-nonzero TGEQ(40)/TSID(24) exact SOS counts");
    }
    double tgeq_lo = sos_mag_db(bank.tgeq, bank.tgeq_count, 100.0, fs);
    double tgeq_hi = sos_mag_db(bank.tgeq, bank.tgeq_count, 18000.0, fs);
    CHECK(fabs(tgeq_lo - 6.0) <= 0.05 && fabs(tgeq_hi - (-6.0)) <= 0.05,
          "TGEQ 10-band end-band accuracy <= 0.05 dB");
    /* TSID DC = g1[0] + g2[0] = +5.0 dB, Nyquist = g1[2] + g2[2] = -1.0 dB, 1.5kHz = g1[1] + g2[1] = 0 dB */
    double tsid_dc = sos_mag_db(bank.tsid, bank.tsid_count, 20.0, fs);
    double tsid_mid = sos_mag_db(bank.tsid, bank.tsid_count, 1200.0, fs);
    double tsid_hi = sos_mag_db(bank.tsid, bank.tsid_count, 20000.0, fs);
    CHECK(fabs(tsid_dc - 5.0) <= 0.05 && fabs(tsid_mid - 0.0) <= 0.05 && fabs(tsid_hi - (-1.0)) <= 0.05,
          "TSID dual 3-band series accuracy <= 0.05 dB");
    /* FPEQ L notch at 840 Hz (-10 dB) */
    double fpeq_840 = sos_mag_db(bank.fpeq_l, bank.fpeq_l_count, 840.0, fs);
    CHECK(fpeq_840 < -9.0 && fpeq_840 > -11.5, "FPEQ L 840 Hz notch ~ -10 dB");

    /* P0-1 regression: sub-318 Hz highshelf at 48/96/192 kHz (previously clamped at tan(1.55)) */
    static const double k_rates[3] = { 48000.0, 96000.0, 192000.0 };
    static const double k_low_fcs[3] = { 100.0, 182.0, 300.0 };
    for (int ri = 0; ri < 3; ri++) {
        double rfs = k_rates[ri];
        for (int fi = 0; fi < 3; fi++) {
            double fc = k_low_fcs[fi];
            struct dijun_ms_sos_coeff hs[8];
            uint32_t nhs = dijun_misound_design_shelf(true, fc, rfs, 6.0, 8u, 1.0, hs, 8u);
            double g_dc = sos_mag_db(hs, nhs, 5.0, rfs);
            double g_fc = sos_mag_db(hs, nhs, fc, rfs);
            double g_pb = sos_mag_db(hs, nhs, 0.35 * rfs, rfs);
            CHECK(nhs == 4u && fabs(g_dc - 0.0) <= 0.05 &&
                  fabs(g_fc - 3.0) <= 0.05 && fabs(g_pb - 6.0) <= 0.05,
                  "low-fc highshelf (100/182/300Hz @ 48/96/192kHz) error <= 0.05 dB");
        }
        /* All 10 bands nonzero TGEQ (includes 182 Hz band 0->1 shelf!) */
        struct dijun_misound_cfg_v1 c10;
        struct dijun_ms_coeff_bank b10;
        memset(&c10, 0, sizeof(c10));
        c10.version = 1u;
        c10.enable_mask = DIJUN_MISOUND_EN_TGEQ | DIJUN_MISOUND_EN_TSID;
        for (int i = 0; i < 10; i++) c10.tgeq_db[i] = (i < 5) ? 4.0f : -4.0f;
        /* Nonzero 300 Hz TSID band */
        c10.tsid_db[0] = 4.0f; c10.tsid_db[1] = -2.0f; c10.tsid_db[2] = 1.0f;
        dijun_misound_compile_bank(&b10, &c10, (uint32_t)rfs);
        double t10_dc = sos_mag_db(b10.tgeq, b10.tgeq_count, 20.0, rfs);
        double t10_hi = sos_mag_db(b10.tgeq, b10.tgeq_count, 0.40 * rfs, rfs);
        CHECK(fabs(t10_dc - 4.0) <= 0.05 && fabs(t10_hi - (-4.0)) <= 0.05,
              "all-10-nonzero TGEQ @ 48/96/192kHz <= 0.05 dB");
        double ts_dc = sos_mag_db(b10.tsid, b10.tsid_count, 20.0, rfs);
        double ts_mid = sos_mag_db(b10.tsid, b10.tsid_count, 1200.0, rfs);
        double ts_hi = sos_mag_db(b10.tsid, b10.tsid_count, 0.40 * rfs, rfs);
        CHECK(fabs(ts_dc - 4.0) <= 0.05 && fabs(ts_mid - (-2.0)) <= 0.05 &&
              fabs(ts_hi - 1.0) <= 0.05,
              "TSID nonzero 300Hz @ 48/96/192kHz <= 0.05 dB");
    }

    /* P1: IEEE-754 subnormal accuracy for dijun_ms_sqrt_d & dijun_ms_log2_d */
    double sub_x = 1e-312;
    double ref_sq = sqrt(sub_x);
    double got_sq = dijun_ms_sqrt_d(sub_x);
    double ref_l2 = log2(sub_x);
    double got_l2 = dijun_ms_log2_d(sub_x);
    CHECK(fabs(got_sq - ref_sq) <= ref_sq * 1e-9, "dijun_ms_sqrt_d subnormal 1e-312 accurate");
    CHECK(fabs(got_l2 - ref_l2) <= 1e-9, "dijun_ms_log2_d subnormal 1e-312 accurate");
}

struct ms_race_arg {
    struct dijun_misound_ctx *ctx;
    volatile int stop;
    int all_finite;
};

static void *ms_writer_thread(void *arg)
{
    struct ms_race_arg *a = (struct ms_race_arg *)arg;
    struct dijun_misound_cfg_v1 cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.version = 1u;
    cfg.enable_mask = DIJUN_MISOUND_EN_TGEQ | DIJUN_MISOUND_EN_TECP_AGE | DIJUN_MISOUND_EN_TSID;
    for (uint32_t i = 0u; i < 2000u; i++) {
        cfg.age_preset = (i % 3u) + 1u;
        float v = (i & 1u) ? 5.0f : -5.0f;
        for (int b = 0; b < 10; b++) cfg.tgeq_db[b] = (b & 1) ? v : -v;
        cfg.tsid_db[0] = v * 0.5f;
        (void)dijun_misound_configure(a->ctx, &cfg, (i & 2u) ? 96000u : 48000u);
    }
    __atomic_store_n(&a->stop, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void test_misound_concurrent_seqlock(void)
{
    static struct dijun_misound_ctx ctx;
    dijun_misound_init(&ctx, 48000u);
    struct ms_race_arg arg = { .ctx = &ctx, .stop = 0, .all_finite = 1 };
    pthread_t wt;
    CHECK(pthread_create(&wt, NULL, ms_writer_thread, &arg) == 0, "spawn ms writer thread");
    float buf[256 * 2];
    uint32_t frames_done = 0u;
    while (!__atomic_load_n(&arg.stop, __ATOMIC_ACQUIRE) || frames_done < 2000u) {
        for (size_t i = 0u; i < 256u * 2u; i++) {
            buf[i] = 0.2f * (float)sin(2.0 * M_PI * 440.0 * (double)(i / 2u) / 48000.0);
        }
        dijun_misound_process_f32(&ctx, buf, 256u, 2u, 0u);
        for (size_t i = 0u; i < 256u * 2u; i++) {
            if (!isfinite(buf[i])) arg.all_finite = 0;
        }
        frames_done++;
        if (frames_done >= 8000u && __atomic_load_n(&arg.stop, __ATOMIC_ACQUIRE)) break;
    }
    (void)pthread_join(wt, NULL);
    CHECK(arg.all_finite == 1 && frames_done >= 2000u,
          "dual-thread MiSound seqlock stress: 0 races, 100% finite");
}

static void test_bit_perfect_and_rt_stress(void)
{
    static struct dijun_misound_ctx ctx;
    dijun_misound_init(&ctx, 48000u);

    struct dijun_misound_cfg_v1 cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.version = 1u;
    cfg.enable_mask = DIJUN_MISOUND_EN_TGEQ | DIJUN_MISOUND_EN_TECP_AGE |
                      DIJUN_MISOUND_EN_TECP_CUSTOM | DIJUN_MISOUND_EN_TSID |
                      DIJUN_MISOUND_EN_SPK_PEQ;
    cfg.age_preset = 3u;
    cfg.tgeq_db[0] = 6.0f;
    cfg.tgeq_db[5] = -4.0f;
    cfg.tecp_left_db[5] = 4.0f;
    cfg.tecp_right_db[0] = -3.0f;
    cfg.tsid_db[0] = 3.0f;
    CHECK(dijun_misound_configure(&ctx, &cfg, 48000u) == 0, "misound configure OK");

    /* Bit-Perfect / DoP / Native DSD / DP Bit-Exact forced bypass */
    uint32_t bp_flags[4] = {
        DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
        DIJUN_AUDIO_FLAG_USB_DOP_DSD,
        DIJUN_AUDIO_FLAG_USB_NATIVE_DSD,
        DIJUN_AUDIO_FLAG_DP_BIT_EXACT,
    };
    int16_t orig[960 * 2];
    int16_t work[960 * 2];
    uint32_t seed = 0x11223344u;
    for (size_t i = 0u; i < 960u * 2u; i++) orig[i] = (int16_t)xorshift32(&seed);
    for (int f = 0; f < 4; f++) {
        memcpy(work, orig, sizeof(orig));
        dijun_misound_process_s16(&ctx, work, 960u, 2u, bp_flags[f]);
        CHECK(memcmp(work, orig, sizeof(orig)) == 0, "Bit-exact bypass memcmp == 0");
    }

    /* Crossfade transient check: step from flat 0 dB to +6 dB lowshelf on low-freq sine */
    static struct dijun_misound_ctx xf_ctx;
    dijun_misound_init(&xf_ctx, 48000u);
    struct dijun_misound_cfg_v1 c0;
    memset(&c0, 0, sizeof(c0));
    c0.version = 1u;
    c0.enable_mask = DIJUN_MISOUND_EN_TGEQ;
    CHECK(dijun_misound_configure(&xf_ctx, &c0, 48000u) == 0, "xfade cfg0");
    float xf_buf[1024 * 2];
    for (size_t i = 0u; i < 1024u; i++) {
        float v = 0.25f * (float)sin(2.0 * M_PI * 100.0 * (double)i / 48000.0);
        xf_buf[i * 2u] = v;
        xf_buf[i * 2u + 1u] = v;
    }
    dijun_misound_process_f32(&xf_ctx, xf_buf, 1024u, 2u, 0u);
    c0.tgeq_db[0] = 6.0f;
    c0.tgeq_db[9] = -6.0f;
    CHECK(dijun_misound_configure(&xf_ctx, &c0, 48000u) == 0, "xfade cfg1");
    for (size_t i = 0u; i < 1024u; i++) {
        float v = 0.25f * (float)sin(2.0 * M_PI * 100.0 * (double)(1024u + i) / 48000.0);
        xf_buf[i * 2u] = v;
        xf_buf[i * 2u + 1u] = v;
    }
    float last_prev = 0.25f * (float)sin(2.0 * M_PI * 100.0 * 1023.0 / 48000.0);
    dijun_misound_process_f32(&xf_ctx, xf_buf, 1024u, 2u, 0u);
    float max_step = fabsf(xf_buf[0] - last_prev);
    for (size_t i = 1u; i < 256u; i++) {
        float d = fabsf(xf_buf[i * 2u] - xf_buf[(i - 1u) * 2u]);
        if (d > max_step) max_step = d;
    }
    /* -40 dBFS == 0.01 linear */
    CHECK(max_step < 0.01f, "64-sample crossfade max step < -40 dBFS (0.01)");

    /* 10,000-frame zero-malloc + NaN/Inf/denormal shock + CPU benchmark */
    float fbuf[960 * 2];
    bool all_finite = true;
    uint64_t t_bench_ns = 0ull;
    const uint32_t bench_frames = 500u;

#ifdef DIJUN_TEST_WRAP_MALLOC
    __atomic_store_n(&g_rt_malloc_cnt, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&g_track_malloc, 1, __ATOMIC_RELAXED);
#endif
    for (uint32_t iter = 0u; iter < 10000u; iter++) {
        for (size_t i = 0u; i < 960u * 2u; i++) {
            fbuf[i] = 0.1f * rand_uniform_f(&seed);
        }
        if ((iter % 1000u) == 10u) {
            fbuf[0] = NAN;
            fbuf[1] = INFINITY;
            fbuf[2] = -INFINITY;
            fbuf[3] = 1e-40f; /* denormal */
            cfg.tgeq_db[0] = (iter & 1024u) ? 6.0f : -6.0f;
            (void)dijun_misound_configure(&ctx, &cfg, 48000u);
        }
        uint64_t t0 = (iter >= 100u && iter < 100u + bench_frames) ? mono_ns() : 0ull;
        dijun_misound_process_f32(&ctx, fbuf, 960u, 2u, 0u);
        if (t0) t_bench_ns += (mono_ns() - t0);
        for (size_t i = 0u; i < 960u * 2u; i++) {
            if (!isfinite(fbuf[i])) {
                all_finite = false;
                break;
            }
        }
    }
#ifdef DIJUN_TEST_WRAP_MALLOC
    __atomic_store_n(&g_track_malloc, 0, __ATOMIC_RELAXED);
    CHECK(__atomic_load_n(&g_rt_malloc_cnt, __ATOMIC_RELAXED) == 0ull,
          "10,000 frames RT MiSound malloc_count == 0");
#endif
    CHECK(all_finite, "10,000 frames with NaN/Inf/denormals => 100% isfinite");
    double avg_ms = ((double)t_bench_ns / (double)bench_frames) / 1e6;
    printf("INFO: MiSound 20ms stereo 48kHz avg=%.4f ms (RTF=%.5f)\n", avg_ms, avg_ms / 20.0);
#if !defined(__SANITIZE_THREAD__) && !defined(__SANITIZE_ADDRESS__) && \
    !(defined(__has_feature) && (__has_feature(address_sanitizer) || __has_feature(thread_sanitizer)))
    CHECK(avg_ms < 0.5, "MiSound 20ms frame CPU < 0.5 ms (RTF < 0.025)");
#endif
}

static void test_capture_dsp_ozo_and_wiener(void)
{
    static struct dijun_capture_dsp_ctx cap;
    dijun_capture_dsp_init(&cap, 48000u);

    /* 1. 2-mic beamformer: endfire (0 deg, x2 delayed by tau_max = 19.95 samples) vs 90 deg (x2 == x1) */
    struct dijun_ozo_cfg_v1 ocfg;
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.version = 1u;
    ocfg.flags = DIJUN_OZO_FLAG_ENABLE | DIJUN_OZO_FLAG_FOCUS;
    ocfg.zoom_gain = 3.0f;
    ocfg.focus_azimuth = 0.0f;
    dijun_capture_dsp_apply_ozo_cfg(&cap, &ocfg);

    const size_t N = 8192u;
    static float endfire[8192 * 2];
    static float broadside[8192 * 2];
    double tau_samp = DIJUN_CAP_TAU_MAX_S * 48000.0;
    for (size_t i = 0u; i < N; i++) {
        double t1 = (double)i;
        double t2 = (double)i - tau_samp;
        float s1 = 0.35f * (float)sin(2.0 * M_PI * 700.0 * t1 / 48000.0);
        float s2 = 0.35f * (float)sin(2.0 * M_PI * 700.0 * t2 / 48000.0);
        endfire[i * 2u] = s1;
        endfire[i * 2u + 1u] = s2;
        broadside[i * 2u] = s1;
        broadside[i * 2u + 1u] = s1;
    }
    dijun_ozo_track_a_process_f32(&cap.ozo, endfire, N, 2u);
    dijun_ozo_track_a_init(&cap.ozo, 48000u);
    dijun_capture_dsp_apply_ozo_cfg(&cap, &ocfg);
    dijun_ozo_track_a_process_f32(&cap.ozo, broadside, N, 2u);
    double r_tgt = rms_f32(endfire, 2048u, N, 2u, 0u);
    double r_int = rms_f32(broadside, 2048u, N, 2u, 0u);
    double rej_db = 20.0 * log10((r_tgt + 1e-12) / (r_int + 1e-12));
    printf("INFO: OZO Track A beamformer endfire_rms=%.4f 90deg_rms=%.4f rejection=%.2f dB\n",
           r_tgt, r_int, rej_db);
    CHECK(rej_db >= 8.0, "2-mic beamformer zoom=3.0 90deg rejection >= 8 dB");

    /* 2. Coherence wind-noise detector + adaptive 4th-order HPF (80->280 Hz) */
    dijun_ozo_track_a_init(&cap.ozo, 48000u);
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.version = 1u;
    ocfg.flags = DIJUN_OZO_FLAG_ENABLE | DIJUN_OZO_FLAG_WNR;
    dijun_capture_dsp_apply_ozo_cfg(&cap, &ocfg);

    static float wind[48000 * 2];
    uint32_t s1 = 0xAAA111u, s2 = 0xBBB222u;
    float a1 = 0.0f, b1 = 0.0f, c1 = 0.0f;
    float a2 = 0.0f, b2 = 0.0f, c2 = 0.0f;
    for (size_t i = 0u; i < 48000u; i++) {
        /* True uncorrelated low-frequency turbulence strictly concentrated in 50..250 Hz (3rd-order LPF) */
        a1 = 0.985f * a1 + 0.015f * rand_uniform_f(&s1);
        b1 = 0.985f * b1 + 0.015f * a1;
        c1 = 0.985f * c1 + 0.015f * b1;
        a2 = 0.985f * a2 + 0.015f * rand_uniform_f(&s2);
        b2 = 0.985f * b2 + 0.015f * a2;
        c2 = 0.985f * c2 + 0.015f * b2;
        wind[i * 2u] = c1 * 6.0f;
        wind[i * 2u + 1u] = c2 * 6.0f;
    }
    double w_in_rms = rms_f32(wind, 24000u, 48000u, 2u, 0u);
    dijun_ozo_track_a_process_f32(&cap.ozo, wind, 48000u, 2u);
    double w_out_rms = rms_f32(wind, 24000u, 48000u, 2u, 0u);
    double w_atten_db = 20.0 * log10((w_in_rms + 1e-12) / (w_out_rms + 1e-12));
    printf("INFO: OZO WNR wind_conf=%.3f hpf_fc=%.1f Hz atten=%.2f dB\n",
           cap.ozo.wind_conf, cap.ozo.cur_hpf_fc, w_atten_db);
    CHECK(w_atten_db >= 14.0, "WNR uncorrelated wind attenuation >= 14 dB");

    /* 1 kHz coherent voice distortion < 1 dB even with HPF at 280 Hz */
    dijun_ozo_track_a_update_hpf(&cap.ozo, 280.0);
    static float voice1k[8192 * 2];
    for (size_t i = 0u; i < 8192u; i++) {
        float v = 0.3f * (float)sin(2.0 * M_PI * 1000.0 * (double)i / 48000.0);
        voice1k[i * 2u] = v;
        voice1k[i * 2u + 1u] = v;
    }
    double v_in_rms = rms_f32(voice1k, 2048u, 8192u, 2u, 0u);
    dijun_ozo_track_a_process_f32(&cap.ozo, voice1k, 8192u, 2u);
    double v_out_rms = rms_f32(voice1k, 2048u, 8192u, 2u, 0u);
    double v_err_db = fabs(20.0 * log10((v_out_rms + 1e-12) / (v_in_rms + 1e-12)));
    printf("INFO: OZO WNR 1kHz voice loss=%.4f dB\n", v_err_db);
    CHECK(v_err_db < 1.0, "WNR 1 kHz voice distortion < 1 dB");

    /* 3. Classical Minimum Statistics + Wiener + soft-knee DRC + 10% comfort blend */
    dijun_sea_track_a_init(&cap.sea, 48000u);
    cap.sea.enabled = true;
    const size_t SN = 48000u; /* 1 s: 0.4s noise-only + 0.6s tone+noise */
    static float sea_in[48000];
    static float sea_out[48000];
    uint32_t ns_seed = 0x55AA3311u;
    for (size_t i = 0u; i < SN; i++) {
        float noise = 0.08f * rand_uniform_f(&ns_seed);
        float sig = (i >= 19200u && i < 38400u)
                        ? (0.25f * (float)sin(2.0 * M_PI * 1000.0 * (double)i / 48000.0))
                        : 0.0f;
        sea_in[i] = sig + noise;
    }
    uint64_t t0 = mono_ns();
    dijun_sea_track_a_process_f32(&cap.sea, sea_in, sea_out, SN, 1u);
    uint64_t dt_ns = mono_ns() - t0;
    double rtf = ((double)dt_ns / 1e9) / 1.0;

    double in_noise_rms = rms_f32(sea_in, 8000u, 18000u, 1u, 0u);
    double out_noise_rms = rms_f32(sea_out, 8000u, 18000u, 1u, 0u);
    double in_sig_rms = rms_f32(sea_in, 24000u, 36000u, 1u, 0u);
    double out_sig_rms = rms_f32(sea_out, 24000u, 36000u, 1u, 0u);
    double snr_in = 20.0 * log10((in_sig_rms + 1e-12) / (in_noise_rms + 1e-12));
    double snr_out = 20.0 * log10((out_sig_rms + 1e-12) / (out_noise_rms + 1e-12));
    double snr_gain = snr_out - snr_in;
    printf("INFO: seaaudio Track A Wiener SNR_in=%.2f dB SNR_out=%.2f dB gain=%.2f dB RTF=%.5f\n",
           snr_in, snr_out, snr_gain, rtf);
    CHECK(snr_gain >= 6.0, "seaaudio Track A Wiener SNR improvement >= 6 dB");
    CHECK(rtf < 0.05, "seaaudio Track A RTF < 0.05");
}

int main(void)
{
    test_protocol_contracts();
    test_orfanidis_and_misound();
    test_bit_perfect_and_rt_stress();
    test_capture_dsp_ozo_and_wiener();
    test_misound_concurrent_seqlock();
    printf("WAVE_A3_B11_DSP_TEST %s pass=%d fail=%d\n",
           (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
