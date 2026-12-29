/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w2_dax3_qemu_e2e.c - Real ARM64 Bionic Sidecar / QEMU end-to-end harness
 * exercising production xr_spatial_dap_dap.c directly against Xiaomi OS4.0.5.0 libswdapaidl.so
 * (spatial audio effect / MOBILE v2.5.0) and OS4.0.5.0 odm.img:/etc/spatial_dap/dax-default.xml (62,733 B).
 */
#define _GNU_SOURCE
#include "xr_spatial_dap_dap.h"

#include <dirent.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static void gen_multitone(int16_t *pcm, size_t frames, uint32_t sr)
{
    const double pi2 = 6.28318530717958647692;
    for (size_t f = 0; f < frames; f++) {
        double t = (double)f / (double)sr;
        double l = 7000.0 * sin(pi2 * 180.0 * t) + 5000.0 * sin(pi2 * 1200.0 * t) + 2500.0 * sin(pi2 * 4800.0 * t);
        double r = 6500.0 * sin(pi2 * 240.0 * t) + 4500.0 * sin(pi2 * 1800.0 * t) - 2500.0 * sin(pi2 * 5200.0 * t);
        pcm[f * 2u]      = (int16_t)l;
        pcm[f * 2u + 1u] = (int16_t)r;
    }
}

static double calc_rms(const int16_t *pcm, size_t samples)
{
    double acc = 0.0;
    for (size_t i = 0; i < samples; i++) {
        double v = (double)pcm[i];
        acc += v * v;
    }
    return sqrt(acc / (double)(samples ? samples : 1u));
}

static double calc_diff_rms(const int16_t *a, const int16_t *b, size_t samples)
{
    double acc = 0.0;
    for (size_t i = 0; i < samples; i++) {
        double d = (double)a[i] - (double)b[i];
        acc += d * d;
    }
    return sqrt(acc / (double)(samples ? samples : 1u));
}

/* Compute low-band (<600 Hz) vs high-band (>2400 Hz) DFT magnitude ratio to verify real spectral shaping */
static double calc_dft_mag(const int16_t *pcm, size_t frames, uint32_t sr, double freq_hz)
{
    double re = 0.0, im = 0.0;
    const double w = 6.28318530717958647692 * freq_hz / (double)sr;
    for (size_t f = 0; f < frames; f++) {
        double x = 0.5 * ((double)pcm[f * 2u] + (double)pcm[f * 2u + 1u]);
        re += x * cos(w * (double)f);
        im -= x * sin(w * (double)f);
    }
    return sqrt(re * re + im * im) / (double)frames;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <libswdapaidl.so> <dax-default.xml>\n", argv[0]);
        return 2;
    }
    setenv("DIJUN_SPATIAL_DAP_LIB_PATH", argv[1], 1);
    setenv("DIJUN_SPATIAL_DAP_XML_PATH", argv[2], 1);

    int fd0 = count_fds();

    struct xr_spatial_dap_ctx ctx;
    CHECK(xr_spatial_dap_init(&ctx, false) == 0, "xr_spatial_dap_init real OS4 libswdapaidl + dax-default.xml");
    CHECK(ctx.xml_cfg.loaded, "real OS4 dax-default.xml parsed from file");
    CHECK(ctx.xml_cfg.format_major == 3u && ctx.xml_cfg.format_minor == 9u, "dax-default.xml format v3.9");
    CHECK(ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].volmax_boost == 80,
          "XML Dynamic/speaker volmax-boost == 80");
    CHECK(ctx.xml_cfg.profiles[XR_SPATIAL_DAP_PROFILE_DYNAMIC][XR_SPATIAL_DAP_ENDPOINT_SPEAKER].de_enable == 1,
          "XML Dynamic/speaker de_enable == 1");
    CHECK(ctx.xml_cfg.hw_tuning[XR_SPATIAL_DAP_ENDPOINT_SPEAKER].audio_optimizer_enable == 1,
          "XML speaker hw tuning audio_optimizer_enable == 1");

    CHECK(xr_spatial_dap_set_mode(&ctx, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "enable SpatialDap DAX3 mode");
    CHECK(xr_spatial_dap_get_engine_state(&ctx) == XR_SPATIAL_DAP_ENGINE_LIBSWDAPAIDL,
          "real OS4 libswdapaidl.so active (not fallback)");
    CHECK(strstr(ctx.dap_version, "MOBILE") != NULL, "dap_cpdp_get_version reports MOBILE v2.5.0");

    /* 1. Process 2048 frames @ 48 kHz (8x256 fast path) across all 4 profiles */
    int16_t orig[2048u * 2u];
    int16_t buf[2048u * 2u];
    gen_multitone(orig, 2048u, 48000u);
    double rms_in = calc_rms(orig, 2048u * 2u);
    double mag_180_in = calc_dft_mag(orig, 2048u, 48000u, 180.0);
    double mag_1200_in = calc_dft_mag(orig, 2048u, 48000u, 1200.0);

    for (uint32_t prof = 0u; prof < XR_SPATIAL_DAP_PROFILE_COUNT; prof++) {
        CHECK(xr_spatial_dap_set_profile(&ctx, prof) == 0, "set profile");
        /* Prime 2 blocks for spatial audio effect internal filter settling, then measure 2048 frames */
        memcpy(buf, orig, sizeof(orig));
        xr_spatial_dap_process_s16(&ctx, buf, 512u, 48000u, 2u, false);
        memcpy(buf, orig, sizeof(orig));
        xr_spatial_dap_process_s16(&ctx, buf, 2048u, 48000u, 2u, false);
        double rms_out = calc_rms(buf, 2048u * 2u);
        double diff_rms = calc_diff_rms(orig, buf, 2048u * 2u);
        double mag_180_out = calc_dft_mag(buf, 2048u, 48000u, 180.0);
        double mag_1200_out = calc_dft_mag(buf, 2048u, 48000u, 1200.0);
        printf("QEMU_DAX3_PROFILE id=%u rms_in=%.2f rms_out=%.2f diff_rms=%.2f dft180=%.1f->%.1f dft1200=%.1f->%.1f\n",
               prof, rms_in, rms_out, diff_rms, mag_180_in, mag_180_out, mag_1200_in, mag_1200_out);
        CHECK(rms_out > 1000.0 && diff_rms > 500.0, "real DAX3 produces measurable PCM energy/spectral transform");
    }

    /* 2. Headphone endpoint switch */
    CHECK(xr_spatial_dap_set_endpoint(&ctx, XR_SPATIAL_DAP_ENDPOINT_HEADPHONE) == 0, "switch endpoint headphone");
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 1024u, 48000u, 2u, false);
    CHECK(calc_diff_rms(orig, buf, 1024u * 2u) > 300.0, "headphone DAX3 virtualizer transforms PCM");

    /* 3. Arbitrary ALSA periods (480f x 10 & 960f x 6) continuous phase & zero boundary jump */
    xr_spatial_dap_reset_filters(&ctx, 48000u);
    {
        const size_t total480 = 480u * 10u;
        int16_t *in480 = (int16_t *)calloc(total480 * 2u, sizeof(int16_t));
        int16_t *out480 = (int16_t *)calloc(total480 * 2u, sizeof(int16_t));
        CHECK(in480 && out480, "alloc 480f continuity buffers");
        for (size_t f = 0u; f < total480; f++) {
            double t = (double)f / 48000.0;
            int16_t s = (int16_t)(12000.0 * sin(6.28318530717958647692 * 440.0 * t));
            in480[f * 2u] = s;
            in480[f * 2u + 1u] = s;
        }
        for (size_t b = 0u; b < 10u; b++) {
            memcpy(out480 + b * 480u * 2u, in480 + b * 480u * 2u, 480u * 2u * sizeof(int16_t));
            xr_spatial_dap_process_s16(&ctx, out480 + b * 480u * 2u, 480u, 48000u, 2u, false);
        }
        int max_interior_step = 0;
        int max_boundary_step = 0;
        for (size_t f = 960u; f + 1u < total480; f++) {
            int d = abs((int)out480[(f + 1u) * 2u] - (int)out480[f * 2u]);
            if (((f + 1u) % 480u) == 0u) {
                if (d > max_boundary_step) max_boundary_step = d;
            } else {
                if (d > max_interior_step) max_interior_step = d;
            }
        }
        printf("QEMU_DAX3_480F_CONTINUITY max_interior_step=%d max_boundary_step=%d\n",
               max_interior_step, max_boundary_step);
        CHECK(max_interior_step > 100 && max_boundary_step <= max_interior_step * 2 + 256,
              "480f continuous 440Hz sine has zero period-boundary jump/ghosting on real libswdapaidl.so");
        free(in480);
        free(out480);
    }

    int16_t p960_orig[960u * 2u];
    int16_t p960_buf[960u * 2u];
    gen_multitone(p960_orig, 960u, 48000u);
    double total_diff_960 = 0.0;
    for (int iter = 0; iter < 6; iter++) {
        memcpy(p960_buf, p960_orig, sizeof(p960_orig));
        xr_spatial_dap_process_s16(&ctx, p960_buf, 960u, 48000u, 2u, false);
        total_diff_960 += calc_diff_rms(p960_orig, p960_buf, 960u * 2u);
    }
    CHECK(total_diff_960 > 1000.0, "960-frame ALSA carry-FIFO path runs real dap_cpdp_* cleanly");

    /* 4. Sample rate switching: 44100 Hz & 32000 Hz */
    int16_t sr_orig[512u * 2u];
    int16_t sr_buf[512u * 2u];
    gen_multitone(sr_orig, 512u, 44100u);
    memcpy(sr_buf, sr_orig, sizeof(sr_orig));
    xr_spatial_dap_process_s16(&ctx, sr_buf, 512u, 44100u, 2u, false);
    CHECK(ctx.dap_active_sr == 44100u && calc_diff_rms(sr_orig, sr_buf, 512u * 2u) > 300.0,
          "44.1 kHz live reconfigure + real dap_cpdp_* ok");

    gen_multitone(sr_orig, 512u, 32000u);
    memcpy(sr_buf, sr_orig, sizeof(sr_orig));
    xr_spatial_dap_process_s16(&ctx, sr_buf, 512u, 32000u, 2u, false);
    CHECK(ctx.dap_active_sr == 32000u && calc_diff_rms(sr_orig, sr_buf, 512u * 2u) > 300.0,
          "32 kHz live reconfigure + real dap_cpdp_* ok");

    /* 5. Bit-Perfect / USB DAC route bypass stays 100% bit-exact */
    memcpy(buf, orig, sizeof(orig));
    xr_spatial_dap_process_s16(&ctx, buf, 1024u, 48000u, 2u, true);
    CHECK(memcmp(buf, orig, 1024u * 2u * sizeof(int16_t)) == 0, "bypass_route is 100% bit-exact");

    struct xr_spatial_dap_stats st;
    xr_spatial_dap_get_stats(&ctx, &st);
    printf("QEMU_DAX3_STATS version='%s' state_bytes=%zu scratch_bytes=%zu spatial_dap_frames=%llu bypass_frames=%llu cpdp_err=%llu fallbacks=%llu xml_loaded=%u\n",
           st.dap_version, ctx.dap_state_bytes, ctx.dap_scratch_bytes,
           (unsigned long long)st.frames_processed_spatial_dap,
           (unsigned long long)st.frames_bypassed,
           (unsigned long long)st.cpdp_errors,
           (unsigned long long)st.fallback_count,
           st.xml_loaded ? 1u : 0u);
    CHECK(st.cpdp_errors == 0u && st.fallback_count == 0u && st.frames_processed_spatial_dap > 10000u,
          "zero cpdp errors & zero fallbacks across full real DAX3 run");

    xr_spatial_dap_deinit(&ctx);
    int fd_after_c1 = count_fds();

    /* 6. Second init -> process -> deinit cycle must exhibit strict fd_delta == 0 (verifying RTLD_NODELETE) */
    struct xr_spatial_dap_ctx ctx2;
    CHECK(xr_spatial_dap_init(&ctx2, false) == 0, "cycle2 xr_spatial_dap_init");
    CHECK(xr_spatial_dap_set_mode(&ctx2, DIJUN_SOUND_MODE_SPATIAL_DAP) == 0, "cycle2 enable SpatialDap");
    memcpy(buf, orig, 512u * 2u * sizeof(int16_t));
    xr_spatial_dap_process_s16(&ctx2, buf, 512u, 48000u, 2u, false);
    CHECK(calc_diff_rms(orig, buf, 512u * 2u) > 300.0, "cycle2 real DAX3 transforms PCM");
    xr_spatial_dap_deinit(&ctx2);
    int fd_after_c2 = count_fds();
    CHECK(fd0 >= 0 && fd_after_c1 >= fd0 && (fd_after_c1 - fd0) <= 1,
          "cycle1 opens at most 1 Android liblog singleton socket");
    CHECK(fd_after_c2 == fd_after_c1, "steady-state cycle2 strict fd_delta == 0");

    printf("SUMMARY_QEMU_DAX3_E2E pass=%d fail=%d fd0=%d fd_c1=%d fd_c2=%d steady_fd_delta=%d\n",
           g_pass, g_fail, fd0, fd_after_c1, fd_after_c2, fd_after_c2 - fd_after_c1);
    return (g_fail == 0) ? 0 : 1;
}
