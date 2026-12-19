/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w6_spatializer_qemu_e2e.c - Real ARM64 Bionic QEMU E2E Verification
 * against authentic Xiaomi OS4.0.5.0 libswspatializeraidl.so + dax-default-spatializer.xml.
 *
 * Verifies:
 *   1. Legitimate ro.product.brand=Xiaomi compat check (positive pass + negative Fail-Closed).
 *   2. Structural symbol isolation (libswdapaidl.so rejected inside spatializer process).
 *   3. Real dap_cpdp_* initialization with dax-default-spatializer.xml (53,789 B).
 *   4. Quantifiable binaural L/R differential output across yaw/pitch/roll head rotations
 *      (center 0 deg vs yaw +60 deg vs yaw -60 deg vs pitch+roll vs recenter), plus 960-frame FIFO.
 *   5. Clean teardown & steady_fd_delta == 0 across init/process/deinit cycles.
 */
#define _GNU_SOURCE
#include "xr_spatializer_engine.h"
#include "xr_head_tracker.h"

#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static void gen_5p1_front_center(int16_t *buf, size_t frames, uint32_t sr)
{
    /* Pure front-center point source on FC (ch2) without coherent FL/FR comb interference */
    for (size_t i = 0u; i < frames; i++) {
        double t = (double)i / (double)sr;
        double s = 0.55 * sin(2.0 * M_PI * 650.0 * t) +
                   0.30 * sin(2.0 * M_PI * 1950.0 * t) +
                   0.15 * sin(2.0 * M_PI * 3400.0 * t);
        int16_t c = (int16_t)(s * 16000.0);
        buf[i * 6u + 0u] = 0; /* FL */
        buf[i * 6u + 1u] = 0; /* FR */
        buf[i * 6u + 2u] = c; /* FC */
        buf[i * 6u + 3u] = 0; /* LFE */
        buf[i * 6u + 4u] = 0; /* Ls */
        buf[i * 6u + 5u] = 0; /* Rs */
    }
}

static void gen_stereo_signal(int16_t *buf, size_t frames, uint32_t sr)
{
    for (size_t i = 0u; i < frames; i++) {
        double t = (double)i / (double)sr;
        double sl = 0.60 * sin(2.0 * M_PI * 520.0 * t) + 0.25 * sin(2.0 * M_PI * 1600.0 * t);
        double sr_s = 0.40 * sin(2.0 * M_PI * 880.0 * t) + 0.20 * sin(2.0 * M_PI * 2400.0 * t);
        buf[i * 2u + 0u] = (int16_t)(sl * 14000.0);
        buf[i * 2u + 1u] = (int16_t)(sr_s * 14000.0);
    }
}

static void measure_lr_rms(const int16_t *stereo, size_t skip, size_t frames,
                           double *out_l_rms, double *out_r_rms, double *out_ild_db)
{
    double sl = 0.0, sr = 0.0;
    size_t n = 0u;
    for (size_t i = skip; i < frames; i++) {
        double l = (double)stereo[i * 2u + 0u];
        double r = (double)stereo[i * 2u + 1u];
        sl += l * l;
        sr += r * r;
        n++;
    }
    double rl = n ? sqrt(sl / (double)n) : 0.0;
    double rr = n ? sqrt(sr / (double)n) : 0.0;
    *out_l_rms = rl;
    *out_r_rms = rr;
    *out_ild_db = 20.0 * log10((rl + 1.0) / (rr + 1.0));
}

static double stereo_diff_rms(const int16_t *a, const int16_t *b, size_t skip, size_t frames)
{
    double acc = 0.0;
    size_t cnt = 0u;
    for (size_t i = skip; i < frames; i++) {
        double dl = (double)a[i * 2u + 0u] - (double)b[i * 2u + 0u];
        double dr = (double)a[i * 2u + 1u] - (double)b[i * 2u + 1u];
        acc += dl * dl + dr * dr;
        cnt += 2u;
    }
    return cnt ? sqrt(acc / (double)cnt) : 0.0;
}

static void render_pose_5p1(struct xr_spat_ctx *ctx, const int16_t *in_5p1,
                            int16_t *out_lr, size_t frames,
                            float yaw_deg, float pitch_deg, float roll_deg)
{
    const float d2r = (float)(M_PI / 180.0);
    CHK(xr_spat_set_head_pose(ctx, yaw_deg * d2r, pitch_deg * d2r, roll_deg * d2r, true) == 0,
        "set_head_pose ok");
    /* Process 2 warmup passes + 1 capture pass so HRTF crossfade & QMF state converge cleanly */
    for (int pass = 0; pass < 3; pass++) {
        CHK(xr_spat_process_s16(ctx, in_5p1, out_lr, frames, 48000u, 6u) == 0, "process_5p1 ok");
    }
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <libswspatializeraidl.so> <dax-default-spatializer.xml>\n", argv[0]);
        return 2;
    }
    const char *lib_path = argv[1];
    const char *xml_path = argv[2];

    /* 1. Brand compatibility negative & positive verification */
    setenv("DIJUN_SPATIALIZER_BRAND", "NotXiaomi", 1);
    {
        struct xr_spat_ctx neg;
        int rc_neg = xr_spat_init(&neg, lib_path, xml_path);
        CHK(rc_neg == -EACCES, "non-Xiaomi brand rejected Fail-Closed");
        CHK(!neg.brand_verified, "brand_verified == false on mismatch");
        xr_spat_deinit(&neg);
    }
    setenv("DIJUN_SPATIALIZER_BRAND", "Xiaomi", 1);

    /* 2. Structural isolation: reject libswdapaidl.so in spatializer worker */
    {
        struct xr_spat_ctx iso;
        int rc_iso = xr_spat_init(&iso, "/vendor/lib64/soundfx/libswdapaidl.so", xml_path);
        CHK(rc_iso == -ENOENT, "libswdapaidl.so structurally blocked from spatializer engine");
        CHK(iso.dl_handle == NULL, "blocked libswdapaidl handle stays NULL");
        xr_spat_deinit(&iso);
    }

    /* 3. Cycle 1 warmup (triggers one-time Android liblog constructor socket under RTLD_NODELETE) */
    const size_t N = 2048u;
    int16_t *in_5p1  = (int16_t *)calloc(N * 6u, sizeof(int16_t));
    int16_t *in_st   = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_c   = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_l   = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_r   = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_pr  = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_rec = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_st0 = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_st1 = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    CHK(in_5p1 && in_st && out_c && out_l && out_r && out_pr && out_rec && out_st0 && out_st1,
        "test buffers allocated");
    gen_5p1_front_center(in_5p1, N, 48000u);
    gen_stereo_signal(in_st, N, 48000u);

    {
        struct xr_spat_ctx wctx;
        CHK(xr_spat_init(&wctx, lib_path, xml_path) == 0, "warmup init real libswspatializeraidl.so");
        xr_spat_deinit(&wctx);
    }
    int fd_before_steady = count_open_fds();

    /* 4. Steady-state real libswspatializeraidl.so E2E verification */
    struct xr_spat_ctx ctx;
    CHK(xr_spat_init(&ctx, lib_path, xml_path) == 0, "steady init real libswspatializeraidl.so");
    struct dijun_spat_state_resp st;
    xr_spat_get_state(&ctx, &st);
    CHK(st.brand_verified == 1u, "ro.product.brand=Xiaomi verified");
    CHK(st.xml_loaded == 1u, "dax-default-spatializer.xml loaded");
    CHK(st.engine_state == XR_SPAT_STATE_LIBSWSPATIALIZERAIDL, "real libswspatializeraidl engine active");
    CHK(ctx.xml_cfg.hp_virt_mode == 2, "xml headphone-virtualizer-mode == 2");
    CHK(ctx.xml_cfg.adv_hp_lr_angle == 45, "xml adv-hp-lr-angle == 45");
    CHK(ctx.xml_cfg.adv_hp_render_cfg[0] == 103 && ctx.xml_cfg.adv_hp_render_cfg[1] == 32603,
        "xml adv-hp-rendering-config parsed");

    /* Configure 5.1 -> Binaural with LHDC V5 + Dynamic Head Tracking ON */
    CHK(xr_spat_configure(&ctx, 48000u, 6u, DIJUN_BT_CODEC_LHDC_V5, true, true) == 0,
        "configure 48kHz 5.1 LHDC V5 HT ON");

    render_pose_5p1(&ctx, in_5p1, out_c,   N,   0.0f,   0.0f,   0.0f);
    render_pose_5p1(&ctx, in_5p1, out_l,   N, +60.0f,   0.0f,   0.0f);
    render_pose_5p1(&ctx, in_5p1, out_r,   N, -60.0f,   0.0f,   0.0f);
    render_pose_5p1(&ctx, in_5p1, out_pr,  N, +30.0f, +35.0f, -25.0f);
    CHK(xr_spat_recenter(&ctx) == 0, "recenter ok");
    for (int pass = 0; pass < 3; pass++) {
        CHK(xr_spat_process_s16(&ctx, in_5p1, out_rec, N, 48000u, 6u) == 0, "recenter process ok");
    }

    double c_l, c_r, c_ild, l_l, l_r, l_ild, r_l, r_r, r_ild, pr_l, pr_r, pr_ild, rec_l, rec_r, rec_ild;
    measure_lr_rms(out_c,   512u, N, &c_l,   &c_r,   &c_ild);
    measure_lr_rms(out_l,   512u, N, &l_l,   &l_r,   &l_ild);
    measure_lr_rms(out_r,   512u, N, &r_l,   &r_r,   &r_ild);
    measure_lr_rms(out_pr,  512u, N, &pr_l,  &pr_r,  &pr_ild);
    measure_lr_rms(out_rec, 512u, N, &rec_l, &rec_r, &rec_ild);

    double diff_l_vs_c  = stereo_diff_rms(out_l,  out_c, 512u, N);
    double diff_r_vs_c  = stereo_diff_rms(out_r,  out_c, 512u, N);
    double diff_l_vs_r  = stereo_diff_rms(out_l,  out_r, 512u, N);
    double diff_pr_vs_c = stereo_diff_rms(out_pr, out_c, 512u, N);
    double ild_span_db  = fabs(l_ild - r_ild);

    printf("QEMU_SPAT_5P1 ver=%s xml=%u\n", st.dap_version, st.xml_loaded);
    printf("  CENTER   (  0,  0,  0): L_rms=%.1f R_rms=%.1f ILD=%.2f dB\n", c_l, c_r, c_ild);
    printf("  YAW+60   (+60,  0,  0): L_rms=%.1f R_rms=%.1f ILD=%.2f dB diff_vs_c=%.1f\n", l_l, l_r, l_ild, diff_l_vs_c);
    printf("  YAW-60   (-60,  0,  0): L_rms=%.1f R_rms=%.1f ILD=%.2f dB diff_vs_c=%.1f\n", r_l, r_r, r_ild, diff_r_vs_c);
    printf("  YPR      (+30,+35,-25): L_rms=%.1f R_rms=%.1f ILD=%.2f dB diff_vs_c=%.1f\n", pr_l, pr_r, pr_ild, diff_pr_vs_c);
    printf("  RECENTER (  0,  0,  0): L_rms=%.1f R_rms=%.1f ILD=%.2f dB\n", rec_l, rec_r, rec_ild);
    printf("  BINAURAL_METRICS ild_span_db=%.2f diff_l_vs_r=%.1f\n", ild_span_db, diff_l_vs_r);

    CHK(c_l > 500.0 && c_r > 500.0, "center binaural output non-silent");
    CHK(c_ild > l_ild && c_ild < r_ild, "center ILD strictly sits between yaw+60 and yaw-60");
    CHK(fabs(rec_ild - c_ild) < 0.5, "recenter ILD restores center baseline (<0.5 dB drift)");
    CHK(ild_span_db > 8.0, "yaw +60 vs -60 produces strong quantifiable ILD differential (>8.0 dB)");
    CHK((l_ild * r_ild) < 0.0, "opposite yaw angles shift opposite ears");
    CHK(fabs(l_ild + r_ild) < 1.0, "yaw +60 and -60 binaural ILD shifts are symmetric (<1.0 dB)");
    CHK(diff_l_vs_c > 200.0 && diff_r_vs_c > 200.0 && diff_l_vs_r > 300.0,
        "yaw rotations produce quantifiable binaural waveform delta");
    CHK(diff_pr_vs_c > 150.0, "pitch+roll+yaw produces quantifiable binaural waveform delta");

    /* 5. Stereo (2ch) + LDAC + 960-frame non-256-multiple FIFO path + exact 0.00 dB symmetry */
    CHK(xr_spat_configure(&ctx, 48000u, 2u, DIJUN_BT_CODEC_LDAC, true, true) == 0,
        "configure 48kHz stereo LDAC HT ON");
    int16_t *in_mono_st = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_stc = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_stl = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    int16_t *out_str = (int16_t *)calloc(N * 2u, sizeof(int16_t));
    CHK(in_mono_st && out_stc && out_stl && out_str, "stereo symmetry buffers allocated");
    for (size_t i = 0u; i < N; i++) {
        double t = (double)i / 48000.0;
        int16_t s = (int16_t)(14000.0 * (0.5 * sin(2.0 * M_PI * 650.0 * t) +
                                         0.3 * sin(2.0 * M_PI * 1950.0 * t)));
        in_mono_st[i * 2u + 0u] = s;
        in_mono_st[i * 2u + 1u] = s;
    }
    const float d2r_st = (float)(M_PI / 180.0);
    CHK(xr_spat_set_head_pose(&ctx, 0.0f, 0.0f, 0.0f, true) == 0, "stereo sym center pose");
    for (int p = 0; p < 3; p++) CHK(xr_spat_process_s16(&ctx, in_mono_st, out_stc, N, 48000u, 2u) == 0, "stereo sym center");
    CHK(xr_spat_set_head_pose(&ctx, +60.0f * d2r_st, 0.0f, 0.0f, true) == 0, "stereo sym yaw+60");
    for (int p = 0; p < 3; p++) CHK(xr_spat_process_s16(&ctx, in_mono_st, out_stl, N, 48000u, 2u) == 0, "stereo sym yaw+60 proc");
    CHK(xr_spat_set_head_pose(&ctx, -60.0f * d2r_st, 0.0f, 0.0f, true) == 0, "stereo sym yaw-60");
    for (int p = 0; p < 3; p++) CHK(xr_spat_process_s16(&ctx, in_mono_st, out_str, N, 48000u, 2u) == 0, "stereo sym yaw-60 proc");
    double stc_l, stc_r, stc_ild, stl_l, stl_r, stl_ild, str_l, str_r, str_ild;
    measure_lr_rms(out_stc, 512u, N, &stc_l, &stc_r, &stc_ild);
    measure_lr_rms(out_stl, 512u, N, &stl_l, &stl_r, &stl_ild);
    measure_lr_rms(out_str, 512u, N, &str_l, &str_r, &str_ild);
    printf("  STEREO_SYM center_ild=%.2f dB yaw+60_ild=%.2f dB yaw-60_ild=%.2f dB span=%.2f dB\n",
           stc_ild, stl_ild, str_ild, fabs(stl_ild - str_ild));
    CHK(fabs(stc_ild) < 0.25, "stereo 2ch center ILD exact symmetry (<0.25 dB)");
    CHK(fabs(stl_ild - str_ild) > 10.0, "stereo 2ch yaw+60/-60 ILD span > 10 dB");
    CHK((stl_ild * str_ild) < 0.0 && fabs(stl_ild + str_ild) < 0.5,
        "stereo 2ch opposite yaw angles mirror symmetrically (<0.5 dB)");

    /* 960-frame non-256-multiple FIFO path */
    CHK(xr_spat_set_head_pose(&ctx, 0.0f, 0.0f, 0.0f, true) == 0, "stereo pose center");
    CHK(xr_spat_process_s16(&ctx, in_st, out_st0, 960u, 48000u, 2u) == 0, "stereo 960f center pass1");
    CHK(xr_spat_process_s16(&ctx, in_st, out_st0, 960u, 48000u, 2u) == 0, "stereo 960f center pass2");
    CHK(xr_spat_set_head_pose(&ctx, 1.0472f, 0.25f, -0.20f, true) == 0, "stereo pose rotated");
    CHK(xr_spat_process_s16(&ctx, in_st, out_st1, 960u, 48000u, 2u) == 0, "stereo 960f rot pass1");
    CHK(xr_spat_process_s16(&ctx, in_st, out_st1, 960u, 48000u, 2u) == 0, "stereo 960f rot pass2");
    double st_diff = stereo_diff_rms(out_st0, out_st1, 256u, 960u);
    printf("  STEREO_LDAC_960F diff_rot_vs_center=%.1f\n", st_diff);
    CHK(st_diff > 100.0, "stereo 2ch LDAC 960f rotation produces quantifiable binaural delta");
    free(in_mono_st); free(out_stc); free(out_stl); free(out_str);

    xr_spat_get_state(&ctx, &st);
    CHK(st.cpdp_errors == 0u, "zero CPDP errors across full QEMU E2E");
    xr_spat_deinit(&ctx);

    int fd_after_steady = count_open_fds();
    int steady_fd_delta = fd_after_steady - fd_before_steady;
    printf("QEMU_SPAT_REAL_LIBSWSPATIALIZERAIDL pass=%d fail=%d steady_fd_delta=%d\n",
           g_pass, g_fail, steady_fd_delta);
    CHK(steady_fd_delta == 0, "steady_fd_delta == 0");

    free(in_5p1); free(in_st); free(out_c); free(out_l); free(out_r);
    free(out_pr); free(out_rec); free(out_st0); free(out_st1);
    return (g_fail == 0) ? 0 : 1;
}
