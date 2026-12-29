/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_b000030_t1c_baro_qnh.c -- Comprehensive host unit tests (Normal /
 * ASan+UBSan+LSan / TSan) for Track 1C QNH sea-level pressure self-calibration.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "../dijun_baro_qnh.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg)                                                      \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static int approx_eq(double a, double b, double eps)
{
    return isfinite(a) && isfinite(b) && fabs(a - b) <= eps;
}

static int count_open_fds(void)
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) {
        return -1;
    }
    int count = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] != '.') {
            count++;
        }
    }
    closedir(dp);
    return count;
}

static int write_raw_file(const char *path, const char *data, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -errno;
        }
        off += (size_t)n;
    }
    if (close(fd) != 0) {
        return -errno;
    }
    return 0;
}

static int count_dir_entries_with_substr(const char *dir, const char *needle)
{
    DIR *dp = opendir(dir);
    if (!dp) {
        return -1;
    }
    int hits = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strstr(de->d_name, needle) != NULL) {
            hits++;
        }
    }
    closedir(dp);
    return hits;
}

static DijunBaroQnhFix make_clean_fix(double hpa, double msl_m, int64_t mono_s, int64_t utc_s)
{
    DijunBaroQnhFix f;
    memset(&f, 0, sizeof(f));
    f.is_hw_fix = 1;
    f.sv_used = 12U;
    f.h_acc_m = 4.2;
    f.v_acc_m = 6.5;
    f.has_speed = 1;
    f.speed_mps = 0.5;
    f.has_gga_msl = 1;
    f.gga_msl_alt_m = msl_m;
    f.gga_msl_age_ms = 500ULL;
    f.baro_hpa = hpa;
    f.baro_mono_s = mono_s;
    f.now_mono_s = mono_s + 1LL;
    f.now_utc_s = utc_s;
    return f;
}

static void warm_slope(DijunBaroQnhCtx *ctx, double hpa, int64_t t0)
{
    double slope = 0.0;
    TCHECK(dijun_baro_qnh_push_baro(ctx, hpa, t0, &slope) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "warm_slope pt0 pending");
    TCHECK(dijun_baro_qnh_push_baro(ctx, hpa, t0 + 1LL, &slope) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "warm_slope pt1 pending");
    TCHECK(dijun_baro_qnh_push_baro(ctx, hpa, t0 + 2LL, &slope) == DIJUN_BARO_QNH_OK_UPDATED,
           "warm_slope pt2 ready");
}

static void test_math_roundtrip(void)
{
    const double alts[] = { -154.0, 0.0, 45.2, 500.0, 1890.0, 3650.0, 5800.0 };
    const double qnhs[] = { 965.0, 1005.2, 1013.25, 1018.42, 1042.8 };
    for (size_t i = 0; i < sizeof(alts) / sizeof(alts[0]); ++i) {
        for (size_t j = 0; j < sizeof(qnhs) / sizeof(qnhs[0]); ++j) {
            double hpa = qnhs[j] * pow(1.0 - alts[i] / DIJUN_BARO_SCALE_M, DIJUN_BARO_ALPHA);
            if (hpa < 300.0 || hpa > 1100.0) {
                continue;
            }
            double q_raw = dijun_baro_qnh_calc_raw(hpa, alts[i]);
            double alt_rt = dijun_baro_pressure_to_alt_m(hpa, q_raw);
            TCHECK(approx_eq(q_raw, qnhs[j], 1e-4), "math qnh_raw matches truth");
            TCHECK(approx_eq(alt_rt, alts[i], 0.02), "math pressure_to_alt round-trip <2cm");
        }
    }
    TCHECK(isnan(dijun_baro_qnh_calc_raw(299.9, 100.0)), "calc_raw rejects hpa<300");
    TCHECK(isnan(dijun_baro_qnh_calc_raw(1100.1, 100.0)), "calc_raw rejects hpa>1100");
    TCHECK(isnan(dijun_baro_qnh_calc_raw(1013.25, -301.0)), "calc_raw rejects ref<-300");
    TCHECK(isnan(dijun_baro_qnh_calc_raw(1013.25, 6001.0)), "calc_raw rejects ref>6000");
    TCHECK(isnan(dijun_baro_qnh_calc_raw((double)NAN, 100.0)), "calc_raw rejects NaN");
    TCHECK(isnan(dijun_baro_pressure_to_alt_m(1013.25, 949.9)), "p2alt rejects qnh<950");
    TCHECK(isnan(dijun_baro_pressure_to_alt_m(1013.25, 1065.1)), "p2alt rejects qnh>1065");
    TCHECK(isnan(dijun_baro_pressure_to_alt_m(1013.25, (double)INFINITY)), "p2alt rejects Inf");
}

static void test_msl_and_geoid_anchor(void)
{
    double ref_msl = 0.0;
    int src = 0;

    /* 1. Direct $GNGGA f[9] MSL (<= 3 s) */
    DijunBaroQnhFix f = make_clean_fix(1013.01, 45.2, 100, 1797850000);
    f.has_ellip_alt = 1;
    f.ellip_alt_m = 34.7;
    f.has_geoid_sep = 1;
    f.geoid_sep_m = -10.5;
    f.geoid_age_ms = 5000ULL;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_OK_UPDATED &&
               src == DIJUN_BARO_ANCHOR_GGA_MSL && approx_eq(ref_msl, 45.2, 1e-6),
           "direct GGA f[9] MSL preferred over ellip");

    /* 2. Stale GGA MSL (>3s) falls back to cmd=103 ellip - f[11] geoid (<=30s) */
    f.gga_msl_age_ms = 3001ULL;
    f.ellip_alt_m = 10.0;
    f.geoid_sep_m = -35.0; /* Yunnan-like negative geoid sep */
    f.geoid_age_ms = 30000ULL;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_OK_UPDATED &&
               src == DIJUN_BARO_ANCHOR_ELLIP_MINUS_GEOID && approx_eq(ref_msl, 45.0, 1e-6),
           "ellip - negative geoid N produces exact MSL");

    /* Positive geoid sep (Fujian/Taiwan-like) + boundary -120/+120 */
    f.has_gga_msl = 0;
    f.ellip_alt_m = 120.0;
    f.geoid_sep_m = 20.0;
    f.geoid_age_ms = 1000ULL;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_OK_UPDATED &&
               approx_eq(ref_msl, 100.0, 1e-6),
           "ellip - positive geoid N produces exact MSL");
    f.geoid_sep_m = -120.0;
    f.ellip_alt_m = -100.0;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_OK_UPDATED &&
               approx_eq(ref_msl, 20.0, 1e-6),
           "geoid N=-120 boundary accepted");
    f.geoid_sep_m = 120.0;
    f.ellip_alt_m = 200.0;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_OK_UPDATED &&
               approx_eq(ref_msl, 80.0, 1e-6),
           "geoid N=+120 boundary accepted");

    /* 3. Hard reject when only raw ellipsoidal height is present (no geoid / stale / OOB) */
    f.has_geoid_sep = 0;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "ellip without geoid N hard rejected");
    f.has_geoid_sep = 1;
    f.geoid_sep_m = 10.0;
    f.geoid_age_ms = 30001ULL;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "ellip with stale geoid >30s hard rejected");
    f.geoid_age_ms = 1000ULL;
    f.geoid_sep_m = -120.1;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "ellip with geoid < -120 hard rejected");
    f.geoid_sep_m = 120.1;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "ellip with geoid > +120 hard rejected");
    f.geoid_sep_m = (double)NAN;
    TCHECK(dijun_baro_qnh_resolve_msl(&f, &ref_msl, &src) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "ellip with NaN geoid hard rejected");

    /* Verify difference in QNH between ellip-only vs ellip-geoid in context update */
    DijunBaroQnhCtx ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&ctx, NULL) == 0, "ctx init no persist");
    warm_slope(&ctx, 1013.0, 100);
    DijunBaroQnhFix raw_e;
    memset(&raw_e, 0, sizeof(raw_e));
    raw_e.is_hw_fix = 1;
    raw_e.sv_used = 14;
    raw_e.h_acc_m = 3.0;
    raw_e.v_acc_m = 5.0;
    raw_e.has_ellip_alt = 1;
    raw_e.ellip_alt_m = 0.0; /* if unadjusted and N=-50, QNH would be ~6 hPa off */
    raw_e.has_geoid_sep = 0;
    raw_e.baro_hpa = 1013.0;
    raw_e.baro_mono_s = 102;
    raw_e.now_mono_s = 103;
    raw_e.now_utc_s = 1797850000;
    TCHECK(dijun_baro_qnh_update(&ctx, &raw_e, NULL) == DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR,
           "update rejects raw ellip without geoid");
    DijunBaroQnhRecord r;
    TCHECK(dijun_baro_qnh_ctx_get_record(&ctx, &r) != 0 && !r.valid,
           "record remains unpoisoned after ellip reject");

    /* Now supply valid geoid N = -50 -> H_ref = +50 m */
    raw_e.has_geoid_sep = 1;
    raw_e.geoid_sep_m = -50.0;
    raw_e.geoid_age_ms = 2000ULL;
    for (int i = 0; i < 3; ++i) {
        raw_e.baro_mono_s = 103 + i;
        raw_e.now_mono_s = 104 + i;
        raw_e.now_utc_s = 1797850001 + i;
        DijunBaroQnhStatus s = dijun_baro_qnh_update(&ctx, &raw_e, NULL);
        if (i < 2) {
            TCHECK(s == DIJUN_BARO_QNH_PENDING_INIT, "ellip-geoid init pending");
        } else {
            TCHECK(s == DIJUN_BARO_QNH_OK_INITIALIZED, "ellip-geoid init committed");
        }
    }
    TCHECK(dijun_baro_qnh_ctx_get_record(&ctx, &r) == 0 &&
               approx_eq(r.ref_msl_m, 50.0, 1e-6) &&
               approx_eq(r.qnh_hpa, dijun_baro_qnh_calc_raw(1013.0, 50.0), 1e-4),
           "calibrated QNH reflects H_msl = h_ellip - N");
    dijun_baro_qnh_ctx_destroy(&ctx);
}

static void test_gates_1_to_4_and_elevator(void)
{
    DijunBaroQnhCtx ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&ctx, NULL) == 0, "ctx init gates");
    warm_slope(&ctx, 1013.25, 100);

    DijunBaroQnhFix f = make_clean_fix(1013.25, 50.0, 102, 1797850010);

    /* Gate 1: non-HW fix, SV<6, vAcc>15, hAcc>15, alt OOB */
    f.is_hw_fix = 0;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_NOT_HW_FIX, "reject NLP");
    f.is_hw_fix = 1;
    f.sv_used = 5U;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_LOW_SV, "reject sv<6");
    f.sv_used = 6U;
    f.v_acc_m = 15.01;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_HIGH_ACC, "reject vAcc>15");
    f.v_acc_m = 15.0;
    f.h_acc_m = 15.01;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_HIGH_ACC, "reject hAcc>15");
    f.h_acc_m = (double)NAN;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_HIGH_ACC, "reject NaN hAcc");
    f.h_acc_m = 15.0;
    f.gga_msl_alt_m = -300.5;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_ALT_RANGE, "reject alt<-300");
    f.gga_msl_alt_m = 6000.5;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_ALT_RANGE, "reject alt>6000");
    f.gga_msl_alt_m = 50.0;

    /* Gate 2: speed > 15 m/s (high-speed rail / aircraft) */
    f.has_speed = 1;
    f.speed_mps = 15.01;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_HIGH_SPEED, "reject speed>15");
    f.speed_mps = 240.0;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_HIGH_SPEED, "reject aircraft speed");
    f.speed_mps = -1.0;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_HIGH_SPEED, "reject negative speed");
    f.speed_mps = 15.0;

    /* Gate 3: stale baro (>10 s), future baro (now < baro), and invalid hPa */
    f.now_mono_s = 101; /* future timestamp relative to baro_mono_s=102 */
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_BARO_STALE,
           "reject future baro timestamp now_mono_s < baro_mono_s");
    f.now_mono_s = 113; /* age = 11 s */
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_BARO_STALE, "reject baro age 11s");
    f.now_mono_s = 112; /* age = 10 s */
    f.baro_hpa = 299.9;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_BARO_INVALID, "reject hpa<300");
    f.baro_hpa = 1100.1;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_BARO_INVALID, "reject hpa>1100");

    /* Gate 4: pressurized aircraft cabin (780 hPa at ground ref=100 m -> ~789 hPa < 950) */
    f.baro_hpa = 780.0;
    f.gga_msl_alt_m = 100.0;
    DijunBaroQnhCtx cabin_ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&cabin_ctx, NULL) == 0, "cabin ctx init");
    warm_slope(&cabin_ctx, 780.0, 200);
    f.baro_mono_s = 202;
    f.now_mono_s = 203;
    TCHECK(dijun_baro_qnh_update(&cabin_ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_QNH_RANGE,
           "reject aircraft cabin QNH < 950");

    /* Gate 4 upper bound > 1065 hPa */
    DijunBaroQnhCtx hi_ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&hi_ctx, NULL) == 0, "hi ctx init");
    warm_slope(&hi_ctx, 1060.0, 300);
    f.baro_hpa = 1060.0;
    f.gga_msl_alt_m = 100.0; /* QNH ~ 1072.7 > 1065 */
    f.baro_mono_s = 302;
    f.now_mono_s = 303;
    TCHECK(dijun_baro_qnh_update(&hi_ctx, &f, NULL) == DIJUN_BARO_QNH_REJECT_QNH_RANGE,
           "reject extreme QNH > 1065");
    dijun_baro_qnh_ctx_destroy(&cabin_ctx);
    dijun_baro_qnh_ctx_destroy(&hi_ctx);

    /* Gate 3 elevator slope 0.35 hPa/s rejection + recovery */
    DijunBaroQnhCtx elev_ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&elev_ctx, NULL) == 0, "elev ctx init");
    double sl = 0.0;
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 1000, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "elev pt0 pending");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.65, 1001, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "elev pt1 pending");
    DijunBaroQnhFix ef = make_clean_fix(1012.30, 50.0, 1002, 1797851000);
    DijunBaroQnhUpdateInfo info;
    TCHECK(dijun_baro_qnh_update(&elev_ctx, &ef, &info) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE &&
               approx_eq(info.slope_dpdt_hpas, 0.35, 1e-3),
           "elevator 0.35 hPa/s rejected");

    /* Elevator stops at 1012.30: t=1003 still sees t=1001..1003 excursion 0.35/2=0.175 -> reject */
    ef.baro_mono_s = 1003;
    ef.now_mono_s = 1004;
    TCHECK(dijun_baro_qnh_update(&elev_ctx, &ef, &info) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE,
           "elevator stop t+1 still rejects contaminated window");
    /* t=1004 sees 1012.30,1012.30,1012.30 -> slope 0.0 -> accepted into cold init */
    ef.baro_mono_s = 1004;
    ef.now_mono_s = 1005;
    TCHECK(dijun_baro_qnh_update(&elev_ctx, &ef, &info) == DIJUN_BARO_QNH_PENDING_INIT &&
               approx_eq(info.slope_dpdt_hpas, 0.0, 1e-6),
           "elevator stop t+2 recovers cleanly");

    /* Up-then-down spike inside 3-point window rejected */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1011.60, 1005, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE,
           "spike down rejected");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.30, 1006, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE,
           "up-down excursion rejected");

    /* Idle gap > 60s then elevator entering must reset window and reject */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.30, 1600, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "post-idle gap resets slope window");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1011.95, 1601, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "post-idle pt1 pending");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1011.60, 1602, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE &&
               approx_eq(sl, 0.35, 1e-3),
           "post-idle elevator caught immediately");

    /* Exact slope boundary 0.08 accepted, 0.09 rejected */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2000, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "boundary pt0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.92, 2001, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "boundary pt1");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.84, 2002, &sl) == DIJUN_BARO_QNH_OK_UPDATED,
           "boundary 0.08 hPa/s accepted");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.66, 2003, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE,
           "boundary 0.13 hPa/s rejected");

    /* P0-1 regression: 1 s elevator cliff must not be diluted by longer prior segment */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2100, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "cliff5 pt0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2105, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "cliff5 pt1");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.60, 2106, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE &&
               approx_eq(sl, 0.40, 1e-3),
           "1s cliff after 5s steady rejected at 0.40 hPa/s");

    /* dt10=55s followed by dt21=1s cliff (span=56s <= 60s gap) */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2200, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "cliff55 pt0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2255, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "cliff55 pt1");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.60, 2256, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE &&
               approx_eq(sl, 0.40, 1e-3),
           "1s cliff after 55s steady rejected at 0.40 hPa/s");

    /* Symmetric case: dt10=1s cliff followed by dt21=55s steady */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2400, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "cliff_early pt0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.60, 2401, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "cliff_early pt1");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.60, 2456, &sl) == DIJUN_BARO_QNH_REJECT_BARO_SLOPE &&
               approx_eq(sl, 0.40, 1e-3),
           "early 1s cliff before 55s steady rejected at 0.40 hPa/s");

    /* P1-1: sliding-window timestamp regression (baro_mono_s < last->mono_s) */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1012.60, 2455, &sl) == DIJUN_BARO_QNH_REJECT_BARO_STALE,
           "push_baro rejects baro_mono_s < last->mono_s");
    DijunBaroQnhFix back_f = make_clean_fix(1012.60, 50.0, 2455, 1797851100);
    back_f.now_mono_s = 2456; /* fresh relative to 2455, but regresses window last=2456 */
    TCHECK(dijun_baro_qnh_update(&elev_ctx, &back_f, NULL) == DIJUN_BARO_QNH_REJECT_BARO_STALE,
           "update rejects sliding-window timestamp regression");

    /* P1-1: dt == 0 div-by-zero guard and same-timestamp hPa jump rejection */
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2600, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "dt0 single pt0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.005, 2600, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "dt0 single benign delta stays pending without div0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.05, 2600, &sl) == DIJUN_BARO_QNH_REJECT_BARO_INVALID,
           "dt0 single hPa jump > 0.01 rejected");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2601, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE,
           "dt0 win pt1");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.00, 2602, &sl) == DIJUN_BARO_QNH_OK_UPDATED,
           "dt0 win pt2 clean");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.005, 2602, &sl) == DIJUN_BARO_QNH_OK_UPDATED &&
               isfinite(sl),
           "dt0 full window benign delta avoids div0");
    TCHECK(dijun_baro_qnh_push_baro(&elev_ctx, 1013.05, 2602, &sl) == DIJUN_BARO_QNH_REJECT_BARO_INVALID,
           "dt0 full window hPa jump > 0.01 rejected");

    dijun_baro_qnh_ctx_destroy(&elev_ctx);
    dijun_baro_qnh_ctx_destroy(&ctx);
}

static void test_smoothing_jump_and_reinit(void)
{
    DijunBaroQnhCtx ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&ctx, NULL) == 0, "smooth ctx init");
    warm_slope(&ctx, 1015.0, 100);

    /* Cold init: [1015, 1025, 1018] at MSL=0 -> median = 1018.0 */
    double seq[3] = { 1015.0, 1025.0, 1018.0 };
    DijunBaroQnhCtx med_ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&med_ctx, NULL) == 0, "med ctx init");
    double sl = 0.0;
    /* Feed three gentle steps spaced 150s? No, use raw pressures spanning <0.08 hPa/s:
     * Wait 130s? Gap >60 resets. Better: change MSL reference with constant baro pressure! */
    DijunBaroQnhFix mf = make_clean_fix(1013.0, 0.0, 100, 1797850000);
    TCHECK(dijun_baro_qnh_push_baro(&med_ctx, 1013.0, 100, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE, "m pt0");
    TCHECK(dijun_baro_qnh_push_baro(&med_ctx, 1013.0, 101, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE, "m pt1");
    double target_qnh[3] = { 1015.0, 1025.0, 1018.0 };
    for (int i = 0; i < 3; ++i) {
        double ref_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / target_qnh[i], DIJUN_BARO_INV_ALPHA));
        mf.gga_msl_alt_m = ref_m;
        mf.baro_mono_s = 102 + i;
        mf.now_mono_s = 103 + i;
        mf.now_utc_s = 1797850000 + i;
        /* Insert a dirty frame after sample 0 to verify init_buf ignores dirty frames */
        if (i == 1) {
            DijunBaroQnhFix dirty = mf;
            dirty.sv_used = 3;
            TCHECK(dijun_baro_qnh_update(&med_ctx, &dirty, NULL) == DIJUN_BARO_QNH_REJECT_LOW_SV,
                   "dirty sample ignored during init");
        }
        DijunBaroQnhStatus s = dijun_baro_qnh_update(&med_ctx, &mf, NULL);
        TCHECK(s == (i < 2 ? DIJUN_BARO_QNH_PENDING_INIT : DIJUN_BARO_QNH_OK_INITIALIZED),
               "3-frame cold init progression");
    }
    (void)seq;
    DijunBaroQnhRecord r;
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 1018.0, 1e-3),
           "cold init takes exact median 1018.0");

    /* Huber clamp (+10 hPa spike clamped to +3.0, EMA 0.15 -> +0.45 hPa) */
    double spike_qnh = 1028.0;
    double ref_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / spike_qnh, DIJUN_BARO_INV_ALPHA));
    mf.gga_msl_alt_m = ref_m;
    mf.baro_mono_s = 105;
    mf.now_mono_s = 106;
    mf.now_utc_s = 1797850010;
    TCHECK(dijun_baro_qnh_update(&med_ctx, &mf, NULL) == DIJUN_BARO_QNH_OK_UPDATED,
           "Huber-EMA single spike updated");
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 1018.45, 1e-3),
           "Huber-EMA moved exactly +0.45 hPa on +10 hPa spike");

    /* Normal delta (+2.0 hPa -> +0.30 hPa) */
    double norm_qnh = r.qnh_hpa + 2.0;
    mf.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / norm_qnh, DIJUN_BARO_INV_ALPHA));
    mf.baro_mono_s = 106;
    mf.now_mono_s = 107;
    mf.now_utc_s = 1797850012;
    TCHECK(dijun_baro_qnh_update(&med_ctx, &mf, NULL) == DIJUN_BARO_QNH_OK_UPDATED,
           "normal EMA update");
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 1018.75, 1e-3),
           "normal EMA moved exactly +0.30 hPa");

    /* Large jump (> 18 hPa): 2 same-dir pending, normal resets, re-arm checks 1, then 3 opposing accepted */
    DijunBaroQnhUpdateInfo jinfo;
    double up_jump = 1040.0; /* delta = +21.25 > 18 */
    mf.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / up_jump, DIJUN_BARO_INV_ALPHA));
    mf.baro_mono_s = 107;
    mf.now_mono_s = 108;
    mf.now_utc_s = 1797850015;
    TCHECK(dijun_baro_qnh_update(&med_ctx, &mf, &jinfo) == DIJUN_BARO_QNH_PENDING_JUMP &&
               jinfo.jump_count == 1,
           "jump+ 1");
    mf.baro_mono_s = 108;
    mf.now_mono_s = 109;
    mf.now_utc_s = 1797850016;
    TCHECK(dijun_baro_qnh_update(&med_ctx, &mf, &jinfo) == DIJUN_BARO_QNH_PENDING_JUMP &&
               jinfo.jump_count == 2,
           "jump+ 2");
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 1018.75, 1e-3),
           "qnh unchanged during 2-frame jump+");

    /* P1-1: send normal frame to verify jump counter and dir reset to 0 */
    mf.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / r.qnh_hpa, DIJUN_BARO_INV_ALPHA));
    mf.baro_mono_s = 109;
    mf.now_mono_s = 110;
    mf.now_utc_s = 1797850017;
    TCHECK(dijun_baro_qnh_update(&med_ctx, &mf, &jinfo) == DIJUN_BARO_QNH_OK_UPDATED &&
               jinfo.jump_count == 0 && med_ctx.jump_count == 0 && med_ctx.jump_dir == 0,
           "normal frame resets jump counter and direction");
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 1018.75, 1e-3),
           "qnh remains 1018.75 after delta=0 reset frame");

    /* Verify another up_jump starts fresh at jump_count == 1 instead of accepting as 3rd frame */
    mf.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / up_jump, DIJUN_BARO_INV_ALPHA));
    mf.baro_mono_s = 110;
    mf.now_mono_s = 111;
    mf.now_utc_s = 1797850018;
    TCHECK(dijun_baro_qnh_update(&med_ctx, &mf, &jinfo) == DIJUN_BARO_QNH_PENDING_JUMP &&
               jinfo.jump_count == 1,
           "jump+ restarts at count 1 after normal reset");

    /* Interrupt with negative jump frames: 990, 992, 991 (median 991) */
    double dn_jumps[3] = { 990.0, 992.0, 991.0 };
    for (int i = 0; i < 3; ++i) {
        mf.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / dn_jumps[i], DIJUN_BARO_INV_ALPHA));
        mf.baro_mono_s = 111 + i;
        mf.now_mono_s = 112 + i;
        mf.now_utc_s = 1797850020 + i;
        DijunBaroQnhStatus s = dijun_baro_qnh_update(&med_ctx, &mf, &jinfo);
        TCHECK(s == (i < 2 ? DIJUN_BARO_QNH_PENDING_JUMP : DIJUN_BARO_QNH_OK_JUMP_ACCEPTED) &&
                   jinfo.jump_count == (i < 2 ? i + 1 : 0),
               "3-frame same-dir jump- convergence");
    }
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 991.0, 1e-3),
           "jump- converged to median 991.0");

    /* >12h stale re-initialization requires 3 consecutive samples, keeps old value until 3rd */
    int64_t later_utc = r.utc_s + DIJUN_BARO_QNH_REINIT_AGE_S + 10LL;
    double reinit_qnh[3] = { 1008.0, 1014.0, 1010.0 };
    /* Warm slope window after long idle gap */
    TCHECK(dijun_baro_qnh_push_baro(&med_ctx, 1013.0, 50000, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE, "reinit pt0");
    TCHECK(dijun_baro_qnh_push_baro(&med_ctx, 1013.0, 50001, &sl) == DIJUN_BARO_QNH_PENDING_SLOPE, "reinit pt1");
    for (int i = 0; i < 3; ++i) {
        mf.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.0 / reinit_qnh[i], DIJUN_BARO_INV_ALPHA));
        mf.baro_mono_s = 50002 + i;
        mf.now_mono_s = 50003 + i;
        mf.now_utc_s = later_utc + i;
        DijunBaroQnhStatus s = dijun_baro_qnh_update(&med_ctx, &mf, NULL);
        TCHECK(s == (i < 2 ? DIJUN_BARO_QNH_PENDING_INIT : DIJUN_BARO_QNH_OK_INITIALIZED),
               ">12h triggers 3-frame reinit");
        if (i < 2) {
            TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 && approx_eq(r.qnh_hpa, 991.0, 1e-3),
                   "old qnh preserved during reinit warmup");
        }
    }
    TCHECK(dijun_baro_qnh_ctx_get_record(&med_ctx, &r) == 0 &&
               approx_eq(r.qnh_hpa, 1010.0, 1e-3) && r.samples == 3U,
           ">12h reinit updated to median 1010.0");

    dijun_baro_qnh_ctx_destroy(&med_ctx);
    dijun_baro_qnh_ctx_destroy(&ctx);
}

static void test_decay_and_tiers(void)
{
    DijunBaroQnhRecord rec;
    memset(&rec, 0, sizeof(rec));
    rec.valid = 1;
    rec.qnh_hpa = 1029.25; /* +16.0 hPa above ISA */
    rec.ref_msl_m = 40.0;
    rec.ref_hpa = 1024.0;
    rec.utc_s = 1797850000LL;
    rec.v_acc_m = 5.0;
    rec.sv_used = 14U;
    rec.samples = 5U;

    double qeff = 0.0, vacc = 0.0;
    int tier = -1;

    dijun_baro_qnh_effective(&rec, rec.utc_s, &qeff, &vacc, &tier);
    TCHECK(approx_eq(qeff, 1029.25, 1e-6) && vacc == 5.0 && tier == DIJUN_BARO_QNH_TIER_FRESH,
           "t=0h fresh 5.0m");

    dijun_baro_qnh_effective(&rec, rec.utc_s + 21599LL, &qeff, &vacc, &tier);
    TCHECK(vacc == 5.0 && tier == DIJUN_BARO_QNH_TIER_FRESH, "t=5h59m59s fresh 5.0m");

    dijun_baro_qnh_effective(&rec, rec.utc_s + 21600LL, &qeff, &vacc, &tier);
    TCHECK(vacc == 15.0 && tier == DIJUN_BARO_QNH_TIER_DECAYING, "t=6h decaying 15.0m");

    dijun_baro_qnh_effective(&rec, rec.utc_s + 86400LL, &qeff, &vacc, &tier);
    TCHECK(approx_eq(qeff, 1021.25, 1e-6) && vacc == 15.0 && tier == DIJUN_BARO_QNH_TIER_DECAYING,
           "t=24h exact half-life decay (+8.0 hPa)");

    dijun_baro_qnh_effective(&rec, rec.utc_s + 172800LL, &qeff, &vacc, &tier);
    TCHECK(approx_eq(qeff, 1017.25, 1e-6) && vacc == 15.0 && tier == DIJUN_BARO_QNH_TIER_DECAYING,
           "t=48h quarter decay (+4.0 hPa)");

    dijun_baro_qnh_effective(&rec, rec.utc_s + 259200LL, &qeff, &vacc, &tier);
    TCHECK(approx_eq(qeff, 1015.25, 1e-6) && vacc == 15.0 && tier == DIJUN_BARO_QNH_TIER_DECAYING,
           "t=72h inclusive decaying (+2.0 hPa)");

    dijun_baro_qnh_effective(&rec, rec.utc_s + 259201LL, &qeff, &vacc, &tier);
    TCHECK(approx_eq(qeff, DIJUN_BARO_ISA_HPA, 1e-6) && vacc == 35.0 && tier == DIJUN_BARO_QNH_TIER_ISA,
           "t>72h falls back cleanly to ISA 35.0m");

    dijun_baro_qnh_effective(&rec, rec.utc_s - 5LL, &qeff, &vacc, &tier);
    TCHECK(approx_eq(qeff, DIJUN_BARO_ISA_HPA, 1e-6) && vacc == 35.0 && tier == DIJUN_BARO_QNH_TIER_ISA,
           "future record falls back cleanly to ISA 35.0m");
}

static void test_persistence_throttle_and_corrupt(const char *dir)
{
    char qnh_p[256], ro_p[256], baro_p[256], sym_p[256], bad_p[256];
    snprintf(qnh_p, sizeof(qnh_p), "%s/baro_qnh.json", dir);
    snprintf(ro_p, sizeof(ro_p), "%s/baro_qnh_ro.json", dir);
    snprintf(baro_p, sizeof(baro_p), "%s/baro_alt_m.txt", dir);
    snprintf(sym_p, sizeof(sym_p), "%s/baro_qnh_sym.json", dir);
    snprintf(bad_p, sizeof(bad_p), "%s/baro_qnh_bad.json", dir);

    DijunBaroQnhCtx ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&ctx, qnh_p) == 0, "persist ctx init");
    warm_slope(&ctx, 1013.01, 100);

    DijunBaroQnhFix f = make_clean_fix(1013.01, 45.2, 102, 1797850000);
    DijunBaroQnhUpdateInfo info;
    for (int i = 0; i < 3; ++i) {
        f.baro_mono_s = 102 + i;
        f.now_mono_s = 103 + i;
        f.now_utc_s = 1797850000 + i;
        (void)dijun_baro_qnh_update(&ctx, &f, &info);
    }
    TCHECK(info.persisted == 1 && info.persist_rc == 0, "cold init persisted immediately");

    struct stat st1;
    TCHECK(stat(qnh_p, &st1) == 0 && S_ISREG(st1.st_mode), "persisted file is regular");
    TCHECK((st1.st_mode & 0111) == 0 && (st1.st_mode & 0444) == 0444, "persisted file world-readable non-exec");
    TCHECK(count_dir_entries_with_substr(dir, ".tmp.") == 0, "no leftover tmp files");

    /* Throttle: <30 s and |dQNH| < 0.25 -> must NOT rewrite (inode unchanged) */
    f.baro_mono_s = 105;
    f.now_mono_s = 110;
    f.now_utc_s = 1797850010;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, &info) == DIJUN_BARO_QNH_OK_UPDATED &&
               info.persist_attempted == 0,
           "throttle suppresses flush <30s and <0.25 hPa");
    struct stat st2;
    TCHECK(stat(qnh_p, &st2) == 0 && st2.st_ino == st1.st_ino, "inode unchanged when throttled");

    /* >=30 s triggers atomic flush (new inode) */
    f.baro_mono_s = 135;
    f.now_mono_s = 136;
    f.now_utc_s = 1797850035;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, &info) == DIJUN_BARO_QNH_OK_UPDATED &&
               info.persisted == 1,
           "flush triggers at >=30s");
    struct stat st3;
    TCHECK(stat(qnh_p, &st3) == 0 && st3.st_ino != st1.st_ino, "atomic rename replaced inode at >=30s");

    /* |dQNH| >= 0.25 hPa triggers immediate flush even < 30s */
    double high_qnh = info.qnh_hpa + 2.0; /* EMA step = +0.30 hPa >= 0.25 */
    f.gga_msl_alt_m = DIJUN_BARO_SCALE_M * (1.0 - pow(1013.01 / high_qnh, DIJUN_BARO_INV_ALPHA));
    f.baro_mono_s = 140;
    f.now_mono_s = 141;
    f.now_utc_s = 1797850040;
    TCHECK(dijun_baro_qnh_update(&ctx, &f, &info) == DIJUN_BARO_QNH_OK_UPDATED &&
               info.persisted == 1,
           "flush triggers immediately when |dQNH|>=0.25 hPa");

    /* Read-only loader on 0444 file */
    DijunBaroQnhRecord loaded;
    TCHECK(dijun_baro_qnh_load(qnh_p, &loaded) == 0 && loaded.valid &&
               approx_eq(loaded.qnh_hpa, info.qnh_hpa, 0.011),
           "load round-trips persisted JSON");
    TCHECK(dijun_baro_qnh_save(ro_p, &loaded) == 0, "save ro fixture");
    /* Format check via exact JSON string */
    char json_out[256];
    TCHECK(dijun_baro_qnh_format_json(&loaded, json_out, sizeof(json_out)) > 0 &&
               strstr(json_out, "\"qnh_hpa\":") != NULL &&
               strstr(json_out, "\"ref_msl_m\":") != NULL &&
               strstr(json_out, "\"ref_hpa\":") != NULL &&
               strstr(json_out, "\"utc_s\":") != NULL &&
               strstr(json_out, "\"v_acc_m\":") != NULL &&
               strstr(json_out, "\"sv_used\":") != NULL &&
               strstr(json_out, "\"samples\":") != NULL,
           "formatted JSON contains all 7 spec keys");
    TCHECK(write_raw_file(ro_p, json_out, strlen(json_out), 0444) == 0, "write 0444 ro file");
    DijunBaroQnhRecord ro_loaded;
    TCHECK(dijun_baro_qnh_load(ro_p, &ro_loaded) == 0 && ro_loaded.valid, "load 0444 read-only file succeeds");

    /* Symlink refusal on both load and save */
    TCHECK(symlink(qnh_p, sym_p) == 0, "create symlink fixture");
    TCHECK(dijun_baro_qnh_load(sym_p, &loaded) == -ELOOP && !loaded.valid, "load refuses symlink");
    TCHECK(dijun_baro_qnh_save(sym_p, &ro_loaded) == -ELOOP, "save refuses symlink");

    /* Corrupt / truncated / NaN / duplicate-key / hex / trailing-garbage resilience */
    static const char *const k_bad_json[] = {
        "",
        "{",
        "{}",
        "{\"qnh_hpa\":1018.42,\"utc_s\":1797850000", /* truncated */
        "{\"qnh_hpa\":NaN,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":Infinity,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":0x1p10,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":949.99,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":1065.01,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":1018.42,\"qnh_hpa\":1019.00,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":1018.42,\"utc_s\":1797850000}garbage",
        "{\"qnh_hpa\":1018.42,\"utc_s\":1797850000,\"extra\":unquoted}",
        "{\"qnh_hpa\":1018.42,\"utc_s\":0}",
        "{\"qnh_hpa\":1018.42,\"utc_s\":1797850000.5}",
        "{\"qnh_hpa\":1018.42,\"ref_msl_m\":99999.0,\"utc_s\":1797850000}",
        "{\"qnh_hpa\":1018.42,\"ref_hpa\":100.0,\"utc_s\":1797850000}",
        "{\"q\\nh_hpa\":1018.42,\"utc_s\":1797850000}",
        "{\"q\\th_hpa\":1018.42,\"utc_s\":1797850000}",
        "{\"q\\bh_hpa\":1018.42,\"utc_s\":1797850000}",
        "{\"q\\fh_hpa\":1018.42,\"utc_s\":1797850000}",
        "{\"q\\rh_hpa\":1018.42,\"utc_s\":1797850000}",
        "{\"qnh_hpa_overflow_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\":1018.42,\"utc_s\":1797850000}"
    };
    for (size_t i = 0; i < sizeof(k_bad_json) / sizeof(k_bad_json[0]); ++i) {
        TCHECK(write_raw_file(bad_p, k_bad_json[i], strlen(k_bad_json[i]), 0644) == 0, "write bad json");
        TCHECK(dijun_baro_qnh_load(bad_p, &loaded) != 0 && !loaded.valid &&
                   approx_eq(loaded.qnh_hpa, DIJUN_BARO_ISA_HPA, 1e-6),
               "bad JSON rejected and reset to ISA");
    }

    /* Missing file & baro_alt_m.txt parsing + combined altitude evaluation */
    TCHECK(dijun_baro_qnh_load("/nonexistent/path/baro_qnh.json", &loaded) != 0 && !loaded.valid,
           "missing QNH file falls back cleanly");
    const char *baro_txt = "\xEF\xBB\xBF# comment line\n; another\n  1013.01, 2.0, 200\n";
    TCHECK(write_raw_file(baro_p, baro_txt, strlen(baro_txt), 0644) == 0, "write BOM+comment baro_alt_m.txt");
    DijunBaroSnapshot snap;
    TCHECK(dijun_baro_read_alt_file(baro_p, 210, 180, &snap) == 0 && snap.valid &&
               approx_eq(snap.hpa, 1013.01, 1e-6) && snap.mono_s == 200,
           "baro_alt_m.txt BOM + comment parse ok");
    TCHECK(dijun_baro_read_alt_file(baro_p, 400, 180, &snap) == -ESTALE,
           "baro_alt_m.txt stale rejected");

    DijunBaroAltEval ev;
    /* Fresh QNH at t=0 -> 5.0m exact */
    TCHECK(dijun_baro_eval_altitude(baro_p, qnh_p, 220, ro_loaded.utc_s, 180, &ev) == 0 &&
               ev.tier == DIJUN_BARO_QNH_TIER_FRESH && ev.vert_acc_m == 5.0 &&
               approx_eq(ev.alt_msl_m, dijun_baro_pressure_to_alt_m(1013.01, ro_loaded.qnh_hpa), 0.01),
           "eval_altitude fresh QNH t=0 5.0m");
    /* Fresh QNH at t=60s -> still 5.0m tier with exact 2^(-dt/24h) decay */
    double exp_qeff_60 = 0.0, exp_vacc_60 = 0.0;
    int exp_tier_60 = -1;
    dijun_baro_qnh_effective(&ro_loaded, ro_loaded.utc_s + 60, &exp_qeff_60, &exp_vacc_60, &exp_tier_60);
    TCHECK(dijun_baro_eval_altitude(baro_p, qnh_p, 220, ro_loaded.utc_s + 60, 180, &ev) == 0 &&
               ev.tier == DIJUN_BARO_QNH_TIER_FRESH && ev.vert_acc_m == 5.0 &&
               approx_eq(ev.qnh_eff_hpa, exp_qeff_60, 1e-6) &&
               approx_eq(ev.alt_msl_m, dijun_baro_pressure_to_alt_m(1013.01, exp_qeff_60), 0.01),
           "eval_altitude fresh QNH t=60s decayed 5.0m");
    /* Decaying QNH (24h) -> 15.0m */
    TCHECK(dijun_baro_eval_altitude(baro_p, qnh_p, 220, ro_loaded.utc_s + 86400, 180, &ev) == 0 &&
               ev.tier == DIJUN_BARO_QNH_TIER_DECAYING && ev.vert_acc_m == 15.0,
           "eval_altitude decaying QNH 15.0m");
    /* Expired QNH (>72h) -> ISA 35.0m */
    TCHECK(dijun_baro_eval_altitude(baro_p, qnh_p, 220, ro_loaded.utc_s + 260000, 180, &ev) == 0 &&
               ev.tier == DIJUN_BARO_QNH_TIER_ISA && ev.vert_acc_m == 35.0 &&
               approx_eq(ev.qnh_eff_hpa, DIJUN_BARO_ISA_HPA, 1e-6),
           "eval_altitude expired QNH falls back ISA 35.0m");
    /* Corrupt QNH JSON -> still succeeds with ISA 35.0m fallback */
    TCHECK(dijun_baro_eval_altitude(baro_p, bad_p, 220, ro_loaded.utc_s + 60, 180, &ev) == 0 &&
               ev.tier == DIJUN_BARO_QNH_TIER_ISA && ev.vert_acc_m == 35.0,
           "eval_altitude corrupt QNH falls back ISA 35.0m");
    /* Missing baro file fails cleanly */
    TCHECK(dijun_baro_eval_altitude("/nonexistent/baro_alt_m.txt", qnh_p, 220,
                                    ro_loaded.utc_s + 60, 180, &ev) != 0,
           "eval_altitude missing baro fails cleanly");

    /* Bad baro snapshot lines & P1-2 basin high-pressure ISA altitude */
    TCHECK(dijun_baro_parse_alt_snapshot("1090.0,-620.0,300\n", 18, &snap) == 0 && snap.valid &&
               approx_eq(snap.hpa, 1090.0, 1e-6) && approx_eq(snap.isa_alt_m, -620.0, 1e-6) &&
               snap.mono_s == 300,
           "basin high-pressure ISA altitude -620m accepted");
    TCHECK(dijun_baro_parse_alt_snapshot("1090.0,-1000.1,300\n", 19, &snap) == -ERANGE,
           "baro ISA altitude < -1000m rejected");
    TCHECK(dijun_baro_parse_alt_snapshot("NaN,0.0,100\n", 12, &snap) != 0, "baro NaN rejected");
    TCHECK(dijun_baro_parse_alt_snapshot("1013.0,0.0,100junk\n", 19, &snap) != 0, "baro trailing junk rejected");
    TCHECK(dijun_baro_parse_alt_snapshot("1200.0,0.0,100\n", 15, &snap) != 0, "baro >1100 rejected");
    TCHECK(dijun_baro_parse_alt_snapshot("1013.0,0.0,0\n", 13, &snap) != 0, "baro ts=0 rejected");

    dijun_baro_qnh_ctx_destroy(&ctx);
}

struct stress_args {
    DijunBaroQnhCtx *ctx;
    const char *qnh_path;
    const char *baro_path;
    int tid;
    int ok_count;
    int err_count;
};

static void *writer_thread(void *arg)
{
    struct stress_args *a = (struct stress_args *)arg;
    for (int i = 0; i < 80; ++i) {
        int64_t t = 1000LL + (int64_t)(a->tid * 10 + i);
        double hpa = 1012.0 + 0.01 * (double)(i % 5);
        double msl = 35.0 + 0.5 * (double)(i % 7);
        DijunBaroQnhFix f = make_clean_fix(hpa, msl, t, 1797860000LL + i);
        (void)dijun_baro_qnh_update(a->ctx, &f, NULL);
        a->ok_count++;
    }
    return NULL;
}

static void *reader_thread(void *arg)
{
    struct stress_args *a = (struct stress_args *)arg;
    for (int i = 0; i < 120; ++i) {
        DijunBaroQnhRecord r;
        int rc = dijun_baro_qnh_load(a->qnh_path, &r);
        if (rc == 0) {
            if (!r.valid || r.qnh_hpa < 950.0 || r.qnh_hpa > 1065.0) {
                a->err_count++;
            } else {
                a->ok_count++;
            }
        } else if (rc != -ENOENT) {
            a->err_count++;
        }
        DijunBaroAltEval ev;
        if (dijun_baro_eval_altitude(a->baro_path, a->qnh_path, 200, 1797860050LL, 180, &ev) != 0) {
            a->err_count++;
        }
    }
    return NULL;
}

static void test_tsan_concurrency(const char *dir)
{
    char qnh_p[256], baro_p[256];
    snprintf(qnh_p, sizeof(qnh_p), "%s/stress_qnh.json", dir);
    snprintf(baro_p, sizeof(baro_p), "%s/stress_baro.txt", dir);
    TCHECK(write_raw_file(baro_p, "1013.00,2.1,195\n", 16, 0644) == 0, "stress baro fixture");

    DijunBaroQnhCtx ctx;
    TCHECK(dijun_baro_qnh_ctx_init(&ctx, qnh_p) == 0, "stress ctx init");
    DijunBaroQnhRecord seed;
    memset(&seed, 0, sizeof(seed));
    seed.qnh_hpa = 1018.42;
    seed.ref_msl_m = 45.2;
    seed.ref_hpa = 1013.01;
    seed.utc_s = 1797860000LL;
    seed.v_acc_m = 5.0;
    seed.sv_used = 12U;
    seed.samples = 3U;
    seed.valid = 1;
    TCHECK(dijun_baro_qnh_ctx_seed(&ctx, &seed) == 0, "stress seed");
    TCHECK(dijun_baro_qnh_save(qnh_p, &seed) == 0, "stress save seed");

    pthread_t th[4];
    struct stress_args args[4];
    for (int i = 0; i < 4; ++i) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].ctx = &ctx;
        args[i].qnh_path = qnh_p;
        args[i].baro_path = baro_p;
        args[i].tid = i;
    }
    TCHECK(pthread_create(&th[0], NULL, writer_thread, &args[0]) == 0, "spawn w0");
    TCHECK(pthread_create(&th[1], NULL, writer_thread, &args[1]) == 0, "spawn w1");
    TCHECK(pthread_create(&th[2], NULL, reader_thread, &args[2]) == 0, "spawn r0");
    TCHECK(pthread_create(&th[3], NULL, reader_thread, &args[3]) == 0, "spawn r1");
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
    }
    TCHECK(args[2].err_count == 0 && args[3].err_count == 0,
           "concurrent readers saw zero torn/corrupt JSON");
    TCHECK(count_dir_entries_with_substr(dir, ".tmp.") == 0,
           "zero leftover tmp files after concurrent saves");
    dijun_baro_qnh_ctx_destroy(&ctx);
}

int main(void)
{
    char tmpl[] = "/tmp/dijun_t1c_qnh_XXXXXX";
    char *dir = mkdtemp(tmpl);
    TCHECK(dir != NULL, "mkdtemp workspace");
    if (!dir) {
        return 1;
    }

    int fd0 = count_open_fds();
    test_math_roundtrip();
    test_msl_and_geoid_anchor();
    test_gates_1_to_4_and_elevator();
    test_smoothing_jump_and_reinit();
    test_decay_and_tiers();
    test_persistence_throttle_and_corrupt(dir);
    test_tsan_concurrency(dir);
    int fd1 = count_open_fds();

    TCHECK(fd0 >= 0 && fd1 == fd0, "fd_delta == 0");

    /* Cleanup temp directory files safely without recursive-remove. */
    DIR *dp = opendir(dir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/%s", dir, de->d_name);
            (void)unlink(fp);
        }
        closedir(dp);
    }
    (void)rmdir(dir);

    printf("test_b000030_t1c_baro_qnh: pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd0, fd1, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1);
    return (g_fail == 0) ? 0 : 1;
}
