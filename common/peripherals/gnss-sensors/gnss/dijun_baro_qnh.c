/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_baro_qnh.c -- MSL-anchored QNH sea-level pressure self-calibration,
 * 6-level anti-poisoning filter, time-decay model, atomic JSON persistence,
 * and shared read-only loaders for baro_qnh.json / baro_alt_m.txt.
 *
 * Strictly zero heap allocations, zero fchmod/chmod, zero abort/assert,
 * zero __emutls, zero global mutable state besides lock-free temp sequence.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_baro_qnh.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static _Atomic uint32_t g_tmp_seq = 0U;

static double median3(double a, double b, double c)
{
    double t;
    if (a > b) {
        t = a;
        a = b;
        b = t;
    }
    if (b > c) {
        t = b;
        b = c;
        c = t;
    }
    if (a > b) {
        b = a;
    }
    return b;
}

static double clamp_d(double v, double lo, double hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static int is_hws(char c)
{
    return (c == ' ' || c == '\t');
}

static int is_jws(char c)
{
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static int is_digit_ch(char c)
{
    return (c >= '0' && c <= '9');
}

static void record_reset_isa(DijunBaroQnhRecord *rec)
{
    if (!rec) {
        return;
    }
    memset(rec, 0, sizeof(*rec));
    rec->qnh_hpa = DIJUN_BARO_ISA_HPA;
    rec->valid = 0;
}

static int is_valid_record(const DijunBaroQnhRecord *rec)
{
    if (!rec || !rec->valid) {
        return 0;
    }
    if (!isfinite(rec->qnh_hpa) ||
        rec->qnh_hpa < DIJUN_BARO_QNH_MIN_QNH_HPA ||
        rec->qnh_hpa > DIJUN_BARO_QNH_MAX_QNH_HPA) {
        return 0;
    }
    if (rec->utc_s <= 0LL) {
        return 0;
    }
    if (!isfinite(rec->ref_msl_m) ||
        rec->ref_msl_m < DIJUN_BARO_QNH_MIN_REF_MSL_M ||
        rec->ref_msl_m > DIJUN_BARO_QNH_MAX_REF_MSL_M) {
        return 0;
    }
    if (!isfinite(rec->ref_hpa) ||
        rec->ref_hpa < DIJUN_BARO_QNH_MIN_HPA ||
        rec->ref_hpa > DIJUN_BARO_QNH_MAX_HPA) {
        return 0;
    }
    if (!isfinite(rec->v_acc_m) || rec->v_acc_m < 0.0 || rec->v_acc_m > 1000.0) {
        return 0;
    }
    if (rec->sv_used > 255U) {
        return 0;
    }
    return 1;
}

double dijun_baro_qnh_calc_raw(double hpa, double ref_msl_m)
{
    if (!isfinite(hpa) || hpa < DIJUN_BARO_QNH_MIN_HPA || hpa > DIJUN_BARO_QNH_MAX_HPA) {
        return (double)NAN;
    }
    if (!isfinite(ref_msl_m) ||
        ref_msl_m < DIJUN_BARO_QNH_MIN_REF_MSL_M ||
        ref_msl_m > DIJUN_BARO_QNH_MAX_REF_MSL_M) {
        return (double)NAN;
    }
    double base = 1.0 - (ref_msl_m / DIJUN_BARO_SCALE_M);
    if (!isfinite(base) || base <= 0.0) {
        return (double)NAN;
    }
    double qnh = hpa * pow(base, -DIJUN_BARO_ALPHA);
    return isfinite(qnh) ? qnh : (double)NAN;
}

double dijun_baro_pressure_to_alt_m(double hpa, double qnh_hpa)
{
    if (!isfinite(hpa) || hpa < DIJUN_BARO_QNH_MIN_HPA || hpa > DIJUN_BARO_QNH_MAX_HPA) {
        return (double)NAN;
    }
    if (!isfinite(qnh_hpa) ||
        qnh_hpa < DIJUN_BARO_QNH_MIN_QNH_HPA ||
        qnh_hpa > DIJUN_BARO_QNH_MAX_QNH_HPA) {
        return (double)NAN;
    }
    double ratio = hpa / qnh_hpa;
    if (!isfinite(ratio) || ratio <= 0.0) {
        return (double)NAN;
    }
    double alt = DIJUN_BARO_SCALE_M * (1.0 - pow(ratio, DIJUN_BARO_INV_ALPHA));
    return isfinite(alt) ? alt : (double)NAN;
}

void dijun_baro_qnh_effective(const DijunBaroQnhRecord *rec,
                              int64_t now_utc_s,
                              double *out_qnh_eff_hpa,
                              double *out_vert_acc_m,
                              int *out_tier)
{
    double qnh_eff = DIJUN_BARO_ISA_HPA;
    double v_acc = DIJUN_BARO_QNH_VACC_ISA_M;
    int tier = DIJUN_BARO_QNH_TIER_ISA;

    if (rec && rec->valid &&
        isfinite(rec->qnh_hpa) &&
        rec->qnh_hpa >= DIJUN_BARO_QNH_MIN_QNH_HPA &&
        rec->qnh_hpa <= DIJUN_BARO_QNH_MAX_QNH_HPA &&
        rec->utc_s > 0LL &&
        now_utc_s >= rec->utc_s) {
        int64_t age_s = now_utc_s - rec->utc_s;
        if (age_s <= DIJUN_BARO_QNH_EXPIRE_MAX_S) {
            double age_h = (double)age_s / 3600.0;
            double w = exp2(-age_h / DIJUN_BARO_QNH_HALF_LIFE_H);
            double cand = w * rec->qnh_hpa + (1.0 - w) * DIJUN_BARO_ISA_HPA;
            if (isfinite(cand) &&
                cand >= DIJUN_BARO_QNH_MIN_QNH_HPA &&
                cand <= DIJUN_BARO_QNH_MAX_QNH_HPA) {
                qnh_eff = cand;
                if (age_s < DIJUN_BARO_QNH_FRESH_MAX_S) {
                    v_acc = DIJUN_BARO_QNH_VACC_FRESH_M;
                    tier = DIJUN_BARO_QNH_TIER_FRESH;
                } else {
                    v_acc = DIJUN_BARO_QNH_VACC_DECAY_M;
                    tier = DIJUN_BARO_QNH_TIER_DECAYING;
                }
            }
        }
    }

    if (out_qnh_eff_hpa) {
        *out_qnh_eff_hpa = qnh_eff;
    }
    if (out_vert_acc_m) {
        *out_vert_acc_m = v_acc;
    }
    if (out_tier) {
        *out_tier = tier;
    }
}

DijunBaroQnhStatus dijun_baro_qnh_resolve_msl(const DijunBaroQnhFix *fix,
                                              double *out_ref_msl_m,
                                              int *out_anchor_source)
{
    if (!fix || !out_ref_msl_m || !out_anchor_source) {
        return DIJUN_BARO_QNH_REJECT_INVALID_ARG;
    }
    *out_ref_msl_m = (double)NAN;
    *out_anchor_source = DIJUN_BARO_ANCHOR_NONE;

    if (fix->has_gga_msl && fix->gga_msl_age_ms <= DIJUN_BARO_QNH_GGA_MSL_MAX_AGE_MS) {
        if (!isfinite(fix->gga_msl_alt_m)) {
            return DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR;
        }
        *out_ref_msl_m = fix->gga_msl_alt_m;
        *out_anchor_source = DIJUN_BARO_ANCHOR_GGA_MSL;
        return DIJUN_BARO_QNH_OK_UPDATED;
    }

    if (fix->has_ellip_alt && isfinite(fix->ellip_alt_m)) {
        if (!fix->has_geoid_sep ||
            fix->geoid_age_ms > DIJUN_BARO_QNH_GEOID_MAX_AGE_MS ||
            !isfinite(fix->geoid_sep_m) ||
            fix->geoid_sep_m < DIJUN_BARO_QNH_MIN_GEOID_SEP_M ||
            fix->geoid_sep_m > DIJUN_BARO_QNH_MAX_GEOID_SEP_M) {
            /* Never poison QNH with raw WGS-84 ellipsoidal height. */
            return DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR;
        }
        double h_msl = fix->ellip_alt_m - fix->geoid_sep_m;
        if (!isfinite(h_msl)) {
            return DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR;
        }
        *out_ref_msl_m = h_msl;
        *out_anchor_source = DIJUN_BARO_ANCHOR_ELLIP_MINUS_GEOID;
        return DIJUN_BARO_QNH_OK_UPDATED;
    }

    return DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR;
}

int dijun_baro_qnh_ctx_init(DijunBaroQnhCtx *ctx, const char *persist_path)
{
    if (!ctx) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    record_reset_isa(&ctx->rec);
    if (pthread_mutex_init(&ctx->lock, NULL) != 0) {
        return -ENOMEM;
    }
    if (persist_path && persist_path[0] != '\0') {
        size_t n = strlen(persist_path);
        if (n >= sizeof(ctx->persist_path)) {
            pthread_mutex_destroy(&ctx->lock);
            return -ENAMETOOLONG;
        }
        memcpy(ctx->persist_path, persist_path, n + 1U);
    }
    ctx->initialized = 1;
    return 0;
}

void dijun_baro_qnh_ctx_destroy(DijunBaroQnhCtx *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    ctx->initialized = 0;
    pthread_mutex_destroy(&ctx->lock);
    memset(ctx, 0, sizeof(*ctx));
}

int dijun_baro_qnh_ctx_seed(DijunBaroQnhCtx *ctx, const DijunBaroQnhRecord *rec)
{
    if (!ctx || !ctx->initialized || !is_valid_record(rec)) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->rec = *rec;
    ctx->init_count = 0;
    ctx->init_last_utc_s = 0LL;
    ctx->jump_count = 0;
    ctx->jump_dir = 0;
    ctx->jump_last_utc_s = 0LL;
    ctx->has_persisted = 1;
    ctx->last_persist_qnh_hpa = rec->qnh_hpa;
    ctx->last_persist_utc_s = rec->utc_s;
    ctx->last_persist_mono_s = 0LL;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_baro_qnh_ctx_get_record(DijunBaroQnhCtx *ctx, DijunBaroQnhRecord *out)
{
    if (!ctx || !ctx->initialized || !out) {
        if (out) {
            record_reset_isa(out);
        }
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    *out = ctx->rec;
    pthread_mutex_unlock(&ctx->lock);
    return out->valid ? 0 : -ENOENT;
}

static DijunBaroQnhStatus push_baro_locked(DijunBaroQnhCtx *ctx,
                                           double hpa,
                                           int64_t baro_mono_s,
                                           double *out_slope_dpdt)
{
    if (out_slope_dpdt) {
        *out_slope_dpdt = 0.0;
    }
    if (!isfinite(hpa) || hpa < DIJUN_BARO_QNH_MIN_HPA || hpa > DIJUN_BARO_QNH_MAX_HPA) {
        return DIJUN_BARO_QNH_REJECT_BARO_INVALID;
    }
    if (baro_mono_s <= 0LL) {
        return DIJUN_BARO_QNH_REJECT_BARO_STALE;
    }

    if (ctx->slope_count > 0) {
        DijunBaroSlopePoint *last = &ctx->slope_pts[ctx->slope_count - 1];
        if (baro_mono_s < last->mono_s) {
            return DIJUN_BARO_QNH_REJECT_BARO_STALE;
        }
        if (baro_mono_s == last->mono_s) {
            if (fabs(hpa - last->hpa) > 0.01) {
                return DIJUN_BARO_QNH_REJECT_BARO_INVALID;
            }
            /* Unchanged barometer snapshot timestamp: evaluate existing 3-point window. */
        } else if ((baro_mono_s - last->mono_s) > DIJUN_BARO_QNH_SLOPE_MAX_GAP_S) {
            /* Long idle gap: reset window so we never mask a fresh elevator ride. */
            ctx->slope_pts[0].hpa = hpa;
            ctx->slope_pts[0].mono_s = baro_mono_s;
            ctx->slope_count = 1;
            return DIJUN_BARO_QNH_PENDING_SLOPE;
        } else if (ctx->slope_count < 3) {
            ctx->slope_pts[ctx->slope_count].hpa = hpa;
            ctx->slope_pts[ctx->slope_count].mono_s = baro_mono_s;
            ctx->slope_count++;
        } else {
            ctx->slope_pts[0] = ctx->slope_pts[1];
            ctx->slope_pts[1] = ctx->slope_pts[2];
            ctx->slope_pts[2].hpa = hpa;
            ctx->slope_pts[2].mono_s = baro_mono_s;
        }
    } else {
        ctx->slope_pts[0].hpa = hpa;
        ctx->slope_pts[0].mono_s = baro_mono_s;
        ctx->slope_count = 1;
        return DIJUN_BARO_QNH_PENDING_SLOPE;
    }

    if (ctx->slope_count < 3) {
        return DIJUN_BARO_QNH_PENDING_SLOPE;
    }

    int64_t span_s = ctx->slope_pts[2].mono_s - ctx->slope_pts[0].mono_s;
    if (span_s < DIJUN_BARO_QNH_SLOPE_MIN_SPAN_S) {
        return DIJUN_BARO_QNH_PENDING_SLOPE;
    }

    double p0 = ctx->slope_pts[0].hpa;
    double p1 = ctx->slope_pts[1].hpa;
    double p2 = ctx->slope_pts[2].hpa;
    double max_excursion = fabs(p2 - p0);
    double d10 = fabs(p1 - p0);
    double d21 = fabs(p2 - p1);
    if (d10 > max_excursion) {
        max_excursion = d10;
    }
    if (d21 > max_excursion) {
        max_excursion = d21;
    }
    double slope = max_excursion / (double)span_s;

    int64_t dt10 = ctx->slope_pts[1].mono_s - ctx->slope_pts[0].mono_s;
    if (dt10 > 0LL) {
        double s10 = d10 / (double)dt10;
        if (s10 > slope) {
            slope = s10;
        }
    }
    int64_t dt21 = ctx->slope_pts[2].mono_s - ctx->slope_pts[1].mono_s;
    if (dt21 > 0LL) {
        double s21 = d21 / (double)dt21;
        if (s21 > slope) {
            slope = s21;
        }
    }

    if (out_slope_dpdt) {
        *out_slope_dpdt = slope;
    }
    if (!isfinite(slope) || slope > (DIJUN_BARO_QNH_SLOPE_MAX_DPDT + 1e-9)) {
        return DIJUN_BARO_QNH_REJECT_BARO_SLOPE;
    }
    return DIJUN_BARO_QNH_OK_UPDATED;
}

DijunBaroQnhStatus dijun_baro_qnh_push_baro(DijunBaroQnhCtx *ctx,
                                            double hpa,
                                            int64_t baro_mono_s,
                                            double *out_slope_dpdt)
{
    if (!ctx || !ctx->initialized) {
        return DIJUN_BARO_QNH_REJECT_INVALID_ARG;
    }
    pthread_mutex_lock(&ctx->lock);
    DijunBaroQnhStatus rc = push_baro_locked(ctx, hpa, baro_mono_s, out_slope_dpdt);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

static int is_path_valid(const char *path)
{
    if (!path || path[0] == '\0') {
        return 0;
    }
    size_t n = strlen(path);
    return (n > 0U && n < DIJUN_BARO_QNH_PATH_CAP);
}

static int write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

static int fsync_parent_dir(const char *path)
{
    char dir_buf[DIJUN_BARO_QNH_PATH_CAP];
    const char *slash = strrchr(path, '/');
    if (!slash) {
        dir_buf[0] = '.';
        dir_buf[1] = '\0';
    } else if (slash == path) {
        dir_buf[0] = '/';
        dir_buf[1] = '\0';
    } else {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_buf)) {
            return -ENAMETOOLONG;
        }
        memcpy(dir_buf, path, dlen);
        dir_buf[dlen] = '\0';
    }

    int dfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return (errno == EINVAL || errno == EROFS || errno == ELOOP) ? 0 : -errno;
    }
    int frc = fsync(dfd);
    int ferr = errno;
    close(dfd);
    if (frc != 0 && ferr != EINVAL && ferr != EROFS && ferr != EBADF) {
        return -ferr;
    }
    return 0;
}

int dijun_baro_qnh_format_json(const DijunBaroQnhRecord *rec, char *out, size_t cap)
{
    if (!out || cap < 64U || !is_valid_record(rec)) {
        return -EINVAL;
    }
    int n = snprintf(out, cap,
                     "{\"qnh_hpa\":%.2f,\"ref_msl_m\":%.1f,\"ref_hpa\":%.2f,"
                     "\"utc_s\":%lld,\"v_acc_m\":%.1f,\"sv_used\":%u,\"samples\":%u}\n",
                     rec->qnh_hpa, rec->ref_msl_m, rec->ref_hpa,
                     (long long)rec->utc_s, rec->v_acc_m,
                     (unsigned)rec->sv_used, (unsigned)rec->samples);
    if (n <= 0 || (size_t)n >= cap) {
        return -ENOSPC;
    }
    return n;
}

int dijun_baro_qnh_save(const char *path, const DijunBaroQnhRecord *rec)
{
    if (!is_path_valid(path) || !is_valid_record(rec)) {
        return -EINVAL;
    }

    /* Refuse to clobber a symlink destination. */
    struct stat dst_st;
    if (lstat(path, &dst_st) == 0 && S_ISLNK(dst_st.st_mode)) {
        return -ELOOP;
    }

    char payload[256];
    int plen = dijun_baro_qnh_format_json(rec, payload, sizeof(payload));
    if (plen <= 0) {
        return plen;
    }

    char tmp_path[DIJUN_BARO_QNH_PATH_CAP + 48U];
    int tfd = -1;
    int open_err = EEXIST;
    for (unsigned tries = 0U; tries < 8U; ++tries) {
        uint32_t seq = atomic_fetch_add_explicit(&g_tmp_seq, 1U, memory_order_relaxed) + 1U;
        int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u",
                          path, (long)getpid(), (unsigned)seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
            return -ENAMETOOLONG;
        }
        /* Create with mode 0644 directly; never call fchmod/chmod. */
        tfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (tfd >= 0) {
            break;
        }
        open_err = errno;
        if (open_err != EEXIST) {
            return -open_err;
        }
    }
    if (tfd < 0) {
        return -open_err;
    }

    int rc = write_all(tfd, payload, (size_t)plen);
    if (rc == 0) {
        if (fsync(tfd) != 0) {
            rc = -errno;
        }
    }
    if (close(tfd) != 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlink(tmp_path);
        return rc;
    }

    /* Recheck destination immediately prior to atomic rename. */
    if (lstat(path, &dst_st) == 0 && S_ISLNK(dst_st.st_mode)) {
        (void)unlink(tmp_path);
        return -ELOOP;
    }
    if (rename(tmp_path, path) != 0) {
        int rerr = errno;
        (void)unlink(tmp_path);
        return -rerr;
    }
    return fsync_parent_dir(path);
}

static void skip_json_ws(const char **pp, const char *end)
{
    while (*pp < end && is_jws(**pp)) {
        (*pp)++;
    }
}

static int parse_json_string_token(const char **pp, const char *end,
                                   char *out, size_t cap, int *out_truncated)
{
    if (out_truncated) {
        *out_truncated = 0;
    }
    if (out && cap == 0U) {
        return -ENOSPC;
    }
    const char *p = *pp;
    if (p >= end || *p != '"') {
        return -EBADMSG;
    }
    p++;
    size_t out_len = 0U;
    int truncated = 0;
    while (p < end && *p != '"') {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x20U) {
            return -EBADMSG;
        }
        if (*p == '\\') {
            p++;
            if (p >= end) {
                return -EBADMSG;
            }
            char esc = *p;
            char decoded = '\0';
            if (esc == '"' || esc == '\\' || esc == '/') {
                decoded = esc;
            } else if (esc == 'b') {
                decoded = '\b';
            } else if (esc == 'f') {
                decoded = '\f';
            } else if (esc == 'n') {
                decoded = '\n';
            } else if (esc == 'r') {
                decoded = '\r';
            } else if (esc == 't') {
                decoded = '\t';
            } else if (esc == 'u') {
                if ((size_t)(end - p) < 5U) {
                    return -EBADMSG;
                }
                p++;
                for (int i = 0; i < 4; ++i) {
                    char h = p[i];
                    int ok = is_digit_ch(h) || (h >= 'a' && h <= 'f') || (h >= 'A' && h <= 'F');
                    if (!ok) {
                        return -EBADMSG;
                    }
                }
                if (out) {
                    if (out_len + 1U < cap) {
                        out[out_len++] = '?';
                    } else {
                        truncated = 1;
                    }
                }
                p += 4;
                continue;
            } else {
                return -EBADMSG;
            }
            if (out) {
                if (out_len + 1U < cap) {
                    out[out_len++] = decoded;
                } else {
                    truncated = 1;
                }
            }
            p++;
            continue;
        }
        if (out) {
            if (out_len + 1U < cap) {
                out[out_len++] = *p;
            } else {
                truncated = 1;
            }
        }
        p++;
    }
    if (p >= end || *p != '"') {
        return -EBADMSG;
    }
    if (out) {
        out[out_len] = '\0';
    }
    if (out_truncated) {
        *out_truncated = truncated;
    }
    *pp = p + 1;
    return 0;
}

/* Validate RFC 8259 JSON number grammar strictly (rejects NaN, Inf, hex, leading +, 01). */
static int scan_json_number_token(const char **pp, const char *end,
                                  char *tok, size_t tok_cap, int *out_is_int)
{
    const char *start = *pp;
    const char *p = start;
    int is_int = 1;

    if (p < end && *p == '-') {
        p++;
    }
    if (p >= end) {
        return -EBADMSG;
    }
    if (*p == '0') {
        p++;
        if (p < end && is_digit_ch(*p)) {
            return -EBADMSG;
        }
    } else if (*p >= '1' && *p <= '9') {
        while (p < end && is_digit_ch(*p)) {
            p++;
        }
    } else {
        return -EBADMSG;
    }
    if (p < end && *p == '.') {
        is_int = 0;
        p++;
        if (p >= end || !is_digit_ch(*p)) {
            return -EBADMSG;
        }
        while (p < end && is_digit_ch(*p)) {
            p++;
        }
    }
    if (p < end && (*p == 'e' || *p == 'E')) {
        is_int = 0;
        p++;
        if (p < end && (*p == '+' || *p == '-')) {
            p++;
        }
        if (p >= end || !is_digit_ch(*p)) {
            return -EBADMSG;
        }
        while (p < end && is_digit_ch(*p)) {
            p++;
        }
    }

    size_t len = (size_t)(p - start);
    if (len == 0U || len >= tok_cap) {
        return -EBADMSG;
    }
    memcpy(tok, start, len);
    tok[len] = '\0';
    *pp = p;
    if (out_is_int) {
        *out_is_int = is_int;
    }
    return 0;
}

static int parse_json_double(const char **pp, const char *end, double *out_val)
{
    char tok[64];
    int is_int = 0;
    int rc = scan_json_number_token(pp, end, tok, sizeof(tok), &is_int);
    if (rc != 0) {
        return rc;
    }
    (void)is_int;
    errno = 0;
    char *ep = NULL;
    double v = strtod(tok, &ep);
    if (ep == tok || *ep != '\0' || !isfinite(v)) {
        return -EBADMSG;
    }
    *out_val = v;
    return 0;
}

static int parse_json_int64(const char **pp, const char *end, int64_t *out_val)
{
    char tok[64];
    int is_int = 0;
    int rc = scan_json_number_token(pp, end, tok, sizeof(tok), &is_int);
    if (rc != 0 || !is_int) {
        return -EBADMSG;
    }
    errno = 0;
    char *ep = NULL;
    long long v = strtoll(tok, &ep, 10);
    if (errno == ERANGE || ep == tok || *ep != '\0') {
        return -EBADMSG;
    }
    *out_val = (int64_t)v;
    return 0;
}

static int skip_json_unknown_value(const char **pp, const char *end, int depth)
{
    if (depth > 8 || *pp >= end) {
        return -EBADMSG;
    }
    skip_json_ws(pp, end);
    if (*pp >= end) {
        return -EBADMSG;
    }
    char c = **pp;
    if (c == '"') {
        return parse_json_string_token(pp, end, NULL, 0U, NULL);
    }
    if (c == '-' || is_digit_ch(c)) {
        char tok[64];
        return scan_json_number_token(pp, end, tok, sizeof(tok), NULL);
    }
    if (c == 't' && (size_t)(end - *pp) >= 4U && memcmp(*pp, "true", 4U) == 0) {
        *pp += 4;
        return 0;
    }
    if (c == 'f' && (size_t)(end - *pp) >= 5U && memcmp(*pp, "false", 5U) == 0) {
        *pp += 5;
        return 0;
    }
    if (c == 'n' && (size_t)(end - *pp) >= 4U && memcmp(*pp, "null", 4U) == 0) {
        *pp += 4;
        return 0;
    }
    if (c == '[') {
        (*pp)++;
        skip_json_ws(pp, end);
        if (*pp < end && **pp == ']') {
            (*pp)++;
            return 0;
        }
        for (;;) {
            int rc = skip_json_unknown_value(pp, end, depth + 1);
            if (rc != 0) {
                return rc;
            }
            skip_json_ws(pp, end);
            if (*pp >= end) {
                return -EBADMSG;
            }
            if (**pp == ',') {
                (*pp)++;
                continue;
            }
            if (**pp == ']') {
                (*pp)++;
                return 0;
            }
            return -EBADMSG;
        }
    }
    if (c == '{') {
        (*pp)++;
        skip_json_ws(pp, end);
        if (*pp < end && **pp == '}') {
            (*pp)++;
            return 0;
        }
        for (;;) {
            skip_json_ws(pp, end);
            int rc = parse_json_string_token(pp, end, NULL, 0U, NULL);
            if (rc != 0) {
                return rc;
            }
            skip_json_ws(pp, end);
            if (*pp >= end || **pp != ':') {
                return -EBADMSG;
            }
            (*pp)++;
            rc = skip_json_unknown_value(pp, end, depth + 1);
            if (rc != 0) {
                return rc;
            }
            skip_json_ws(pp, end);
            if (*pp >= end) {
                return -EBADMSG;
            }
            if (**pp == ',') {
                (*pp)++;
                continue;
            }
            if (**pp == '}') {
                (*pp)++;
                return 0;
            }
            return -EBADMSG;
        }
    }
    return -EBADMSG;
}

int dijun_baro_qnh_parse_json(const char *buf, size_t len, DijunBaroQnhRecord *out)
{
    if (!out) {
        return -EINVAL;
    }
    record_reset_isa(out);
    if (!buf || len == 0U || len > DIJUN_BARO_QNH_MAX_JSON_BYTES) {
        return -EBADMSG;
    }

    const char *p = buf;
    const char *end = buf + len;
    if (len >= 3U &&
        (unsigned char)p[0] == 0xEFU &&
        (unsigned char)p[1] == 0xBBU &&
        (unsigned char)p[2] == 0xBFU) {
        p += 3;
    }
    /* Reject embedded NUL bytes inside buffer. */
    if (memchr(p, '\0', (size_t)(end - p)) != NULL) {
        return -EBADMSG;
    }

    skip_json_ws(&p, end);
    if (p >= end || *p != '{') {
        return -EBADMSG;
    }
    p++;
    skip_json_ws(&p, end);
    if (p >= end || *p == '}') {
        return -EBADMSG;
    }

    DijunBaroQnhRecord rec;
    memset(&rec, 0, sizeof(rec));
    unsigned seen_mask = 0U;
    enum {
        SEEN_QNH     = 1U << 0,
        SEEN_REF_MSL = 1U << 1,
        SEEN_REF_HPA = 1U << 2,
        SEEN_UTC     = 1U << 3,
        SEEN_VACC    = 1U << 4,
        SEEN_SV      = 1U << 5,
        SEEN_SAMPLES = 1U << 6
    };

    for (;;) {
        skip_json_ws(&p, end);
        char key[48];
        int key_truncated = 0;
        int rc = parse_json_string_token(&p, end, key, sizeof(key), &key_truncated);
        if (rc != 0) {
            return rc;
        }
        skip_json_ws(&p, end);
        if (p >= end || *p != ':') {
            return -EBADMSG;
        }
        p++;
        skip_json_ws(&p, end);

        if (key_truncated) {
            rc = skip_json_unknown_value(&p, end, 0);
            if (rc != 0) {
                return rc;
            }
        } else if (strcmp(key, "qnh_hpa") == 0) {
            if (seen_mask & SEEN_QNH) {
                return -EBADMSG;
            }
            rc = parse_json_double(&p, end, &rec.qnh_hpa);
            if (rc != 0 ||
                rec.qnh_hpa < DIJUN_BARO_QNH_MIN_QNH_HPA ||
                rec.qnh_hpa > DIJUN_BARO_QNH_MAX_QNH_HPA) {
                return -EBADMSG;
            }
            seen_mask |= SEEN_QNH;
        } else if (strcmp(key, "ref_msl_m") == 0) {
            if (seen_mask & SEEN_REF_MSL) {
                return -EBADMSG;
            }
            rc = parse_json_double(&p, end, &rec.ref_msl_m);
            if (rc != 0 ||
                rec.ref_msl_m < DIJUN_BARO_QNH_MIN_REF_MSL_M ||
                rec.ref_msl_m > DIJUN_BARO_QNH_MAX_REF_MSL_M) {
                return -EBADMSG;
            }
            seen_mask |= SEEN_REF_MSL;
        } else if (strcmp(key, "ref_hpa") == 0) {
            if (seen_mask & SEEN_REF_HPA) {
                return -EBADMSG;
            }
            rc = parse_json_double(&p, end, &rec.ref_hpa);
            if (rc != 0 ||
                rec.ref_hpa < DIJUN_BARO_QNH_MIN_HPA ||
                rec.ref_hpa > DIJUN_BARO_QNH_MAX_HPA) {
                return -EBADMSG;
            }
            seen_mask |= SEEN_REF_HPA;
        } else if (strcmp(key, "utc_s") == 0) {
            if (seen_mask & SEEN_UTC) {
                return -EBADMSG;
            }
            rc = parse_json_int64(&p, end, &rec.utc_s);
            if (rc != 0 || rec.utc_s <= 0LL) {
                return -EBADMSG;
            }
            seen_mask |= SEEN_UTC;
        } else if (strcmp(key, "v_acc_m") == 0) {
            if (seen_mask & SEEN_VACC) {
                return -EBADMSG;
            }
            rc = parse_json_double(&p, end, &rec.v_acc_m);
            if (rc != 0 || rec.v_acc_m < 0.0 || rec.v_acc_m > 1000.0) {
                return -EBADMSG;
            }
            seen_mask |= SEEN_VACC;
        } else if (strcmp(key, "sv_used") == 0) {
            if (seen_mask & SEEN_SV) {
                return -EBADMSG;
            }
            int64_t sv = 0;
            rc = parse_json_int64(&p, end, &sv);
            if (rc != 0 || sv < 0 || sv > 255) {
                return -EBADMSG;
            }
            rec.sv_used = (uint32_t)sv;
            seen_mask |= SEEN_SV;
        } else if (strcmp(key, "samples") == 0) {
            if (seen_mask & SEEN_SAMPLES) {
                return -EBADMSG;
            }
            int64_t sm = 0;
            rc = parse_json_int64(&p, end, &sm);
            if (rc != 0 || sm < 0 || sm > 1000000000LL) {
                return -EBADMSG;
            }
            rec.samples = (uint32_t)sm;
            seen_mask |= SEEN_SAMPLES;
        } else {
            rc = skip_json_unknown_value(&p, end, 0);
            if (rc != 0) {
                return rc;
            }
        }

        skip_json_ws(&p, end);
        if (p >= end) {
            return -EBADMSG;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p++;
            break;
        }
        return -EBADMSG;
    }

    skip_json_ws(&p, end);
    if (p != end) {
        return -EBADMSG;
    }
    if ((seen_mask & (SEEN_QNH | SEEN_UTC)) != (SEEN_QNH | SEEN_UTC)) {
        return -EBADMSG;
    }
    if (!(seen_mask & SEEN_REF_HPA)) {
        rec.ref_hpa = DIJUN_BARO_ISA_HPA;
    }
    rec.valid = 1;
    *out = rec;
    return 0;
}

static int read_reg_file_bounded(const char *path, char *buf, size_t max_bytes, size_t *out_len)
{
    if (!is_path_valid(path) || !buf || max_bytes == 0U || !out_len) {
        return -EINVAL;
    }
    *out_len = 0U;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -EBADMSG;
    }

    size_t total = 0U;
    while (total < max_bytes) {
        ssize_t n = read(fd, buf + total, max_bytes - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (total == max_bytes) {
        char extra = 0;
        ssize_t n = read(fd, &extra, 1U);
        if (n > 0) {
            close(fd);
            return -EFBIG;
        }
        if (n < 0 && errno != EINTR) {
            int err = errno;
            close(fd);
            return -err;
        }
    }
    close(fd);
    buf[total] = '\0';
    *out_len = total;
    return (total > 0U) ? 0 : -EBADMSG;
}

int dijun_baro_qnh_load(const char *path, DijunBaroQnhRecord *out)
{
    if (!out) {
        return -EINVAL;
    }
    record_reset_isa(out);
    if (!is_path_valid(path)) {
        return -EINVAL;
    }
    char buf[DIJUN_BARO_QNH_MAX_JSON_BYTES + 1U];
    size_t len = 0U;
    int rc = read_reg_file_bounded(path, buf, DIJUN_BARO_QNH_MAX_JSON_BYTES, &len);
    if (rc != 0) {
        return rc;
    }
    return dijun_baro_qnh_parse_json(buf, len, out);
}

static int parse_csv_double(const char **pp, const char *end, double *out_val)
{
    const char *p = *pp;
    while (p < end && is_hws(*p)) {
        p++;
    }
    const char *start = p;
    while (p < end && !is_hws(*p) && *p != ',' && *p != '\r' && *p != '\n' && *p != '#' && *p != ';') {
        p++;
    }
    size_t len = (size_t)(p - start);
    if (len == 0U || len >= 64U) {
        return -EBADMSG;
    }
    char tok[64];
    memcpy(tok, start, len);
    tok[len] = '\0';
    char *ep = NULL;
    double v = strtod(tok, &ep);
    if (ep == tok || *ep != '\0' || !isfinite(v)) {
        return -EBADMSG;
    }
    while (p < end && is_hws(*p)) {
        p++;
    }
    *pp = p;
    *out_val = v;
    return 0;
}

static int parse_csv_int64(const char **pp, const char *end, int64_t *out_val)
{
    const char *p = *pp;
    while (p < end && is_hws(*p)) {
        p++;
    }
    const char *start = p;
    while (p < end && !is_hws(*p) && *p != ',' && *p != '\r' && *p != '\n' && *p != '#' && *p != ';') {
        p++;
    }
    size_t len = (size_t)(p - start);
    if (len == 0U || len >= 32U) {
        return -EBADMSG;
    }
    char tok[32];
    memcpy(tok, start, len);
    tok[len] = '\0';
    errno = 0;
    char *ep = NULL;
    long long v = strtoll(tok, &ep, 10);
    if (errno == ERANGE || ep == tok || *ep != '\0') {
        return -EBADMSG;
    }
    while (p < end && is_hws(*p)) {
        p++;
    }
    *pp = p;
    *out_val = (int64_t)v;
    return 0;
}

int dijun_baro_parse_alt_snapshot(const char *buf, size_t len, DijunBaroSnapshot *out)
{
    if (!out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (!buf || len == 0U || len > DIJUN_BARO_ALT_MAX_FILE_BYTES) {
        return -EBADMSG;
    }

    const char *p = buf;
    const char *end = buf + len;
    if (len >= 3U &&
        (unsigned char)p[0] == 0xEFU &&
        (unsigned char)p[1] == 0xBBU &&
        (unsigned char)p[2] == 0xBFU) {
        p += 3;
    }
    if (memchr(p, '\0', (size_t)(end - p)) != NULL) {
        return -EBADMSG;
    }

    while (p < end) {
        while (p < end && is_hws(*p)) {
            p++;
        }
        if (p >= end) {
            break;
        }
        if (*p == '#' || *p == ';') {
            while (p < end && *p != '\n') {
                p++;
            }
            continue;
        }
        if (*p == '\r' || *p == '\n') {
            p++;
            continue;
        }

        double hpa = 0.0;
        double isa_alt_m = 0.0;
        int64_t mono_s = 0LL;

        if (parse_csv_double(&p, end, &hpa) != 0) {
            return -EBADMSG;
        }
        if (p >= end || *p != ',') {
            return -EBADMSG;
        }
        p++;
        if (parse_csv_double(&p, end, &isa_alt_m) != 0) {
            return -EBADMSG;
        }
        if (p >= end || *p != ',') {
            return -EBADMSG;
        }
        p++;
        if (parse_csv_int64(&p, end, &mono_s) != 0) {
            return -EBADMSG;
        }
        if (p < end && *p != '\r' && *p != '\n' && *p != '#' && *p != ';') {
            return -EBADMSG;
        }

        if (hpa < DIJUN_BARO_QNH_MIN_HPA || hpa > DIJUN_BARO_QNH_MAX_HPA) {
            return -ERANGE;
        }
        if (isa_alt_m < -1000.0 || isa_alt_m > 10000.0) {
            return -ERANGE;
        }
        if (mono_s <= 0LL) {
            return -EBADMSG;
        }

        out->hpa = hpa;
        out->isa_alt_m = isa_alt_m;
        out->mono_s = mono_s;
        out->valid = 1;
        return 0;
    }
    return -EBADMSG;
}

int dijun_baro_read_alt_file(const char *path,
                             int64_t now_mono_s,
                             int64_t max_age_s,
                             DijunBaroSnapshot *out)
{
    if (!out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    if (!is_path_valid(path)) {
        return -EINVAL;
    }
    char buf[DIJUN_BARO_ALT_MAX_FILE_BYTES + 1U];
    size_t len = 0U;
    int rc = read_reg_file_bounded(path, buf, DIJUN_BARO_ALT_MAX_FILE_BYTES, &len);
    if (rc != 0) {
        return rc;
    }
    rc = dijun_baro_parse_alt_snapshot(buf, len, out);
    if (rc != 0) {
        return rc;
    }
    if (max_age_s > 0LL) {
        if (now_mono_s <= 0LL || now_mono_s < out->mono_s ||
            (now_mono_s - out->mono_s) > max_age_s) {
            memset(out, 0, sizeof(*out));
            return -ESTALE;
        }
    }
    return 0;
}

static DijunBaroQnhStatus update_locked(DijunBaroQnhCtx *ctx,
                                        const DijunBaroQnhFix *fix,
                                        DijunBaroQnhUpdateInfo *info)
{
    memset(info, 0, sizeof(*info));
    info->qnh_hpa = ctx->rec.valid ? ctx->rec.qnh_hpa : DIJUN_BARO_ISA_HPA;
    info->slope_count = ctx->slope_count;
    info->init_count = ctx->init_count;
    info->jump_count = ctx->jump_count;

    if (!fix || fix->now_utc_s <= 0LL || fix->now_mono_s <= 0LL) {
        info->status = DIJUN_BARO_QNH_REJECT_INVALID_ARG;
        return info->status;
    }

    /* Gate 1: Real hardware fix, SV count, horizontal/vertical accuracy, MSL anchor. */
    if (!fix->is_hw_fix) {
        info->status = DIJUN_BARO_QNH_REJECT_NOT_HW_FIX;
        return info->status;
    }
    if (fix->sv_used < DIJUN_BARO_QNH_MIN_SV_USED) {
        info->status = DIJUN_BARO_QNH_REJECT_LOW_SV;
        return info->status;
    }
    if (!isfinite(fix->v_acc_m) || fix->v_acc_m < 0.0 ||
        fix->v_acc_m > DIJUN_BARO_QNH_MAX_VACC_M ||
        !isfinite(fix->h_acc_m) || fix->h_acc_m < 0.0 ||
        fix->h_acc_m > DIJUN_BARO_QNH_MAX_HACC_M) {
        info->status = DIJUN_BARO_QNH_REJECT_HIGH_ACC;
        return info->status;
    }

    double ref_msl_m = 0.0;
    int anchor_src = DIJUN_BARO_ANCHOR_NONE;
    DijunBaroQnhStatus msl_rc = dijun_baro_qnh_resolve_msl(fix, &ref_msl_m, &anchor_src);
    if (msl_rc != DIJUN_BARO_QNH_OK_UPDATED) {
        info->status = msl_rc;
        return info->status;
    }
    info->anchor_source = anchor_src;
    info->ref_msl_m = ref_msl_m;

    if (!isfinite(ref_msl_m) ||
        ref_msl_m < DIJUN_BARO_QNH_MIN_REF_MSL_M ||
        ref_msl_m > DIJUN_BARO_QNH_MAX_REF_MSL_M) {
        info->status = DIJUN_BARO_QNH_REJECT_ALT_RANGE;
        return info->status;
    }

    /* Gate 2: Low-dynamic speed gate. */
    if (fix->has_speed) {
        if (!isfinite(fix->speed_mps) || fix->speed_mps < 0.0 ||
            fix->speed_mps > DIJUN_BARO_QNH_MAX_SPEED_MPS) {
            info->status = DIJUN_BARO_QNH_REJECT_HIGH_SPEED;
            return info->status;
        }
    }

    /* Gate 3: Baro pressure validity, freshness <= 10 s, and 3-point elevator slope. */
    if (!isfinite(fix->baro_hpa) ||
        fix->baro_hpa < DIJUN_BARO_QNH_MIN_HPA ||
        fix->baro_hpa > DIJUN_BARO_QNH_MAX_HPA) {
        info->status = DIJUN_BARO_QNH_REJECT_BARO_INVALID;
        return info->status;
    }
    if (fix->baro_mono_s <= 0LL ||
        fix->now_mono_s < fix->baro_mono_s ||
        (fix->now_mono_s - fix->baro_mono_s) > DIJUN_BARO_QNH_MAX_BARO_AGE_S) {
        info->status = DIJUN_BARO_QNH_REJECT_BARO_STALE;
        return info->status;
    }

    double slope_dpdt = 0.0;
    DijunBaroQnhStatus slope_rc = push_baro_locked(ctx, fix->baro_hpa,
                                                   fix->baro_mono_s, &slope_dpdt);
    info->slope_count = ctx->slope_count;
    info->slope_dpdt_hpas = slope_dpdt;
    if (slope_rc != DIJUN_BARO_QNH_OK_UPDATED) {
        info->status = slope_rc;
        return info->status;
    }

    /* Gate 4: Meteorological physical QNH bound [950.0, 1065.0] hPa. */
    double qnh_raw = dijun_baro_qnh_calc_raw(fix->baro_hpa, ref_msl_m);
    if (!isfinite(qnh_raw) ||
        qnh_raw < DIJUN_BARO_QNH_MIN_QNH_HPA ||
        qnh_raw > DIJUN_BARO_QNH_MAX_QNH_HPA) {
        info->status = DIJUN_BARO_QNH_REJECT_QNH_RANGE;
        return info->status;
    }
    info->qnh_raw_hpa = qnh_raw;

    /* Gate 5: Cold-start / >12h 3-frame median init, Huber-EMA, and 3-frame jump gate. */
    int need_init = 0;
    if (!ctx->rec.valid || ctx->rec.utc_s <= 0LL) {
        need_init = 1;
    } else if (fix->now_utc_s < ctx->rec.utc_s ||
               (fix->now_utc_s - ctx->rec.utc_s) > DIJUN_BARO_QNH_REINIT_AGE_S) {
        need_init = 1;
    }

    DijunBaroQnhStatus out_status = DIJUN_BARO_QNH_OK_UPDATED;
    if (need_init) {
        ctx->jump_count = 0;
        ctx->jump_dir = 0;
        ctx->jump_last_utc_s = 0LL;

        if (ctx->init_count > 0 &&
            (fix->now_utc_s < ctx->init_last_utc_s ||
             (fix->now_utc_s - ctx->init_last_utc_s) > DIJUN_BARO_QNH_REINIT_AGE_S)) {
            ctx->init_count = 0;
        }
        ctx->init_buf[ctx->init_count++] = qnh_raw;
        ctx->init_last_utc_s = fix->now_utc_s;
        info->init_count = ctx->init_count;
        if (ctx->init_count < 3) {
            info->status = DIJUN_BARO_QNH_PENDING_INIT;
            return info->status;
        }

        double med = median3(ctx->init_buf[0], ctx->init_buf[1], ctx->init_buf[2]);
        med = clamp_d(med, DIJUN_BARO_QNH_MIN_QNH_HPA, DIJUN_BARO_QNH_MAX_QNH_HPA);
        ctx->rec.qnh_hpa = med;
        ctx->rec.ref_msl_m = ref_msl_m;
        ctx->rec.ref_hpa = fix->baro_hpa;
        ctx->rec.utc_s = fix->now_utc_s;
        ctx->rec.v_acc_m = fix->v_acc_m;
        ctx->rec.sv_used = fix->sv_used;
        ctx->rec.samples = 3U;
        ctx->rec.valid = 1;
        ctx->init_count = 0;
        ctx->init_last_utc_s = 0LL;
        info->init_count = 0;
        info->qnh_hpa = med;
        out_status = DIJUN_BARO_QNH_OK_INITIALIZED;
    } else {
        double delta = qnh_raw - ctx->rec.qnh_hpa;
        info->delta_hpa = delta;

        if (fabs(delta) > DIJUN_BARO_QNH_JUMP_THRESH_HPA) {
            int dir = (delta > 0.0) ? 1 : -1;
            if (ctx->jump_count > 0 && ctx->jump_dir == dir &&
                fix->now_utc_s >= ctx->jump_last_utc_s &&
                (fix->now_utc_s - ctx->jump_last_utc_s) <= DIJUN_BARO_QNH_REINIT_AGE_S) {
                ctx->jump_buf[ctx->jump_count++] = qnh_raw;
            } else {
                ctx->jump_dir = dir;
                ctx->jump_count = 1;
                ctx->jump_buf[0] = qnh_raw;
            }
            ctx->jump_last_utc_s = fix->now_utc_s;
            info->jump_count = ctx->jump_count;
            if (ctx->jump_count < 3) {
                info->status = DIJUN_BARO_QNH_PENDING_JUMP;
                return info->status;
            }

            double med = median3(ctx->jump_buf[0], ctx->jump_buf[1], ctx->jump_buf[2]);
            med = clamp_d(med, DIJUN_BARO_QNH_MIN_QNH_HPA, DIJUN_BARO_QNH_MAX_QNH_HPA);
            ctx->rec.qnh_hpa = med;
            ctx->rec.ref_msl_m = ref_msl_m;
            ctx->rec.ref_hpa = fix->baro_hpa;
            ctx->rec.utc_s = fix->now_utc_s;
            ctx->rec.v_acc_m = fix->v_acc_m;
            ctx->rec.sv_used = fix->sv_used;
            ctx->rec.samples += 3U;
            ctx->rec.valid = 1;
            ctx->jump_count = 0;
            ctx->jump_dir = 0;
            ctx->jump_last_utc_s = 0LL;
            info->jump_count = 0;
            info->qnh_hpa = med;
            out_status = DIJUN_BARO_QNH_OK_JUMP_ACCEPTED;
        } else {
            ctx->jump_count = 0;
            ctx->jump_dir = 0;
            ctx->jump_last_utc_s = 0LL;
            info->jump_count = 0;

            double huber = clamp_d(delta,
                                   -DIJUN_BARO_QNH_HUBER_CLAMP_HPA,
                                   DIJUN_BARO_QNH_HUBER_CLAMP_HPA);
            double next_qnh = ctx->rec.qnh_hpa + DIJUN_BARO_QNH_EMA_ALPHA * huber;
            next_qnh = clamp_d(next_qnh, DIJUN_BARO_QNH_MIN_QNH_HPA, DIJUN_BARO_QNH_MAX_QNH_HPA);

            ctx->rec.qnh_hpa = next_qnh;
            ctx->rec.ref_msl_m = ref_msl_m;
            ctx->rec.ref_hpa = fix->baro_hpa;
            ctx->rec.utc_s = fix->now_utc_s;
            ctx->rec.v_acc_m = fix->v_acc_m;
            ctx->rec.sv_used = fix->sv_used;
            ctx->rec.samples += 1U;
            ctx->rec.valid = 1;
            info->qnh_hpa = next_qnh;
            out_status = DIJUN_BARO_QNH_OK_UPDATED;
        }
    }

    /* Gate 6: Atomic persistence with >= 30 s or |dQNH| >= 0.25 hPa throttle. */
    if (ctx->persist_path[0] != '\0') {
        int should_persist = 0;
        if (!ctx->has_persisted || out_status == DIJUN_BARO_QNH_OK_INITIALIZED) {
            should_persist = 1;
        } else if (fabs(ctx->rec.qnh_hpa - ctx->last_persist_qnh_hpa) >=
                   DIJUN_BARO_QNH_PERSIST_MIN_DELTA) {
            should_persist = 1;
        } else if (ctx->last_persist_mono_s > 0LL &&
                   fix->now_mono_s >= ctx->last_persist_mono_s &&
                   (fix->now_mono_s - ctx->last_persist_mono_s) >= DIJUN_BARO_QNH_PERSIST_MIN_S) {
            should_persist = 1;
        } else if (fix->now_utc_s >= ctx->last_persist_utc_s &&
                   (fix->now_utc_s - ctx->last_persist_utc_s) >= DIJUN_BARO_QNH_PERSIST_MIN_S) {
            should_persist = 1;
        }

        if (should_persist) {
            info->persist_attempted = 1;
            int prc = dijun_baro_qnh_save(ctx->persist_path, &ctx->rec);
            info->persist_rc = prc;
            if (prc == 0) {
                info->persisted = 1;
                ctx->has_persisted = 1;
                ctx->last_persist_qnh_hpa = ctx->rec.qnh_hpa;
                ctx->last_persist_utc_s = fix->now_utc_s;
                ctx->last_persist_mono_s = fix->now_mono_s;
            }
        }
    }

    info->status = out_status;
    return out_status;
}

DijunBaroQnhStatus dijun_baro_qnh_update(DijunBaroQnhCtx *ctx,
                                         const DijunBaroQnhFix *fix,
                                         DijunBaroQnhUpdateInfo *out_info)
{
    DijunBaroQnhUpdateInfo local_info;
    if (!ctx || !ctx->initialized) {
        if (out_info) {
            memset(out_info, 0, sizeof(*out_info));
            out_info->status = DIJUN_BARO_QNH_REJECT_INVALID_ARG;
        }
        return DIJUN_BARO_QNH_REJECT_INVALID_ARG;
    }
    pthread_mutex_lock(&ctx->lock);
    DijunBaroQnhStatus rc = update_locked(ctx, fix, &local_info);
    pthread_mutex_unlock(&ctx->lock);
    if (out_info) {
        *out_info = local_info;
    }
    return rc;
}

int dijun_baro_eval_altitude(const char *baro_alt_path,
                             const char *qnh_json_path,
                             int64_t now_mono_s,
                             int64_t now_utc_s,
                             int64_t max_baro_age_s,
                             DijunBaroAltEval *out)
{
    if (!out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->qnh_eff_hpa = DIJUN_BARO_ISA_HPA;
    out->vert_acc_m = DIJUN_BARO_QNH_VACC_ISA_M;
    out->tier = DIJUN_BARO_QNH_TIER_ISA;

    DijunBaroSnapshot snap;
    int brc = dijun_baro_read_alt_file(baro_alt_path, now_mono_s, max_baro_age_s, &snap);
    if (brc != 0) {
        return brc;
    }

    DijunBaroQnhRecord rec;
    record_reset_isa(&rec);
    if (qnh_json_path && qnh_json_path[0] != '\0') {
        (void)dijun_baro_qnh_load(qnh_json_path, &rec);
    }

    double qnh_eff = DIJUN_BARO_ISA_HPA;
    double v_acc = DIJUN_BARO_QNH_VACC_ISA_M;
    int tier = DIJUN_BARO_QNH_TIER_ISA;
    dijun_baro_qnh_effective(&rec, now_utc_s, &qnh_eff, &v_acc, &tier);

    double alt = dijun_baro_pressure_to_alt_m(snap.hpa, qnh_eff);
    if (!isfinite(alt)) {
        return -ERANGE;
    }

    out->alt_msl_m = alt;
    out->vert_acc_m = v_acc;
    out->qnh_eff_hpa = qnh_eff;
    out->hpa = snap.hpa;
    out->baro_mono_s = snap.mono_s;
    out->tier = tier;
    return 0;
}
