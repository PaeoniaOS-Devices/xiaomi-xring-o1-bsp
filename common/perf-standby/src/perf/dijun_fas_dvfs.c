/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_fas_dvfs.c -- Frame-Aware Cross-Subsystem DVFS Engine (fas-rs grade)
 *
 * Strictly enforces single hardware write-authority under dijun_xring_perf_daemon
 * and hard frequency clamping below dijun_xring_thermd authoritative ceilings.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_fas_dvfs.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* Verified XRING O1 live silicon OPP tables (aligned with dijun_thermd_core.c) */
static const uint64_t k_fas_cpu_p0_opps_khz[] = {
    334230ULL, 643200ULL, 835200ULL, 1036800ULL,
    1228800ULL, 1411200ULL, 1603200ULL, 1795200ULL,
};
static const uint64_t k_fas_cpu_p2_opps_khz[] = {
    417790ULL, 844800ULL, 1017600ULL, 1200000ULL,
    1363200ULL, 1536000ULL, 1718400ULL, 1891200ULL,
};
static const uint64_t k_fas_cpu_p4_opps_khz[] = {
    691200ULL, 940800ULL, 1344000ULL, 1555200ULL, 1728000ULL, 1900800ULL,
    2083200ULL, 2380800ULL, 2544000ULL, 2812800ULL, 2928000ULL, 3148800ULL,
    3398400ULL,
};
static const uint64_t k_fas_cpu_p8_opps_khz[] = {
    1891200ULL, 2198400ULL, 2400000ULL, 2553600ULL, 2793600ULL,
    3148800ULL, 3398400ULL, 3552000ULL, 3897600ULL,
};

static const uint64_t k_fas_gpu_opps_hz[DIJUN_FAS_GPU_OPP_COUNT] = {
    52225000ULL, 104450000ULL, 156675000ULL, 208900000ULL, 278530000ULL,
    334230000ULL, 441600000ULL, 556800000ULL, 672000000ULL, 806400000ULL,
    960000000ULL, 1075200000ULL, 1200000000ULL, 1296000000ULL, 1392000000ULL,
};

static const uint64_t k_fas_ddr_opps_hz[DIJUN_FAS_DDR_OPP_COUNT] = {
    836000000ULL, 1672000000ULL, 2133000000ULL, 2750000000ULL, 3608000000ULL,
    4200000000ULL, 5472000000ULL, 6400000000ULL, 8533000000ULL, 9600000000ULL,
};

static const uint64_t k_fas_npu_opps_hz[DIJUN_FAS_NPU_OPP_COUNT] = {
    177000000ULL, 355000000ULL, 538000000ULL, 855000000ULL, 1200000000ULL,
};

/* Conservative fail-closed ceilings when thermd_alive == false (L2 normal, L3 warm, L4 crit) */
static const uint64_t k_failsafe_cpu_l2_khz[DIJUN_FAS_CPU_CLUSTER_COUNT] = {
    1411200ULL, 1536000ULL, 2380800ULL, 2793600ULL
};
static const uint64_t k_failsafe_cpu_l3_khz[DIJUN_FAS_CPU_CLUSTER_COUNT] = {
    1228800ULL, 1363200ULL, 1900800ULL, 2198400ULL
};
static const uint64_t k_failsafe_cpu_l4_khz[DIJUN_FAS_CPU_CLUSTER_COUNT] = {
    1036800ULL, 1017600ULL, 1344000ULL, 1891200ULL
};

#define FAS_GPU_BASE_IDX     6  /* 441.6 MHz */
#define FAS_GPU_MIN_IDX      5  /* 334.23 MHz */
#define FAS_GPU_MAX_IDX      14 /* 1392.0 MHz */
#define FAS_DDR_BASE_IDX     3  /* 2750 MHz */
#define FAS_DDR_MIN_IDX      0  /* 836 MHz */
#define FAS_DDR_MAX_IDX      9  /* 9600 MHz */
#define FAS_P4_BASE_IDX      5  /* 1900.8 MHz */
#define FAS_P4_MIN_IDX       3  /* 1555.2 MHz */
#define FAS_P4_MAX_IDX       12 /* 3398.4 MHz */
#define FAS_P8_BASE_IDX      1  /* 2198.4 MHz */
#define FAS_P8_MIN_IDX       0  /* 1891.2 MHz */
#define FAS_P8_MAX_IDX       8  /* 3897.6 MHz */

static uint64_t snap_table_u64(const uint64_t *tbl, size_t n, uint64_t val, bool floor_snap)
{
    if (!tbl || n == 0U) {
        return val;
    }
    if (val <= tbl[0]) {
        return tbl[0];
    }
    if (val >= tbl[n - 1U]) {
        return tbl[n - 1U];
    }
    if (floor_snap) {
        uint64_t best = tbl[0];
        for (size_t i = 0; i < n; i++) {
            if (tbl[i] <= val) {
                best = tbl[i];
            }
        }
        return best;
    }
    for (size_t i = 0; i < n; i++) {
        if (tbl[i] >= val) {
            return tbl[i];
        }
    }
    return tbl[n - 1U];
}

uint64_t dijun_fas_snap_gpu_opp_hz(uint64_t hz, bool floor_snap)
{
    return snap_table_u64(k_fas_gpu_opps_hz, DIJUN_FAS_GPU_OPP_COUNT, hz, floor_snap);
}

uint64_t dijun_fas_snap_ddr_opp_hz(uint64_t hz, bool floor_snap)
{
    return snap_table_u64(k_fas_ddr_opps_hz, DIJUN_FAS_DDR_OPP_COUNT, hz, floor_snap);
}

uint64_t dijun_fas_snap_npu_opp_hz(uint64_t hz, bool floor_snap)
{
    return snap_table_u64(k_fas_npu_opps_hz, DIJUN_FAS_NPU_OPP_COUNT, hz, floor_snap);
}

uint64_t dijun_fas_snap_cpu_opp_khz(size_t cluster_idx, uint64_t khz, bool floor_snap)
{
    switch (cluster_idx) {
    case 0U:
        return snap_table_u64(k_fas_cpu_p0_opps_khz,
                              sizeof(k_fas_cpu_p0_opps_khz) / sizeof(k_fas_cpu_p0_opps_khz[0]),
                              khz, floor_snap);
    case 1U:
        return snap_table_u64(k_fas_cpu_p2_opps_khz,
                              sizeof(k_fas_cpu_p2_opps_khz) / sizeof(k_fas_cpu_p2_opps_khz[0]),
                              khz, floor_snap);
    case 2U:
        return snap_table_u64(k_fas_cpu_p4_opps_khz,
                              sizeof(k_fas_cpu_p4_opps_khz) / sizeof(k_fas_cpu_p4_opps_khz[0]),
                              khz, floor_snap);
    case 3U:
        return snap_table_u64(k_fas_cpu_p8_opps_khz,
                              sizeof(k_fas_cpu_p8_opps_khz) / sizeof(k_fas_cpu_p8_opps_khz[0]),
                              khz, floor_snap);
    default:
        return khz;
    }
}

static void reset_ladders_locked(dijun_fas_dvfs_t *eng)
{
    eng->gpu_idx = FAS_GPU_BASE_IDX;
    eng->ddr_idx = FAS_DDR_BASE_IDX;
    eng->p4_idx = FAS_P4_BASE_IDX;
    eng->p8_idx = FAS_P8_BASE_IDX;
    eng->prev_err_permille = 0;
    eng->steady_slack_streak = 0U;
    eng->oom_hold_remaining = 0U;
    eng->last_step_down_ms = 0ULL;
    eng->last_step_up_ms = 0ULL;
    memset(eng->frame_hist_ns, 0, sizeof(eng->frame_hist_ns));
    eng->frame_hist_head = 0U;
    eng->frame_hist_count = 0U;
    eng->frame_ema_ns = 0ULL;
    eng->last_target_fps = 0U;
    eng->util_fps_offset_milli = 0;
    eng->temp_fps_offset_milli = 0;
    eng->fps_offset_milli = 0;
    eng->last_util_sample_ms = 0ULL;
    eng->last_temp_sample_ms = 0ULL;
    memset(eng->last_freq_verify_ms, 0, sizeof(eng->last_freq_verify_ms));
    eng->telem.frame_ema_ns = 0ULL;
}

static uint32_t fas_default_margin_base_milli(int perf_mode, bool cooler_active)
{
    if (cooler_active) {
        return 0U; /* Align with fas-rs v4.9.2 [fast] mode: margin_fps = 0 */
    }
    switch (perf_mode) {
    case 0:  return 3000U; /* powersave: margin_fps = 3.0 */
    case 2:  return 300U;  /* performance: margin_fps = 0.3 */
    case 3:  return 0U;    /* monster/fast: margin_fps = 0.0 */
    case 1:
    default: return 1000U; /* balance: margin_fps = 1.0 */
    }
}

static uint32_t fas_scaled_margin_milli(uint32_t target_fps, uint32_t base_milli)
{
    if (base_milli == 0U || target_fps == 0U) {
        return 0U;
    }
    /* fas-rs v4.5..v4.9.2 formula: margin_fps = (target_fps / 60) * base */
    uint64_t scaled = ((uint64_t)target_fps * (uint64_t)base_milli + 30ULL) / 60ULL;
    if (scaled > (uint64_t)DIJUN_FAS_MAX_MARGIN_FPS_MILLI) {
        scaled = (uint64_t)DIJUN_FAS_MAX_MARGIN_FPS_MILLI;
    }
    return (uint32_t)scaled;
}

static uint64_t fas_push_frame_sample_locked(dijun_fas_dvfs_t *eng, uint64_t frame_ns)
{
    eng->frame_hist_ns[eng->frame_hist_head] = frame_ns;
    eng->frame_hist_head = (eng->frame_hist_head + 1U) % DIJUN_FAS_FRAME_HIST_LEN;
    if (eng->frame_hist_count < DIJUN_FAS_FRAME_HIST_LEN) {
        eng->frame_hist_count++;
    }
    if (eng->frame_ema_ns == 0ULL) {
        eng->frame_ema_ns = frame_ns;
    } else {
        /* 0.75 * prev + 0.25 * cur integer EMA for short-window jitter awareness */
        uint64_t prev_term = (eng->frame_ema_ns / 4ULL) * 3ULL + ((eng->frame_ema_ns % 4ULL) * 3ULL) / 4ULL;
        eng->frame_ema_ns = prev_term + (frame_ns / 4ULL);
    }
    eng->telem.frame_ema_ns = eng->frame_ema_ns;
    /* Match fas-rs get_normalized_last_frame: react promptly to frame spikes */
    return (frame_ns >= eng->frame_ema_ns) ? frame_ns : eng->frame_ema_ns;
}

void dijun_fas_dvfs_set_cooler_mode(dijun_fas_dvfs_t *eng, bool enabled)
{
    if (!eng || !eng->initialized) {
        return;
    }
    pthread_mutex_lock(&eng->lock);
    eng->cooler_mode = enabled;
    eng->telem.cooler_mode_configured = enabled;
    pthread_mutex_unlock(&eng->lock);
}

bool dijun_fas_dvfs_is_cooler_mode(dijun_fas_dvfs_t *eng)
{
    if (!eng || !eng->initialized) {
        return false;
    }
    pthread_mutex_lock(&eng->lock);
    bool en = eng->cooler_mode;
    pthread_mutex_unlock(&eng->lock);
    return en;
}

bool dijun_fas_dvfs_verify_freq_effect(dijun_fas_dvfs_t *eng,
                                       size_t cluster_idx,
                                       uint64_t target_khz,
                                       uint64_t actual_khz,
                                       uint64_t now_ms)
{
    if (!eng || !eng->initialized || cluster_idx >= DIJUN_FAS_CPU_CLUSTER_COUNT ||
        target_khz == 0ULL) {
        return true;
    }
    pthread_mutex_lock(&eng->lock);
    if (eng->last_freq_verify_ms[cluster_idx] != 0ULL &&
        now_ms >= eng->last_freq_verify_ms[cluster_idx] &&
        (now_ms - eng->last_freq_verify_ms[cluster_idx]) < DIJUN_FAS_VERIFY_FREQ_MS) {
        pthread_mutex_unlock(&eng->lock);
        return true;
    }
    eng->last_freq_verify_ms[cluster_idx] = (now_ms > 0ULL) ? now_ms : 1ULL;

    /* Align with fas-rs v4.7.0 verify_freq: accept [floor_opp(target), ceil_opp(target)] */
    uint64_t lo = dijun_fas_snap_cpu_opp_khz(cluster_idx, target_khz, true);
    uint64_t hi = dijun_fas_snap_cpu_opp_khz(cluster_idx, target_khz, false);
    if (lo > hi) {
        uint64_t tmp = lo;
        lo = hi;
        hi = tmp;
    }
    bool ok = (actual_khz >= lo && actual_khz <= hi);
    if (ok) {
        eng->telem.freq_verify_ok_events++;
    } else {
        eng->telem.freq_verify_mismatch_events++;
    }
    pthread_mutex_unlock(&eng->lock);
    return ok;
}

int dijun_fas_dvfs_init(dijun_fas_dvfs_t *eng)
{
    if (!eng) {
        return -EINVAL;
    }
    memset(eng, 0, sizeof(*eng));
    if (pthread_mutex_init(&eng->lock, NULL) != 0) {
        return -ENOMEM;
    }
    eng->initialized = true;
    eng->enabled = false;       /* Strictly default OFF for 0-regression parity */
    eng->prfcnt_enabled = true; /* Active automatically whenever fas_dvfs is turned ON */
    eng->override_target_fps = 0U;
    reset_ladders_locked(eng);
    return 0;
}

void dijun_fas_dvfs_destroy(dijun_fas_dvfs_t *eng)
{
    if (!eng || !eng->initialized) {
        return;
    }
    pthread_mutex_lock(&eng->lock);
    eng->enabled = false;
    eng->initialized = false;
    pthread_mutex_unlock(&eng->lock);
    pthread_mutex_destroy(&eng->lock);
}

void dijun_fas_dvfs_set_enabled(dijun_fas_dvfs_t *eng, bool enabled)
{
    if (!eng || !eng->initialized) {
        return;
    }
    pthread_mutex_lock(&eng->lock);
    if (eng->enabled != enabled) {
        eng->enabled = enabled;
        eng->telem.enabled = enabled;
        reset_ladders_locked(eng);
        if (!enabled) {
            memset(&eng->last_decision, 0, sizeof(eng->last_decision));
            eng->telem.last_bottleneck = DIJUN_FAS_BN_NONE;
        }
    }
    pthread_mutex_unlock(&eng->lock);
}

bool dijun_fas_dvfs_is_enabled(dijun_fas_dvfs_t *eng)
{
    if (!eng || !eng->initialized) {
        return false;
    }
    pthread_mutex_lock(&eng->lock);
    bool en = eng->enabled;
    pthread_mutex_unlock(&eng->lock);
    return en;
}

bool dijun_fas_dvfs_is_prfcnt_enabled(dijun_fas_dvfs_t *eng)
{
    if (!eng || !eng->initialized) {
        return false;
    }
    pthread_mutex_lock(&eng->lock);
    bool en = eng->enabled && eng->prfcnt_enabled;
    pthread_mutex_unlock(&eng->lock);
    return en;
}

void dijun_fas_dvfs_set_target_fps(dijun_fas_dvfs_t *eng, uint32_t fps)
{
    if (!eng || !eng->initialized) {
        return;
    }
    pthread_mutex_lock(&eng->lock);
    if (fps == 0U || (fps >= 24U && fps <= 144U)) {
        eng->override_target_fps = fps;
        eng->telem.override_target_fps = fps;
    }
    pthread_mutex_unlock(&eng->lock);
}

static bool str_eq_icase(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

bool dijun_fas_dvfs_parse_env_value(const char *val, bool *out_enabled)
{
    if (!val || !out_enabled) {
        return false;
    }
    while (*val == ' ' || *val == '\t') {
        val++;
    }
    if (str_eq_icase(val, "1") || str_eq_icase(val, "true") ||
        str_eq_icase(val, "on") || str_eq_icase(val, "fas_dvfs") ||
        str_eq_icase(val, "fas")) {
        *out_enabled = true;
        return true;
    }
    if (str_eq_icase(val, "0") || str_eq_icase(val, "false") ||
        str_eq_icase(val, "off") || str_eq_icase(val, "stock")) {
        *out_enabled = false;
        return true;
    }
    return false;
}

static int clamp_int(int v, int lo, int hi);

bool dijun_fas_dvfs_apply_conf_text(dijun_fas_dvfs_t *eng, const char *text)
{
    if (!eng || !eng->initialized) {
        return false;
    }
    bool want_enabled = false;
    bool want_prfcnt = true;
    uint32_t want_fps = 0U;
    bool want_cooler = false;
    bool want_margin_explicit = false;
    uint32_t want_margin_milli = 0U;
    int32_t want_core_temp_mc = 0;

    if (text != NULL && text[0] != '\0') {
        char buf[1024];
        size_t n = strlen(text);
        if (n >= sizeof(buf)) {
            n = sizeof(buf) - 1U;
        }
        memcpy(buf, text, n);
        buf[n] = '\0';

        char *saveptr = NULL;
        for (char *line = strtok_r(buf, "\n", &saveptr);
             line != NULL;
             line = strtok_r(NULL, "\n", &saveptr)) {
            while (*line == ' ' || *line == '\t') line++;
            if (*line == '\0' || *line == '#') continue;
            char *cr = strchr(line, '\r');
            if (cr) *cr = '\0';
            char *hash = strchr(line, '#');
            if (hash) *hash = '\0';

            char *eq = strchr(line, '=');
            if (!eq) {
                /* Support single-token mode file ("stock" / "fas_dvfs") */
                size_t len = strlen(line);
                while (len > 0U && (line[len - 1U] == ' ' || line[len - 1U] == '\t')) {
                    line[--len] = '\0';
                }
                bool parsed = false;
                if (dijun_fas_dvfs_parse_env_value(line, &parsed)) {
                    want_enabled = parsed;
                }
                continue;
            }

            *eq = '\0';
            char *ke = eq;
            while (ke > line && (ke[-1] == ' ' || ke[-1] == '\t')) *--ke = '\0';
            const char *k = line;
            char *v = eq + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = strlen(v);
            while (vlen > 0U && (v[vlen - 1U] == ' ' || v[vlen - 1U] == '\t')) v[--vlen] = '\0';

            if (strcmp(k, "mode") == 0 || strcmp(k, "enable") == 0 || strcmp(k, "enabled") == 0) {
                bool parsed = false;
                if (dijun_fas_dvfs_parse_env_value(v, &parsed)) {
                    want_enabled = parsed;
                }
            } else if (strcmp(k, "prfcnt_enable") == 0 || strcmp(k, "prfcnt") == 0) {
                bool parsed = true;
                if (dijun_fas_dvfs_parse_env_value(v, &parsed)) {
                    want_prfcnt = parsed;
                }
            } else if (strcmp(k, "target_fps") == 0) {
                char *endp = NULL;
                unsigned long fv = strtoul(v, &endp, 10);
                if (endp && endp != v && *endp == '\0' && (fv == 0UL || (fv >= 24UL && fv <= 144UL))) {
                    want_fps = (uint32_t)fv;
                }
            } else if (strcmp(k, "cooler_mode") == 0 || strcmp(k, "cooler") == 0) {
                bool parsed = false;
                if (dijun_fas_dvfs_parse_env_value(v, &parsed)) {
                    want_cooler = parsed;
                }
            } else if (strcmp(k, "margin_fps_milli") == 0) {
                char *endp = NULL;
                unsigned long mv = strtoul(v, &endp, 10);
                if (endp && endp != v && *endp == '\0' && mv <= (unsigned long)DIJUN_FAS_MAX_MARGIN_FPS_MILLI) {
                    want_margin_explicit = true;
                    want_margin_milli = (uint32_t)mv;
                }
            } else if (strcmp(k, "core_temp_thresh_mc") == 0) {
                char *endp = NULL;
                unsigned long tv = strtoul(v, &endp, 10);
                if (endp && endp != v && *endp == '\0' &&
                    (tv == 0UL || (tv >= (unsigned long)DIJUN_FAS_MIN_CORE_TEMP_THRESH_MC &&
                                   tv <= (unsigned long)DIJUN_FAS_MAX_CORE_TEMP_THRESH_MC))) {
                    want_core_temp_mc = (int32_t)tv;
                }
            }
        }
    }

    pthread_mutex_lock(&eng->lock);
    bool changed = (eng->enabled != want_enabled) ||
                   (eng->prfcnt_enabled != want_prfcnt) ||
                   (eng->override_target_fps != want_fps) ||
                   (eng->cooler_mode != want_cooler) ||
                   (eng->margin_fps_explicit != want_margin_explicit) ||
                   (eng->margin_fps_milli != want_margin_milli) ||
                   (eng->core_temp_thresh_mc != want_core_temp_mc);
    if (eng->enabled != want_enabled) {
        reset_ladders_locked(eng);
        if (!want_enabled) {
            memset(&eng->last_decision, 0, sizeof(eng->last_decision));
            eng->telem.last_bottleneck = DIJUN_FAS_BN_NONE;
        }
    } else if (eng->core_temp_thresh_mc != want_core_temp_mc && want_core_temp_mc == 0) {
        eng->temp_fps_offset_milli = 0;
        eng->fps_offset_milli = clamp_int(eng->util_fps_offset_milli + eng->temp_fps_offset_milli,
                                          -DIJUN_FAS_MAX_FPS_OFFSET_MILLI, 0);
        eng->last_temp_sample_ms = 0ULL;
    }
    eng->enabled = want_enabled;
    eng->prfcnt_enabled = want_prfcnt;
    eng->override_target_fps = want_fps;
    eng->cooler_mode = want_cooler;
    eng->margin_fps_explicit = want_margin_explicit;
    eng->margin_fps_milli = want_margin_milli;
    eng->core_temp_thresh_mc = want_core_temp_mc;
    eng->telem.enabled = want_enabled;
    eng->telem.override_target_fps = want_fps;
    eng->telem.cooler_mode_configured = want_cooler;
    eng->telem.margin_fps_milli = want_margin_milli;
    eng->telem.core_temp_thresh_mc = want_core_temp_mc;
    pthread_mutex_unlock(&eng->lock);
    return changed;
}

static int clamp_int(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static uint64_t clamp_ceiling_u64(uint64_t val, uint64_t ceil_val, bool *clamped)
{
    if (ceil_val > 0ULL && val > ceil_val) {
        if (clamped) {
            *clamped = true;
        }
        return ceil_val;
    }
    return val;
}

int dijun_fas_dvfs_evaluate(dijun_fas_dvfs_t *eng,
                            const dijun_fas_dvfs_input_t *in,
                            dijun_fas_dvfs_decision_t *out)
{
    if (!eng || !eng->initialized || !in || !out) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));

    pthread_mutex_lock(&eng->lock);
    eng->telem.eval_count++;

    /* Disabled / screen-off / AOD / boot-guard / powersave / no active frame stream -> stock */
    if (!eng->enabled || !in->screen_on || in->aod_doze_active ||
        in->boot_guard_active || in->perf_mode == 0 ||
        !in->frame_valid || in->frame_time_ns == 0ULL) {
        if (!in->screen_on || in->aod_doze_active) {
            reset_ladders_locked(eng);
        } else {
            eng->steady_slack_streak = 0U;
        }
        out->active = false;
        out->bottleneck = DIJUN_FAS_BN_NONE;
        eng->last_decision = *out;
        eng->telem.last_bottleneck = DIJUN_FAS_BN_NONE;
        pthread_mutex_unlock(&eng->lock);
        return 0;
    }

    /* Resolve target FPS & frame budget (60/90/120Hz or 24..144Hz) */
    uint32_t fps = eng->override_target_fps;
    if (fps < 24U || fps > 144U) {
        fps = in->target_fps;
    }
    if (fps < 24U || fps > 144U) {
        fps = 60U;
    }
    uint64_t budget_ns = 1000000000ULL / (uint64_t)fps;
    uint64_t slack_ns = (budget_ns * 80ULL) / 100ULL;
    uint64_t hard_jank_ns = (budget_ns * 125ULL) / 100ULL;
    /* Align with fas-rs v4.9.2 calculate.rs: reset frame window on target_fps change */
    if (eng->last_target_fps != fps) {
        memset(eng->frame_hist_ns, 0, sizeof(eng->frame_hist_ns));
        eng->frame_hist_head = 0U;
        eng->frame_hist_count = 0U;
        eng->frame_ema_ns = 0ULL;
        eng->last_target_fps = fps;
    }
    uint64_t ema_ref_ns = fas_push_frame_sample_locked(eng, in->frame_time_ns);
    /* Only let EMA reinforce spikes when current frame is not clearly in steady slack */
    uint64_t eff_frame_ns = (in->frame_time_ns < slack_ns && in->jank_streak == 0U)
                                ? in->frame_time_ns
                                : ((in->frame_time_ns >= ema_ref_ns) ? in->frame_time_ns : ema_ref_ns);

    out->active = true;
    out->target_fps = fps;
    out->frame_budget_ns = budget_ns;
    out->prfcnt_degraded = !in->prfcnt.valid;

    /* Always compute authoritative effective ceilings first (Iron Law: never exceed thermd!) */
    const dijun_fas_thermal_caps_t *tc = &in->thermal;
    uint64_t hw_cpu_max[DIJUN_FAS_CPU_CLUSTER_COUNT] = {
        1795200ULL, 1891200ULL, 3398400ULL, 3897600ULL
    };
    uint64_t hw_gpu_max = 1392000000ULL;
    uint64_t hw_ddr_max = 9600000000ULL;
    uint64_t hw_npu_max = 1200000000ULL;

    uint64_t eff_cpu[DIJUN_FAS_CPU_CLUSTER_COUNT];
    uint64_t eff_gpu;
    uint64_t eff_ddr;
    uint64_t eff_npu;

    if (tc->thermd_alive) {
        for (size_t i = 0; i < DIJUN_FAS_CPU_CLUSTER_COUNT; i++) {
            uint64_t c = (tc->cpu_ceiling_khz[i] > 0ULL && tc->cpu_ceiling_khz[i] < hw_cpu_max[i])
                             ? tc->cpu_ceiling_khz[i]
                             : hw_cpu_max[i];
            eff_cpu[i] = dijun_fas_snap_cpu_opp_khz(i, c, true);
            if (eff_cpu[i] > c) {
                eff_cpu[i] = c;
            }
        }
        uint64_t g = (tc->gpu_ceiling_hz > 0ULL && tc->gpu_ceiling_hz < hw_gpu_max)
                         ? tc->gpu_ceiling_hz
                         : hw_gpu_max;
        eff_gpu = dijun_fas_snap_gpu_opp_hz(g, true);
        if (eff_gpu > g) eff_gpu = g;

        uint64_t d = (tc->ddr_ceiling_hz > 0ULL && tc->ddr_ceiling_hz < hw_ddr_max)
                         ? tc->ddr_ceiling_hz
                         : hw_ddr_max;
        eff_ddr = dijun_fas_snap_ddr_opp_hz(d, true);
        if (eff_ddr > d) eff_ddr = d;

        uint64_t n = (tc->npu_ceiling_hz > 0ULL && tc->npu_ceiling_hz < hw_npu_max)
                         ? tc->npu_ceiling_hz
                         : hw_npu_max;
        eff_npu = dijun_fas_snap_npu_opp_hz(n, true);
        if (eff_npu > n) eff_npu = n;
    } else {
        /* thermd unavailable -> mandatory fail-closed conservative ceiling */
        out->fail_safe_active = true;
        eng->telem.fail_safe_events++;
        const uint64_t *fs_cpu = k_failsafe_cpu_l2_khz;
        eff_gpu = 806400000ULL;
        eff_ddr = 6400000000ULL;
        eff_npu = 538000000ULL;
        if (tc->local_therm_level >= 2 || tc->shell_frame_active) {
            fs_cpu = k_failsafe_cpu_l4_khz;
            eff_gpu = 441600000ULL;
            eff_ddr = 2750000000ULL;
            eff_npu = 177000000ULL;
        } else if (tc->local_therm_level >= 1) {
            fs_cpu = k_failsafe_cpu_l3_khz;
            eff_gpu = 556800000ULL;
            eff_ddr = 4200000000ULL;
            eff_npu = 355000000ULL;
        }
        for (size_t i = 0; i < DIJUN_FAS_CPU_CLUSTER_COUNT; i++) {
            eff_cpu[i] = fs_cpu[i];
            if (tc->cpu_ceiling_khz[i] > 0ULL) {
                uint64_t ic = dijun_fas_snap_cpu_opp_khz(i, tc->cpu_ceiling_khz[i], true);
                if (ic > tc->cpu_ceiling_khz[i]) ic = tc->cpu_ceiling_khz[i];
                if (ic < eff_cpu[i]) eff_cpu[i] = ic;
            }
        }
        if (tc->gpu_ceiling_hz > 0ULL) {
            uint64_t ig = dijun_fas_snap_gpu_opp_hz(tc->gpu_ceiling_hz, true);
            if (ig > tc->gpu_ceiling_hz) ig = tc->gpu_ceiling_hz;
            if (ig < eff_gpu) eff_gpu = ig;
        }
        if (tc->ddr_ceiling_hz > 0ULL) {
            uint64_t id = dijun_fas_snap_ddr_opp_hz(tc->ddr_ceiling_hz, true);
            if (id > tc->ddr_ceiling_hz) id = tc->ddr_ceiling_hz;
            if (id < eff_ddr) eff_ddr = id;
        }
        if (tc->npu_ceiling_hz > 0ULL) {
            uint64_t inpu = dijun_fas_snap_npu_opp_hz(tc->npu_ceiling_hz, true);
            if (inpu > tc->npu_ceiling_hz) inpu = tc->npu_ceiling_hz;
            if (inpu < eff_npu) eff_npu = inpu;
        }
    }

    /* Record OOM_STALL / CACHE_FLUSH_CYCLES telemetry unconditionally for U-2d A/B */
    bool oom_seen = false;
    bool flush_spike = false;
    if (in->prfcnt.valid) {
        if (in->prfcnt.oom_stall > 0ULL) {
            oom_seen = true;
            eng->telem.oom_stall_events++;
            eng->telem.total_oom_stall_cycles =
                dijun_mali_prfcnt_add_sat_u64(eng->telem.total_oom_stall_cycles,
                                              in->prfcnt.oom_stall);
        }
        if (in->prfcnt.cache_flush_cycles > 0ULL) {
            eng->telem.total_cache_flush_cycles =
                dijun_mali_prfcnt_add_sat_u64(eng->telem.total_cache_flush_cycles,
                                              in->prfcnt.cache_flush_cycles);
        }
        if (in->prfcnt.cache_flush_permille > eng->telem.max_cache_flush_permille) {
            eng->telem.max_cache_flush_permille = in->prfcnt.cache_flush_permille;
        }
        if (in->prfcnt.cache_flush_permille >= DIJUN_FAS_CACHE_FLUSH_WARN_PERMILLE) {
            flush_spike = true;
            eng->telem.cache_flush_spike_events++;
        }
    }

    /* Compute signed frame error in permille */
    int32_t err_pm = 0;
    if (in->frame_valid && in->frame_time_ns > 0ULL) {
        if (in->frame_time_ns >= budget_ns) {
            uint64_t diff = in->frame_time_ns - budget_ns;
            uint64_t pm = (diff > (UINT64_MAX / 1000ULL)) ? 2000ULL : ((diff * 1000ULL) / budget_ns);
            err_pm = (pm > 2000ULL) ? 2000 : (int32_t)pm;
        } else {
            uint64_t diff = budget_ns - in->frame_time_ns;
            uint64_t pm = (diff * 1000ULL) / budget_ns;
            err_pm = -(int32_t)((pm > 1000ULL) ? 1000ULL : pm);
        }
    }
    int32_t d_err_pm = err_pm - eng->prev_err_permille;
    eng->prev_err_permille = err_pm;
    out->frame_err_permille = err_pm;

    /* Check thermal suppression / shell_frame yield gate BEFORE any boost decision */
    int max_lvl = tc->overall_level;
    if (tc->skin_level > max_lvl) max_lvl = tc->skin_level;
    if (tc->cpu_level > max_lvl)  max_lvl = tc->cpu_level;
    if (tc->gpu_level > max_lvl)  max_lvl = tc->gpu_level;
    if (tc->ddr_level > max_lvl)  max_lvl = tc->ddr_level;

    bool high_thermal = tc->shell_frame_active ||
                        max_lvl >= 2 ||
                        tc->local_therm_level >= 2;

    /* fas-rs v4.9.2 util_max hysteresis + independent core_temp_thresh_mc soft offset */
    if (in->util_max_permille > 0U) {
        if (eng->last_util_sample_ms == 0ULL || in->now_ms < eng->last_util_sample_ms ||
            (in->now_ms - eng->last_util_sample_ms) >= DIJUN_FAS_UTIL_SAMPLE_MS) {
            eng->last_util_sample_ms = (in->now_ms > 0ULL) ? in->now_ms : 1ULL;
            if (in->util_max_permille <= 100U) {
                eng->util_fps_offset_milli = 0;
            } else if (in->util_max_permille <= 550U) {
                eng->util_fps_offset_milli -= 100;
            } else if (in->util_max_permille >= 650U) {
                eng->util_fps_offset_milli += 100;
            }
            eng->util_fps_offset_milli = clamp_int(eng->util_fps_offset_milli,
                                                   -DIJUN_FAS_MAX_FPS_OFFSET_MILLI, 0);
        }
    }
    bool core_temp_over = false;
    if (eng->core_temp_thresh_mc > 0 && in->core_temp_mc > 0) {
        if (eng->last_temp_sample_ms == 0ULL || in->now_ms < eng->last_temp_sample_ms ||
            (in->now_ms - eng->last_temp_sample_ms) >= DIJUN_FAS_TEMP_SAMPLE_MS) {
            eng->last_temp_sample_ms = (in->now_ms > 0ULL) ? in->now_ms : 1ULL;
            if (in->core_temp_mc > eng->core_temp_thresh_mc) {
                eng->temp_fps_offset_milli -= 100;
                eng->telem.core_temp_throttle_events++;
            } else {
                eng->temp_fps_offset_milli += 100;
            }
            eng->temp_fps_offset_milli = clamp_int(eng->temp_fps_offset_milli,
                                                   -DIJUN_FAS_MAX_FPS_OFFSET_MILLI, 0);
        }
        core_temp_over = (in->core_temp_mc > eng->core_temp_thresh_mc);
    }
    eng->fps_offset_milli = clamp_int(eng->util_fps_offset_milli + eng->temp_fps_offset_milli,
                                      -DIJUN_FAS_MAX_FPS_OFFSET_MILLI, 0);

    /* Cooler mode synergy (external Peltier cooler / MONSTER) strictly subordinated to thermd */
    bool want_cooler = eng->cooler_mode || in->cooler_mode || (in->perf_mode == 3);
    bool cooler_blocked = high_thermal || !tc->thermd_alive || max_lvl >= 2 ||
                          tc->local_therm_level >= 1 || core_temp_over;
    bool cooler_active = want_cooler && !cooler_blocked;
    bool cooler_revoked = want_cooler && cooler_blocked;
    if (cooler_revoked) {
        eng->telem.cooler_thermd_revoke_events++;
    } else if (cooler_active) {
        eng->telem.cooler_boost_events++;
    }

    uint32_t base_margin_milli = cooler_active
                                     ? 0U
                                     : (eng->margin_fps_explicit
                                            ? eng->margin_fps_milli
                                            : fas_default_margin_base_milli(in->perf_mode, false));
    uint32_t eff_margin_milli = fas_scaled_margin_milli(fps, base_margin_milli);
    int64_t adj_fps_milli = (int64_t)fps * 1000LL + (int64_t)eng->fps_offset_milli -
                            (int64_t)eff_margin_milli;
    if (adj_fps_milli < 10000LL) {
        adj_fps_milli = 10000LL;
    }
    uint64_t eff_limit_ns = 1000000000000ULL / (uint64_t)adj_fps_milli;
    if (eff_limit_ns < budget_ns) {
        eff_limit_ns = budget_ns;
    }
    uint64_t miss_ns = eff_limit_ns;
    /* In explicit balance/default mode with margin=0, keep 4% deadband unless cooler_active */
    if (!cooler_active && eff_margin_milli == 0U && eng->fps_offset_milli == 0) {
        miss_ns = (budget_ns * 104ULL) / 100ULL;
    }

    out->cooler_active = cooler_active;
    out->cooler_revoked_by_thermal = cooler_revoked;
    out->eff_margin_fps_milli = eff_margin_milli;
    out->fps_offset_milli = eng->fps_offset_milli;
    out->eff_frame_limit_ns = miss_ns;
    out->critical_cluster_mask = (DIJUN_FAS_CRIT_CLUSTER_P4_BIT | DIJUN_FAS_CRIT_CLUSTER_P8_BIT);
    out->util_fps_offset_milli = eng->util_fps_offset_milli;
    out->temp_fps_offset_milli = eng->temp_fps_offset_milli;

    if (oom_seen || flush_spike) {
        eng->oom_hold_remaining = DIJUN_FAS_OOM_HOLD_FRAMES;
    }

    dijun_fas_bottleneck_t bn = DIJUN_FAS_BN_NONE;
    if (high_thermal) {
        out->thermal_yield_active = true;
        eng->telem.thermal_yield_events++;
        eng->steady_slack_streak = 0U;
        if (eng->gpu_idx > FAS_GPU_MIN_IDX) eng->gpu_idx--;
        if (eng->ddr_idx > FAS_DDR_MIN_IDX) eng->ddr_idx--;
        if (eng->p4_idx > FAS_P4_MIN_IDX)   eng->p4_idx--;
        if (eng->p8_idx > FAS_P8_MIN_IDX)   eng->p8_idx--;
        /* Enforce tiered conservative thermal yield ceilings (strictly <= thermd ceiling) */
        bool crit_yield = (tc->local_therm_level >= 3 || max_lvl >= 4);
        bool heavy_yield = (!crit_yield) &&
                           (tc->shell_frame_active || tc->skin_level >= 2 ||
                            tc->local_therm_level >= 2 || max_lvl >= 3);
        const uint64_t *y_cpu = crit_yield ? k_failsafe_cpu_l4_khz
                              : (heavy_yield ? k_failsafe_cpu_l3_khz : k_failsafe_cpu_l2_khz);
        uint64_t y_gpu = crit_yield ? 441600000ULL
                       : (heavy_yield ? 556800000ULL : 806400000ULL);
        uint64_t y_ddr = crit_yield ? 2750000000ULL
                       : (heavy_yield ? 4200000000ULL : 6400000000ULL);
        uint64_t y_npu = crit_yield ? 177000000ULL
                       : (heavy_yield ? 355000000ULL : 538000000ULL);
        for (size_t i = 0; i < DIJUN_FAS_CPU_CLUSTER_COUNT; i++) {
            if (y_cpu[i] < eff_cpu[i]) eff_cpu[i] = y_cpu[i];
        }
        if (y_gpu < eff_gpu) eff_gpu = y_gpu;
        if (y_ddr < eff_ddr) eff_ddr = y_ddr;
        if (y_npu < eff_npu) eff_npu = y_npu;
        bn = DIJUN_FAS_BN_THERMAL_YIELD;
    } else if (in->frame_time_ns > miss_ns || in->jank_streak >= 1U) {
        eng->steady_slack_streak = 0U;
        bool hard_jank = (eff_frame_ns >= hard_jank_ns) || (in->jank_streak >= 2U);
        uint64_t up_gap_ms = cooler_active ? DIJUN_FAS_COOLER_UP_COOLDOWN_MS : DIJUN_FAS_UP_COOLDOWN_MS;
        bool up_cool_ok = (eng->last_step_up_ms == 0ULL) ||
                          (in->now_ms < eng->last_step_up_ms) ||
                          ((in->now_ms - eng->last_step_up_ms) >= up_gap_ms);
        int pid_step = (hard_jank || err_pm >= 250 || d_err_pm >= 150 ||
                        (cooler_active && max_lvl == 0)) ? 2 : 1;
        /* Under thermd fail-safe or mild thermal L1, limit boost aggressiveness to +1 */
        if (out->fail_safe_active || max_lvl >= 1 || tc->local_therm_level >= 1 || core_temp_over) {
            pid_step = 1;
        }

        if (!up_cool_ok && !hard_jank) {
            /* Sub-frame up-cooldown prevents double-stepping inside < 16ms */
            bn = DIJUN_FAS_BN_NONE;
        } else if (in->prfcnt.valid) {
            const uint32_t gpu_pm = in->prfcnt.gpu_active_permille;
            const uint32_t sc_pm = in->prfcnt.shader_active_permille;
            const uint32_t iter_sum_pm = in->prfcnt.frag_iter_permille +
                                         in->prfcnt.tiler_iter_permille;
            const uint32_t l2_pm = in->prfcnt.l2_bw_pressure_permille;

            if ((oom_seen && sc_pm < 700U) || (flush_spike && sc_pm < 750U) ||
                (eng->oom_hold_remaining > 0U && sc_pm < 750U)) {
                /*
                 * OOM_STALL / L2 cache flush storm (+ hold window): do NOT misclassify as
                 * pure compute shortage and slam GPU to top OPP. Hold GPU steady; allow at
                 * most gentle +1 DDR step when coupled with elevated L2 traffic.
                 */
                bn = DIJUN_FAS_BN_OOM_OR_CACHE_FLUSH;
                if (l2_pm >= 350U) {
                    eng->ddr_idx = clamp_int(eng->ddr_idx + 1, FAS_DDR_MIN_IDX, FAS_DDR_MAX_IDX);
                }
                if (!oom_seen && !flush_spike && eng->oom_hold_remaining > 0U) {
                    eng->oom_hold_remaining--;
                }
            } else if (l2_pm >= 450U && gpu_pm >= 350U && l2_pm + 100U >= sc_pm) {
                /* Memory / L2 external bandwidth bottleneck -> raise DDR floor first */
                bn = DIJUN_FAS_BN_DDR_BANDWIDTH;
                eng->ddr_idx = clamp_int(eng->ddr_idx + pid_step, FAS_DDR_MIN_IDX, FAS_DDR_MAX_IDX);
                if (sc_pm >= 750U) {
                    eng->gpu_idx = clamp_int(eng->gpu_idx + 1, FAS_GPU_MIN_IDX, FAS_GPU_MAX_IDX);
                    eng->oom_hold_remaining = 0U;
                }
                eng->telem.ddr_boost_events++;
                eng->last_step_up_ms = in->now_ms;
            } else if (sc_pm >= 650U || (gpu_pm >= 650U && iter_sum_pm >= 600U)) {
                /* GPU shader / fragment-tiler compute bottleneck -> step GPU only, spare DDR */
                bn = DIJUN_FAS_BN_GPU_SHADER;
                eng->gpu_idx = clamp_int(eng->gpu_idx + pid_step, FAS_GPU_MIN_IDX, FAS_GPU_MAX_IDX);
                eng->oom_hold_remaining = 0U;
                eng->telem.shader_boost_events++;
                eng->last_step_up_ms = in->now_ms;
            } else if (gpu_pm < 400U && sc_pm < 450U) {
                /* CPU frontend feeding bottleneck -> lift big/prime CPU, relax GPU to save power */
                bn = DIJUN_FAS_BN_CPU_FRONTEND;
                eng->p4_idx = clamp_int(eng->p4_idx + pid_step, FAS_P4_MIN_IDX, FAS_P4_MAX_IDX);
                eng->p8_idx = clamp_int(eng->p8_idx + 1, FAS_P8_MIN_IDX, FAS_P8_MAX_IDX);
                if (eng->gpu_idx > FAS_GPU_MIN_IDX) {
                    eng->gpu_idx--;
                }
                eng->telem.cpu_boost_events++;
                eng->last_step_up_ms = in->now_ms;
            } else {
                /* Moderate mixed load: route to higher normalized pressure domain */
                if (l2_pm >= sc_pm && l2_pm >= 300U) {
                    bn = DIJUN_FAS_BN_DDR_BANDWIDTH;
                    eng->ddr_idx = clamp_int(eng->ddr_idx + 1, FAS_DDR_MIN_IDX, FAS_DDR_MAX_IDX);
                    eng->telem.ddr_boost_events++;
                } else {
                    bn = DIJUN_FAS_BN_GPU_SHADER;
                    eng->gpu_idx = clamp_int(eng->gpu_idx + 1, FAS_GPU_MIN_IDX, FAS_GPU_MAX_IDX);
                    eng->telem.shader_boost_events++;
                }
                eng->last_step_up_ms = in->now_ms;
            }
        } else {
            /* Degraded mode without /dev/mali0 counters: gentle balanced P-step */
            bn = DIJUN_FAS_BN_GPU_SHADER;
            eng->gpu_idx = clamp_int(eng->gpu_idx + 1, FAS_GPU_MIN_IDX, FAS_GPU_MAX_IDX);
            eng->p4_idx = clamp_int(eng->p4_idx + 1, FAS_P4_MIN_IDX, FAS_P4_MAX_IDX);
            eng->telem.shader_boost_events++;
            eng->last_step_up_ms = in->now_ms;
        }
    } else if (in->frame_time_ns < slack_ns && in->jank_streak == 0U) {
        if (!oom_seen && !flush_spike && eng->oom_hold_remaining > 0U) {
            eng->oom_hold_remaining--;
        }
        /* Consecutive steady headroom -> debounced smooth step-down (anti ping-pong) */
        if (eng->steady_slack_streak < 1000U) {
            eng->steady_slack_streak++;
        }
        bool cool_ok = (eng->last_step_down_ms == 0ULL) ||
                       (in->now_ms < eng->last_step_down_ms) ||
                       ((in->now_ms - eng->last_step_down_ms) >= DIJUN_FAS_STEP_DOWN_COOLDOWN_MS);
        if (eng->steady_slack_streak >= DIJUN_FAS_SLACK_DEBOUNCE_FRAMES && cool_ok) {
            bool stepped = false;
            if (eng->gpu_idx > FAS_GPU_MIN_IDX) {
                eng->gpu_idx--;
                stepped = true;
            }
            if (eng->ddr_idx > FAS_DDR_MIN_IDX) {
                eng->ddr_idx--;
                stepped = true;
            }
            if (eng->p4_idx > FAS_P4_MIN_IDX) {
                eng->p4_idx--;
                stepped = true;
            }
            if (eng->p8_idx > FAS_P8_MIN_IDX) {
                eng->p8_idx--;
                stepped = true;
            }
            if (stepped) {
                eng->last_step_down_ms = in->now_ms;
                eng->telem.slack_stepdown_events++;
            }
            bn = DIJUN_FAS_BN_STEADY_SLACK;
        } else {
            bn = DIJUN_FAS_BN_NONE;
        }
    } else {
        /* Inside [0.80 * budget, 1.04 * budget] deadband -> hold cleanly, zero oscillation */
        eng->steady_slack_streak = 0U;
        if (!oom_seen && !flush_spike && eng->oom_hold_remaining > 0U) {
            eng->oom_hold_remaining--;
        }
        bn = DIJUN_FAS_BN_NONE;
    }

    /* Assemble requested targets from ladders (differential critical vs aux clusters) */
    uint64_t req_cpu_min[DIJUN_FAS_CPU_CLUSTER_COUNT] = {
        1228800ULL, /* Preserve policy0 650mV anti-starvation floor */
        (cooler_active && bn == DIJUN_FAS_BN_CPU_FRONTEND) ? 1017600ULL : 417790ULL,
        k_fas_cpu_p4_opps_khz[eng->p4_idx],
        k_fas_cpu_p8_opps_khz[eng->p8_idx],
    };
    uint64_t req_cpu_max[DIJUN_FAS_CPU_CLUSTER_COUNT] = {
        hw_cpu_max[0], hw_cpu_max[1], hw_cpu_max[2], hw_cpu_max[3],
    };
    uint64_t req_gpu_min = k_fas_gpu_opps_hz[eng->gpu_idx];
    uint64_t req_gpu_max = hw_gpu_max;
    uint64_t req_ddr_min = k_fas_ddr_opps_hz[eng->ddr_idx];
    uint64_t req_ddr_max = hw_ddr_max;
    uint64_t req_npu_max = hw_npu_max;

    /* Unconditional hard clamping under authoritative ceilings (never exceeds by 1 Hz) */
    bool clamped = false;
    for (size_t i = 0; i < DIJUN_FAS_CPU_CLUSTER_COUNT; i++) {
        out->eff_cpu_ceil_khz[i] = eff_cpu[i];
        uint64_t cmax = clamp_ceiling_u64(req_cpu_max[i], eff_cpu[i], &clamped);
        uint64_t cmin = clamp_ceiling_u64(req_cpu_min[i], cmax, &clamped);
        if (cmin > eff_cpu[i]) cmin = eff_cpu[i];
        if (cmax > eff_cpu[i]) cmax = eff_cpu[i];
        if (cmin > cmax) cmin = cmax;
        out->cpu_min_khz[i] = cmin;
        out->cpu_max_khz[i] = cmax;
    }

    out->eff_gpu_ceil_hz = eff_gpu;
    out->gpu_max_hz = clamp_ceiling_u64(req_gpu_max, eff_gpu, &clamped);
    out->gpu_min_hz = clamp_ceiling_u64(req_gpu_min, out->gpu_max_hz, &clamped);
    if (out->gpu_min_hz > eff_gpu) out->gpu_min_hz = eff_gpu;
    if (out->gpu_min_hz > out->gpu_max_hz) out->gpu_min_hz = out->gpu_max_hz;

    out->eff_ddr_ceil_hz = eff_ddr;
    out->ddr_max_hz = clamp_ceiling_u64(req_ddr_max, eff_ddr, &clamped);
    out->ddr_min_hz = clamp_ceiling_u64(req_ddr_min, out->ddr_max_hz, &clamped);
    if (out->ddr_min_hz > eff_ddr) out->ddr_min_hz = eff_ddr;
    if (out->ddr_min_hz > out->ddr_max_hz) out->ddr_min_hz = out->ddr_max_hz;

    out->eff_npu_ceil_hz = eff_npu;
    out->npu_max_hz = clamp_ceiling_u64(req_npu_max, eff_npu, &clamped);

    /* Keep internal ladder indices synced down when hard-clamped so release is instant */
    while (eng->gpu_idx > FAS_GPU_MIN_IDX && k_fas_gpu_opps_hz[eng->gpu_idx] > eff_gpu) {
        eng->gpu_idx--;
    }
    while (eng->ddr_idx > FAS_DDR_MIN_IDX && k_fas_ddr_opps_hz[eng->ddr_idx] > eff_ddr) {
        eng->ddr_idx--;
    }
    while (eng->p4_idx > FAS_P4_MIN_IDX && k_fas_cpu_p4_opps_khz[eng->p4_idx] > eff_cpu[2]) {
        eng->p4_idx--;
    }
    while (eng->p8_idx > FAS_P8_MIN_IDX && k_fas_cpu_p8_opps_khz[eng->p8_idx] > eff_cpu[3]) {
        eng->p8_idx--;
    }

    out->bottleneck = bn;
    out->clamped_by_thermd = clamped;
    if (clamped) {
        eng->telem.thermd_clamp_events++;
    }

    eng->last_decision = *out;
    eng->telem.last_bottleneck = bn;
    eng->telem.last_gpu_min_hz = out->gpu_min_hz;
    eng->telem.last_gpu_max_hz = out->gpu_max_hz;
    eng->telem.last_ddr_min_hz = out->ddr_min_hz;
    eng->telem.last_ddr_max_hz = out->ddr_max_hz;
    eng->telem.last_p4_min_khz = out->cpu_min_khz[2];
    eng->telem.last_p8_min_khz = out->cpu_min_khz[3];

    pthread_mutex_unlock(&eng->lock);
    return 0;
}

void dijun_fas_dvfs_get_telemetry(dijun_fas_dvfs_t *eng, dijun_fas_dvfs_telemetry_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!eng || !eng->initialized) {
        return;
    }
    pthread_mutex_lock(&eng->lock);
    *out = eng->telem;
    pthread_mutex_unlock(&eng->lock);
}

const char *dijun_fas_bottleneck_name(dijun_fas_bottleneck_t bn)
{
    switch (bn) {
    case DIJUN_FAS_BN_GPU_SHADER:         return "gpu_shader";
    case DIJUN_FAS_BN_DDR_BANDWIDTH:      return "ddr_bandwidth";
    case DIJUN_FAS_BN_CPU_FRONTEND:       return "cpu_frontend";
    case DIJUN_FAS_BN_STEADY_SLACK:       return "steady_slack";
    case DIJUN_FAS_BN_OOM_OR_CACHE_FLUSH: return "oom_or_cache_flush";
    case DIJUN_FAS_BN_THERMAL_YIELD:      return "thermal_yield";
    case DIJUN_FAS_BN_NONE:
    default:                              return "none";
    }
}

static bool path_contains_dotdot(const char *p)
{
    if (!p) {
        return true;
    }
    const char *s = p;
    while ((s = strstr(s, "..")) != NULL) {
        bool left_sep = (s == p || s[-1] == '/');
        bool right_sep = (s[2] == '\0' || s[2] == '/');
        if (left_sep && right_sep) {
            return true;
        }
        s += 2;
    }
    return false;
}

bool dijun_fas_dvfs_is_allowed_write_path(const char *sys_root, const char *path)
{
    if (!path || path[0] != '/' || path_contains_dotdot(path)) {
        return false;
    }
    const char *rel = path;
    if (sys_root && sys_root[0] != '\0') {
        size_t rlen = strlen(sys_root);
        if (strncmp(path, sys_root, rlen) != 0) {
            return false;
        }
        rel = path + rlen;
        if (rel[0] != '/') {
            return false;
        }
    }

    /* Hard deny any thermal, hw_thermal, ceiling conf, or charger/PD paths */
    if (strncmp(rel, "/sys/class/thermal/", 19U) == 0 ||
        strncmp(rel, "/sys/class/hw_thermal/", 22U) == 0 ||
        strncmp(rel, "/sys/class/power_supply/", 24U) == 0 ||
        strncmp(rel, "/sys/class/xm_power/", 20U) == 0 ||
        strstr(rel, "thermal_ceiling.conf") != NULL) {
        return false;
    }

    /* Whitelist 1: exact XRING O1 CPU policy{0,2,4,8}/scaling_{min,max}_freq */
    static const char *const k_cpu_allowed[] = {
        "/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq",
        "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq",
        "/sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq",
        "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq",
        "/sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq",
        "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq",
        "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq",
        "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq",
    };
    for (size_t i = 0; i < sizeof(k_cpu_allowed) / sizeof(k_cpu_allowed[0]); i++) {
        if (strcmp(rel, k_cpu_allowed[i]) == 0) {
            return true;
        }
    }

    /* Whitelist 2: /sys/class/devfreq/<single_component>/{min_freq,max_freq} */
    const char *df_pfx = "/sys/class/devfreq/";
    size_t df_len = strlen(df_pfx);
    if (strncmp(rel, df_pfx, df_len) == 0) {
        const char *dev = rel + df_len;
        const char *slash = strchr(dev, '/');
        if (slash != NULL && slash > dev) {
            const char *leaf = slash + 1;
            if (strcmp(leaf, "min_freq") == 0 || strcmp(leaf, "max_freq") == 0) {
                return true;
            }
        }
    }
    return false;
}
