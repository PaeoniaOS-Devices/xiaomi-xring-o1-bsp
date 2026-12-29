/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_thermd_core.c -- XRING O1 Multi-Domain Hysteresis Thermal Governor Core
 *
 * Manages:
 *   - 4 CPU clusters: policy0 (A520), policy2 (A725-lo), policy4 (A725-hi),
 *     policy8 (X925, hard cap <= 3897600 kHz)
 *   - GPU devfreq:    gpufreq (15 live OPPs, physical thermal ladder 441.6..1392 MHz)
 *   - NPU devfreq:    npu_freq (5 exact OPPs: 177/355/538/855/1200 MHz, O1_npu_freq.dtsi)
 *   - DDR devfreq:    ddr_devfreq (10 live OPPs: 836..9600 MHz, runtime FDT)
 *
 * Strict isolation redlines:
 *   - Explicitly ignores emulated fixed shell-thermal (vsens3) and soc-lowtemp (vsens4).
 *   - ZERO charger, Type-C, PD, battery current/voltage, or display DRM node access.
 *   - ZERO fchmod(), ZERO abort(), ZERO __emutls_*.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_thermd_core.h"
#if defined(__has_include)
#  if __has_include("dijun_r4p10_contracts.h")
#    include "dijun_r4p10_contracts.h"
#  else
#    include "../../../include/dijun_r4p10_contracts.h"
#  endif
#else
#  include "dijun_r4p10_contracts.h"
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* Exact verified XRING O1 OPP ladder across L0..L4 (O1_cpu/gpufreq/npu_freq.dtsi + runtime.dts) */
typedef struct {
    uint64_t cpu_khz[DIJUN_CPU_CLUSTER_COUNT];
    uint64_t gpu_hz;
    uint64_t npu_hz;
    uint64_t ddr_hz;
} thermd_opp_stage_t;

static const thermd_opp_stage_t k_opp_ladder[DIJUN_THERM_LEVEL_COUNT] = {
    /* L0: Full XRING O1 live silicon ceiling */
    { { 1795200ULL, 1891200ULL, 3398400ULL, 3897600ULL }, 1392000000ULL, 1200000000ULL, 9600000000ULL },
    /* L1: Mild thermal step */
    { { 1603200ULL, 1718400ULL, 2928000ULL, 3398400ULL },  960000000ULL,  855000000ULL, 8533000000ULL },
    /* L2: Moderate thermal step */
    { { 1411200ULL, 1536000ULL, 2380800ULL, 2793600ULL },  806400000ULL,  538000000ULL, 6400000000ULL },
    /* L3: High thermal step */
    { { 1228800ULL, 1363200ULL, 1900800ULL, 2198400ULL },  556800000ULL,  355000000ULL, 4200000000ULL },
    /* L4: Critical sustained thermal cap */
    { { 1036800ULL, 1017600ULL, 1344000ULL, 1891200ULL },  441600000ULL,  177000000ULL, 2750000000ULL },
};

typedef struct {
    int32_t rise_mc[DIJUN_THERM_LEVEL_COUNT];
    int32_t clear_mc[DIJUN_THERM_LEVEL_COUNT];
    int32_t emerg_bypass_mc;
} domain_thresh_t;

static const domain_thresh_t k_domain_thresh[THERM_SENSOR_DOM_CNT] = {
    /* THERM_SENSOR_SOC:  62/68/74/80 C rise, 58/64/70/76 C clear */
    { { 0, 62000, 68000, 74000, 80000 }, { 0, 58000, 64000, 70000, 76000 }, 85000 },
    /* THERM_SENSOR_GPU:  58/64/70/76 C rise, 54/60/66/72 C clear */
    { { 0, 58000, 64000, 70000, 76000 }, { 0, 54000, 60000, 66000, 72000 }, 80000 },
    /* THERM_SENSOR_NPU:  62/68/74/80 C rise, 58/64/70/76 C clear */
    { { 0, 62000, 68000, 74000, 80000 }, { 0, 58000, 64000, 70000, 76000 }, 84000 },
    /* THERM_SENSOR_SKIN: 39/41/43/46 C rise, 37.5/39.5/41.5/44 C clear (quiet_therm) */
    { { 0, 39000, 41000, 43000, 46000 }, { 0, 37500, 39500, 41500, 44000 }, 49000 },
    /* THERM_SENSOR_PCB:  48/52/56/60 C rise, 45/49/53/57 C clear (cpu_therm board NTC) */
    { { 0, 48000, 52000, 56000, 60000 }, { 0, 45000, 49000, 53000, 57000 }, 64000 },
    /* THERM_SENSOR_BATT: 41/44/47/50 C rise, 39.5/42.5/45/47.5 C clear (compute derate only) */
    { { 0, 41000, 44000, 47000, 50000 }, { 0, 39500, 42500, 45000, 47500 }, 53000 },
};

static const struct {
    int policy_id;
    const char *policy_name;
    uint64_t min_khz;
    uint64_t max_khz;
} k_cpu_specs[DIJUN_CPU_CLUSTER_COUNT] = {
    { 0, "policy0",  334230ULL, DIJUN_P0_LIVE_MAX_KHZ },
    { 2, "policy2",  417790ULL, DIJUN_P2_LIVE_MAX_KHZ },
    { 4, "policy4",  691200ULL, DIJUN_P4_LIVE_MAX_KHZ },
    { 8, "policy8", 1891200ULL, DIJUN_P8_LIVE_MAX_KHZ },
};

static const uint64_t k_npu_fallback_opps[DIJUN_NPU_OPP_COUNT] = {
    177000000ULL, 355000000ULL, 538000000ULL, 855000000ULL, 1200000000ULL
};

static const uint64_t k_ddr_fallback_opps[DIJUN_DDR_OPP_COUNT] = {
    836000000ULL, 1672000000ULL, 2133000000ULL, 2750000000ULL, 3608000000ULL,
    4200000000ULL, 5472000000ULL, 6400000000ULL, 8533000000ULL, 9600000000ULL
};

uint64_t dijun_thermd_monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

const char *dijun_owner_mode_name(dijun_thermd_owner_mode_t mode)
{
    switch (mode) {
    case DIJUN_OWNER_STANDBY_YIELD:       return "STANDBY_YIELD";
    case DIJUN_OWNER_COOP_SYNTH:          return "COOP_SYNTH";
    case DIJUN_OWNER_THERMAL_ACTIVE:      return "THERMAL_ACTIVE";
    case DIJUN_OWNER_FALLBACK_STANDALONE:
    default:                              return "FALLBACK_STANDALONE";
    }
}

static bool path_has_dotdot(const char *p)
{
    return (p == NULL) || (strstr(p, "..") != NULL);
}

static bool contains_icase(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static void build_rooted_path(const char *root, char *out, size_t cap, const char *rel)
{
    if (!out || cap == 0) {
        return;
    }
    if (!root || root[0] == '\0' || (root[0] == '/' && root[1] == '\0')) {
        snprintf(out, cap, "%s", rel);
    } else {
        snprintf(out, cap, "%s%s", root, rel);
    }
}

static void ensure_parent_dirs(const char *file_path)
{
    if (!file_path || file_path[0] == '\0' || path_has_dotdot(file_path)) {
        return;
    }
    char dir[PATH_MAX];
    int n = snprintf(dir, sizeof(dir), "%s", file_path);
    if (n <= 0 || (size_t)n >= sizeof(dir)) {
        return;
    }
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) {
        return;
    }
    *slash = '\0';

    mode_t old_mask = umask(0022);
    for (char *p = dir + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(dir, 0755);
            *p = '/';
        }
    }
    (void)mkdir(dir, 0755);
    umask(old_mask);
}

static int read_small_text(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2U || path_has_dotdot(path)) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return (int)n;
}

static int read_whole_text(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2U || path_has_dotdot(path)) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0;
    while (total + 1U < cap) {
        ssize_t n = read(fd, buf + total, cap - 1U - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return (total > 0U) ? (int)total : -1;
}

static bool read_u64_sysfs(const char *path, uint64_t *out)
{
    char buf[64];
    if (read_small_text(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool read_temp_mc(const char *path, int32_t *out_mc)
{
    char buf[64];
    if (read_small_text(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0') {
        return false;
    }
    if (v > -200L && v < 200L) {
        v *= 1000L;
    }
    /* Reject bogus disconnected sensor readings (<= 0 mC or >= 150000 mC) */
    if (v <= 0L || v >= 150000L) {
        return false;
    }
    *out_mc = (int32_t)v;
    return true;
}

static int cmp_u64_asc(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static size_t parse_u64_opp_list(const char *path, uint64_t *arr, size_t max_cnt, uint64_t hard_cap)
{
    char buf[1024];
    if (read_small_text(path, buf, sizeof(buf)) <= 0) {
        return 0U;
    }
    size_t cnt = 0U;
    const char *p = buf;
    while (*p != '\0' && cnt < max_cnt) {
        while (*p != '\0' && !isdigit((unsigned char)*p)) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        char *end = NULL;
        unsigned long long v = strtoull(p, &end, 10);
        if (end == p) {
            break;
        }
        if (v > 0ULL && (hard_cap == 0ULL || (uint64_t)v <= hard_cap)) {
            arr[cnt++] = (uint64_t)v;
        }
        p = end;
    }
    if (cnt > 1U) {
        qsort(arr, cnt, sizeof(uint64_t), cmp_u64_asc);
        size_t uniq = 1U;
        for (size_t i = 1U; i < cnt; ++i) {
            if (arr[i] != arr[uniq - 1U]) {
                arr[uniq++] = arr[i];
            }
        }
        cnt = uniq;
    }
    return cnt;
}

/* Snap ceiling down to highest valid hardware OPP <= target (floor to opp[0]). */
static uint64_t snap_ceiling_opp(const uint64_t *opps, size_t cnt, uint64_t target,
                                 uint64_t hw_min, uint64_t hw_max)
{
    if (hw_max > 0ULL && target > hw_max) {
        target = hw_max;
    }
    if (cnt == 0U) {
        if (hw_min > 0ULL && target < hw_min) {
            return hw_min;
        }
        return target;
    }
    uint64_t best = opps[0];
    for (size_t i = 0U; i < cnt; ++i) {
        if (opps[i] <= target) {
            best = opps[i];
        } else {
            break;
        }
    }
    if (hw_max > 0ULL && best > hw_max) {
        best = hw_max;
    }
    return best;
}

static void log_append_raw(const dijun_thermd_ctx_t *ctx, const char *line, size_t len)
{
    if (!ctx || ctx->cfg.log_path[0] == '\0' || path_has_dotdot(ctx->cfg.log_path)) {
        return;
    }
    ensure_parent_dirs(ctx->cfg.log_path);
    mode_t old_mask = umask(0022);
    int fd = open(ctx->cfg.log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    umask(old_mask);
    if (fd < 0) {
        return;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (w == 0) {
            break;
        }
        off += (size_t)w;
    }
    close(fd);
}

static void thermd_log_locked(dijun_thermd_ctx_t *ctx, const char *fmt, ...)
{
    if (!ctx || ctx->log_capped) {
        return;
    }
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);

    if (!ctx->log_header_written) {
        ctx->log_header_written = true;
        struct stat st;
        if (stat(ctx->cfg.log_path, &st) == 0 && st.st_size > 0) {
            if ((uint64_t)st.st_size >= (uint64_t)DIJUN_THERMD_LOG_MAX_BYTES) {
                ctx->log_bytes = DIJUN_THERMD_LOG_MAX_BYTES;
                ctx->log_capped = true;
                return;
            }
            ctx->log_bytes = (uint32_t)st.st_size;
        }
        char hdr[256];
        int hlen = snprintf(
            hdr, sizeof(hdr),
            "[%ld.%03ld] vdi-build=%s pid=%d dry_run=%d gpu=%d npu=%d ddr=%d interval_ms=%d deb=%u/%u\n",
            (long)ts.tv_sec, ts.tv_nsec / 1000000L,
            DIJUN_THERMD_BUILD_ID, (int)getpid(),
            ctx->cfg.dry_run ? 1 : 0,
            ctx->cfg.enable_gpu_cap ? 1 : 0,
            ctx->cfg.enable_npu_cap ? 1 : 0,
            ctx->cfg.enable_ddr_cap ? 1 : 0,
            ctx->cfg.interval_ms,
            ctx->cfg.rise_debounce_ticks,
            ctx->cfg.clear_debounce_ticks);
        if (hlen > 0) {
            size_t ulen = ((size_t)hlen < sizeof(hdr)) ? (size_t)hlen : (sizeof(hdr) - 1U);
            log_append_raw(ctx, hdr, ulen);
            ctx->log_bytes += (uint32_t)ulen;
            if (ctx->cfg.verbose) {
                fputs(hdr, stderr);
            }
        }
    }

    char line[384];
    int pfx = snprintf(line, sizeof(line), "[%ld.%03ld] ",
                       (long)ts.tv_sec, ts.tv_nsec / 1000000L);
    if (pfx < 0 || (size_t)pfx >= sizeof(line)) {
        return;
    }

    va_list ap;
    va_start(ap, fmt);
    int body = vsnprintf(line + pfx, sizeof(line) - (size_t)pfx, fmt, ap);
    va_end(ap);
    if (body < 0) {
        return;
    }

    size_t total = (size_t)pfx + (size_t)body;
    if (total >= sizeof(line) - 1U) {
        total = sizeof(line) - 2U;
    }
    if (total == 0U || line[total - 1U] != '\n') {
        line[total++] = '\n';
    }
    line[total] = '\0';

    if (ctx->log_bytes + total >= DIJUN_THERMD_LOG_MAX_BYTES) {
        static const char cap_msg[] = "vdi-diag capped=1 reason=256KiB_limit\n";
        log_append_raw(ctx, cap_msg, sizeof(cap_msg) - 1U);
        ctx->log_capped = true;
        return;
    }

    log_append_raw(ctx, line, total);
    ctx->log_bytes += (uint32_t)total;
    if (ctx->cfg.verbose) {
        fputs(line, stderr);
    }
}

static bool write_atomic_0644(const char *target_path, const char *body, size_t len)
{
    if (!target_path || target_path[0] == '\0' || path_has_dotdot(target_path) || !body) {
        return false;
    }
    ensure_parent_dirs(target_path);
    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", target_path, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return false;
    }
    mode_t old_mask = umask(0022);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    umask(old_mask);
    if (fd < 0) {
        return false;
    }
    size_t off = 0U;
    bool ok = true;
    while (off < len) {
        ssize_t w = write(fd, body + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        if (w == 0) {
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    if (!ok) {
        (void)unlink(tmp_path);
        return false;
    }
    if (rename(tmp_path, target_path) != 0) {
        (void)unlink(tmp_path);
        return false;
    }
    return true;
}

/* ---------- Protocol Parsers (DTPC-v1) ---------- */

bool dijun_parse_perf_status_text(const char *text, dijun_perf_snapshot_t *out)
{
    if (!text || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->screen_on = true;
    bool saw_state = false;

    const char *p = text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0U && l < 256U) {
            char line[256];
            memcpy(line, p, l);
            line[l] = '\0';
            if (l > 0U && line[l - 1U] == '\r') {
                line[--l] = '\0';
            }
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                const char *k = line;
                const char *v = eq + 1;
                if (strcmp(k, "state") == 0) {
                    saw_state = true;
                    snprintf(out->state_str, sizeof(out->state_str), "%s", v);
                    if (strcmp(v, "STANDBY") == 0) {
                        out->state = DIJUN_PERF_REMOTE_STANDBY;
                    } else if (strcmp(v, "AOD_DOZE") == 0) {
                        out->state = DIJUN_PERF_REMOTE_AOD_DOZE;
                    } else if (strcmp(v, "IDLE") == 0) {
                        out->state = DIJUN_PERF_REMOTE_IDLE;
                    } else if (strcmp(v, "INTERACTION") == 0) {
                        out->state = DIJUN_PERF_REMOTE_INTERACTION;
                    } else if (strcmp(v, "THERMAL_GUARD") == 0) {
                        out->state = DIJUN_PERF_REMOTE_THERMAL_GUARD;
                    }
                } else if (strcmp(k, "perf_mode") == 0) {
                    snprintf(out->perf_mode, sizeof(out->perf_mode), "%s", v);
                } else if (strcmp(k, "screen_on") == 0) {
                    out->screen_on = (strtoul(v, NULL, 10) != 0UL);
                } else if (strcmp(k, "aod_doze_active") == 0) {
                    out->aod_doze_active = (strtoul(v, NULL, 10) != 0UL);
                } else if (strcmp(k, "policy0_min_khz") == 0) {
                    out->policy_min_khz[0] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy0_max_khz") == 0) {
                    out->policy_max_khz[0] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy2_min_khz") == 0) {
                    out->policy_min_khz[1] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy2_max_khz") == 0) {
                    out->policy_max_khz[1] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy4_min_khz") == 0) {
                    out->policy_min_khz[2] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy4_max_khz") == 0) {
                    out->policy_max_khz[2] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy8_min_khz") == 0) {
                    out->policy_min_khz[3] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy8_max_khz") == 0) {
                    out->policy_max_khz[3] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "gpu_min_hz") == 0) {
                    out->gpu_min_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "gpu_max_hz") == 0) {
                    out->gpu_max_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "ddr_min_hz") == 0) {
                    out->ddr_min_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "ddr_max_hz") == 0) {
                    out->ddr_max_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, DIJUN_R4P10_TS_KEY_PERF_HB_MONO_MS) == 0) {
                    out->perf_hb_mono_ms = (uint64_t)strtoull(v, NULL, 10);
                    out->has_perf_hb = true;
                } else if (strcmp(k, DIJUN_R4P10_TS_KEY_PERF_HB_TTL_MS) == 0) {
                    out->perf_hb_ttl_ms = (uint32_t)strtoul(v, NULL, 10);
                } else if (strcmp(k, DIJUN_R4P10_TS_KEY_TZ_VALID_MASK) == 0) {
                    out->tz_valid_mask = (uint64_t)strtoull(v, NULL, 0);
                    out->has_tz_valid_mask = true;
                }
            }
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    out->alive = saw_state;
    return saw_state;
}

bool dijun_parse_thermal_ceiling_text(const char *text, dijun_thermal_ceiling_t *out)
{
    if (!text || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    bool saw_proto = false;

    const char *p = text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0U && l < 256U) {
            char line[256];
            memcpy(line, p, l);
            line[l] = '\0';
            if (l > 0U && line[l - 1U] == '\r') {
                line[--l] = '\0';
            }
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                const char *k = line;
                const char *v = eq + 1;
                if (strcmp(k, "proto_version") == 0) {
                    out->proto_version = (uint32_t)strtoul(v, NULL, 10);
                    saw_proto = (out->proto_version == DIJUN_THERMD_PROTO_VERSION);
                } else if (strcmp(k, "thermd_alive") == 0) {
                    out->thermd_alive = (strtoul(v, NULL, 10) != 0UL);
                } else if (strcmp(k, "thermd_pid") == 0) {
                    out->thermd_pid = (int32_t)strtol(v, NULL, 10);
                } else if (strcmp(k, "seq") == 0) {
                    out->seq = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "timestamp_ms") == 0) {
                    out->timestamp_ms = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "overall_level") == 0) {
                    out->overall_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "cpu_level") == 0) {
                    out->cpu_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "gpu_level") == 0) {
                    out->gpu_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "npu_level") == 0) {
                    out->npu_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "ddr_level") == 0) {
                    out->ddr_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "skin_level") == 0) {
                    out->skin_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "batt_level") == 0) {
                    out->batt_level = (int)strtol(v, NULL, 10);
                } else if (strcmp(k, "policy0_ceiling_khz") == 0) {
                    out->cpu_ceiling_khz[0] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy2_ceiling_khz") == 0) {
                    out->cpu_ceiling_khz[1] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy4_ceiling_khz") == 0) {
                    out->cpu_ceiling_khz[2] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "policy8_ceiling_khz") == 0) {
                    out->cpu_ceiling_khz[3] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "gpu_ceiling_hz") == 0) {
                    out->gpu_ceiling_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "npu_ceiling_hz") == 0) {
                    out->npu_ceiling_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "ddr_ceiling_hz") == 0) {
                    out->ddr_ceiling_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_policy0_max_khz") == 0) {
                    out->effective_cpu_max_khz[0] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_policy2_max_khz") == 0) {
                    out->effective_cpu_max_khz[1] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_policy4_max_khz") == 0) {
                    out->effective_cpu_max_khz[2] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_policy8_max_khz") == 0) {
                    out->effective_cpu_max_khz[3] = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_gpu_max_hz") == 0) {
                    out->effective_gpu_max_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_npu_max_hz") == 0) {
                    out->effective_npu_max_hz = (uint64_t)strtoull(v, NULL, 10);
                } else if (strcmp(k, "effective_ddr_max_hz") == 0) {
                    out->effective_ddr_max_hz = (uint64_t)strtoull(v, NULL, 10);
                }
            }
        }
        if (!nl) {
            break;
        }
        p = nl + 1;
    }
    return saw_proto;
}

/* ---------- Strict Allowlist Write Gate ---------- */

bool dijun_thermd_is_whitelisted_write_path(const dijun_thermd_ctx_t *ctx, const char *path)
{
    if (!ctx || !path || path[0] != '/' || path_has_dotdot(path)) {
        return false;
    }
    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        if (ctx->cpus[i].present) {
            if (strcmp(path, ctx->cpus[i].max_freq_path) == 0 ||
                strcmp(path, ctx->cpus[i].min_freq_path) == 0) {
                return true;
            }
        }
    }
    for (int i = 0; i < DEVFREQ_DOM_CNT; ++i) {
        if (ctx->devfreqs[i].present && ctx->devfreqs[i].enabled) {
            if (strcmp(path, ctx->devfreqs[i].max_freq_path) == 0 ||
                strcmp(path, ctx->devfreqs[i].min_freq_path) == 0) {
                return true;
            }
        }
    }
    return false;
}

static int safe_write_freq_locked(dijun_thermd_ctx_t *ctx, const char *path,
                                  uint64_t val, uint64_t hard_ceiling)
{
    if (!dijun_thermd_is_whitelisted_write_path(ctx, path)) {
        ctx->blocked_writes++;
        thermd_log_locked(ctx, "BLOCKED non-whitelisted sysfs write");
        return -EPERM;
    }
    uint64_t clamped = (hard_ceiling > 0ULL && val > hard_ceiling) ? hard_ceiling : val;
    if (clamped == 0ULL) {
        return -EINVAL;
    }
    if (ctx->cfg.dry_run) {
        return 0;
    }

    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    char num[32];
    int n = snprintf(num, sizeof(num), "%" PRIu64 "\n", clamped);
    if (n <= 0 || (size_t)n >= sizeof(num)) {
        close(fd);
        return -EINVAL;
    }
    ssize_t w;
    do {
        w = write(fd, num, (size_t)n);
    } while (w < 0 && errno == EINTR);
    int saved_err = (w < 0) ? errno : 0;
    close(fd);
    if (w != (ssize_t)n) {
        return (saved_err != 0) ? -saved_err : -EIO;
    }
    ctx->sysfs_writes++;
    return 0;
}

int dijun_thermd_safe_write_freq(dijun_thermd_ctx_t *ctx, const char *path,
                                 uint64_t val, uint64_t hard_ceiling)
{
    if (!ctx) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    int rc = safe_write_freq_locked(ctx, path, val, hard_ceiling);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

/* ---------- Hardware Topology Discovery ---------- */

static bool classify_thermal_zone(const char *tz_type, dijun_sensor_domain_t *out_dom, bool *is_emulated)
{
    *is_emulated = false;
    if (!tz_type || tz_type[0] == '\0') {
        return false;
    }
    /* EXPLICITLY IGNORE emulated fixed 35C shell-thermal, soc-lowtemp, and virtual sensors */
    if (strcmp(tz_type, "shell-thermal") == 0 ||
        strcmp(tz_type, "soc-lowtemp") == 0 ||
        contains_icase(tz_type, "virtual")) {
        *is_emulated = true;
        return false;
    }
    if (strcmp(tz_type, "soc-thermal") == 0 ||
        strcmp(tz_type, "cpu-8") == 0 ||
        strcmp(tz_type, "cpu-9") == 0 ||
        strcmp(tz_type, "cpu-5") == 0 ||
        strcmp(tz_type, "cpu-6") == 0 ||
        strcmp(tz_type, "cpu-3") == 0 ||
        strcmp(tz_type, "cpu-crg") == 0 ||
        strcmp(tz_type, "cpu-top") == 0 ||
        strcmp(tz_type, "cpu-ccw-0") == 0 ||
        strcmp(tz_type, "cpu-ccw-1") == 0 ||
        strcmp(tz_type, "cpub-pause") == 0 ||
        strcmp(tz_type, "soc-hp") == 0) {
        *out_dom = THERM_SENSOR_SOC;
        return true;
    }
    if (strcmp(tz_type, "gpu-ss-max") == 0 ||
        strcmp(tz_type, "gpu-crg") == 0 ||
        strcmp(tz_type, "gpu-ss-0") == 0 ||
        strcmp(tz_type, "gpu-ss-1") == 0 ||
        strcmp(tz_type, "gpu-ss-2") == 0 ||
        strcmp(tz_type, "gpu-ss-3") == 0) {
        *out_dom = THERM_SENSOR_GPU;
        return true;
    }
    if (strcmp(tz_type, "npu-ss-max") == 0 ||
        strcmp(tz_type, "npu-crg") == 0 ||
        strcmp(tz_type, "npu-ss-0") == 0 ||
        strcmp(tz_type, "npu-ss-1") == 0 ||
        strcmp(tz_type, "npu-ss-2") == 0) {
        *out_dom = THERM_SENSOR_NPU;
        return true;
    }
    if (strcmp(tz_type, "quiet_therm") == 0) {
        *out_dom = THERM_SENSOR_SKIN;
        return true;
    }
    if (strcmp(tz_type, "cpu_therm") == 0) {
        *out_dom = THERM_SENSOR_PCB;
        return true;
    }
    if (strcmp(tz_type, "battery") == 0) {
        *out_dom = THERM_SENSOR_BATT;
        return true;
    }
    return false;
}

static void discover_thermal_zones_locked(dijun_thermd_ctx_t *ctx)
{
    ctx->zone_count = 0U;
    ctx->ignored_emulated_zones = 0U;
    ctx->shell_thermal_dir[0] = '\0';
    ctx->shell_thermal_present = false;

    char tdir[PATH_MAX];
    build_rooted_path(ctx->cfg.sysfs_root, tdir, sizeof(tdir), "/sys/class/thermal");
    DIR *d = opendir(tdir);
    if (!d) {
        return;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL && ctx->zone_count < DIJUN_THERMD_MAX_ZONES) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0 || path_has_dotdot(ent->d_name)) {
            continue;
        }
        char type_path[PATH_MAX];
        int tn = snprintf(type_path, sizeof(type_path), "%s/%s/type", tdir, ent->d_name);
        if (tn <= 0 || (size_t)tn >= sizeof(type_path)) {
            continue;
        }
        char tz_type[64];
        if (read_small_text(type_path, tz_type, sizeof(tz_type)) <= 0) {
            continue;
        }
        dijun_sensor_domain_t dom = THERM_SENSOR_SOC;
        bool is_emul = false;
        if (!classify_thermal_zone(tz_type, &dom, &is_emul)) {
            if (is_emul) {
                ctx->ignored_emulated_zones++;
                if (strcmp(tz_type, "shell-thermal") == 0 && !ctx->shell_thermal_present) {
                    int sn = snprintf(ctx->shell_thermal_dir, sizeof(ctx->shell_thermal_dir),
                                      "%s/%s", tdir, ent->d_name);
                    if (sn > 0 && (size_t)sn < sizeof(ctx->shell_thermal_dir) &&
                        !path_has_dotdot(ctx->shell_thermal_dir)) {
                        ctx->shell_thermal_present = true;
                    } else {
                        ctx->shell_thermal_dir[0] = '\0';
                    }
                }
                thermd_log_locked(ctx, "skip emulated zone=%s type=%s", ent->d_name, tz_type);
            }
            continue;
        }
        dijun_tz_binding_t *zb = &ctx->zones[ctx->zone_count];
        memset(zb, 0, sizeof(*zb));
        snprintf(zb->zone_name, sizeof(zb->zone_name), "%s", ent->d_name);
        snprintf(zb->zone_type, sizeof(zb->zone_type), "%s", tz_type);
        int pn = snprintf(zb->temp_path, sizeof(zb->temp_path), "%s/%s/temp", tdir, ent->d_name);
        if (pn <= 0 || (size_t)pn >= sizeof(zb->temp_path)) {
            continue;
        }
        zb->domain = dom;
        ctx->zone_count++;
        thermd_log_locked(ctx, "bound zone=%s type=%s domain=%d", zb->zone_name, zb->zone_type, (int)dom);
    }
    closedir(d);
}

static void discover_cpu_domains_locked(dijun_thermd_ctx_t *ctx)
{
    ctx->present_cpu_clusters = 0U;
    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        dijun_cpu_domain_t *c = &ctx->cpus[i];
        memset(c, 0, sizeof(*c));
        c->policy_id = k_cpu_specs[i].policy_id;
        c->policy_name = k_cpu_specs[i].policy_name;

        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/%s", c->policy_name);
        build_rooted_path(ctx->cfg.sysfs_root, c->dir_path, sizeof(c->dir_path), rel);

        struct stat st;
        if (stat(c->dir_path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        snprintf(c->min_freq_path, sizeof(c->min_freq_path), "%s/scaling_min_freq", c->dir_path);
        snprintf(c->max_freq_path, sizeof(c->max_freq_path), "%s/scaling_max_freq", c->dir_path);
        snprintf(c->cpuinfo_min_path, sizeof(c->cpuinfo_min_path), "%s/cpuinfo_min_freq", c->dir_path);
        snprintf(c->cpuinfo_max_path, sizeof(c->cpuinfo_max_path), "%s/cpuinfo_max_freq", c->dir_path);

        uint64_t cmax = 0ULL;
        if (read_u64_sysfs(c->cpuinfo_max_path, &cmax) && cmax > 0ULL) {
            c->hw_max_khz = (cmax <= k_cpu_specs[i].max_khz) ? cmax : k_cpu_specs[i].max_khz;
        } else {
            c->hw_max_khz = k_cpu_specs[i].max_khz;
        }

        uint64_t cmin = 0ULL;
        if (read_u64_sysfs(c->cpuinfo_min_path, &cmin) && cmin > 0ULL) {
            c->hw_min_khz = cmin;
        } else {
            c->hw_min_khz = k_cpu_specs[i].min_khz;
        }

        char avail_p[PATH_MAX];
        snprintf(avail_p, sizeof(avail_p), "%s/scaling_available_frequencies", c->dir_path);
        c->opp_count = parse_u64_opp_list(avail_p, c->opp_khz, DIJUN_THERMD_MAX_OPPS, c->hw_max_khz);

        uint64_t smax = 0ULL;
        if (!read_u64_sysfs(c->max_freq_path, &smax) || smax == 0ULL) {
            continue;
        }
        c->initial_max_khz = (smax <= c->hw_max_khz) ? smax : c->hw_max_khz;
        uint64_t smin = 0ULL;
        if (read_u64_sysfs(c->min_freq_path, &smin) && smin > 0ULL) {
            c->initial_min_khz = (smin <= c->initial_max_khz) ? smin : c->hw_min_khz;
        } else {
            c->initial_min_khz = c->hw_min_khz;
        }
        c->last_written_max_khz = c->initial_max_khz;
        c->present = true;
        ctx->present_cpu_clusters++;
        thermd_log_locked(ctx, "cpu %s hw_min=%" PRIu64 " hw_max=%" PRIu64 " init_max=%" PRIu64 " opps=%zu",
                          c->policy_name, c->hw_min_khz, c->hw_max_khz, c->initial_max_khz, c->opp_count);
    }
}

static int classify_devfreq_node(const char *name, const char *dir_path)
{
    if (!name || !dir_path || contains_icase(name, "cdev") || strchr(name, '/') != NULL) {
        return -1;
    }
    char compat[256];
    memset(compat, 0, sizeof(compat));
    char cp[PATH_MAX];
    snprintf(cp, sizeof(cp), "%s/device/of_node/compatible", dir_path);
    int fd = open(cp, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, compat, sizeof(compat) - 1U);
        close(fd);
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) {
                if (compat[i] == '\0') {
                    compat[i] = ' ';
                }
            }
            compat[n] = '\0';
        }
    }

    if (contains_icase(name, "npu_freq") || contains_icase(name, "npufreq") ||
        contains_icase(compat, "xring,npu_freq") || contains_icase(compat, "npu_freq")) {
        return (int)DEVFREQ_DOM_NPU;
    }
    if (contains_icase(name, "gpufreq") || contains_icase(name, "mali") ||
        contains_icase(name, "panthor") || contains_icase(compat, "xring,gpufreq") ||
        contains_icase(compat, "gpufreq")) {
        return (int)DEVFREQ_DOM_GPU;
    }
    if (contains_icase(name, "ddr_devfreq") || contains_icase(name, "ddrfreq") ||
        contains_icase(compat, "xring,ddr_devfreq") || contains_icase(compat, "ddr_devfreq")) {
        return (int)DEVFREQ_DOM_DDR;
    }
    return -1;
}

static void discover_devfreq_domains_locked(dijun_thermd_ctx_t *ctx)
{
    static const char *const k_roles[DEVFREQ_DOM_CNT] = { "gpu", "npu", "ddr" };
    static const uint64_t k_hard_caps[DEVFREQ_DOM_CNT] = {
        DIJUN_GPU_LIVE_MAX_HZ, DIJUN_NPU_LIVE_MAX_HZ, DIJUN_DDR_LIVE_MAX_HZ
    };

    ctx->present_devfreqs = 0U;
    for (int i = 0; i < DEVFREQ_DOM_CNT; ++i) {
        memset(&ctx->devfreqs[i], 0, sizeof(ctx->devfreqs[i]));
        ctx->devfreqs[i].idx = (dijun_devfreq_idx_t)i;
        ctx->devfreqs[i].role_name = k_roles[i];
    }
    ctx->devfreqs[DEVFREQ_DOM_GPU].enabled = ctx->cfg.enable_gpu_cap;
    ctx->devfreqs[DEVFREQ_DOM_NPU].enabled = ctx->cfg.enable_npu_cap;
    ctx->devfreqs[DEVFREQ_DOM_DDR].enabled = ctx->cfg.enable_ddr_cap;

    char root_dir[PATH_MAX];
    build_rooted_path(ctx->cfg.sysfs_root, root_dir, sizeof(root_dir), "/sys/class/devfreq");
    DIR *d = opendir(root_dir);
    if (!d) {
        return;
    }

    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || path_has_dotdot(de->d_name)) {
            continue;
        }
        char full[PATH_MAX];
        int fn = snprintf(full, sizeof(full), "%s/%s", root_dir, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) {
            continue;
        }
        int kind = classify_devfreq_node(de->d_name, full);
        if (kind < 0 || kind >= DEVFREQ_DOM_CNT || ctx->devfreqs[kind].present) {
            continue;
        }

        dijun_devfreq_domain_t *df = &ctx->devfreqs[kind];
        snprintf(df->dev_name, sizeof(df->dev_name), "%s", de->d_name);
        snprintf(df->dir_path, sizeof(df->dir_path), "%s", full);
        snprintf(df->min_freq_path, sizeof(df->min_freq_path), "%s/min_freq", full);
        snprintf(df->max_freq_path, sizeof(df->max_freq_path), "%s/max_freq", full);

        uint64_t cur_max = 0ULL;
        if (!read_u64_sysfs(df->max_freq_path, &cur_max) || cur_max == 0ULL) {
            continue;
        }

        char avail_p[PATH_MAX];
        snprintf(avail_p, sizeof(avail_p), "%s/available_frequencies", full);
        df->opp_count = parse_u64_opp_list(avail_p, df->opp_hz, DIJUN_THERMD_MAX_OPPS, k_hard_caps[kind]);
        if (df->opp_count == 0U && kind == DEVFREQ_DOM_NPU) {
            memcpy(df->opp_hz, k_npu_fallback_opps, sizeof(k_npu_fallback_opps));
            df->opp_count = DIJUN_NPU_OPP_COUNT;
        } else if (df->opp_count == 0U && kind == DEVFREQ_DOM_DDR && cur_max >= 8000000000ULL) {
            memcpy(df->opp_hz, k_ddr_fallback_opps, sizeof(k_ddr_fallback_opps));
            df->opp_count = DIJUN_DDR_OPP_COUNT;
        }

        if (df->opp_count > 0U) {
            df->hw_min_hz = df->opp_hz[0];
            df->hw_max_hz = df->opp_hz[df->opp_count - 1U];
        } else {
            df->hw_min_hz = 0ULL;
            df->hw_max_hz = (cur_max <= k_hard_caps[kind]) ? cur_max : k_hard_caps[kind];
        }

        df->initial_max_hz = (cur_max <= df->hw_max_hz) ? cur_max : df->hw_max_hz;
        uint64_t cur_min = 0ULL;
        if (read_u64_sysfs(df->min_freq_path, &cur_min)) {
            df->initial_min_hz = (cur_min <= df->initial_max_hz) ? cur_min : df->hw_min_hz;
        } else {
            df->initial_min_hz = df->hw_min_hz;
        }
        df->last_written_max_hz = df->initial_max_hz;
        df->present = true;
        ctx->present_devfreqs++;
        thermd_log_locked(ctx, "devfreq %s (%s) en=%d hw_min=%" PRIu64 " hw_max=%" PRIu64 " init_max=%" PRIu64 " opps=%zu",
                          df->dev_name, df->role_name, df->enabled ? 1 : 0,
                          df->hw_min_hz, df->hw_max_hz, df->initial_max_hz, df->opp_count);
    }
    closedir(d);
}

/* ---------- Hysteresis + Debounce Engine ---------- */

static int compute_raw_hyst_level(int cur_level, int32_t temp_mc, const domain_thresh_t *th)
{
    int rise_lvl = 0;
    for (int lvl = DIJUN_THERM_LEVEL_COUNT - 1; lvl >= 1; --lvl) {
        if (temp_mc >= th->rise_mc[lvl]) {
            rise_lvl = lvl;
            break;
        }
    }

    int hold_lvl = 0;
    for (int lvl = cur_level; lvl >= 1; --lvl) {
        if (temp_mc >= th->clear_mc[lvl]) {
            hold_lvl = lvl;
            break;
        }
    }
    return (rise_lvl > hold_lvl) ? rise_lvl : hold_lvl;
}

static int update_domain_hyst(dijun_hyst_state_t *hs, int32_t temp_mc,
                              const domain_thresh_t *th,
                              uint32_t rise_deb, uint32_t clear_deb,
                              bool immediate, bool allow_debounce_advance)
{
    int desired = compute_raw_hyst_level(hs->current_level, temp_mc, th);
    if (desired == hs->current_level) {
        hs->pending_level = hs->current_level;
        hs->pending_ticks = 0U;
        return hs->current_level;
    }

    /* Emergency high-temperature bypass skips rise debounce for silicon safety */
    bool emerg_bypass = (desired > hs->current_level) && (temp_mc >= th->emerg_bypass_mc);
    if (!allow_debounce_advance && !immediate && !emerg_bypass) {
        return hs->current_level;
    }
    uint32_t need = immediate ? 1U : ((desired > hs->current_level) ? rise_deb : clear_deb);
    if (need < 1U || emerg_bypass) {
        need = 1U;
    }

    if (desired == hs->pending_level) {
        hs->pending_ticks++;
    } else {
        hs->pending_level = desired;
        hs->pending_ticks = 1U;
    }

    if (hs->pending_ticks >= need) {
        hs->current_level = desired;
        hs->pending_ticks = 0U;
    }
    return hs->current_level;
}

static int max_int(int a, int b)
{
    return (a > b) ? a : b;
}

/* ---------- Perf Daemon Snapshot Ingestion (Contract C Monotonic Watchdog) ---------- */

static void supplement_perf_hb_from_scene_locked(const dijun_thermd_ctx_t *ctx,
                                                 dijun_perf_snapshot_t *parsed)
{
    if (!ctx || !parsed || (parsed->has_perf_hb && parsed->has_tz_valid_mask)) {
        return;
    }
    char spath[PATH_MAX];
    build_rooted_path(ctx->cfg.sysfs_root, spath, sizeof(spath), DIJUN_R4P10_THERMAL_SCENE_PATH);
    char sbuf[1536];
    if (read_whole_text(spath, sbuf, sizeof(sbuf)) <= 0) {
        return;
    }
    bool scene_has_hb = false;
    uint64_t scene_hb_ms = 0ULL;
    uint32_t scene_ttl_ms = 0U;
    bool scene_has_tz = false;
    uint64_t scene_tz_mask = 0ULL;
    const char *p = sbuf;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l > 0U && l < 128U) {
            char line[128];
            memcpy(line, p, l);
            line[l] = '\0';
            if (l > 0U && line[l - 1U] == '\r') line[--l] = '\0';
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                const char *k = line;
                const char *v = eq + 1;
                if (strcmp(k, DIJUN_R4P10_TS_KEY_PERF_HB_MONO_MS) == 0) {
                    scene_hb_ms = (uint64_t)strtoull(v, NULL, 10);
                    scene_has_hb = true;
                } else if (strcmp(k, DIJUN_R4P10_TS_KEY_PERF_HB_TTL_MS) == 0) {
                    scene_ttl_ms = (uint32_t)strtoul(v, NULL, 10);
                } else if (strcmp(k, DIJUN_R4P10_TS_KEY_TZ_VALID_MASK) == 0) {
                    scene_tz_mask = (uint64_t)strtoull(v, NULL, 0);
                    scene_has_tz = true;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (!parsed->has_perf_hb && scene_has_hb) {
        parsed->perf_hb_mono_ms = scene_hb_ms;
        parsed->has_perf_hb = true;
        if (parsed->perf_hb_ttl_ms == 0U && scene_ttl_ms > 0U) {
            parsed->perf_hb_ttl_ms = scene_ttl_ms;
        }
    }
    /* Never backfill a stale thermal_scene.state tz_valid_mask into a newer perf_daemon.status */
    if (!parsed->has_tz_valid_mask && scene_has_tz && scene_has_hb &&
        (!parsed->has_perf_hb || scene_hb_ms >= parsed->perf_hb_mono_ms)) {
        parsed->tz_valid_mask = scene_tz_mask;
        parsed->has_tz_valid_mask = true;
    }
}

static void sample_panel_brightness_locked(dijun_thermd_ctx_t *ctx)
{
    ctx->panel_bri_known = false;
    ctx->panel_bri_val = 0ULL;
    static const char *const k_bri_rels[2] = {
        "/sys/class/backlight/panel0-backlight/brightness",
        "/sys/class/backlight/panel0-backlight/actual_brightness"
    };
    for (size_t i = 0U; i < 2U; ++i) {
        char bri_path[PATH_MAX];
        build_rooted_path(ctx->cfg.sysfs_root, bri_path, sizeof(bri_path), k_bri_rels[i]);
        uint64_t bri = 0ULL;
        if (read_u64_sysfs(bri_path, &bri)) {
            ctx->panel_bri_known = true;
            ctx->panel_bri_val = bri;
            return;
        }
    }
}

static bool perf_snap_is_alive_at(const dijun_thermd_ctx_t *ctx,
                                  const dijun_perf_snapshot_t *snap,
                                  uint64_t eff_now_ms)
{
    if (!ctx || !snap || !snap->has_perf_hb) {
        return false;
    }
    bool standby_or_aod = (!snap->screen_on ||
                           snap->state == DIJUN_PERF_REMOTE_STANDBY ||
                           snap->state == DIJUN_PERF_REMOTE_AOD_DOZE);
    if (standby_or_aod) {
        if (!ctx->panel_bri_known) {
            standby_or_aod = false;
        } else if (ctx->panel_bri_val > 0ULL && snap->state == DIJUN_PERF_REMOTE_STANDBY) {
            standby_or_aod = false;
        }
    }
    return dijun_r4p10_perf_hb_is_alive(snap->perf_hb_mono_ms, snap->perf_hb_ttl_ms,
                                        standby_or_aod, eff_now_ms);
}

static void holdover_last_valid_perf_snap_locked(dijun_thermd_ctx_t *ctx, uint64_t eff_now_ms)
{
    if (ctx->cfg.once_mode || !ctx->has_last_valid_perf_snap || ctx->cfg.perf_snap_holdover_ms == 0ULL) {
        ctx->has_last_valid_perf_snap = false;
        ctx->perf_snap_fail_since_ms = 0ULL;
        return;
    }
    if (ctx->perf_snap_fail_since_ms == 0ULL) {
        ctx->perf_snap_fail_since_ms = eff_now_ms;
    }
    bool within_holdover = (eff_now_ms >= ctx->perf_snap_fail_since_ms) &&
                           ((eff_now_ms - ctx->perf_snap_fail_since_ms) <= ctx->cfg.perf_snap_holdover_ms);
    if (within_holdover && perf_snap_is_alive_at(ctx, &ctx->last_valid_perf_snap, eff_now_ms)) {
        ctx->perf_snap = ctx->last_valid_perf_snap;
        ctx->perf_snap_holdover_hits++;
        return;
    }
    ctx->has_last_valid_perf_snap = false;
    ctx->perf_snap_fail_since_ms = 0ULL;
}

static void refresh_perf_snapshot_locked(dijun_thermd_ctx_t *ctx, uint64_t now_ms,
                                         uint64_t *out_eff_now_ms)
{
    memset(&ctx->perf_snap, 0, sizeof(ctx->perf_snap));
    ctx->perf_snap.screen_on = true;
    sample_panel_brightness_locked(ctx);

    if (ctx->cfg.perf_status_path[0] == '\0' || path_has_dotdot(ctx->cfg.perf_status_path)) {
        ctx->has_last_valid_perf_snap = false;
        ctx->perf_snap_fail_since_ms = 0ULL;
        if (out_eff_now_ms) {
            *out_eff_now_ms = (now_ms > 0ULL) ? now_ms : dijun_thermd_monotonic_ms();
        }
        return;
    }

    struct stat st;
    bool transient_io_err = false;
    dijun_perf_snapshot_t parsed;
    memset(&parsed, 0, sizeof(parsed));

    if (stat(ctx->cfg.perf_status_path, &st) != 0) {
        transient_io_err = true;
    } else {
        char buf[8192];
        int r = read_whole_text(ctx->cfg.perf_status_path, buf, sizeof(buf));
        if (r <= 0 || (size_t)r >= (sizeof(buf) - 1U) || buf[r - 1] != '\n') {
            transient_io_err = true;
        } else if (!dijun_parse_perf_status_text(buf, &parsed)) {
            transient_io_err = true;
        } else {
            parsed.mtime_sec = (uint64_t)st.st_mtime;
            supplement_perf_hb_from_scene_locked(ctx, &parsed);
            if (!parsed.has_perf_hb) {
                transient_io_err = true;
            }
        }
    }

    /* Sample live CLOCK_MONOTONIC strictly AFTER reading perf_daemon.status when now_ms == 0ULL
     * so a status written during thermal-zone reads never appears in the future (perf_hb > now). */
    uint64_t eff_now_ms = (now_ms > 0ULL) ? now_ms : dijun_thermd_monotonic_ms();
    if (out_eff_now_ms) {
        *out_eff_now_ms = eff_now_ms;
    }

    if (transient_io_err) {
        holdover_last_valid_perf_snap_locked(ctx, eff_now_ms);
        return;
    }

    /* R4P10 P0-07 (Contract C): Strictly monotonic liveness via dijun_r4p10_perf_hb_is_alive().
     * Genuine heartbeat expiry / future timestamp on a complete status file never holds over. */
    if (!perf_snap_is_alive_at(ctx, &parsed, eff_now_ms)) {
        ctx->has_last_valid_perf_snap = false;
        ctx->perf_snap_fail_since_ms = 0ULL;
        return;
    }

    ctx->perf_snap = parsed;
    ctx->last_valid_perf_snap = parsed;
    ctx->has_last_valid_perf_snap = true;
    ctx->perf_snap_fail_since_ms = 0ULL;
}

/* ---------- Coordinated Sysfs Actuation ---------- */

static void apply_cpu_cluster_cap_locked(dijun_thermd_ctx_t *ctx, int idx,
                                         uint64_t thermal_cap_khz,
                                         bool active_throttle,
                                         bool cooldown_release,
                                         bool standby_yield,
                                         uint64_t *out_eff_khz)
{
    dijun_cpu_domain_t *c = &ctx->cpus[idx];
    if (!c->present) {
        *out_eff_khz = thermal_cap_khz;
        return;
    }

    uint64_t perf_max = (ctx->perf_snap.alive && ctx->perf_snap.policy_max_khz[idx] > 0ULL)
                            ? ctx->perf_snap.policy_max_khz[idx]
                            : 0ULL;
    uint64_t snapped_therm = snap_ceiling_opp(c->opp_khz, c->opp_count, thermal_cap_khz,
                                              c->hw_min_khz, c->hw_max_khz);
    uint64_t eff = dijun_synthesize_ceiling_u64(perf_max, snapped_therm, c->hw_max_khz);
    eff = snap_ceiling_opp(c->opp_khz, c->opp_count, eff, c->hw_min_khz, c->hw_max_khz);
    if (idx == 3 && eff > DIJUN_P8_LIVE_MAX_KHZ) {
        eff = DIJUN_P8_LIVE_MAX_KHZ;
    }
    *out_eff_khz = eff;

    /* In standby yield with perf_daemon owning a lower or equal cap, emit 0 writes */
    if (standby_yield && perf_max > 0ULL && perf_max <= snapped_therm) {
        ctx->sysfs_dedup_hits++;
        return;
    }

    /* When steady at L0 with live perf_daemon, yield scaling_max_freq ownership cleanly */
    if (!active_throttle && !cooldown_release && ctx->perf_snap.alive) {
        ctx->sysfs_dedup_hits++;
        return;
    }

    /* Standalone L0 restore target respects initial entry cap */
    uint64_t write_target = eff;
    if (!active_throttle && !ctx->perf_snap.alive && c->initial_max_khz < write_target) {
        write_target = c->initial_max_khz;
    }

    uint64_t cur_sysfs_max = 0ULL;
    bool have_cur = read_u64_sysfs(c->max_freq_path, &cur_sysfs_max);
    if (have_cur && cur_sysfs_max == write_target) {
        c->last_written_max_khz = write_target;
        ctx->sysfs_dedup_hits++;
        return;
    }

    /* If perf_daemon boosted scaling_min_freq above our thermal ceiling, lower min FIRST */
    uint64_t cur_sysfs_min = 0ULL;
    if (read_u64_sysfs(c->min_freq_path, &cur_sysfs_min) && cur_sysfs_min > write_target) {
        (void)safe_write_freq_locked(ctx, c->min_freq_path, write_target, c->hw_max_khz);
    }

    int rc = safe_write_freq_locked(ctx, c->max_freq_path, write_target, c->hw_max_khz);
    if (rc == 0) {
        if (have_cur && cur_sysfs_max > write_target && ctx->perf_snap.alive) {
            ctx->coop_clamp_enforcements++;
        }
        c->last_written_max_khz = write_target;
        c->modified_by_us = true;
    }
    thermd_log_locked(ctx, "set %s max_khz=%" PRIu64 " (therm=%" PRIu64 " perf=%" PRIu64 " rc=%d)",
                      c->policy_name, write_target, snapped_therm, perf_max, rc);
}

static void apply_devfreq_cap_locked(dijun_thermd_ctx_t *ctx, dijun_devfreq_idx_t idx,
                                     uint64_t thermal_cap_hz,
                                     bool active_throttle,
                                     bool cooldown_release,
                                     bool standby_yield,
                                     bool exclusive_domain,
                                     uint64_t *out_eff_hz)
{
    dijun_devfreq_domain_t *df = &ctx->devfreqs[idx];
    if (!df->present || !df->enabled) {
        *out_eff_hz = thermal_cap_hz;
        return;
    }

    uint64_t perf_max = 0ULL;
    if (!exclusive_domain && ctx->perf_snap.alive) {
        if (idx == DEVFREQ_DOM_GPU) {
            perf_max = ctx->perf_snap.gpu_max_hz;
        } else if (idx == DEVFREQ_DOM_DDR) {
            perf_max = ctx->perf_snap.ddr_max_hz;
        }
    }

    uint64_t snapped_therm = snap_ceiling_opp(df->opp_hz, df->opp_count, thermal_cap_hz,
                                              df->hw_min_hz, df->hw_max_hz);
    uint64_t eff = dijun_synthesize_ceiling_u64(perf_max, snapped_therm, df->hw_max_hz);
    eff = snap_ceiling_opp(df->opp_hz, df->opp_count, eff, df->hw_min_hz, df->hw_max_hz);
    *out_eff_hz = eff;

    if (!exclusive_domain && standby_yield && perf_max > 0ULL && perf_max <= snapped_therm) {
        ctx->sysfs_dedup_hits++;
        return;
    }
    if (!exclusive_domain && !active_throttle && !cooldown_release && ctx->perf_snap.alive) {
        ctx->sysfs_dedup_hits++;
        return;
    }

    uint64_t write_target = eff;
    if (!active_throttle && (!ctx->perf_snap.alive || exclusive_domain) &&
        df->initial_max_hz > 0ULL && df->initial_max_hz < write_target) {
        write_target = df->initial_max_hz;
    }

    uint64_t cur_sysfs_max = 0ULL;
    bool have_cur = read_u64_sysfs(df->max_freq_path, &cur_sysfs_max);
    if (have_cur && cur_sysfs_max == write_target) {
        df->last_written_max_hz = write_target;
        ctx->sysfs_dedup_hits++;
        return;
    }

    uint64_t cur_sysfs_min = 0ULL;
    if (read_u64_sysfs(df->min_freq_path, &cur_sysfs_min) && cur_sysfs_min > write_target) {
        (void)safe_write_freq_locked(ctx, df->min_freq_path, write_target, df->hw_max_hz);
    }

    int rc = safe_write_freq_locked(ctx, df->max_freq_path, write_target, df->hw_max_hz);
    if (rc == 0) {
        if (!exclusive_domain && have_cur && cur_sysfs_max > write_target && ctx->perf_snap.alive) {
            ctx->coop_clamp_enforcements++;
        }
        df->last_written_max_hz = write_target;
        df->modified_by_us = true;
    }
    thermd_log_locked(ctx, "set %s (%s) max_hz=%" PRIu64 " (therm=%" PRIu64 " perf=%" PRIu64 " rc=%d)",
                      df->dev_name, df->role_name, write_target, snapped_therm, perf_max, rc);
}

/* ---------- Status & DTPC-v1 Ceiling Publication ---------- */

static size_t format_ceiling_payload_locked(const dijun_thermd_ctx_t *ctx, bool alive,
                                            char *buf, size_t cap)
{
    const dijun_thermal_ceiling_t *c = &ctx->last_ceiling;
    int n = snprintf(
        buf, cap,
        "proto_version=%u\n"
        "thermd_alive=%d\n"
        "thermd_pid=%d\n"
        "thermd_build=%s\n"
        "seq=%" PRIu64 "\n"
        "timestamp_ms=%" PRIu64 "\n"
        "owner_mode=%s\n"
        "perf_daemon_alive=%d\n"
        "perf_daemon_state=%s\n"
        "overall_level=%d\n"
        "cpu_level=%d\n"
        "gpu_level=%d\n"
        "npu_level=%d\n"
        "ddr_level=%d\n"
        "skin_level=%d\n"
        "batt_level=%d\n"
        "soc_temp_mc=%d\n"
        "gpu_temp_mc=%d\n"
        "npu_temp_mc=%d\n"
        "skin_temp_mc=%d\n"
        "batt_temp_mc=%d\n"
        "zones_bound=%zu\n"
        "ignored_emulated_zones=%u\n"
        "policy0_ceiling_khz=%" PRIu64 "\n"
        "policy2_ceiling_khz=%" PRIu64 "\n"
        "policy4_ceiling_khz=%" PRIu64 "\n"
        "policy8_ceiling_khz=%" PRIu64 "\n"
        "gpu_ceiling_hz=%" PRIu64 "\n"
        "npu_ceiling_hz=%" PRIu64 "\n"
        "ddr_ceiling_hz=%" PRIu64 "\n"
        "effective_policy0_max_khz=%" PRIu64 "\n"
        "effective_policy2_max_khz=%" PRIu64 "\n"
        "effective_policy4_max_khz=%" PRIu64 "\n"
        "effective_policy8_max_khz=%" PRIu64 "\n"
        "effective_gpu_max_hz=%" PRIu64 "\n"
        "effective_npu_max_hz=%" PRIu64 "\n"
        "effective_ddr_max_hz=%" PRIu64 "\n"
        "transitions=%" PRIu64 "\n"
        "sysfs_writes=%" PRIu64 "\n"
        "sysfs_dedup_hits=%" PRIu64 "\n"
        "coop_clamp_enforcements=%" PRIu64 "\n"
        "standby_yield_ticks=%" PRIu64 "\n"
        "blocked_writes=%" PRIu64 "\n"
        "l05_watchdog_mode=%d\n"
        "l05_watchdog_tripped=%d\n"
        "l05_failover_active=%d\n"
        "l05_failover_reason=%s\n"
        "panel_bri_known=%d\n"
        "critical_tz_ok=%d\n"
        "perf_snap_holdover_hits=%" PRIu64 "\n",
        DIJUN_THERMD_PROTO_VERSION,
        alive ? 1 : 0,
        (int)getpid(),
        DIJUN_THERMD_BUILD_ID,
        c->seq,
        c->timestamp_ms,
        dijun_owner_mode_name(ctx->owner_mode),
        ctx->perf_snap.alive ? 1 : 0,
        ctx->perf_snap.alive ? ctx->perf_snap.state_str : "ABSENT",
        c->overall_level,
        c->cpu_level,
        c->gpu_level,
        c->npu_level,
        c->ddr_level,
        c->skin_level,
        c->batt_level,
        (int)c->soc_temp_mc,
        (int)c->gpu_temp_mc,
        (int)c->npu_temp_mc,
        (int)c->skin_temp_mc,
        (int)c->batt_temp_mc,
        ctx->zone_count,
        ctx->ignored_emulated_zones,
        c->cpu_ceiling_khz[0],
        c->cpu_ceiling_khz[1],
        c->cpu_ceiling_khz[2],
        c->cpu_ceiling_khz[3],
        c->gpu_ceiling_hz,
        c->npu_ceiling_hz,
        c->ddr_ceiling_hz,
        c->effective_cpu_max_khz[0],
        c->effective_cpu_max_khz[1],
        c->effective_cpu_max_khz[2],
        c->effective_cpu_max_khz[3],
        c->effective_gpu_max_hz,
        c->effective_npu_max_hz,
        c->effective_ddr_max_hz,
        ctx->transitions,
        ctx->sysfs_writes,
        ctx->sysfs_dedup_hits,
        ctx->coop_clamp_enforcements,
        ctx->standby_yield_ticks,
        ctx->blocked_writes,
        ctx->cfg.l05_watchdog_mode ? 1 : 0,
        ctx->l05_watchdog_tripped ? 1 : 0,
        ctx->l05_failover_active ? 1 : 0,
        ctx->l05_failover_reason[0] ? ctx->l05_failover_reason : "none",
        ctx->panel_bri_known ? 1 : 0,
        ctx->critical_tz_ok ? 1 : 0,
        ctx->perf_snap_holdover_hits);
    if (n <= 0) {
        return 0U;
    }
    return ((size_t)n < cap) ? (size_t)n : (cap - 1U);
}

static void publish_status_locked(dijun_thermd_ctx_t *ctx, uint64_t now_ms, bool force, bool alive)
{
    if (ctx->cfg.dry_run) {
        return;
    }
    /* #10B: In cool screen-off STANDBY_YIELD steady state, do NOT rewrite
     * /data/vendor/dijun/thermal_ceiling.conf on heartbeat (perf_daemon watches
     * thermal_ceiling.conf via inotify and has zero staleness expiry, so periodic
     * rewrites would wake perf_daemon out of poll(-1) deep sleep every 30s). */
    if (!force && ctx->last_status_write_ms != 0ULL &&
        ctx->owner_mode == DIJUN_OWNER_STANDBY_YIELD &&
        ctx->last_ceiling.overall_level == 0) {
        return;
    }
    if (!force && ctx->last_status_write_ms != 0ULL &&
        now_ms >= ctx->last_status_write_ms &&
        (now_ms - ctx->last_status_write_ms) < DIJUN_THERMD_STATUS_HB_MS) {
        return;
    }
    char body[2048];
    size_t len = format_ceiling_payload_locked(ctx, alive, body, sizeof(body));
    if (len == 0U) {
        return;
    }
    ctx->last_status_write_ms = now_ms;
    (void)write_atomic_0644(ctx->cfg.status_path, body, len);
    (void)write_atomic_0644(ctx->cfg.ceiling_path, body, len);
    if (ctx->cfg.ceiling_mirror_path[0] != '\0' &&
        strcmp(ctx->cfg.ceiling_mirror_path, ctx->cfg.ceiling_path) != 0) {
        (void)write_atomic_0644(ctx->cfg.ceiling_mirror_path, body, len);
    }
}

/* ---------- Public Lifecycle API ---------- */

void dijun_thermd_config_defaults(dijun_thermd_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->log_path, sizeof(cfg->log_path), "%s", DIJUN_THERMD_DEFAULT_LOG);
    snprintf(cfg->pid_path, sizeof(cfg->pid_path), "%s", DIJUN_THERMD_DEFAULT_PID);
    snprintf(cfg->status_path, sizeof(cfg->status_path), "%s", DIJUN_THERMD_DEFAULT_STATUS);
    snprintf(cfg->ceiling_path, sizeof(cfg->ceiling_path), "%s", DIJUN_THERMD_DEFAULT_CEILING);
    snprintf(cfg->ceiling_mirror_path, sizeof(cfg->ceiling_mirror_path), "%s", DIJUN_THERMD_MIRROR_CEILING);
    snprintf(cfg->perf_status_path, sizeof(cfg->perf_status_path), "%s", DIJUN_PERF_DEFAULT_STATUS);
    cfg->dry_run = false;
    cfg->once_mode = false;
    cfg->verbose = false;
    cfg->enable_gpu_cap = true;
    cfg->enable_npu_cap = true;
    cfg->enable_ddr_cap = true;
    cfg->l05_watchdog_mode = true;
    cfg->interval_ms = DIJUN_THERMD_DEFAULT_POLL_MS;
    cfg->standby_interval_ms = DIJUN_THERMD_DEFAULT_STANDBY_POLL_MS;
    cfg->rise_debounce_ticks = 2U;
    cfg->clear_debounce_ticks = 3U;
    cfg->perf_stale_sec = DIJUN_PERF_STATUS_STALE_SEC;
    cfg->l05_perf_stale_sec = DIJUN_L05_PERF_STALE_SEC;
    cfg->perf_snap_holdover_ms = DIJUN_THERMD_PERF_SNAP_HOLDOVER_MS;
    cfg->l05_failover_min_dwell_ms = DIJUN_THERMD_L05_FAILOVER_DWELL_MS;
    cfg->l05_failover_recover_ticks = DIJUN_THERMD_L05_RECOVER_TICKS;
}

int dijun_thermd_init(dijun_thermd_ctx_t *ctx, const dijun_thermd_config_t *cfg)
{
    if (!ctx || !cfg) {
        return -EINVAL;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->cfg = *cfg;
    if (ctx->cfg.interval_ms < 50) {
        ctx->cfg.interval_ms = 50;
    } else if (ctx->cfg.interval_ms > 10000) {
        ctx->cfg.interval_ms = 10000;
    }
    if (ctx->cfg.standby_interval_ms <= 0) {
        ctx->cfg.standby_interval_ms = ctx->cfg.interval_ms;
    } else {
        if (ctx->cfg.standby_interval_ms < ctx->cfg.interval_ms) {
            ctx->cfg.standby_interval_ms = ctx->cfg.interval_ms;
        }
        if (ctx->cfg.standby_interval_ms > 60000) {
            ctx->cfg.standby_interval_ms = 60000;
        }
    }
    if (ctx->cfg.rise_debounce_ticks < 1U) {
        ctx->cfg.rise_debounce_ticks = 1U;
    }
    if (ctx->cfg.clear_debounce_ticks < 1U) {
        ctx->cfg.clear_debounce_ticks = 1U;
    }

    pthread_mutex_init(&ctx->lock, NULL);
    pthread_mutex_lock(&ctx->lock);

    discover_thermal_zones_locked(ctx);
    discover_cpu_domains_locked(ctx);
    discover_devfreq_domains_locked(ctx);
    refresh_perf_snapshot_locked(ctx, 0ULL, NULL);

    ctx->owner_mode = ctx->perf_snap.alive ? DIJUN_OWNER_COOP_SYNTH : DIJUN_OWNER_FALLBACK_STANDALONE;
    ctx->last_ceiling.proto_version = DIJUN_THERMD_PROTO_VERSION;
    ctx->last_ceiling.thermd_alive = true;
    ctx->last_ceiling.thermd_pid = (int32_t)getpid();
    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        ctx->last_ceiling.cpu_ceiling_khz[i] = k_opp_ladder[0].cpu_khz[i];
        ctx->last_ceiling.effective_cpu_max_khz[i] =
            ctx->cpus[i].present ? ctx->cpus[i].initial_max_khz : k_opp_ladder[0].cpu_khz[i];
    }
    ctx->last_ceiling.gpu_ceiling_hz = k_opp_ladder[0].gpu_hz;
    ctx->last_ceiling.npu_ceiling_hz = k_opp_ladder[0].npu_hz;
    ctx->last_ceiling.ddr_ceiling_hz = k_opp_ladder[0].ddr_hz;
    ctx->last_ceiling.effective_gpu_max_hz = k_opp_ladder[0].gpu_hz;
    ctx->last_ceiling.effective_npu_max_hz = k_opp_ladder[0].npu_hz;
    ctx->last_ceiling.effective_ddr_max_hz = k_opp_ladder[0].ddr_hz;
    ctx->initialized = true;

    thermd_log_locked(ctx, "loop ready zones=%zu ignored_emul=%u cpus=%zu devfreqs=%zu perf_alive=%d",
                      ctx->zone_count, ctx->ignored_emulated_zones,
                      ctx->present_cpu_clusters, ctx->present_devfreqs,
                      ctx->perf_snap.alive ? 1 : 0);

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

void dijun_thermd_destroy(dijun_thermd_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->initialized = false;
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
}

static bool is_shell_guard_allowed_path(const dijun_thermd_ctx_t *ctx, const char *path)
{
    if (!ctx || !path || path[0] != '/' || path_has_dotdot(path)) {
        return false;
    }
    if (ctx->shell_thermal_present && ctx->shell_thermal_dir[0] != '\0') {
        static const char *const k_tz_attrs[3] = {
            "/trip_point_0_temp",
            "/trip_point_1_temp",
            "/mode"
        };
        size_t dlen = strlen(ctx->shell_thermal_dir);
        if (strncmp(path, ctx->shell_thermal_dir, dlen) == 0) {
            const char *suffix = path + dlen;
            for (size_t i = 0U; i < 3U; ++i) {
                if (strcmp(suffix, k_tz_attrs[i]) == 0) {
                    return true;
                }
            }
        }
    }
    char cdev_pfx[PATH_MAX];
    build_rooted_path(ctx->cfg.sysfs_root, cdev_pfx, sizeof(cdev_pfx),
                      "/sys/class/thermal/cooling_device");
    size_t clen = strlen(cdev_pfx);
    if (strncmp(path, cdev_pfx, clen) == 0) {
        char idx_ch = path[clen];
        if (idx_ch >= '0' && idx_ch < ('0' + DIJUN_THERMD_SHELL_CDEV_COUNT) &&
            strcmp(path + clen + 1U, "/cur_state") == 0) {
            return true;
        }
    }
    return false;
}

static bool is_shell_attr_readonly(const char *path)
{
    struct stat st;
    if (!path || path_has_dotdot(path) || lstat(path, &st) != 0) {
        return false;
    }
    return S_ISREG(st.st_mode) && ((st.st_mode & (mode_t)0222) == (mode_t)0);
}

static int write_shell_guard_attr_locked(const dijun_thermd_ctx_t *ctx, const char *path,
                                         const char *val)
{
    if (!is_shell_guard_allowed_path(ctx, path) || !val || val[0] == '\0') {
        return -EPERM;
    }
    if (ctx->cfg.dry_run) {
        return 0;
    }
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%s\n", val);
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        close(fd);
        return -EINVAL;
    }
    ssize_t w;
    do {
        w = write(fd, buf, (size_t)n);
    } while (w < 0 && errno == EINTR);
    int saved_err = (w < 0) ? errno : 0;
    close(fd);
    if (w != (ssize_t)n) {
        return (saved_err != 0) ? -saved_err : -EIO;
    }
    return 0;
}

static bool read_signed_i32_sysfs(const char *path, int32_t *out)
{
    char buf[64];
    if (!out || read_small_text(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0' || v < INT32_MIN || v > INT32_MAX) {
        return false;
    }
    *out = (int32_t)v;
    return true;
}

/*
 * Persistently guard against emulated fixed-35C shell-thermal (vsens3) pinning
 * cpufreq cooling_device0..3 at room temperature when all real thermal domains
 * are valid and safely cool. Never touches trip_point_2 (110C critical),
 * non-passive trips, or emul_temp, and never requires CAP_DAC_OVERRIDE.
 */
static void guard_shell_thermal_locked(dijun_thermd_ctx_t *ctx, uint64_t now_ms,
                                       const int32_t max_mc[THERM_SENSOR_DOM_CNT],
                                       bool critical_tz_ok, int overall_lvl)
{
    if (!ctx || ctx->cfg.dry_run || !ctx->shell_thermal_present ||
        ctx->shell_thermal_dir[0] == '\0') {
        return;
    }
    if (ctx->shell_guard_checked && now_ms >= ctx->last_shell_guard_ms &&
        (now_ms - ctx->last_shell_guard_ms) < DIJUN_THERMD_SHELL_GUARD_INTERVAL_MS) {
        return;
    }
    if (!critical_tz_ok || overall_lvl > 0 ||
        max_mc[THERM_SENSOR_SKIN] >= DIJUN_THERMD_SHELL_SAFE_SKIN_MC ||
        max_mc[THERM_SENSOR_SOC] >= DIJUN_THERMD_SHELL_SAFE_SOC_MC ||
        (ctx->dom_temp_valid[THERM_SENSOR_GPU] &&
         max_mc[THERM_SENSOR_GPU] >= DIJUN_THERMD_SHELL_SAFE_GPU_MC) ||
        max_mc[THERM_SENSOR_BATT] >= DIJUN_THERMD_SHELL_SAFE_BATT_MC) {
        return;
    }

    char type_path[PATH_MAX];
    char mode_path[PATH_MAX];
    char tp0_type_path[PATH_MAX];
    char tp1_type_path[PATH_MAX];
    char tp0_temp_path[PATH_MAX];
    char tp1_temp_path[PATH_MAX];
    if (snprintf(type_path, sizeof(type_path), "%s/type", ctx->shell_thermal_dir) >= (int)sizeof(type_path) ||
        snprintf(mode_path, sizeof(mode_path), "%s/mode", ctx->shell_thermal_dir) >= (int)sizeof(mode_path) ||
        snprintf(tp0_type_path, sizeof(tp0_type_path), "%s/trip_point_0_type", ctx->shell_thermal_dir) >= (int)sizeof(tp0_type_path) ||
        snprintf(tp1_type_path, sizeof(tp1_type_path), "%s/trip_point_1_type", ctx->shell_thermal_dir) >= (int)sizeof(tp1_type_path) ||
        snprintf(tp0_temp_path, sizeof(tp0_temp_path), "%s/trip_point_0_temp", ctx->shell_thermal_dir) >= (int)sizeof(tp0_temp_path) ||
        snprintf(tp1_temp_path, sizeof(tp1_temp_path), "%s/trip_point_1_temp", ctx->shell_thermal_dir) >= (int)sizeof(tp1_temp_path)) {
        return;
    }

    char ztype[64];
    if (read_small_text(type_path, ztype, sizeof(ztype)) <= 0 ||
        strcmp(ztype, "shell-thermal") != 0) {
        return;
    }
    char mode[32];
    if (read_small_text(mode_path, mode, sizeof(mode)) <= 0) {
        return;
    }

    bool repaired = false;
    bool allow_cdev_clear = false;
    if (strcmp(mode, "disabled") == 0) {
        allow_cdev_clear = true;
    } else if (strcmp(mode, "enabled") == 0) {
        char tp0_type[32];
        char tp1_type[32];
        if (read_small_text(tp0_type_path, tp0_type, sizeof(tp0_type)) <= 0 ||
            read_small_text(tp1_type_path, tp1_type, sizeof(tp1_type)) <= 0 ||
            strcmp(tp0_type, "passive") != 0 || strcmp(tp1_type, "passive") != 0) {
            ctx->shell_guard_checked = true;
            ctx->last_shell_guard_ms = now_ms;
            return;
        }
        int32_t t0 = 0;
        int32_t t1 = 0;
        if (!read_signed_i32_sysfs(tp0_temp_path, &t0) ||
            !read_signed_i32_sysfs(tp1_temp_path, &t1)) {
            return;
        }
        if (t0 < DIJUN_THERMD_SHELL_TRIP0_TARGET_MC ||
            t1 < DIJUN_THERMD_SHELL_TRIP1_TARGET_MC) {
            bool any_ro = false;
            bool any_eacces = false;
            bool t0_ok = (t0 >= DIJUN_THERMD_SHELL_TRIP0_TARGET_MC);
            bool t1_ok = (t1 >= DIJUN_THERMD_SHELL_TRIP1_TARGET_MC);
            if (!t0_ok) {
                int rc = write_shell_guard_attr_locked(ctx, tp0_temp_path, "40000");
                if (rc == 0) {
                    t0_ok = true;
                    repaired = true;
                } else if (rc == -EROFS || (rc == -EACCES && is_shell_attr_readonly(tp0_temp_path))) {
                    any_ro = true;
                } else if (rc == -EACCES || rc == -EPERM) {
                    any_eacces = true;
                }
            }
            if (!t1_ok) {
                int rc = write_shell_guard_attr_locked(ctx, tp1_temp_path, "45000");
                if (rc == 0) {
                    t1_ok = true;
                    repaired = true;
                } else if (rc == -EROFS || (rc == -EACCES && is_shell_attr_readonly(tp1_temp_path))) {
                    any_ro = true;
                } else if (rc == -EACCES || rc == -EPERM) {
                    any_eacces = true;
                }
            }
            if (any_eacces) {
                ctx->shell_guard_eacces_retries++;
            } else if (any_ro && !(t0_ok && t1_ok)) {
                int mrc = write_shell_guard_attr_locked(ctx, mode_path, "disabled");
                if (mrc == 0) {
                    repaired = true;
                    allow_cdev_clear = true;
                    thermd_log_locked(ctx, "shell-thermal guard fallback mode=disabled (trips ro)");
                } else if (mrc == -EACCES || mrc == -EPERM) {
                    ctx->shell_guard_eacces_retries++;
                }
            }
            if (t0_ok && t1_ok) {
                allow_cdev_clear = true;
            }
            if (repaired) {
                ctx->shell_guard_repairs++;
                thermd_log_locked(ctx, "shell-thermal guard repaired t0=%d t1=%d", (int)t0, (int)t1);
            }
        } else {
            allow_cdev_clear = true;
        }
    }

    if (allow_cdev_clear) {
        for (int ci = 0; ci < DIJUN_THERMD_SHELL_CDEV_COUNT; ++ci) {
            char rel_type[96];
            char rel_cur[96];
            char ctype_path[PATH_MAX];
            char ccur_path[PATH_MAX];
            snprintf(rel_type, sizeof(rel_type), "/sys/class/thermal/cooling_device%d/type", ci);
            snprintf(rel_cur, sizeof(rel_cur), "/sys/class/thermal/cooling_device%d/cur_state", ci);
            build_rooted_path(ctx->cfg.sysfs_root, ctype_path, sizeof(ctype_path), rel_type);
            build_rooted_path(ctx->cfg.sysfs_root, ccur_path, sizeof(ccur_path), rel_cur);
            char ctype[64];
            if (read_small_text(ctype_path, ctype, sizeof(ctype)) <= 0 ||
                strncmp(ctype, "cpufreq-cpu", 11) != 0) {
                continue;
            }
            uint64_t cur_state = 0ULL;
            if (!read_u64_sysfs(ccur_path, &cur_state) || cur_state == 0ULL) {
                continue;
            }
            int crc = write_shell_guard_attr_locked(ctx, ccur_path, "0");
            if (crc == 0) {
                ctx->shell_guard_cdev_clears++;
                thermd_log_locked(ctx, "shell-thermal guard cleared cooling_device%d state=%" PRIu64 "->0",
                                  ci, cur_state);
            } else if (crc == -EACCES || crc == -EPERM) {
                ctx->shell_guard_eacces_retries++;
            }
        }
    }

    ctx->shell_guard_checked = true;
    ctx->last_shell_guard_ms = now_ms;
}

int dijun_thermd_step(dijun_thermd_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);

    /* 1. Read real thermal sensors with per-domain validity tracking (NEVER backfill 0 as cool!) */
    bool live_clock = (now_ms == 0ULL);
    uint64_t step_now_ms = live_clock ? dijun_thermd_monotonic_ms() : now_ms;

    int32_t max_mc[THERM_SENSOR_DOM_CNT];
    bool dom_has_zone[THERM_SENSOR_DOM_CNT];
    bool dom_valid[THERM_SENSOR_DOM_CNT];
    for (int d = 0; d < THERM_SENSOR_DOM_CNT; ++d) {
        max_mc[d] = 0;
        dom_has_zone[d] = false;
        dom_valid[d] = false;
    }
    for (size_t i = 0U; i < ctx->zone_count; ++i) {
        dijun_sensor_domain_t dom = ctx->zones[i].domain;
        dom_has_zone[dom] = true;
        int32_t t = 0;
        if (!read_temp_mc(ctx->zones[i].temp_path, &t)) {
            continue;
        }
        if (!dom_valid[dom] || t > max_mc[dom]) {
            max_mc[dom] = t;
            dom_valid[dom] = true;
        }
    }
    for (int d = 0; d < THERM_SENSOR_DOM_CNT; ++d) {
        ctx->dom_temp_mc[d] = dom_valid[d] ? max_mc[d] : 0;
        ctx->dom_temp_valid[d] = dom_valid[d];
    }
    bool critical_tz_ok = (ctx->zone_count > 0U) &&
                          dom_valid[THERM_SENSOR_SOC] &&
                          dom_valid[THERM_SENSOR_SKIN] &&
                          dom_valid[THERM_SENSOR_BATT];
    ctx->critical_tz_ok = critical_tz_ok;

    /* 2. Refresh perf_daemon snapshot (Contract C monotonic heartbeat, live-clock post-read) */
    refresh_perf_snapshot_locked(ctx, live_clock ? 0ULL : step_now_ms, &step_now_ms);

    /* 3. Per-domain hysteresis + debounce update (sub-interval bursts never accelerate debounce,
     * while emergency >= critical thresholds always bypass debounce immediately) */
    bool immediate = ctx->cfg.once_mode;
    uint64_t min_hyst_gap = (uint64_t)(ctx->cfg.interval_ms / 2);
    bool hyst_tick_due = immediate ||
                         (ctx->last_hyst_step_ms == 0ULL) ||
                         (step_now_ms < ctx->last_hyst_step_ms) ||
                         ((step_now_ms - ctx->last_hyst_step_ms) >= min_hyst_gap);
    if (hyst_tick_due) {
        ctx->last_hyst_step_ms = step_now_ms;
    }
    int soc_lvl = update_domain_hyst(&ctx->hyst[THERM_SENSOR_SOC], max_mc[THERM_SENSOR_SOC],
                                     &k_domain_thresh[THERM_SENSOR_SOC],
                                     ctx->cfg.rise_debounce_ticks, ctx->cfg.clear_debounce_ticks,
                                     immediate, hyst_tick_due);
    int gpu_raw_lvl = update_domain_hyst(&ctx->hyst[THERM_SENSOR_GPU], max_mc[THERM_SENSOR_GPU],
                                         &k_domain_thresh[THERM_SENSOR_GPU],
                                         ctx->cfg.rise_debounce_ticks, ctx->cfg.clear_debounce_ticks,
                                         immediate, hyst_tick_due);
    int npu_raw_lvl = update_domain_hyst(&ctx->hyst[THERM_SENSOR_NPU], max_mc[THERM_SENSOR_NPU],
                                         &k_domain_thresh[THERM_SENSOR_NPU],
                                         ctx->cfg.rise_debounce_ticks, ctx->cfg.clear_debounce_ticks,
                                         immediate, hyst_tick_due);
    int skin_lvl = update_domain_hyst(&ctx->hyst[THERM_SENSOR_SKIN], max_mc[THERM_SENSOR_SKIN],
                                      &k_domain_thresh[THERM_SENSOR_SKIN],
                                      ctx->cfg.rise_debounce_ticks, ctx->cfg.clear_debounce_ticks,
                                      immediate, hyst_tick_due);
    int pcb_lvl = update_domain_hyst(&ctx->hyst[THERM_SENSOR_PCB], max_mc[THERM_SENSOR_PCB],
                                     &k_domain_thresh[THERM_SENSOR_PCB],
                                     ctx->cfg.rise_debounce_ticks, ctx->cfg.clear_debounce_ticks,
                                     immediate, hyst_tick_due);
    int batt_lvl = update_domain_hyst(&ctx->hyst[THERM_SENSOR_BATT], max_mc[THERM_SENSOR_BATT],
                                      &k_domain_thresh[THERM_SENSOR_BATT],
                                      ctx->cfg.rise_debounce_ticks, ctx->cfg.clear_debounce_ticks,
                                      immediate, hyst_tick_due);

    /* Combine chassis comfort (quiet_therm) & PCB NTC (cpu_therm) + battery compute derating */
    int chassis_lvl = max_int(skin_lvl, pcb_lvl);
    int global_lvl = max_int(chassis_lvl, batt_lvl);

    /* Compute effective per-subsystem throttle levels (0..4) */
    int hot_accel = max_int(gpu_raw_lvl, npu_raw_lvl);
    int cpu_lvl = max_int(soc_lvl, global_lvl);
    if (hot_accel >= 2 && (hot_accel - 1) > cpu_lvl) {
        cpu_lvl = hot_accel - 1;
    }

    int gpu_lvl = max_int(gpu_raw_lvl, max_int(soc_lvl, global_lvl));

    int npu_lvl = max_int(npu_raw_lvl, global_lvl);
    if (soc_lvl >= 2 && (soc_lvl - 1) > npu_lvl) {
        npu_lvl = soc_lvl - 1;
    }

    int ddr_lvl = global_lvl;
    int max_die = max_int(soc_lvl, hot_accel);
    if (soc_lvl >= 4) {
        ddr_lvl = 4;
    } else if (max_die >= 2 && (max_die - 1) > ddr_lvl) {
        ddr_lvl = max_die - 1;
    }

    int overall_lvl = max_int(max_int(cpu_lvl, gpu_lvl), max_int(npu_lvl, ddr_lvl));

    /* 3b. Resolve L0.5 passive yield vs immediate failover + bounded exit hysteresis/dwell */
    bool perf_tz_ok = ctx->perf_snap.has_tz_valid_mask &&
                      ((ctx->perf_snap.tz_valid_mask & 0x7ULL) == 0x7ULL);
    bool perf_standby = ctx->perf_snap.alive &&
                        ctx->panel_bri_known &&
                        (!ctx->perf_snap.screen_on ||
                         ctx->perf_snap.state == DIJUN_PERF_REMOTE_STANDBY ||
                         ctx->perf_snap.state == DIJUN_PERF_REMOTE_AOD_DOZE);

    /* R4P10 P0-07 Anti-Fight SSOT with Monotonic Watchdog & Failover:
     * Yield <92C Die / <50C Skin governance to perf_daemon ONLY when:
     *   - perf_daemon monotonic heartbeat passes dijun_r4p10_perf_hb_is_alive(), AND
     *   - panel backlight readability is known, AND
     *   - critical thermal zones (SoC/Skin/Battery) are valid on both thermd and perf_daemon.
     * On timeout, unknown brightness, or critical thermal zone failure, immediately disengage
     * L0.5 passive yield (0 delay) and require dwell + consecutive clean ticks before releasing. */
    bool l05_yield_npu = false;
    bool raw_can_yield_l05 = ctx->cfg.l05_watchdog_mode &&
                             ctx->perf_snap.alive &&
                             ctx->panel_bri_known &&
                             critical_tz_ok &&
                             perf_tz_ok;
    bool can_yield_l05 = raw_can_yield_l05;
    if (ctx->cfg.l05_watchdog_mode) {
        if (!raw_can_yield_l05) {
            if (!ctx->l05_failover_active) {
                ctx->l05_failover_enter_ms = step_now_ms;
            }
            ctx->l05_failover_active = true;
            ctx->l05_recover_clean_ticks = 0U;
            if (!ctx->perf_snap.alive) {
                snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "hb_timeout");
            } else if (!ctx->panel_bri_known) {
                snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "bri_unknown");
            } else {
                snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "tz_invalid");
            }
        } else if (ctx->l05_failover_active) {
            bool dwell_bypass = ctx->cfg.once_mode ||
                                (ctx->cfg.l05_failover_min_dwell_ms == 0ULL &&
                                 ctx->cfg.l05_failover_recover_ticks <= 1U);
            if (dwell_bypass) {
                ctx->l05_failover_active = false;
                ctx->l05_failover_enter_ms = 0ULL;
                ctx->l05_recover_clean_ticks = 0U;
                snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "none");
            } else {
                if (ctx->l05_recover_clean_ticks < UINT32_MAX) {
                    ctx->l05_recover_clean_ticks++;
                }
                uint64_t dwell_ms = (step_now_ms >= ctx->l05_failover_enter_ms)
                                        ? (step_now_ms - ctx->l05_failover_enter_ms)
                                        : 0ULL;
                uint32_t need_ticks = (ctx->cfg.l05_failover_recover_ticks >= 1U)
                                          ? ctx->cfg.l05_failover_recover_ticks
                                          : 1U;
                if (dwell_ms >= ctx->cfg.l05_failover_min_dwell_ms &&
                    ctx->l05_recover_clean_ticks >= need_ticks) {
                    ctx->l05_failover_active = false;
                    ctx->l05_failover_enter_ms = 0ULL;
                    ctx->l05_recover_clean_ticks = 0U;
                    snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "none");
                } else {
                    can_yield_l05 = false;
                    snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "recover_dwell");
                }
            }
        } else {
            ctx->l05_failover_active = false;
            ctx->l05_failover_enter_ms = 0ULL;
            ctx->l05_recover_clean_ticks = 0U;
            snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "none");
        }
    } else {
        ctx->l05_failover_active = false;
        ctx->l05_failover_enter_ms = 0ULL;
        ctx->l05_recover_clean_ticks = 0U;
        snprintf(ctx->l05_failover_reason, sizeof(ctx->l05_failover_reason), "none");
    }
    if (!critical_tz_ok || (ctx->cfg.l05_watchdog_mode && ctx->perf_snap.alive && !perf_tz_ok)) {
        /* Missing/failed critical thermal sensor -> enforce conservative L2 safety floor! */
        if (cpu_lvl < 2) cpu_lvl = 2;
        if (gpu_lvl < 2) gpu_lvl = 2;
        if (npu_lvl < 2) npu_lvl = 2;
        if (ddr_lvl < 2) ddr_lvl = 2;
        if (overall_lvl < 2) overall_lvl = 2;
    }

    if (can_yield_l05) {
        int32_t max_die_mc = max_int(max_mc[THERM_SENSOR_SOC],
                                     max_int(max_mc[THERM_SENSOR_GPU], max_mc[THERM_SENSOR_NPU]));
        bool trip_now = (max_die_mc >= DIJUN_L05_DIE_TRIP_MC) ||
                        (max_mc[THERM_SENSOR_SKIN] >= DIJUN_L05_SKIN_TRIP_MC) ||
                        (max_mc[THERM_SENSOR_BATT] >= DIJUN_L05_BATT_TRIP_MC);
        bool clear_now = (max_die_mc <= DIJUN_L05_DIE_CLEAR_MC) &&
                         (max_mc[THERM_SENSOR_SKIN] <= DIJUN_L05_SKIN_CLEAR_MC) &&
                         (max_mc[THERM_SENSOR_BATT] <= DIJUN_L05_BATT_CLEAR_MC);
        if (trip_now) {
            ctx->l05_watchdog_tripped = true;
        } else if (clear_now) {
            ctx->l05_watchdog_tripped = false;
        }
        if (ctx->l05_watchdog_tripped) {
            cpu_lvl = 4;
            gpu_lvl = 4;
            npu_lvl = 4;
            ddr_lvl = 4;
            overall_lvl = 4;
        } else {
            cpu_lvl = 0;
            gpu_lvl = 0;
            npu_lvl = 0;
            ddr_lvl = 0;
            overall_lvl = 0;
            l05_yield_npu = true;
        }
    } else {
        ctx->l05_watchdog_tripped = false;
    }

    dijun_thermd_owner_mode_t next_owner = DIJUN_OWNER_FALLBACK_STANDALONE;
    if (ctx->perf_snap.alive && !ctx->l05_failover_active) {
        if (perf_standby && overall_lvl < 4) {
            next_owner = DIJUN_OWNER_STANDBY_YIELD;
            ctx->standby_yield_ticks++;
        } else if (overall_lvl > 0) {
            next_owner = DIJUN_OWNER_THERMAL_ACTIVE;
        } else {
            next_owner = DIJUN_OWNER_COOP_SYNTH;
        }
    } else {
        next_owner = (overall_lvl > 0) ? DIJUN_OWNER_THERMAL_ACTIVE : DIJUN_OWNER_FALLBACK_STANDALONE;
    }

    bool level_changed =
        (overall_lvl != ctx->last_ceiling.overall_level) ||
        (cpu_lvl != ctx->last_ceiling.cpu_level) ||
        (gpu_lvl != ctx->last_ceiling.gpu_level) ||
        (npu_lvl != ctx->last_ceiling.npu_level) ||
        (ddr_lvl != ctx->last_ceiling.ddr_level) ||
        (chassis_lvl != ctx->last_ceiling.skin_level) ||
        (next_owner != ctx->owner_mode);

    if (level_changed) {
        thermd_log_locked(
            ctx,
            "transition overall=%d->%d cpu=%d gpu=%d npu=%d ddr=%d skin_lvl=%d owner=%s (soc=%d gpu_t=%d npu_t=%d skin=%d batt=%d)",
            ctx->last_ceiling.overall_level, overall_lvl,
            cpu_lvl, gpu_lvl, npu_lvl, ddr_lvl, chassis_lvl,
            dijun_owner_mode_name(next_owner),
            (int)max_mc[THERM_SENSOR_SOC],
            (int)max_mc[THERM_SENSOR_GPU],
            (int)max_mc[THERM_SENSOR_NPU],
            (int)max_mc[THERM_SENSOR_SKIN],
            (int)max_mc[THERM_SENSOR_BATT]);
        ctx->transitions++;
    }
    ctx->owner_mode = next_owner;

    /* 3b. Persist shell-thermal passive-trip guard when real thermal domains are safely cool */
    guard_shell_thermal_locked(ctx, step_now_ms, max_mc, critical_tz_ok, overall_lvl);

    /* 4. Synthesize ceilings & actuate without fighting perf_daemon */
    bool cpu_active = (cpu_lvl > 0);
    bool cpu_release = (!cpu_active && ctx->prev_cpu_throttled);
    uint64_t eff_cpu[DIJUN_CPU_CLUSTER_COUNT];
    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        apply_cpu_cluster_cap_locked(ctx, i, k_opp_ladder[cpu_lvl].cpu_khz[i],
                                     cpu_active, cpu_release, perf_standby, &eff_cpu[i]);
    }
    ctx->prev_cpu_throttled = cpu_active;

    bool gpu_active = (gpu_lvl > 0);
    bool gpu_release = (!gpu_active && ctx->prev_gpu_throttled);
    uint64_t eff_gpu = 0ULL;
    apply_devfreq_cap_locked(ctx, DEVFREQ_DOM_GPU, k_opp_ladder[gpu_lvl].gpu_hz,
                             gpu_active, gpu_release, perf_standby, false, &eff_gpu);
    ctx->prev_gpu_throttled = gpu_active;

    /* NPU is exclusively thermally managed by thermd unless L0.5 watchdog yields cleanly */
    bool npu_active = (npu_lvl > 0);
    bool npu_release = (!npu_active && ctx->prev_npu_throttled);
    uint64_t eff_npu = k_opp_ladder[0].npu_hz;
    if (l05_yield_npu && !npu_release) {
        if (ctx->devfreqs[DEVFREQ_DOM_NPU].present) {
            eff_npu = ctx->devfreqs[DEVFREQ_DOM_NPU].hw_max_hz;
        }
        ctx->sysfs_dedup_hits++;
    } else {
        apply_devfreq_cap_locked(ctx, DEVFREQ_DOM_NPU, k_opp_ladder[npu_lvl].npu_hz,
                                 npu_active, npu_release, false, true, &eff_npu);
    }
    ctx->prev_npu_throttled = npu_active;

    bool ddr_active = (ddr_lvl > 0);
    bool ddr_release = (!ddr_active && ctx->prev_ddr_throttled);
    uint64_t eff_ddr = 0ULL;
    apply_devfreq_cap_locked(ctx, DEVFREQ_DOM_DDR, k_opp_ladder[ddr_lvl].ddr_hz,
                             ddr_active, ddr_release, perf_standby, false, &eff_ddr);
    ctx->prev_ddr_throttled = ddr_active;

    /* 5. Update DTPC-v1 ceiling struct and publish atomically */
    ctx->step_count++;
    ctx->seq++;
    ctx->last_ceiling.proto_version = DIJUN_THERMD_PROTO_VERSION;
    ctx->last_ceiling.thermd_alive = true;
    ctx->last_ceiling.thermd_pid = (int32_t)getpid();
    ctx->last_ceiling.seq = ctx->seq;
    ctx->last_ceiling.timestamp_ms = step_now_ms;
    ctx->last_ceiling.owner_mode = ctx->owner_mode;
    ctx->last_ceiling.overall_level = overall_lvl;
    ctx->last_ceiling.cpu_level = cpu_lvl;
    ctx->last_ceiling.gpu_level = gpu_lvl;
    ctx->last_ceiling.npu_level = npu_lvl;
    ctx->last_ceiling.ddr_level = ddr_lvl;
    ctx->last_ceiling.skin_level = chassis_lvl;
    ctx->last_ceiling.batt_level = batt_lvl;
    ctx->last_ceiling.soc_temp_mc = max_mc[THERM_SENSOR_SOC];
    ctx->last_ceiling.gpu_temp_mc = max_mc[THERM_SENSOR_GPU];
    ctx->last_ceiling.npu_temp_mc = max_mc[THERM_SENSOR_NPU];
    ctx->last_ceiling.skin_temp_mc = max_mc[THERM_SENSOR_SKIN];
    ctx->last_ceiling.batt_temp_mc = max_mc[THERM_SENSOR_BATT];
    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        ctx->last_ceiling.cpu_ceiling_khz[i] = k_opp_ladder[cpu_lvl].cpu_khz[i];
        ctx->last_ceiling.effective_cpu_max_khz[i] = eff_cpu[i];
    }
    ctx->last_ceiling.gpu_ceiling_hz = k_opp_ladder[gpu_lvl].gpu_hz;
    ctx->last_ceiling.npu_ceiling_hz = k_opp_ladder[npu_lvl].npu_hz;
    ctx->last_ceiling.ddr_ceiling_hz = k_opp_ladder[ddr_lvl].ddr_hz;
    ctx->last_ceiling.effective_gpu_max_hz = eff_gpu;
    ctx->last_ceiling.effective_npu_max_hz = eff_npu;
    ctx->last_ceiling.effective_ddr_max_hz = eff_ddr;

    publish_status_locked(ctx, step_now_ms, level_changed || ctx->step_count == 1ULL || ctx->cfg.once_mode, true);

    pthread_mutex_unlock(&ctx->lock);
    return overall_lvl;
}

uint64_t dijun_thermd_compute_inotify_wake_ms(uint64_t now_ms,
                                              uint64_t last_step_ms,
                                              uint64_t first_event_ms,
                                              uint64_t deadline_ms)
{
    uint64_t min_gap_at = (last_step_ms > 0ULL)
                              ? (last_step_ms + DIJUN_THERMD_INOTIFY_MIN_GAP_MS)
                              : now_ms;
    uint64_t coalesce_at = now_ms + DIJUN_THERMD_INOTIFY_COALESCE_MS;
    uint64_t max_burst_at = (first_event_ms > 0ULL)
                                ? (first_event_ms + DIJUN_THERMD_INOTIFY_MAX_COALESCE_MS)
                                : coalesce_at;
    if (coalesce_at > max_burst_at) {
        coalesce_at = max_burst_at;
    }
    uint64_t wake_at = (coalesce_at > min_gap_at) ? coalesce_at : min_gap_at;
    if (deadline_ms > 0ULL && wake_at > deadline_ms) {
        wake_at = deadline_ms;
    }
    return wake_at;
}

int dijun_thermd_compute_sleep_ms(dijun_thermd_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return DIJUN_THERMD_DEFAULT_POLL_MS;
    }
    pthread_mutex_lock(&ctx->lock);
    int base_ms = ctx->cfg.interval_ms;
    int standby_ms = ctx->cfg.standby_interval_ms;
    if (standby_ms <= base_ms) {
        pthread_mutex_unlock(&ctx->lock);
        return base_ms;
    }
    bool perf_standby = ctx->perf_snap.alive &&
                        ctx->panel_bri_known &&
                        !ctx->l05_failover_active &&
                        (!ctx->perf_snap.screen_on ||
                         ctx->perf_snap.state == DIJUN_PERF_REMOTE_STANDBY ||
                         ctx->perf_snap.state == DIJUN_PERF_REMOTE_AOD_DOZE);
    bool hot_or_active = (ctx->last_ceiling.overall_level > 0) || !ctx->critical_tz_ok || !ctx->panel_bri_known;
    if (!hot_or_active) {
        if (ctx->dom_temp_mc[THERM_SENSOR_SKIN] >= DIJUN_THERMD_SKIN_VIGILANCE_MC) {
            hot_or_active = true;
        }
    }
    if (!hot_or_active) {
        for (int d = 0; d < THERM_SENSOR_DOM_CNT; ++d) {
            if (ctx->dom_temp_mc[d] >= DIJUN_THERMD_BACKOFF_TEMP_GUARD_MC) {
                hot_or_active = true;
                break;
            }
            if (ctx->hyst[d].pending_level != ctx->hyst[d].current_level ||
                ctx->hyst[d].pending_ticks > 0U) {
                hot_or_active = true;
                break;
            }
        }
    }
    int out_ms = (perf_standby && !hot_or_active) ? standby_ms : base_ms;
    pthread_mutex_unlock(&ctx->lock);
    return out_ms;
}

void dijun_thermd_restore_baselines(dijun_thermd_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    refresh_perf_snapshot_locked(ctx, 0ULL, NULL);

    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        dijun_cpu_domain_t *c = &ctx->cpus[i];
        if (!c->present || !c->modified_by_us) {
            continue;
        }
        uint64_t target = c->initial_max_khz;
        if (ctx->perf_snap.alive && ctx->perf_snap.policy_max_khz[i] > 0ULL &&
            ctx->perf_snap.policy_max_khz[i] < target) {
            target = ctx->perf_snap.policy_max_khz[i];
        }
        int rc = safe_write_freq_locked(ctx, c->max_freq_path, target, c->hw_max_khz);
        thermd_log_locked(ctx, "restore %s cap_khz=%" PRIu64 " rc=%d", c->policy_name, target, rc);
        c->modified_by_us = false;
    }

    for (int i = 0; i < DEVFREQ_DOM_CNT; ++i) {
        dijun_devfreq_domain_t *df = &ctx->devfreqs[i];
        if (!df->present || !df->enabled || !df->modified_by_us) {
            continue;
        }
        uint64_t target = df->initial_max_hz;
        if (i == DEVFREQ_DOM_GPU && ctx->perf_snap.alive && ctx->perf_snap.gpu_max_hz > 0ULL &&
            ctx->perf_snap.gpu_max_hz < target) {
            target = ctx->perf_snap.gpu_max_hz;
        } else if (i == DEVFREQ_DOM_DDR && ctx->perf_snap.alive && ctx->perf_snap.ddr_max_hz > 0ULL &&
                   ctx->perf_snap.ddr_max_hz < target) {
            target = ctx->perf_snap.ddr_max_hz;
        }
        int rc = safe_write_freq_locked(ctx, df->max_freq_path, target, df->hw_max_hz);
        thermd_log_locked(ctx, "restore %s (%s) cap_hz=%" PRIu64 " rc=%d",
                          df->dev_name, df->role_name, target, rc);
        df->modified_by_us = false;
    }

    /* Reset ceilings to L0 and mark thermd_alive=0 so perf_daemon knows thermal cap ended */
    ctx->seq++;
    ctx->last_ceiling.seq = ctx->seq;
    ctx->last_ceiling.thermd_alive = false;
    ctx->last_ceiling.overall_level = 0;
    ctx->last_ceiling.cpu_level = 0;
    ctx->last_ceiling.gpu_level = 0;
    ctx->last_ceiling.npu_level = 0;
    ctx->last_ceiling.ddr_level = 0;
    for (int i = 0; i < DIJUN_CPU_CLUSTER_COUNT; ++i) {
        ctx->last_ceiling.cpu_ceiling_khz[i] = k_opp_ladder[0].cpu_khz[i];
        ctx->last_ceiling.effective_cpu_max_khz[i] =
            ctx->cpus[i].present ? ctx->cpus[i].initial_max_khz : k_opp_ladder[0].cpu_khz[i];
    }
    ctx->last_ceiling.gpu_ceiling_hz = k_opp_ladder[0].gpu_hz;
    ctx->last_ceiling.npu_ceiling_hz = k_opp_ladder[0].npu_hz;
    ctx->last_ceiling.ddr_ceiling_hz = k_opp_ladder[0].ddr_hz;
    publish_status_locked(ctx, dijun_thermd_monotonic_ms(), true, false);
    thermd_log_locked(ctx, "clean exit restored=1");

    pthread_mutex_unlock(&ctx->lock);
}

size_t dijun_thermd_format_status(dijun_thermd_ctx_t *ctx, char *buf, size_t cap)
{
    if (!ctx || !buf || cap == 0U) {
        return 0U;
    }
    pthread_mutex_lock(&ctx->lock);
    size_t n = format_ceiling_payload_locked(ctx, ctx->last_ceiling.thermd_alive, buf, cap);
    pthread_mutex_unlock(&ctx->lock);
    return n;
}

void dijun_thermd_write_pid_file(dijun_thermd_ctx_t *ctx)
{
    if (!ctx || ctx->cfg.dry_run || ctx->cfg.pid_path[0] == '\0' || path_has_dotdot(ctx->cfg.pid_path)) {
        return;
    }
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)write_atomic_0644(ctx->cfg.pid_path, buf, (size_t)n);
    }
}

void dijun_thermd_remove_pid_file(dijun_thermd_ctx_t *ctx)
{
    if (!ctx || ctx->cfg.dry_run || ctx->cfg.pid_path[0] == '\0' || path_has_dotdot(ctx->cfg.pid_path)) {
        return;
    }
    (void)unlink(ctx->cfg.pid_path);
}
