/* SPDX-License-Identifier: Apache-2.0
 * pd_jeita_guard_core.c - Chapter 7 Guardrail #3 Gate 3 & #5 Safety Watchdog Engine:
 *   - Wireless escape hatch link-loss > 20s -> immediate sc8585 cutoff to 5V/500mA +
 *     DWC3 role switch back to peripheral (force_role=2, UDC rebound);
 *   - Cell/board temp >= 43.0C (incl. 45.0C spike) -> instant 0-delay drop to 5V/500mA +
 *     DWC3 peripheral fallback;
 *   - JEITA out-of-bounds (<=0.0C or >=48.0C or conn >=60.0C or vbat >=4650mV) ->
 *     emergency charge pause (charge_enable=0, input_suspend=1) + peripheral fallback;
 *   - nu1652 wireless FOD foreign object detection -> instant reverse_chg_mode=0 +
 *     set_rx_sleep=1 + wireless_ctrl_limit=15, latched until pad/object cleared;
 *   - DP-1 / Desktop 80% bypass stop-charge interlock (charge_enable=0, input_suspend=0,
 *     smart_chg=0x00500011, resume <75%);
 *   - Hardware watchdog keepalive petting after safety writes & clean peripheral restore on exit.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_w39_guard.h"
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
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef DIJUN_HOST_TEST
#include <stdatomic.h>
static _Atomic int g_w39_test_accept4_err = 0;
static _Atomic uint64_t g_w39_test_accept4_calls = 0;
static _Atomic uint64_t g_w39_test_is_pd_reads = 0;

void w39_guard_set_test_accept4_err(int err_num)
{
    atomic_store(&g_w39_test_accept4_err, err_num);
}

uint64_t w39_guard_get_test_accept4_calls(void)
{
    return atomic_load(&g_w39_test_accept4_calls);
}

void w39_guard_reset_test_accept4_calls(void)
{
    atomic_store(&g_w39_test_accept4_calls, 0ULL);
}

uint64_t w39_guard_get_test_is_pd_reads(void)
{
    return atomic_load(&g_w39_test_is_pd_reads);
}

void w39_guard_reset_test_is_pd_reads(void)
{
    atomic_store(&g_w39_test_is_pd_reads, 0ULL);
}
#endif

/* Reject empty/relative paths, double slashes, /./ segments, and .. traversal. */
bool w39_pd_jeita_path_is_safe(const char *path)
{
    if (!path || path[0] != '/') {
        return false;
    }
    if (path[1] == '\0') {
        return true;
    }
    for (const char *p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') {
            return false;
        }
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') {
                return false;
            }
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) {
                return false;
            }
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) {
                return false;
            }
        }
    }
    return true;
}

static int guard_read_text_safe(const char *path, bool require_reg_nofollow,
                                char *buf, size_t buf_sz)
{
    if (!path || !buf || buf_sz < 2U || !w39_pd_jeita_path_is_safe(path)) {
        return W39_ERR_ARG;
    }
    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC;
    if (require_reg_nofollow) {
        flags |= O_NOFOLLOW;
    }
    int fd = open(path, flags);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (require_reg_nofollow) {
        if (!S_ISREG(st.st_mode)) {
            close(fd);
            return -EINVAL;
        }
    } else if (S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode) || S_ISSOCK(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t total = 0U;
    while (total + 1U < buf_sz) {
        ssize_t n = read(fd, buf + total, buf_sz - 1U - total);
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
    close(fd);
    buf[total] = '\0';
    while (total > 0U && (buf[total - 1U] == '\n' || buf[total - 1U] == '\r' ||
                          buf[total - 1U] == ' ' || buf[total - 1U] == '\t')) {
        buf[--total] = '\0';
    }
    return W39_OK;
}

static int guard_read_int_rel_safe(const char *sysroot, const char *rel,
                                   bool require_reg_nofollow, int *out_val)
{
    if (!out_val) {
        return W39_ERR_ARG;
    }
    char path[W39_PATH_MAX];
    char buf[64];
    int rc = w39_join_root(path, sizeof(path), sysroot, rel);
    if (rc != W39_OK) {
        return rc;
    }
    rc = guard_read_text_safe(path, require_reg_nofollow, buf, sizeof(buf));
    if (rc != W39_OK || buf[0] == '\0') {
        return (rc == W39_OK) ? W39_ERR_IO : rc;
    }
    const char *s = buf;
    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0' || v < INT_MIN || v > INT_MAX) {
        return W39_ERR_ARG;
    }
    *out_val = (int)v;
    return W39_OK;
}

static int guard_read_bool_rel_safe(const char *sysroot, const char *rel,
                                    bool require_reg_nofollow, int *out_val)
{
    if (!out_val) {
        return W39_ERR_ARG;
    }
    char path[W39_PATH_MAX];
    char buf[64];
    int rc = w39_join_root(path, sizeof(path), sysroot, rel);
    if (rc != W39_OK) {
        return rc;
    }
    rc = guard_read_text_safe(path, require_reg_nofollow, buf, sizeof(buf));
    if (rc != W39_OK || buf[0] == '\0') {
        return (rc == W39_OK) ? W39_ERR_IO : rc;
    }
    const char *s = buf;
    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    size_t len = strlen(s);
    if (len == 1U) {
        if (s[0] == '1') {
            *out_val = 1;
            return W39_OK;
        }
        if (s[0] == '0') {
            *out_val = 0;
            return W39_OK;
        }
        return W39_ERR_ARG;
    }
    if (len == 4U &&
        tolower((unsigned char)s[0]) == 't' &&
        tolower((unsigned char)s[1]) == 'r' &&
        tolower((unsigned char)s[2]) == 'u' &&
        tolower((unsigned char)s[3]) == 'e') {
        *out_val = 1;
        return W39_OK;
    }
    if (len == 5U &&
        tolower((unsigned char)s[0]) == 'f' &&
        tolower((unsigned char)s[1]) == 'a' &&
        tolower((unsigned char)s[2]) == 'l' &&
        tolower((unsigned char)s[3]) == 's' &&
        tolower((unsigned char)s[4]) == 'e') {
        *out_val = 0;
        return W39_OK;
    }
    return W39_ERR_ARG;
}

static bool parse_strict_int(const char *s, int *out_val)
{
    if (!s || !s[0] || !out_val) {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0' || v < INT_MIN || v > INT_MAX) {
        return false;
    }
    *out_val = (int)v;
    return true;
}

static void guard_ensure_parent_dirs(const char *full_path)
{
    char tmp[W39_PATH_MAX];
    size_t len = strlen(full_path);
    if (len == 0U || len >= sizeof(tmp)) {
        return;
    }
    memcpy(tmp, full_path, len + 1U);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) {
        return;
    }
    *slash = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static int guard_write_text_atomic_nofollow(const char *path, const char *data,
                                            size_t len, uint64_t seq)
{
    if (!path || !data || !w39_pd_jeita_path_is_safe(path)) {
        return W39_ERR_ARG;
    }
    /* Refuse to replace or traverse an existing symlink/FIFO/directory target */
    struct stat cur_st;
    if (lstat(path, &cur_st) == 0 && !S_ISREG(cur_st.st_mode)) {
        return S_ISLNK(cur_st.st_mode) ? -ELOOP : -EINVAL;
    }
    guard_ensure_parent_dirs(path);
    char tmp_path[W39_PATH_MAX];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d.%llu",
                     path, (int)getpid(), (unsigned long long)seq);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return W39_ERR_NAMETOOLONG;
    }
    (void)unlink(tmp_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            (void)unlink(tmp_path);
            return -err;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp_path, path) != 0) {
        int err = errno;
        (void)unlink(tmp_path);
        return -err;
    }
    return W39_OK;
}

typedef struct {
    int trip_dc;
    int clr_dc;
    int val;
} w39_temp_tier_t;

/* Xiaomi OS4.0.5.0 stock skin thermal curves (1.0C hysteresis; wired tier 0 clears <33.5C) */
static const w39_temp_tier_t kWiredSkinTiers[] = {
    { -10000, -10000, W39_WIRED_CURR_UNLIMITED_UA }, /* <33.5C -> 22000000 uA */
    {    350,    334, 12000000 },                    /* >=35.0C -> 12000000 uA */
    {    385,    375,  8000000 },                    /* >=38.5C ->  8000000 uA */
    {    405,    395,  6000000 },                    /* >=40.5C ->  6000000 uA */
    {    415,    405,  4200000 },                    /* >=41.5C ->  4200000 uA */
    {    430,    420,  2600000 },                    /* >=43.0C ->  2600000 uA */
    {    445,    435,  1000000 },                    /* >=44.5C ->  1000000 uA */
    {    450,    440,   500000 },                    /* >=45.0C ->   500000 uA */
    {    460,    450,   300000 },                    /* >=46.0C ->   300000 uA */
};

/* Screen-ON OLED protection overlay [MONITOR-BAT] -> wired_ctrl_limit (1.0C hysteresis) */
static const w39_temp_tier_t kWiredScreenTiers[] = {
    { -10000, -10000,  0 },
    {    340,    330,  5 },
    {    360,    350,  7 },
    {    375,    365, 11 },
    {    385,    375, 12 },
    {    405,    395, 14 },
    {    440,    430, 15 },
};

/* Stock wireless screen-OFF [MONITOR-WIRELESS] -> wireless_ctrl_limit (1.0C hysteresis) */
static const w39_temp_tier_t kWlsScreenOffTiers[] = {
    { -10000, -10000,  0 },
    {    378,    368,  1 },
    {    388,    378,  2 },
    {    396,    386,  3 },
    {    402,    392,  4 },
    {    406,    396,  6 },
    {    412,    402,  8 },
    {    418,    408, 10 },
    {    423,    413, 11 },
    {    428,    418, 12 },
    {    438,    428, 14 },
    {    445,    435, 15 },
};

/* Stock wireless screen-ON [MONITOR-WIRELESS] -> wireless_ctrl_limit (1.0C hysteresis) */
static const w39_temp_tier_t kWlsScreenOnTiers[] = {
    { -10000, -10000,  0 },
    {    378,    368,  5 },
    {    388,    378,  6 },
    {    396,    386,  7 },
    {    402,    392,  8 },
    {    412,    402,  9 },
    {    418,    408, 10 },
    {    423,    413, 12 },
    {    428,    418, 13 },
    {    432,    422, 14 },
    {    445,    435, 15 },
};

/* Strict skin thermal overlay when charge_temp_limit=1 (-3.0C tighter; when 0 stock curves apply) */
static const w39_temp_tier_t kWiredSkinTiersStrict[] = {
    { -10000, -10000, W39_WIRED_CURR_UNLIMITED_UA },
    {    320,    304, 12000000 },
    {    355,    345,  8000000 },
    {    375,    365,  6000000 },
    {    385,    375,  4200000 },
    {    400,    390,  2600000 },
    {    415,    405,  1000000 },
    {    420,    410,   500000 },
    {    430,    420,   300000 },
};

static const w39_temp_tier_t kWiredScreenTiersStrict[] = {
    { -10000, -10000,  0 },
    {    310,    300,  5 },
    {    330,    320,  7 },
    {    345,    335, 11 },
    {    355,    345, 12 },
    {    375,    365, 14 },
    {    410,    400, 15 },
};

static const w39_temp_tier_t kWlsScreenOffTiersStrict[] = {
    { -10000, -10000,  0 },
    {    348,    338,  1 },
    {    358,    348,  2 },
    {    366,    356,  3 },
    {    372,    362,  4 },
    {    376,    366,  6 },
    {    382,    372,  8 },
    {    388,    378, 10 },
    {    393,    383, 11 },
    {    398,    388, 12 },
    {    408,    398, 14 },
    {    415,    405, 15 },
};

static const w39_temp_tier_t kWlsScreenOnTiersStrict[] = {
    { -10000, -10000,  0 },
    {    348,    338,  5 },
    {    358,    348,  6 },
    {    366,    356,  7 },
    {    372,    362,  8 },
    {    382,    372,  9 },
    {    388,    378, 10 },
    {    393,    383, 12 },
    {    398,    388, 13 },
    {    402,    392, 14 },
    {    415,    405, 15 },
};

static int update_temp_tier(int temp_dc, int cur_tier, const w39_temp_tier_t *tiers, int count)
{
    if (cur_tier < 0) {
        cur_tier = 0;
    }
    if (cur_tier >= count) {
        cur_tier = count - 1;
    }
    int up = cur_tier;
    for (int i = cur_tier + 1; i < count; ++i) {
        if (temp_dc >= tiers[i].trip_dc) {
            up = i;
        }
    }
    if (up > cur_tier) {
        return up;
    }
    int down = cur_tier;
    while (down > 0 && temp_dc <= tiers[down].clr_dc) {
        down--;
    }
    return down;
}

#define W39_GUARD_CACHE_SLOTS           16U
#define W39_TZ_MAX_PER_KIND             4U
#define W39_TZ_RESCAN_INTERVAL_MS       300000ULL
#define W39_ADAPTER_TELEM_REFRESH_MS    60000ULL
#define W39_ADAPTER_SETTLE_WINDOW_MS    30000ULL
#define W39_ADAPTER_SETTLE_STEP_MS      1500ULL
#define W39_SMART_FV_RECHECK_MS         60000ULL
#define W39_REVCHG_FAIL_RETRY_MS        60000ULL
#define W39_CARD0_AUDIT_INTERVAL_MS     60000ULL

/* Per-context private performance cache (keeps dijun_w39_guard.h ABI untouched;
 * zero __thread/emutls, zero heap allocations, lock-order: ctx->lock -> g_guard_cache_mu). */
typedef struct {
    bool in_use;
    const w39_guard_ctx_t *owner;
    char cached_sysroot[W39_PATH_MAX];
    bool tz_scanned;
    uint64_t tz_scan_ms;
    time_t tz_dir_mtime_sec;
    long tz_dir_mtime_nsec;
    nlink_t tz_dir_nlink;
    size_t tz_quiet_cnt;
    size_t tz_charger_cnt;
    size_t tz_conn_cnt;
    char tz_quiet_paths[W39_TZ_MAX_PER_KIND][W39_PATH_MAX];
    char tz_charger_paths[W39_TZ_MAX_PER_KIND][W39_PATH_MAX];
    char tz_conn_paths[W39_TZ_MAX_PER_KIND][W39_PATH_MAX];
    bool tz_overflowed;
    bool revchg_zero_fail_backoff;
    uint64_t last_revchg_try_ms;
    bool card0_audited;
    uint64_t last_card0_audit_ms;
    uint32_t cached_card0_violations;
    bool adapter_telem_valid;
    uint64_t last_adapter_telem_ms;
    uint64_t adapter_plug_since_ms;
    int last_telem_usb_on;
    int last_telem_wls_on;
    bool last_telem_bypass;
    int cached_telem_max_w;
    int cached_telem_vmax_mv;
    int cached_telem_imax_ma;
    bool cached_telem_vmax_measured;
    bool cached_telem_imax_measured;
    int cached_telem_raw_vmax_mv;
    int cached_telem_raw_imax_ma;
    int cached_telem_qtype;
    int cached_telem_pd_ver;
    int cached_telem_pd_adp;
    int cached_telem_fg_auth;
    char cached_telem_real_type[32];
    uint64_t last_smart_fv_check_ms;
    bool status_written;
    char last_status_json[3072];
    bool policy_written;
    char last_policy_body[1536];
} w39_guard_perf_cache_t;

static pthread_mutex_t g_guard_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static w39_guard_perf_cache_t g_guard_caches[W39_GUARD_CACHE_SLOTS];

static w39_guard_perf_cache_t *guard_cache_acquire(const w39_guard_ctx_t *owner, bool reset_slot)
{
    if (!owner) {
        return NULL;
    }
    w39_guard_perf_cache_t *slot = NULL;
    pthread_mutex_lock(&g_guard_cache_mu);
    for (size_t i = 0; i < W39_GUARD_CACHE_SLOTS; ++i) {
        if (g_guard_caches[i].in_use && g_guard_caches[i].owner == owner) {
            slot = &g_guard_caches[i];
            break;
        }
    }
    if (!slot) {
        for (size_t i = 0; i < W39_GUARD_CACHE_SLOTS; ++i) {
            if (!g_guard_caches[i].in_use) {
                slot = &g_guard_caches[i];
                memset(slot, 0, sizeof(*slot));
                slot->in_use = true;
                slot->owner = owner;
                slot->last_telem_usb_on = -1;
                slot->last_telem_wls_on = -1;
                break;
            }
        }
    } else if (reset_slot) {
        memset(slot, 0, sizeof(*slot));
        slot->in_use = true;
        slot->owner = owner;
        slot->last_telem_usb_on = -1;
        slot->last_telem_wls_on = -1;
    }
    pthread_mutex_unlock(&g_guard_cache_mu);
    return slot;
}

static void guard_cache_release(const w39_guard_ctx_t *owner)
{
    if (!owner) {
        return;
    }
    pthread_mutex_lock(&g_guard_cache_mu);
    for (size_t i = 0; i < W39_GUARD_CACHE_SLOTS; ++i) {
        if (g_guard_caches[i].in_use && g_guard_caches[i].owner == owner) {
            memset(&g_guard_caches[i], 0, sizeof(g_guard_caches[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_guard_cache_mu);
}

/* Returns: 1 = valid temp read, 0 = transient empty/parse error, -1 = node missing (ENOENT). */
static int read_single_tz_dc(const char *vpath, int *out_dc)
{
    if (!vpath || !vpath[0] || !out_dc) {
        return -1;
    }
    char val_buf[64];
    int rrc = guard_read_text_safe(vpath, false, val_buf, sizeof(val_buf));
    if (rrc != W39_OK) {
        return (rrc == -ENOENT || rrc == -ENOTDIR || rrc == -ENODEV) ? -1 : 0;
    }
    char *endp = NULL;
    long mc = strtol(val_buf, &endp, 10);
    if (endp == val_buf) {
        return 0;
    }
    *out_dc = (int)(mc / 100L); /* mC -> 0.1C */
    return 1;
}

static bool read_cached_tz_group_max(const char paths[][W39_PATH_MAX], size_t cnt, int *out_max_dc)
{
    bool node_missing = false;
    for (size_t i = 0; i < cnt; ++i) {
        int dc = -1000;
        int rc = read_single_tz_dc(paths[i], &dc);
        if (rc == 1) {
            if (dc > *out_max_dc) {
                *out_max_dc = dc;
            }
        } else if (rc < 0) {
            node_missing = true;
        }
    }
    return !node_missing;
}

static void guard_cache_reset_for_sysroot(w39_guard_perf_cache_t *pc, const w39_guard_ctx_t *owner,
                                          const char *sysroot)
{
    if (!pc || !owner || !sysroot) {
        return;
    }
    if (pc->cached_sysroot[0] != '\0' && strcmp(pc->cached_sysroot, sysroot) != 0) {
        memset(pc, 0, sizeof(*pc));
        pc->in_use = true;
        pc->owner = owner;
        pc->last_telem_usb_on = -1;
        pc->last_telem_wls_on = -1;
    }
    if (pc->cached_sysroot[0] == '\0') {
        snprintf(pc->cached_sysroot, sizeof(pc->cached_sysroot), "%s", sysroot);
    }
}

static void read_thermal_zones_dc_cached(w39_guard_perf_cache_t *pc, const char *sysroot,
                                         uint64_t eff_now, int *out_quiet_dc,
                                         int *out_charger_dc, int *out_conn_dc)
{
    *out_quiet_dc = -1000;
    *out_charger_dc = -1000;
    *out_conn_dc = -1000;

    char tz_dir[W39_PATH_MAX];
    if (w39_join_root(tz_dir, sizeof(tz_dir), sysroot, "/sys/class/thermal") != W39_OK) {
        return;
    }

    struct stat dir_st;
    bool have_dir_st = (stat(tz_dir, &dir_st) == 0 && S_ISDIR(dir_st.st_mode));
    if (!have_dir_st) {
        if (pc) {
            pc->tz_scanned = false;
            pc->tz_quiet_cnt = 0;
            pc->tz_charger_cnt = 0;
            pc->tz_conn_cnt = 0;
            pc->tz_overflowed = false;
        }
        return;
    }

    bool need_scan = (pc == NULL) || !pc->tz_scanned || pc->tz_overflowed ||
                     strcmp(pc->cached_sysroot, sysroot) != 0 ||
                     eff_now < pc->tz_scan_ms ||
                     (eff_now - pc->tz_scan_ms) >= W39_TZ_RESCAN_INTERVAL_MS ||
                     dir_st.st_mtim.tv_sec != pc->tz_dir_mtime_sec ||
                     dir_st.st_mtim.tv_nsec != pc->tz_dir_mtime_nsec ||
                     dir_st.st_nlink != pc->tz_dir_nlink;

    if (!need_scan && pc) {
        bool ok_q = read_cached_tz_group_max(pc->tz_quiet_paths, pc->tz_quiet_cnt, out_quiet_dc);
        bool ok_c = read_cached_tz_group_max(pc->tz_charger_paths, pc->tz_charger_cnt, out_charger_dc);
        bool ok_n = read_cached_tz_group_max(pc->tz_conn_paths, pc->tz_conn_cnt, out_conn_dc);
        if (ok_q && ok_c && ok_n) {
            return;
        }
        *out_quiet_dc = -1000;
        *out_charger_dc = -1000;
        *out_conn_dc = -1000;
    }

    DIR *d = opendir(tz_dir);
    if (!d) {
        return;
    }
    if (pc) {
        pc->tz_quiet_cnt = 0;
        pc->tz_charger_cnt = 0;
        pc->tz_conn_cnt = 0;
        pc->tz_overflowed = false;
        pc->tz_dir_mtime_sec = dir_st.st_mtim.tv_sec;
        pc->tz_dir_mtime_nsec = dir_st.st_mtim.tv_nsec;
        pc->tz_dir_nlink = dir_st.st_nlink;
        pc->tz_scan_ms = eff_now;
        pc->tz_scanned = true;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0) {
            continue;
        }
        char tpath[W39_PATH_MAX];
        char vpath[W39_PATH_MAX];
        char type_buf[64];
        int n1 = snprintf(tpath, sizeof(tpath), "%s/%s/type", tz_dir, ent->d_name);
        if (n1 <= 0 || (size_t)n1 >= sizeof(tpath)) {
            continue;
        }
        /* Strictly check type FIRST before reading temp so irrelevant zones
         * (e.g. thermal_zone39 wireless triggering wireless_psy_get_prop rc=-22 kmsg spam)
         * are NEVER read! */
        if (guard_read_text_safe(tpath, false, type_buf, sizeof(type_buf)) != W39_OK) {
            continue;
        }
        int which = 0;
        if (strcmp(type_buf, "quiet_therm") == 0) {
            which = 1;
        } else if (strcmp(type_buf, "charger_therm") == 0) {
            which = 2;
        } else if (strcmp(type_buf, "conn_therm") == 0) {
            which = 3;
        } else {
            continue;
        }
        int n2 = snprintf(vpath, sizeof(vpath), "%s/%s/temp", tz_dir, ent->d_name);
        if (n2 <= 0 || (size_t)n2 >= sizeof(vpath)) {
            continue;
        }
        /* Record matching thermal zone path BEFORE reading temp so transient early-boot
         * empty/-EAGAIN errors never drop a matching zone from the 300s cache, and multi-zone
         * types always compute max() across every matching sensor. */
        if (pc) {
            if (which == 1) {
                if (pc->tz_quiet_cnt < W39_TZ_MAX_PER_KIND) {
                    snprintf(pc->tz_quiet_paths[pc->tz_quiet_cnt++], W39_PATH_MAX, "%s", vpath);
                } else {
                    pc->tz_overflowed = true;
                }
            } else if (which == 2) {
                if (pc->tz_charger_cnt < W39_TZ_MAX_PER_KIND) {
                    snprintf(pc->tz_charger_paths[pc->tz_charger_cnt++], W39_PATH_MAX, "%s", vpath);
                } else {
                    pc->tz_overflowed = true;
                }
            } else if (which == 3) {
                if (pc->tz_conn_cnt < W39_TZ_MAX_PER_KIND) {
                    snprintf(pc->tz_conn_paths[pc->tz_conn_cnt++], W39_PATH_MAX, "%s", vpath);
                } else {
                    pc->tz_overflowed = true;
                }
            }
        }
        int dc = -1000;
        if (read_single_tz_dc(vpath, &dc) != 1) {
            continue;
        }
        if (which == 1 && dc > *out_quiet_dc) {
            *out_quiet_dc = dc;
        } else if (which == 2 && dc > *out_charger_dc) {
            *out_charger_dc = dc;
        } else if (which == 3 && dc > *out_conn_dc) {
            *out_conn_dc = dc;
        }
    }
    closedir(d);
}

static int detect_screen_on_ro(const char *sysroot)
{
    int bri = 0;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/backlight/panel0-backlight/brightness",
                                false, &bri) == W39_OK) {
        return (bri > 0) ? 1 : 0;
    }
    return 0;
}

static int read_unattended_mode_ro(const char *sysroot)
{
    int v = 0;
    if (guard_read_int_rel_safe(sysroot, "/data/vendor/dijun/unattended_mode",
                                true, &v) == W39_OK && v == 1) {
        return 1;
    }
    return 0;
}

static int detect_dp_connected_ro(const char *sysroot)
{
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot, "/sys/class/drm/card0-DP-1/status") == W39_OK &&
        guard_read_text_safe(p, false, buf, sizeof(buf)) == W39_OK &&
        strcmp(buf, "connected") == 0) {
        return 1;
    }
    return 0;
}

static int detect_wireless_rx_fod(const char *sysroot)
{
    int fod = 0;
    if (guard_read_int_rel_safe(sysroot, "/data/vendor/dijun/escape_hatch/wls_fod_fault",
                                true, &fod) == W39_OK &&
        fod > 0) {
        return 1;
    }
    return 0;
}

static int detect_wireless_rev_fod(const char *sysroot)
{
    int fod = 0;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_fod",
                                false, &fod) == W39_OK &&
        fod > 0) {
        return 1;
    }
    return 0;
}

static w39_port_mode_t read_active_port_mode(const char *sysroot)
{
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot,
                      "/data/vendor/dijun/escape_hatch/active_port_mode") == W39_OK &&
        guard_read_text_safe(p, true, buf, sizeof(buf)) == W39_OK) {
        return w39_parse_port_mode(buf);
    }
    /* Fallback: inspect xr_usb force_role via dual-path resolver (e1ac0000 -> e1890000) */
    int role = 2;
    if (w39_read_xr_force_role(sysroot, &role) == W39_OK) {
        if (role == 1) {
            return W39_PORT_HOST_OTG;
        }
        if (role == 0) {
            return W39_PORT_DRP;
        }
    }
    return W39_PORT_PERIPHERAL;
}

static int detect_usb_highspeed_or_ncm(const char *sysroot)
{
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot, "/data/vendor/dijun/usb_func_mode") == W39_OK &&
        guard_read_text_safe(p, true, buf, sizeof(buf)) == W39_OK) {
        if (strstr(buf, "ncm") != NULL || strstr(buf, "rndis") != NULL ||
            strstr(buf, "mtp") != NULL || strstr(buf, "ptp") != NULL) {
            return 1;
        }
    }
    return 0;
}

static int detect_gaming_high_load(const char *sysroot)
{
    int v = 0;
    if (guard_read_int_rel_safe(sysroot, "/data/vendor/dijun/gaming_load",
                                true, &v) == W39_OK && v > 0) {
        return 1;
    }
    return 0;
}

typedef struct {
    bool scene_valid;
    bool scene_game_active;
    bool scene_request_bypass;
    int scene_bypass_soc_min;
    int scene_quiet_dc;
    int scene_batt_dc;
    bool bridge_valid;
    bool bridge_game_active;
    bool bridge_bypass_enable;
    int bridge_bypass_soc_min;
} w39_thermal_game_state_t;

static bool parse_strict_u64(const char *s, uint64_t *out_val)
{
    if (!s || !s[0] || !out_val) {
        return false;
    }
    if (s[0] == '-' || s[0] == '+') {
        return false;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &endp, 0);
    if (errno != 0 || endp == s || *endp != '\0') {
        return false;
    }
    *out_val = (uint64_t)v;
    return true;
}

static bool parse_strict_u32(const char *s, uint32_t *out_val)
{
    uint64_t v = 0ULL;
    if (!parse_strict_u64(s, &v) || v > (uint64_t)UINT32_MAX) {
        return false;
    }
    *out_val = (uint32_t)v;
    return true;
}

static bool load_current_boot_id_ro(const char *sysroot, char out[DIJUN_R4P10_BOOT_ID_BUF_SIZE])
{
    out[0] = '\0';
    char p[W39_PATH_MAX];
    char buf[64];
    if (w39_join_root(p, sizeof(p), sysroot, DIJUN_R4P10_BOOT_ID_PROC_PATH) == W39_OK &&
        guard_read_text_safe(p, false, buf, sizeof(buf)) == W39_OK &&
        dijun_r4p10_boot_id_is_valid(buf)) {
        memcpy(out, buf, DIJUN_R4P10_BOOT_ID_BUF_SIZE);
        return true;
    }
    if (sysroot && strcmp(sysroot, "/") != 0 &&
        guard_read_text_safe(DIJUN_R4P10_BOOT_ID_PROC_PATH, false, buf, sizeof(buf)) == W39_OK &&
        dijun_r4p10_boot_id_is_valid(buf)) {
        memcpy(out, buf, DIJUN_R4P10_BOOT_ID_BUF_SIZE);
        return true;
    }
    return false;
}

static bool w39_is_forbidden_game_bridge_key(const char *k)
{
    if (!k) {
        return false;
    }
    if (dijun_r4p10_is_deprecated_game_bridge_key(k)) {
        return true;
    }
    return strcmp(k, "bypass_enable") == 0 ||
           strcmp(k, "BYPASS_CHARGE_ENABLE") == 0 ||
           strcmp(k, "BYPASS_CHARGING_THRESHOLD") == 0 ||
           strcmp(k, "game_state") == 0 ||
           strcmp(k, "renderThreadId") == 0 ||
           strcmp(k, "gameMinFps") == 0 ||
           strcmp(k, "gameMaxFps") == 0;
}

static bool parse_contract_a_event_type(const char *v, dijun_r4p10_game_event_t *out_ev)
{
    if (!v || !v[0] || !out_ev) {
        return false;
    }
    if (dijun_r4p10_game_event_from_str(v, out_ev)) {
        return true;
    }
    uint32_t num = 0U;
    if (parse_strict_u32(v, &num) && num < (uint32_t)DIJUN_R4P10_GAME_EVENT_COUNT) {
        *out_ev = (dijun_r4p10_game_event_t)num;
        return true;
    }
    return false;
}

static void read_thermal_scene_and_game_bridge_ro(const char *sysroot, bool standby_or_aod,
                                                  uint64_t eff_now,
                                                  char cur_boot_id[DIJUN_R4P10_BOOT_ID_BUF_SIZE],
                                                  w39_thermal_game_state_t *out)
{
    memset(out, 0, sizeof(*out));
    out->scene_quiet_dc = -1000;
    out->scene_batt_dc = -1000;

    char p[W39_PATH_MAX];
    char buf[1536];

    /* 1. Consume /data/vendor/dijun/thermal_scene.state v2 (Contract C: monotonic heartbeat +
     *    immutable game_state_origin_mono_ms; NEVER relies on file mtime or timestamp_ms!) */
    if (w39_join_root(p, sizeof(p), sysroot, DIJUN_R4P10_THERMAL_SCENE_PATH) == W39_OK &&
        guard_read_text_safe(p, true, buf, sizeof(buf)) == W39_OK) {
        uint32_t schema_ver = 0U;
        uint64_t hb_mono_ms = 0ULL;
        uint32_t hb_ttl_ms = 0U;
        uint64_t tz_valid_mask = 0ULL;
        bool saw_tz_mask = false;
        uint64_t game_origin_mono_ms = 0ULL;
        uint32_t game_ttl_ms = DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS;
        bool saw_game_ttl = false;
        bool is_game = false;
        bool req_bypass = false;
        uint32_t soc_min = 0U;
        int quiet_mc = 0, batt_mc = 0;
        bool bad_field = false;
        char *saveptr = NULL;
        for (char *line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
            while (*line == ' ' || *line == '\t') line++;
            if (*line == '\0' || *line == '#') continue;
            char *cr = strchr(line, '\r');
            if (cr) *cr = '\0';
            char *eq = strchr(line, '=');
            if (!eq) continue;
            *eq = '\0';
            char *k = line;
            size_t klen = strlen(k);
            while (klen > 0U && (k[klen - 1U] == ' ' || k[klen - 1U] == '\t')) k[--klen] = '\0';
            char *v = eq + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = strlen(v);
            while (vlen > 0U && (v[vlen - 1U] == ' ' || v[vlen - 1U] == '\t')) v[--vlen] = '\0';

            if (strcmp(k, DIJUN_R4P10_TS_KEY_SCHEMA_VERSION) == 0) {
                if (!parse_strict_u32(v, &schema_ver)) bad_field = true;
            } else if (strcmp(k, DIJUN_R4P10_TS_KEY_PERF_HB_MONO_MS) == 0) {
                if (!parse_strict_u64(v, &hb_mono_ms)) bad_field = true;
            } else if (strcmp(k, DIJUN_R4P10_TS_KEY_PERF_HB_TTL_MS) == 0) {
                if (!parse_strict_u32(v, &hb_ttl_ms)) bad_field = true;
            } else if (strcmp(k, DIJUN_R4P10_TS_KEY_TZ_VALID_MASK) == 0) {
                if (!parse_strict_u64(v, &tz_valid_mask)) bad_field = true;
                else saw_tz_mask = true;
            } else if (strcmp(k, DIJUN_R4P10_TS_KEY_GAME_STATE_ORIGIN_MONO_MS) == 0) {
                if (!parse_strict_u64(v, &game_origin_mono_ms)) bad_field = true;
            } else if (strcmp(k, "game_ttl_ms") == 0) {
                if (!parse_strict_u32(v, &game_ttl_ms)) bad_field = true;
                else saw_game_ttl = true;
            } else if (strcmp(k, "scene") == 0) {
                if (strcmp(v, "3d_game") == 0 || strcmp(v, "cooler_clip") == 0) {
                    is_game = true;
                }
            } else if (strcmp(k, "game_active") == 0) {
                int iv = 0;
                if (parse_strict_int(v, &iv) && iv != 0) is_game = true;
            } else if (strcmp(k, "request_bypass") == 0 || strcmp(k, "bypass_hint") == 0) {
                int iv = 0;
                if (parse_strict_int(v, &iv) && iv != 0) req_bypass = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN) == 0) {
                (void)parse_strict_u32(v, &soc_min);
            } else if (strcmp(k, "quiet_mc") == 0) {
                (void)parse_strict_int(v, &quiet_mc);
            } else if (strcmp(k, "batt_mc") == 0) {
                (void)parse_strict_int(v, &batt_mc);
            }
        }
        bool hb_alive = !bad_field &&
                        (schema_ver == DIJUN_R4P10_THERMAL_SCENE_SCHEMA_V2) &&
                        dijun_r4p10_perf_hb_is_alive(hb_mono_ms, hb_ttl_ms, standby_or_aod, eff_now);
        if (hb_alive) {
            out->scene_valid = true;
            /* Anti-stale-game-refresh invariant: 5s thermal_scene.state rewrites NEVER
             * extend an expired game state; verify immutable game_state_origin_mono_ms! */
            uint32_t eff_game_ttl = saw_game_ttl ? game_ttl_ms : DIJUN_R4P10_GAME_BRIDGE_TTL_DEFAULT_MS;
            bool game_origin_fresh = dijun_r4p10_game_origin_is_fresh(
                game_origin_mono_ms, eff_game_ttl, eff_now);
            out->scene_game_active = is_game && game_origin_fresh;
            out->scene_request_bypass = req_bypass && game_origin_fresh;
            if (dijun_r4p10_game_bypass_soc_is_valid(soc_min)) {
                out->scene_bypass_soc_min = (int)soc_min;
            }
            bool quiet_ok = !saw_tz_mask || dijun_r4p10_tz_mask_is_valid(tz_valid_mask, 0U);
            bool batt_ok = !saw_tz_mask || dijun_r4p10_tz_mask_is_valid(tz_valid_mask, 1U);
            if (quiet_ok && quiet_mc > 5000 && quiet_mc < 120000) {
                out->scene_quiet_dc = quiet_mc / 100;
            }
            if (batt_ok && batt_mc > 5000 && batt_mc < 120000) {
                out->scene_batt_dc = batt_mc / 100;
            }
        }
    }

    /* 2. Consume /data/vendor/dijun/game_bridge.state v1 (Contract A strict validation:
     *    boot_id, mono_ms, ttl_ms, deprecated key rejection, game_bypass_enable decoupling) */
    if (w39_join_root(p, sizeof(p), sysroot, DIJUN_R4P10_GAME_BRIDGE_PATH) == W39_OK &&
        guard_read_text_safe(p, true, buf, sizeof(buf)) == W39_OK) {
        (void)load_current_boot_id_ro(sysroot, cur_boot_id);
        dijun_r4p10_game_bridge_v1_t gb;
        memset(&gb, 0, sizeof(gb));
        bool saw_schema = false;
        bool saw_boot_id = false;
        bool saw_mono = false;
        bool saw_ttl = false;
        bool saw_active = false;
        bool saw_event = false;
        bool saw_pid = false;
        bool saw_uid = false;
        bool saw_render_tid = false;
        bool saw_min_fps = false;
        bool saw_max_fps = false;
        bool saw_perf_mode = false;
        bool saw_gb_en = false;
        bool saw_gb_soc = false;
        bool rejected = false;
        char *saveptr = NULL;
        for (char *line = strtok_r(buf, "\n", &saveptr); line != NULL; line = strtok_r(NULL, "\n", &saveptr)) {
            while (*line == ' ' || *line == '\t') line++;
            if (*line == '\0' || *line == '#') continue;
            char *cr = strchr(line, '\r');
            if (cr) *cr = '\0';
            char *eq = strchr(line, '=');
            if (!eq) {
                rejected = true;
                break;
            }
            *eq = '\0';
            char *k = line;
            size_t klen = strlen(k);
            while (klen > 0U && (k[klen - 1U] == ' ' || k[klen - 1U] == '\t')) k[--klen] = '\0';
            char *v = eq + 1;
            while (*v == ' ' || *v == '\t') v++;
            size_t vlen = strlen(v);
            while (vlen > 0U && (v[vlen - 1U] == ' ' || v[vlen - 1U] == '\t')) v[--vlen] = '\0';

            if (w39_is_forbidden_game_bridge_key(k)) {
                rejected = true;
                break;
            }
            if (strcmp(k, DIJUN_R4P10_GB_KEY_SCHEMA_VERSION) == 0) {
                if (!parse_strict_u32(v, &gb.schema_version)) { rejected = true; break; }
                saw_schema = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_BOOT_ID) == 0) {
                if (strlen(v) != DIJUN_R4P10_BOOT_ID_LEN) { rejected = true; break; }
                memcpy(gb.boot_id, v, DIJUN_R4P10_BOOT_ID_BUF_SIZE);
                saw_boot_id = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MONO_MS) == 0) {
                if (!parse_strict_u64(v, &gb.mono_ms)) { rejected = true; break; }
                saw_mono = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_TTL_MS) == 0) {
                if (!parse_strict_u32(v, &gb.ttl_ms)) { rejected = true; break; }
                saw_ttl = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_ACTIVE) == 0) {
                if (!parse_strict_u32(v, &gb.active)) { rejected = true; break; }
                saw_active = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_EVENT_TYPE) == 0) {
                if (!parse_contract_a_event_type(v, &gb.event_type)) { rejected = true; break; }
                saw_event = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_PID) == 0) {
                int iv = 0;
                if (!parse_strict_int(v, &iv)) { rejected = true; break; }
                gb.pid = (int32_t)iv;
                saw_pid = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_UID) == 0) {
                if (!parse_strict_u32(v, &gb.uid)) { rejected = true; break; }
                saw_uid = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_RENDER_TID) == 0) {
                int iv = 0;
                if (!parse_strict_int(v, &iv)) { rejected = true; break; }
                gb.render_tid = (int32_t)iv;
                saw_render_tid = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MIN_FPS) == 0) {
                if (!parse_strict_u32(v, &gb.min_fps)) { rejected = true; break; }
                saw_min_fps = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_MAX_FPS) == 0) {
                if (!parse_strict_u32(v, &gb.max_fps)) { rejected = true; break; }
                saw_max_fps = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_PERF_MODE) == 0) {
                if (!parse_strict_u32(v, &gb.perf_mode)) { rejected = true; break; }
                saw_perf_mode = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_ENABLE) == 0) {
                if (!parse_strict_u32(v, &gb.game_bypass_enable)) { rejected = true; break; }
                saw_gb_en = true;
            } else if (strcmp(k, DIJUN_R4P10_GB_KEY_GAME_BYPASS_SOC_MIN) == 0) {
                if (!parse_strict_u32(v, &gb.game_bypass_soc_min)) { rejected = true; break; }
                saw_gb_soc = true;
            }
        }
        if (!rejected && saw_schema && saw_boot_id && saw_mono && saw_ttl &&
            saw_active && saw_event && saw_pid && saw_uid && saw_render_tid &&
            saw_min_fps && saw_max_fps && saw_perf_mode && saw_gb_en && saw_gb_soc &&
            dijun_r4p10_game_bridge_validate(&gb, cur_boot_id, eff_now) == DIJUN_R4P10_GB_VALID) {
            bool proc_ok = true;
            bool is_live_root = (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0);
            bool has_mock_proc = false;
            if (!is_live_root) {
                char probe_rel[96];
                snprintf(probe_rel, sizeof(probe_rel), "/proc/%d", (int)gb.pid);
                has_mock_proc = w39_rel_exists(sysroot, "/proc/.verify_proc") ||
                                w39_rel_exists(sysroot, probe_rel) ||
                                w39_rel_exists(sysroot, "/proc/1");
            }
            if (gb.active == 1U && gb.pid > 1 && (is_live_root || has_mock_proc)) {
                char st_rel[96], st_full[W39_PATH_MAX], st_buf[2048];
                snprintf(st_rel, sizeof(st_rel), "/proc/%d/status", (int)gb.pid);
                if (w39_join_root(st_full, sizeof(st_full), sysroot, st_rel) != W39_OK ||
                    w39_read_text(st_full, st_buf, sizeof(st_buf), NULL) != W39_OK) {
                    proc_ok = false;
                } else {
                    bool uid_ok = false;
                    bool state_ok = true;
                    char *sp = NULL;
                    for (char *ln = strtok_r(st_buf, "\n", &sp); ln != NULL; ln = strtok_r(NULL, "\n", &sp)) {
                        if (strncmp(ln, "State:", 6) == 0) {
                            const char *sv = ln + 6;
                            while (*sv == ' ' || *sv == '\t') sv++;
                            if (*sv == 'Z' || *sv == 'X' || *sv == 'x') state_ok = false;
                        } else if (strncmp(ln, "Uid:", 4) == 0) {
                            unsigned long ruid = 0, euid = 0;
                            if (sscanf(ln + 4, "%lu %lu", &ruid, &euid) >= 2 &&
                                ruid == (unsigned long)gb.uid && euid == (unsigned long)gb.uid) {
                                uid_ok = true;
                            }
                        }
                    }
                    if (!uid_ok || !state_ok) {
                        proc_ok = false;
                    }
                }
                if (proc_ok && gb.render_tid > 0) {
                    char task_rel[128];
                    snprintf(task_rel, sizeof(task_rel), "/proc/%d/task/%d",
                             (int)gb.pid, (int)gb.render_tid);
                    if (!w39_rel_exists(sysroot, task_rel)) {
                        proc_ok = false;
                    }
                }
            }
            out->bridge_valid = true;
            out->bridge_game_active = (gb.active == 1U) && proc_ok;
            out->bridge_bypass_enable = (gb.active == 1U) && proc_ok && (gb.game_bypass_enable == 1U);
            out->bridge_bypass_soc_min = (int)gb.game_bypass_soc_min;
        }
    }
}

static int power_tier_w_to_ua(int tier_w, int requested_max_ma)
{
    if (tier_w == 30) return W39_TIER_30W_MA * 1000;
    if (tier_w == 45) return W39_TIER_45W_MA * 1000;
    if (tier_w == 67) return W39_TIER_67W_MA * 1000;
    if (tier_w >= 90) return W39_WIRED_CURR_UNLIMITED_UA;
    if (requested_max_ma >= W39_MAX_FASTCHG_MA || requested_max_ma <= 0) {
        return W39_WIRED_CURR_UNLIMITED_UA;
    }
    return requested_max_ma * 1000;
}

static void apply_policy_mode_token(const char *tok, w39_chg_policy_t *io_policy)
{
    if (!tok || !io_policy || *io_policy != W39_CHG_POLICY_AUTO) {
        return;
    }
    if (strcmp(tok, "bypass80") == 0) {
        *io_policy = W39_CHG_POLICY_BYPASS80;
    } else if (strcmp(tok, "dp") == 0 || strcmp(tok, "desktop") == 0) {
        *io_policy = W39_CHG_POLICY_DP_DESK;
    } else if (strcmp(tok, "fast90w") == 0) {
        *io_policy = W39_CHG_POLICY_FAST90W;
    } else if (strcmp(tok, "drp-daily") == 0 || strcmp(tok, "drp_daily") == 0) {
        *io_policy = W39_CHG_POLICY_DRP_DAILY;
    } else if (strcmp(tok, "normal") == 0) {
        *io_policy = W39_CHG_POLICY_NORMAL;
    }
}

enum w39_policy_source_kind {
    W39_POL_SRC_NONE = 0,
    W39_POL_SRC_SEED = 1,
    W39_POL_SRC_USER = 2
};

static void parse_smart_mode_file(const char *sysroot, w39_chg_policy_t *io_policy, int *io_revchg,
                                  int *io_cap_pct, int *io_ui_norm, int *io_auto_bypass,
                                  uint32_t *io_bypass_scenes, int *io_power_tier_w,
                                  bool *io_explicit_cap, bool *io_explicit_bypass,
                                  int *io_pps_unlock, int *io_smart_fv, bool *io_has_smart_fv,
                                  int *io_charge_temp_limit)
{
    /* (DEF-11) + Mod10 Dual-Mode Charging Closure + R4P10-W1:
     * Read DijunControl charging_policy.conf FIRST, then charge_policy.cfg and legacy
     * dijun_smart_chg.mode. Parse each file independently so policy_source=seed|user
     * scopes strictly to the file containing it:
     *   - policy_source=user -> explicit user override (always wins over unattended/DP-1/IPC soc_control).
     *   - policy_source=seed -> factory default seed (does NOT block unattended_mode=1 / dp_on=1 / IPC soc_control).
     *   - untagged file matching the exact legacy pre-Mod10 100/0 factory seed schema
     *     (7-key charging_policy.conf or 5-key charge_policy.cfg) -> treated as legacy seed
     *     so upgrades on existing R2 devices allow unattended_mode=1 / dp_on=1 immediately,
     *     while explicit user overrides (custom limit <100, bypass=1, or minimal override
     *     files such as S14) remain strictly respected!
     * Strict line-by-line parsing with O_NOFOLLOW | O_NONBLOCK.
     * Note: usb_not_charging is STRICTLY RAM-only and NEVER read from or written to disk conf. */
    static const char *const kPolicyFiles[3] = {
        "/data/vendor/dijun/charging_policy.conf",
        "/data/vendor/dijun/charge_policy.cfg",
        "/data/vendor/dijun_smart_chg.mode"
    };
    const bool cli_has_cap = (io_explicit_cap && *io_explicit_cap);
    const bool cli_has_bypass = (io_explicit_bypass && *io_explicit_bypass);
    bool user_charge_decided = (cli_has_cap || cli_has_bypass);
    bool seed_charge_seen = false;
    int seed_cap = 0;
    int seed_bypass = 0;
    int seed_revchg = -1;
    int seed_power = 0;
    int seed_ui_norm = 0;
    uint32_t seed_scenes = 0U;
    bool seed_has_scenes = false;
    int seed_pps_unlock = -1;
    int seed_smart_fv = -1;
    int seed_temp_limit = -1;

    for (size_t i = 0; i < 3; ++i) {
        char p[W39_PATH_MAX];
        char buf[1024];
        if (w39_join_root(p, sizeof(p), sysroot, kPolicyFiles[i]) != W39_OK) {
            continue;
        }
        if (guard_read_text_safe(p, true, buf, sizeof(buf)) != W39_OK) {
            continue;
        }

        enum w39_policy_source_kind f_src = W39_POL_SRC_NONE;
        int f_cap = 0;
        int f_bypass = 0;
        int f_revchg = -1;
        int f_power = 0;
        int f_ui_norm = 0;
        uint32_t f_scenes = 0U;
        bool f_has_scenes = false;
        int f_pps_unlock = -1;
        int f_smart_fv = -1;
        int f_temp_limit = -1;
        unsigned f_seed_conf_mask = 0U;
        unsigned f_seed_cfg_mask = 0U;
        unsigned f_kv_count = 0U;

        char *cur = buf;
        while (*cur != '\0') {
            char *eol = strchr(cur, '\n');
            if (eol) {
                *eol = '\0';
            }
            char *s = cur;
            while (*s == ' ' || *s == '\t' || *s == '\r') {
                ++s;
            }
            size_t slen = strlen(s);
            while (slen > 0U && (s[slen - 1U] == ' ' || s[slen - 1U] == '\t' || s[slen - 1U] == '\r')) {
                s[--slen] = '\0';
            }
            if (s[0] != '\0' && s[0] != '#') {
                char *eq = strchr(s, '=');
                if (!eq) {
                    apply_policy_mode_token(s, io_policy);
                } else {
                    *eq = '\0';
                    char *key = s;
                    char *val = eq + 1;
                    size_t klen = strlen(key);
                    while (klen > 0U && (key[klen - 1U] == ' ' || key[klen - 1U] == '\t')) {
                        key[--klen] = '\0';
                    }
                    while (*val == ' ' || *val == '\t') {
                        ++val;
                    }
                    f_kv_count++;
                    int iv = 0;
                    if (strcmp(key, "policy_source") == 0) {
                        if (strcmp(val, "seed") == 0) {
                            f_src = W39_POL_SRC_SEED;
                        } else if (strcmp(val, "user") == 0) {
                            f_src = W39_POL_SRC_USER;
                        }
                    } else if (strcmp(key, "mode") == 0 || strcmp(key, "policy") == 0) {
                        apply_policy_mode_token(val, io_policy);
                    } else if ((strcmp(key, "revchg") == 0 || strcmp(key, "reverse_10w_enabled") == 0) &&
                               parse_strict_int(val, &iv)) {
                        if (iv == 0 || iv == 1) {
                            f_revchg = iv;
                            if (strcmp(key, "reverse_10w_enabled") == 0 && iv == 0) f_seed_conf_mask |= (1U << 6);
                            if (strcmp(key, "revchg") == 0 && iv == 0) f_seed_cfg_mask |= (1U << 4);
                        }
                    } else if ((strcmp(key, "charge_limit_pct") == 0 || strcmp(key, "cap_pct") == 0) &&
                               parse_strict_int(val, &iv)) {
                        if (iv >= 50 && iv <= 100) {
                            f_cap = iv;
                            if (strcmp(key, "charge_limit_pct") == 0 && iv == 100) f_seed_conf_mask |= (1U << 0);
                            if (strcmp(key, "cap_pct") == 0 && iv == 100) f_seed_cfg_mask |= (1U << 0);
                        }
                    } else if ((strcmp(key, DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE) == 0 ||
                                strcmp(key, "bypass_80_enabled") == 0 ||
                                strcmp(key, "auto_bypass") == 0) &&
                               parse_strict_int(val, &iv)) {
                        f_bypass = (iv != 0) ? 1 : -1;
                        if ((strcmp(key, "bypass_80_enabled") == 0 ||
                             strcmp(key, DIJUN_R4P10_KEY_NORMAL_BYPASS_ENABLE) == 0) && iv == 0) {
                            f_seed_conf_mask |= (1U << 1);
                        }
                        if (strcmp(key, "auto_bypass") == 0 && iv == 0) f_seed_cfg_mask |= (1U << 1);
                    } else if ((strcmp(key, "power_cap_w") == 0 || strcmp(key, "power_tier") == 0) &&
                               parse_strict_int(val, &iv)) {
                        if (iv == 30 || iv == 45 || iv == 67 || iv == 90) {
                            f_power = iv;
                            if (strcmp(key, "power_cap_w") == 0 && iv == 90) f_seed_conf_mask |= (1U << 4);
                            if (strcmp(key, "power_tier") == 0 && iv == 90) f_seed_cfg_mask |= (1U << 3);
                        }
                    } else if (strcmp(key, "ui_normalize") == 0 && parse_strict_int(val, &iv)) {
                        f_ui_norm = (iv != 0) ? 1 : 2;
                        if (iv == 0) f_seed_cfg_mask |= (1U << 2);
                    } else if (strcmp(key, "bypass_scenes") == 0 && val[0] != '\0') {
                        char *ep = NULL;
                        errno = 0;
                        unsigned long mask = strtoul(val, &ep, 0);
                        if (errno == 0 && ep != val && *ep == '\0') {
                            f_scenes = (uint32_t)mask;
                            f_has_scenes = true;
                        }
                    } else if (strcmp(key, "pps_full_unlock") == 0 && parse_strict_int(val, &iv)) {
                        if (iv == 0 || iv == 1) {
                            f_pps_unlock = iv;
                            if (iv == 1) f_seed_conf_mask |= (1U << 2);
                        }
                    } else if (strcmp(key, "smart_fv") == 0 && parse_strict_int(val, &iv)) {
                        if (iv >= 0 && iv <= W39_SMART_FV_MAX_MV) {
                            f_smart_fv = iv;
                            if (iv == 0) f_seed_conf_mask |= (1U << 3);
                        }
                    } else if (strcmp(key, "charge_temp_limit") == 0 && parse_strict_int(val, &iv)) {
                        if (iv == 0 || iv == 1) {
                            f_temp_limit = iv;
                        }
                    } else if (strcmp(key, "night_temp_guard") == 0 && parse_strict_int(val, &iv) && iv == 1) {
                        f_seed_conf_mask |= (1U << 5);
                    }
                }
            }
            if (!eol) {
                break;
            }
            cur = eol + 1;
        }

        bool is_legacy_factory_seed = false;
        if (f_src == W39_POL_SRC_NONE) {
            if (i == 0 && f_kv_count == 7U && f_seed_conf_mask == 0x7FU) {
                is_legacy_factory_seed = true;
            } else if (i == 1 && f_kv_count == 5U && f_seed_cfg_mask == 0x1FU) {
                is_legacy_factory_seed = true;
            }
        }
        bool file_is_seed = (f_src == W39_POL_SRC_SEED) || is_legacy_factory_seed;

        if (!file_is_seed) {
            if (f_revchg >= 0 && io_revchg && *io_revchg < 0) {
                *io_revchg = f_revchg;
            }
            if (f_power != 0 && io_power_tier_w && *io_power_tier_w == 0) {
                *io_power_tier_w = f_power;
            }
            if (f_ui_norm != 0 && io_ui_norm && *io_ui_norm == 0) {
                *io_ui_norm = f_ui_norm;
            }
            if (f_has_scenes && io_bypass_scenes && *io_bypass_scenes == 0) {
                *io_bypass_scenes = f_scenes;
            }
            if (f_pps_unlock >= 0 && io_pps_unlock && *io_pps_unlock == 0) {
                *io_pps_unlock = (f_pps_unlock == 1) ? 1 : -1;
            }
            if (f_smart_fv >= 0 && io_smart_fv && io_has_smart_fv && !(*io_has_smart_fv)) {
                *io_smart_fv = f_smart_fv;
                *io_has_smart_fv = true;
            }
            if (f_temp_limit >= 0 && io_charge_temp_limit && *io_charge_temp_limit == 0) {
                *io_charge_temp_limit = (f_temp_limit == 1) ? 1 : -1;
            }
        } else {
            if (f_revchg >= 0 && seed_revchg < 0) {
                seed_revchg = f_revchg;
            }
            if (f_power != 0 && seed_power == 0) {
                seed_power = f_power;
            }
            if (f_ui_norm != 0 && seed_ui_norm == 0) {
                seed_ui_norm = f_ui_norm;
            }
            if (f_has_scenes && !seed_has_scenes) {
                seed_scenes = f_scenes;
                seed_has_scenes = true;
            }
            if (f_pps_unlock >= 0 && seed_pps_unlock < 0) {
                seed_pps_unlock = f_pps_unlock;
            }
            if (f_smart_fv >= 0 && seed_smart_fv < 0) {
                seed_smart_fv = f_smart_fv;
            }
            if (f_temp_limit >= 0 && seed_temp_limit < 0) {
                seed_temp_limit = f_temp_limit;
            }
        }

        if (f_cap != 0 || f_bypass != 0) {
            if (!user_charge_decided) {
                if (!file_is_seed) {
                    if (f_cap != 0 && io_cap_pct && !cli_has_cap) {
                        *io_cap_pct = f_cap;
                        if (io_explicit_cap) *io_explicit_cap = true;
                    }
                    if (f_bypass != 0 && io_auto_bypass && !cli_has_bypass) {
                        *io_auto_bypass = f_bypass;
                        if (io_explicit_bypass) *io_explicit_bypass = true;
                    }
                    user_charge_decided = true;
                } else if (!seed_charge_seen) {
                    seed_cap = f_cap;
                    seed_bypass = f_bypass;
                    seed_charge_seen = true;
                }
            }
        }
    }

    if (seed_revchg >= 0 && io_revchg && *io_revchg < 0) {
        *io_revchg = seed_revchg;
    }
    if (seed_power != 0 && io_power_tier_w && *io_power_tier_w == 0) {
        *io_power_tier_w = seed_power;
    }
    if (seed_ui_norm != 0 && io_ui_norm && *io_ui_norm == 0) {
        *io_ui_norm = seed_ui_norm;
    }
    if (seed_has_scenes && io_bypass_scenes && *io_bypass_scenes == 0) {
        *io_bypass_scenes = seed_scenes;
    }
    /* R4P10 P0-03/P0-04: factory seed NEVER enables pps_full_unlock by default (conservative OFF) */
    if (seed_pps_unlock >= 0 && io_pps_unlock && *io_pps_unlock == 0) {
        *io_pps_unlock = -1;
    }
    if (seed_smart_fv >= 0 && io_smart_fv && io_has_smart_fv && !(*io_has_smart_fv)) {
        *io_smart_fv = seed_smart_fv;
        *io_has_smart_fv = true;
    }
    if (seed_temp_limit >= 0 && io_charge_temp_limit && *io_charge_temp_limit == 0) {
        *io_charge_temp_limit = (seed_temp_limit == 1) ? 1 : -1;
    }
    if (!user_charge_decided && seed_charge_seen) {
        if (seed_cap != 0 && io_cap_pct && *io_cap_pct == 0) {
            *io_cap_pct = seed_cap;
        }
        if (seed_bypass != 0 && io_auto_bypass && *io_auto_bypass == 0) {
            *io_auto_bypass = seed_bypass;
        }
    }
}

const char *w39_typec_safety_reason_name(bool lpd_active, bool antiburn_active)
{
    if (lpd_active && antiburn_active) {
        return "lpd_and_antiburn";
    }
    if (lpd_active) {
        return "lpd_liquid";
    }
    if (antiburn_active) {
        return "connector_antiburn";
    }
    return "none";
}

const char *w39_typec_safety_alert_token(bool lpd_active, bool antiburn_active)
{
    if (lpd_active && antiburn_active) {
        return "LPD_ANTIBURN";
    }
    if (lpd_active) {
        return "LPD";
    }
    if (antiburn_active) {
        return "ANTIBURN";
    }
    return "CLEAR";
}

const char *w39_typec_safety_action_name(bool lpd_active, bool antiburn_active)
{
    if (lpd_active && antiburn_active) {
        return "unplug_dry_and_cool";
    }
    if (lpd_active) {
        return "unplug_and_dry";
    }
    if (antiburn_active) {
        return "unplug_and_cool";
    }
    return "none";
}

const char *w39_wls_tx_status_name(int status)
{
    switch (status) {
    case W39_WLS_TX_STATUS_STANDBY:        return "standby";
    case W39_WLS_TX_STATUS_TRANSFERRING:   return "transferring";
    case W39_WLS_TX_STATUS_TIMEOUT_CLOSED: return "timeout_closed";
    case W39_WLS_TX_STATUS_OFF:
    default:                               return "off";
    }
}

bool w39_guard_ingest_uevent(w39_guard_ctx_t *ctx, const char *buf, size_t len,
                             uint64_t now_mono_ms)
{
    /* R4P10 P2-01: strictly bounded NUL-delimited netlink parsing; reject truncated packets */
    if (!buf || len == 0U || buf[len - 1U] != '\0') {
        return false;
    }
    uint64_t eff_now = (now_mono_ms > 0ULL) ? now_mono_ms : w39_now_mono_ms();
    bool relevant = false;
    bool has_ntc = false;
    bool ntc_val = false;
    bool has_vsafe = false;
    bool vsafe_val = false;
    bool has_ctemp = false;
    int ctemp_dc = -1000;
    bool has_lpd = false;
    bool lpd_val = false;
    bool has_rev_fod = false;
    bool rev_fod_val = false;
    bool has_rev_state = false;
    int rev_state_val = 0;
    bool has_rev_mode = false;
    int rev_mode_val = 0;

    size_t off = 0U;
    while (off < len) {
        const char *s = buf + off;
        const char *nul = (const char *)memchr(s, '\0', len - off);
        if (!nul) {
            return false;
        }
        size_t slen = (size_t)(nul - s);
        if (strstr(s, "power_supply") != NULL ||
            strstr(s, "SUBSYSTEM=usb") != NULL ||
            strstr(s, "SUBSYSTEM=typec") != NULL ||
            strstr(s, "SUBSYSTEM=extcon") != NULL ||
            strstr(s, "SUBSYSTEM=backlight") != NULL ||
            strstr(s, "SUBSYSTEM=drm") != NULL ||
            strstr(s, "SUBSYSTEM=xm_power") != NULL ||
            strstr(s, "mca_event") != NULL ||
            strstr(s, "MCA_LOG_FULL_EVENT") != NULL ||
            strstr(s, "xr_usb") != NULL ||
            strncmp(s, "POWER_SUPPLY_REVERSE_CHG_", 25) == 0 ||
            strncmp(s, "POWER_SUPPLY_REVERSE_FOD=", 25) == 0) {
            relevant = true;
        }
        int iv = 0;
        if (strncmp(s, "POWER_SUPPLY_NTC_ALARM=", 23) == 0 && parse_strict_int(s + 23, &iv)) {
            has_ntc = true;
            ntc_val = (iv != 0);
            relevant = true;
        } else if (strncmp(s, "POWER_SUPPLY_ADAPTER_RESET_VSAFE0V=", 35) == 0 &&
                   parse_strict_int(s + 35, &iv)) {
            has_vsafe = true;
            vsafe_val = (iv != 0);
            relevant = true;
        } else if (strncmp(s, "POWER_SUPPLY_CONNECTOR_TEMP=", 28) == 0 &&
                   parse_strict_int(s + 28, &iv)) {
            has_ctemp = true;
            ctemp_dc = (iv > 2000 || iv < -2000) ? (iv / 100) : iv;
            relevant = true;
        } else if (strncmp(s, "LPD_STATUS=", 11) == 0 && parse_strict_int(s + 11, &iv)) {
            has_lpd = true;
            lpd_val = (iv != 0);
            relevant = true;
        } else if (strncmp(s, "POWER_SUPPLY_REVERSE_FOD=", 25) == 0 &&
                   parse_strict_int(s + 25, &iv)) {
            has_rev_fod = true;
            rev_fod_val = (iv != 0);
            relevant = true;
        } else if (strncmp(s, "POWER_SUPPLY_REVERSE_CHG_STATE=", 31) == 0 &&
                   parse_strict_int(s + 31, &iv)) {
            has_rev_state = true;
            rev_state_val = iv;
            relevant = true;
        } else if (strncmp(s, "POWER_SUPPLY_REVERSE_CHG_MODE=", 30) == 0 &&
                   parse_strict_int(s + 30, &iv)) {
            has_rev_mode = true;
            rev_mode_val = (iv != 0) ? 1 : 0;
            relevant = true;
        }
        off += slen + 1U;
    }

    if (ctx && ctx->initialized &&
        (has_ntc || has_vsafe || has_ctemp || has_lpd ||
         has_rev_fod || has_rev_state || has_rev_mode)) {
        pthread_mutex_lock(&ctx->lock);
        if (has_ntc) {
            ctx->uev_ntc_alarm_hint = ntc_val;
            ctx->uev_ntc_ts_ms = eff_now;
            ctx->uev_ntc_seen = true;
        }
        if (has_vsafe) {
            ctx->uev_reset_vsafe0v_hint = vsafe_val;
            ctx->uev_vsafe_ts_ms = eff_now;
            ctx->uev_vsafe_seen = true;
        }
        if (has_ctemp) {
            ctx->uev_conn_temp_dc_hint = ctemp_dc;
            ctx->uev_has_conn_temp_hint = true;
            ctx->uev_conn_temp_ts_ms = eff_now;
        }
        if (has_lpd) {
            ctx->uev_lpd_hint = lpd_val;
            ctx->uev_lpd_ts_ms = eff_now;
            ctx->uev_lpd_seen = true;
        }
        if (has_rev_fod) {
            ctx->uev_rev_fod_hint = rev_fod_val;
            ctx->uev_rev_fod_ts_ms = eff_now;
            ctx->uev_rev_fod_seen = true;
        }
        if (has_rev_state) {
            ctx->uev_rev_state_hint = rev_state_val;
            ctx->uev_rev_state_ts_ms = eff_now;
            ctx->uev_rev_state_seen = true;
        }
        if (has_rev_mode) {
            ctx->uev_rev_mode_hint = rev_mode_val;
            ctx->uev_rev_mode_ts_ms = eff_now;
            ctx->uev_rev_mode_seen = true;
        }
        pthread_mutex_unlock(&ctx->lock);
    }
    return relevant;
}

static bool read_adapter_svid_hex_ro(const char *sysroot, unsigned int *out_svid)
{
    if (!out_svid) {
        return false;
    }
    *out_svid = 0U;
    char p[W39_PATH_MAX];
    char buf[32];
    if (w39_join_root(p, sizeof(p), sysroot,
                      "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid") != W39_OK) {
        return false;
    }
    if (guard_read_text_safe(p, false, buf, sizeof(buf)) != W39_OK || buf[0] == '\0') {
        return false;
    }
    /* Kernel mca_pd_auth.c:158 formats adapter_svid with "%04x\n" (pure hex without 0x) */
    char *ep = NULL;
    errno = 0;
    unsigned long v = strtoul(buf, &ep, 16);
    if (errno != 0 || ep == buf || *ep != '\0' || v > 0xFFFFUL) {
        return false;
    }
    *out_svid = (unsigned int)v;
    return true;
}

/* Locale-independent ASCII case-insensitive equality for sysfs state validation. */
static bool ascii_ieq(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) {
            return false;
        }
    }
    return (*a == '\0' && *b == '\0');
}

/* R4P10-r3/r4 P0-04/05: Stock mca_pd_auth.ko ignores protocol_class_pd_get/set_pd_verifed()
 * errors when g_ext_pd_protocol == NULL || info->tcpc == NULL, returning fake "0\n" on read
 * and fake count on write! Cross-check live PD protocol stack state via BOTH:
 *   1. /sys/class/xm_power/typec/strategy_pd_auth/current_state (trimmed non-empty and NOT
 *      any case-insensitive inactive/error literal such as UNKNOWN/NONE/ERROR/OFFLINE/...)
 *   2. /sys/class/xm_power/typec/strategy_pd_auth/current_pr (strictly "sink" or "source")
 * If either node is unreadable, empty, or inactive/unknown, treat PD stack as inactive/fake. */
static bool pd_auth_stack_live_ro(const char *sysroot)
{
    static const char *const kInvalidStates[] = {
        "unknown",
        "none",
        "error",
        "invalid",
        "offline",
        "detached",
        "disabled",
        "null",
        "n/a",
    };
    char p_state[W39_PATH_MAX];
    char p_pr[W39_PATH_MAX];
    char sbuf[128];
    char pbuf[64];
    if (w39_join_root(p_state, sizeof(p_state), sysroot,
                      "/sys/class/xm_power/typec/strategy_pd_auth/current_state") != W39_OK ||
        w39_join_root(p_pr, sizeof(p_pr), sysroot,
                      "/sys/class/xm_power/typec/strategy_pd_auth/current_pr") != W39_OK) {
        return false;
    }
    if (guard_read_text_safe(p_state, false, sbuf, sizeof(sbuf)) != W39_OK) {
        return false;
    }
    const char *st = sbuf;
    while (*st == ' ' || *st == '\t') {
        ++st;
    }
    if (*st == '\0') {
        return false;
    }
    for (size_t i = 0U; i < sizeof(kInvalidStates) / sizeof(kInvalidStates[0]); ++i) {
        if (ascii_ieq(st, kInvalidStates[i])) {
            return false;
        }
    }
    if (guard_read_text_safe(p_pr, false, pbuf, sizeof(pbuf)) != W39_OK) {
        return false;
    }
    const char *pr = pbuf;
    while (*pr == ' ' || *pr == '\t') {
        ++pr;
    }
    if (strcmp(pr, "sink") != 0 && strcmp(pr, "source") != 0) {
        return false;
    }
    return true;
}

static bool pps_demote_confirmed_ro(const char *sysroot,
                                    w39_online_state_t usb_online_tri,
                                    int dw_rc, bool rb_ver_ok, int rb_ver)
{
    if (!rb_ver_ok || rb_ver != 0) {
        return false;
    }
    /* Hard-forbid demotion confirmation whenever USB online state is UNKNOWN! */
    if (usb_online_tri == W39_ONLINE_UNKNOWN) {
        return false;
    }
    /* Confirmed physical unplug (independent buck usb/online == 0) + verified==0 readback
     * exempts online PD stack liveness check. */
    if (usb_online_tri == W39_ONLINE_OFFLINE) {
        return true;
    }
    /* Still plugged in (W39_ONLINE_ONLINE): require write OK + readback 0 + live PD stack
     * cross-check to defeat stock mca_pd_auth.ko fake-success when tcpc/ext_pd is NULL. */
    return (dw_rc == W39_OK) && pd_auth_stack_live_ro(sysroot);
}

static void publish_typec_safety_alert_locked(w39_guard_ctx_t *ctx, uint64_t eff_now)
{
    w39_guard_snapshot_t *s = &ctx->snap;
    bool alert_active = (s->typec_lpd_active || s->typec_antiburn_active);
    int reason_code = (s->typec_lpd_active ? 1 : 0) | (s->typec_antiburn_active ? 2 : 0);
    bool cutoff_confirmed = (ctx->chg_en_written_once && ctx->last_chg_en == 0 &&
                             ctx->inp_susp_written_once && ctx->last_inp_susp == 1);
    /* R1 P0-2: Gate alert_active publication and alert_seq bump behind confirmed charging cutoff
     * (charge_enable=0 AND input_suspend=1 both written OK). Keep fault latch & retry_pending
     * active so the alert publishes immediately once cutoff writes succeed. */
    if (alert_active && !cutoff_confirmed) {
        ctx->typec_alert_retry_pending = true;
        s->typec_alert_seq = ctx->typec_alert_seq;
        return;
    }
    bool revchg_blocked = (s->eff_revchg_mode == 0);
    bool transition = (!ctx->typec_alert_written_once && alert_active) ||
                      (ctx->typec_alert_written_once &&
                       (alert_active != ctx->last_typec_alert_active ||
                        reason_code != ctx->last_typec_alert_reason_code));
    bool cutoff_changed = (ctx->typec_alert_written_once && alert_active &&
                           cutoff_confirmed != ctx->last_typec_alert_cutoff_confirmed);
    if (ctx->typec_alert_written_once &&
        !ctx->typec_alert_retry_pending &&
        !cutoff_changed &&
        alert_active == ctx->last_typec_alert_active &&
        reason_code == ctx->last_typec_alert_reason_code) {
        s->typec_alert_seq = ctx->typec_alert_seq;
        return;
    }

    uint64_t target_seq = transition ? (ctx->typec_alert_seq + 1ULL) : ctx->typec_alert_seq;
    const char *reason = w39_typec_safety_reason_name(s->typec_lpd_active, s->typec_antiburn_active);
    const char *token = w39_typec_safety_alert_token(s->typec_lpd_active, s->typec_antiburn_active);
    const char *action = w39_typec_safety_action_name(s->typec_lpd_active, s->typec_antiburn_active);
    const char *sev = alert_active ? "critical" : "none";
    bool dismiss = (ctx->typec_alert_written_once && !alert_active);

    bool state_ok = false;
    bool json_ok = false;
    char spath[W39_PATH_MAX];
    if (w39_join_root(spath, sizeof(spath), ctx->cfg.sysroot,
                      "/data/vendor/dijun/typec_safety_alert.state") == W39_OK) {
        char sbuf[768];
        int sn = snprintf(sbuf, sizeof(sbuf),
                          "alert_active=%d\nseverity=%s\nreason=%s\n"
                          "alert_token=%s\npopup_event=TYPEC_SAFETY_ALERT=%s$sendcommonevent\n"
                          "action=%s\ndismiss=%d\ncutoff_confirmed=%d\nrevchg_blocked=%d\n"
                          "lpd_active=%d\nlpd_status=%d\nantiburn_active=%d\n"
                          "ntc_alarm=%d\nreset_vsafe0v=%d\nconn_temp_dc=%d\n"
                          "sbu1=%d\nsbu2=%d\ncc1=%d\ncc2=%d\n"
                          "alert_seq=%llu\nts_ms=%llu\n",
                          alert_active ? 1 : 0, sev, reason,
                          token, token, action, dismiss ? 1 : 0,
                          (alert_active && cutoff_confirmed) ? 1 : 0,
                          revchg_blocked ? 1 : 0,
                          s->typec_lpd_active ? 1 : 0, s->typec_lpd_status,
                          s->typec_antiburn_active ? 1 : 0,
                          s->typec_ntc_alarm, s->typec_reset_vsafe0v, s->conn_temp_dc,
                          s->typec_sbu1, s->typec_sbu2, s->typec_cc1, s->typec_cc2,
                          (unsigned long long)target_seq,
                          (unsigned long long)eff_now);
        if (sn > 0 && (size_t)sn < sizeof(sbuf)) {
            ctx->policy_write_seq++;
            state_ok = (guard_write_text_atomic_nofollow(spath, sbuf, (size_t)sn,
                                                         ctx->policy_write_seq) == W39_OK);
        }
    }

    char jpath[W39_PATH_MAX];
    if (w39_join_root(jpath, sizeof(jpath), ctx->cfg.sysroot,
                      "/data/vendor/dijun/typec_safety_alert.json") == W39_OK) {
        char jbuf[1024];
        int jn = snprintf(jbuf, sizeof(jbuf),
                          "{\"alert_active\":%s,\"severity\":\"%s\",\"reason\":\"%s\","
                          "\"alert_token\":\"%s\",\"popup_event\":\"TYPEC_SAFETY_ALERT=%s$sendcommonevent\","
                          "\"action\":\"%s\",\"dismiss\":%s,\"cutoff_confirmed\":%s,\"revchg_blocked\":%s,"
                          "\"lpd_active\":%s,\"lpd_status\":%d,\"antiburn_active\":%s,"
                          "\"ntc_alarm\":%d,\"reset_vsafe0v\":%d,\"conn_temp_dc\":%d,"
                          "\"pins\":{\"sbu1\":%d,\"sbu2\":%d,\"cc1\":%d,\"cc2\":%d},"
                          "\"alert_seq\":%llu,\"ts_ms\":%llu}\n",
                          alert_active ? "true" : "false", sev, reason,
                          token, token, action, dismiss ? "true" : "false",
                          (alert_active && cutoff_confirmed) ? "true" : "false",
                          revchg_blocked ? "true" : "false",
                          s->typec_lpd_active ? "true" : "false", s->typec_lpd_status,
                          s->typec_antiburn_active ? "true" : "false",
                          s->typec_ntc_alarm, s->typec_reset_vsafe0v, s->conn_temp_dc,
                          s->typec_sbu1, s->typec_sbu2, s->typec_cc1, s->typec_cc2,
                          (unsigned long long)target_seq,
                          (unsigned long long)eff_now);
        if (jn > 0 && (size_t)jn < sizeof(jbuf)) {
            ctx->policy_write_seq++;
            json_ok = (guard_write_text_atomic_nofollow(jpath, jbuf, (size_t)jn,
                                                        ctx->policy_write_seq) == W39_OK);
        }
    }

    /* R4P10 P0-05: commit dedup cache & alert_seq ONLY after both writes succeed; retry on failure */
    if (state_ok && json_ok) {
        ctx->typec_alert_seq = target_seq;
        ctx->last_typec_alert_active = alert_active;
        ctx->last_typec_alert_reason_code = reason_code;
        ctx->last_typec_alert_cutoff_confirmed = cutoff_confirmed;
        ctx->typec_alert_written_once = true;
        ctx->typec_alert_retry_pending = false;
    } else {
        ctx->typec_alert_retry_pending = true;
    }
    s->typec_alert_seq = ctx->typec_alert_seq;
}

static bool w39_eq_ci(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static bool w39_is_pd_type_str(const char *t)
{
    return w39_eq_ci(t, "PD_PPS") || w39_eq_ci(t, "USB_PD_PPS") || w39_eq_ci(t, "PPS") ||
           w39_eq_ci(t, "USB_PD") || w39_eq_ci(t, "USB_PD_DRP") || w39_eq_ci(t, "PD");
}

static void sample_adapter_negotiated_telemetry(w39_guard_ctx_t *ctx, const char *sysroot,
                                                int usb_on, int wls_on, bool any_bypass_active,
                                                bool wired_plug_edge, int prev_pd_adp,
                                                int *out_pd_adp)
{
    w39_guard_snapshot_t *s = &ctx->snap;
    s->adapter_max_w = 0;
    s->adapter_vmax_mv = 0;
    s->adapter_imax_ma = 0;
    s->quick_charge_type = 0;
    s->pd_verified = 0;
    s->fg_authentic = 0;
    s->real_type[0] = '\0';

    int fg_auth = 0;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/fuelgauge/strategy_fg/authentic",
                                false, &fg_auth) == W39_OK &&
        fg_auth > 0) {
        s->fg_authentic = 1;
    }

    const int cur_src = ((usb_on > 0) ? 1 : 0) | ((wls_on > 0) ? 2 : 0);
    if (cur_src == 0 || cur_src != ctx->cached_adapter_src) {
        ctx->cached_adapter_max_w = 0;
        ctx->cached_adapter_vmax_mv = 0;
        ctx->cached_adapter_imax_ma = 0;
        ctx->adapter_vmax_measured = false;
        ctx->adapter_imax_measured = false;
        ctx->raw_adapter_vmax_mv = 0;
        ctx->raw_adapter_imax_ma = 0;
        ctx->cached_adapter_src = cur_src;
    }
    if (cur_src == 0) {
        if (out_pd_adp) {
            *out_pd_adp = 0;
        }
        return;
    }

    int apdo_w = 0;
    int common_w = 0;
    int qtype = 0;
    int pd_ver = 0;
    int pd_adp = 0;
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/charger_common/power_max", false, &common_w);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/charger_common/quick_charge_type", false, &qtype);
    if (common_w <= 0) {
        int sub_w = 0;
        if (guard_read_int_rel_safe(sysroot, "/sys/class/subpmic-battery/power_max", false, &sub_w) == W39_OK &&
            sub_w > common_w) {
            common_w = sub_w;
        }
    }
    if (qtype <= 0) {
        int sub_qt = 0;
        if (guard_read_int_rel_safe(sysroot, "/sys/class/subpmic-battery/quick_charge_type", false, &sub_qt) == W39_OK &&
            sub_qt > qtype) {
            qtype = sub_qt;
        }
    }

    if (wls_on > 0 && usb_on <= 0) {
        snprintf(s->real_type, sizeof(s->real_type), "WIRELESS");
    } else {
        static const char *const kRealTypePaths[3] = {
            "/sys/class/xm_power/charger/charger_common/real_type",
            "/sys/class/power_supply/usb/real_type",
            "/sys/class/power_supply/usb/type"
        };
        for (size_t i = 0; i < 3; ++i) {
            if (usb_on <= 0 && i > 0) {
                break;
            }
            char tp[W39_PATH_MAX];
            char tbuf[48];
            if (w39_join_root(tp, sizeof(tp), sysroot, kRealTypePaths[i]) == W39_OK &&
                guard_read_text_safe(tp, false, tbuf, sizeof(tbuf)) == W39_OK &&
                tbuf[0] != '\0' && !w39_eq_ci(tbuf, "Unknown") && !w39_eq_ci(tbuf, "none")) {
                snprintf(s->real_type, sizeof(s->real_type), "%s", tbuf);
                break;
            }
        }
    }

    if (usb_on > 0) {
        (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/apdo_max", false, &apdo_w);
        (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", false, &pd_ver);
        /* P1-12: Mirror dijun_battery_ro.c gating so non-PD (SDP/DCP/QC) and pure-wireless
         * paths never trigger synchronous 25 * msleep(20) = 500 ms pd_get_pdos() blocking. */
        if (w39_is_pd_type_str(s->real_type) || apdo_w > 0 || pd_ver > 0) {
            pd_adp = 1;
        } else if (s->real_type[0] != '\0') {
            pd_adp = 0;
        } else if (wired_plug_edge) {
#ifdef DIJUN_HOST_TEST
            atomic_fetch_add(&g_w39_test_is_pd_reads, 1ULL);
#endif
            (void)guard_read_bool_rel_safe(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", false, &pd_adp);
        } else {
            pd_adp = (prev_pd_adp > 0) ? 1 : 0;
        }
    }

    int max_w = (apdo_w > common_w) ? apdo_w : common_w;
    if (max_w < 0 || max_w > 240) {
        max_w = 0;
    }

    int raw_vmax = 0;
    int raw_imax = 0;
    bool vmax_ok = false;
    bool imax_ok = false;
    if (wls_on > 0) {
        vmax_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/wireless/voltage_max", false, &raw_vmax) == W39_OK && raw_vmax > 0);
        imax_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/wireless/current_max", false, &raw_imax) == W39_OK && raw_imax > 0);
    } else {
        vmax_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/voltage_max", false, &raw_vmax) == W39_OK && raw_vmax > 0);
        imax_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/current_max", false, &raw_imax) == W39_OK && raw_imax > 0);
    }
    int vmax_mv = vmax_ok ? ((raw_vmax > 30000) ? (raw_vmax / 1000) : raw_vmax) : 0;
    int imax_ma = imax_ok ? ((raw_imax > 20000) ? (raw_imax / 1000) : raw_imax) : 0;
    ctx->adapter_vmax_measured = vmax_ok && (vmax_mv >= 4000 && vmax_mv <= 30000);
    ctx->adapter_imax_measured = imax_ok && (imax_ma >= 100 && imax_ma <= 20000);
    ctx->raw_adapter_vmax_mv = ctx->adapter_vmax_measured ? vmax_mv : 0;
    ctx->raw_adapter_imax_ma = ctx->adapter_imax_measured ? imax_ma : 0;

    /* Decouple negotiated adapter power from >=80% bypass / 500mA maintenance current clamp.
     * R4P10 P0-04: NEVER synthesize 20V or derive current from max_w/20 when voltage_max/current_max
     * are missing; report only real measured values to Path B PPS gating! */
    if (!any_bypass_active && ctx->adapter_vmax_measured && ctx->adapter_imax_measured && imax_ma > 600) {
        int bus_w = (int)(((long long)vmax_mv * (long long)imax_ma + 500000LL) / 1000000LL);
        if (bus_w > max_w && bus_w <= 240) {
            max_w = bus_w;
        }
        ctx->cached_adapter_vmax_mv = vmax_mv;
        ctx->cached_adapter_imax_ma = imax_ma;
    }
    if (max_w > 0) {
        ctx->cached_adapter_max_w = max_w;
    } else if (ctx->cached_adapter_max_w > 0) {
        max_w = ctx->cached_adapter_max_w;
    } else if (usb_on > 0 &&
               (pd_adp > 0 || pd_ver > 0 || w39_is_pd_type_str(s->real_type))) {
        int bus_vmax_mv = vmax_mv;
        int bus_imax_ma = imax_ma;
        if (wls_on > 0) {
            /* Do not mix wireless sysfs V/I into the wired is_low_5v_bus check when both are online. */
            int uv_raw = 0, ui_raw = 0;
            bool uv_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/voltage_max", false, &uv_raw) == W39_OK && uv_raw > 0);
            bool ui_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/current_max", false, &ui_raw) == W39_OK && ui_raw > 0);
            bus_vmax_mv = uv_ok ? ((uv_raw > 30000) ? (uv_raw / 1000) : uv_raw) : 0;
            bus_imax_ma = ui_ok ? ((ui_raw > 20000) ? (ui_raw / 1000) : ui_raw) : 0;
        }
        bool is_low_5v_bus = (bus_vmax_mv > 0 && bus_vmax_mv < 6000 &&
                              (long long)bus_vmax_mv * (long long)bus_imax_ma < 18000000LL);
        if (!is_low_5v_bus) {
            max_w = 18;
        }
    }

    s->adapter_vmax_mv = ctx->adapter_vmax_measured ? ctx->raw_adapter_vmax_mv : 0;
    s->adapter_imax_ma = ctx->adapter_imax_measured ? ctx->raw_adapter_imax_ma : 0;
    s->adapter_max_w = max_w;
    s->quick_charge_type = (qtype > 0) ? qtype : 0;
    s->pd_verified = (pd_ver > 0) ? 1 : 0;
    if (out_pd_adp) {
        *out_pd_adp = (usb_on > 0 && pd_adp > 0) ? 1 : 0;
    }
}

static void sample_adapter_negotiated_telemetry_cached(w39_guard_ctx_t *ctx,
                                                       w39_guard_perf_cache_t *pc,
                                                       const char *sysroot,
                                                       uint64_t eff_now,
                                                       int usb_on, int wls_on,
                                                       bool any_bypass_active)
{
    /* Reading apdo_max/power_max/verified/voltage_max/current_max triggers 16 verbose <3> kmsg
     * lines + synchronous I2C ADC reads in sc6601a_pd_protocal / mca_subpmic_sc6601a_drv on
     * every call. Cache negotiated adapter capability for 60s once steady, while refreshing
     * immediately on plug/unplug/bypass transitions and once during the 12s PPS auth window. */
    if (pc && pc->adapter_telem_valid &&
        strcmp(pc->cached_sysroot, sysroot) == 0 &&
        usb_on == pc->last_telem_usb_on &&
        wls_on == pc->last_telem_wls_on &&
        any_bypass_active == pc->last_telem_bypass &&
        eff_now >= pc->last_adapter_telem_ms) {
        uint64_t age = eff_now - pc->last_adapter_telem_ms;
        bool in_pps_settle = ((usb_on > 0 || wls_on > 0) &&
                              pc->cached_telem_pd_ver == 0 &&
                              eff_now >= pc->adapter_plug_since_ms &&
                              (eff_now - pc->adapter_plug_since_ms) <= W39_ADAPTER_SETTLE_WINDOW_MS &&
                              age >= W39_ADAPTER_SETTLE_STEP_MS);
        if (!in_pps_settle && age < W39_ADAPTER_TELEM_REFRESH_MS) {
            w39_guard_snapshot_t *s = &ctx->snap;
            s->adapter_max_w = pc->cached_telem_max_w;
            s->adapter_vmax_mv = pc->cached_telem_vmax_mv;
            s->adapter_imax_ma = pc->cached_telem_imax_ma;
            ctx->adapter_vmax_measured = pc->cached_telem_vmax_measured;
            ctx->adapter_imax_measured = pc->cached_telem_imax_measured;
            ctx->raw_adapter_vmax_mv = pc->cached_telem_raw_vmax_mv;
            ctx->raw_adapter_imax_ma = pc->cached_telem_raw_imax_ma;
            s->quick_charge_type = pc->cached_telem_qtype;
            s->pd_verified = pc->cached_telem_pd_ver;
            s->fg_authentic = pc->cached_telem_fg_auth;
            snprintf(s->real_type, sizeof(s->real_type), "%s", pc->cached_telem_real_type);
            return;
        }
    }

    bool sysroot_changed = (!pc || !pc->adapter_telem_valid || strcmp(pc->cached_sysroot, sysroot) != 0);
    bool plug_edge = (pc && (usb_on != pc->last_telem_usb_on || wls_on != pc->last_telem_wls_on));
    bool wired_plug_edge = (usb_on > 0) && (pc ? (sysroot_changed || pc->last_telem_usb_on <= 0) : false);
    int prev_pd_adp = (pc && !sysroot_changed && pc->last_telem_usb_on > 0) ? pc->cached_telem_pd_adp : 0;
    int pd_adp_out = 0;
    sample_adapter_negotiated_telemetry(ctx, sysroot, usb_on, wls_on, any_bypass_active,
                                        wired_plug_edge, prev_pd_adp, &pd_adp_out);
    if (pc) {
        const w39_guard_snapshot_t *s = &ctx->snap;
        if (strcmp(pc->cached_sysroot, sysroot) != 0) {
            snprintf(pc->cached_sysroot, sizeof(pc->cached_sysroot), "%s", sysroot);
        }
        if (!pc->adapter_telem_valid || plug_edge) {
            pc->adapter_plug_since_ms = eff_now;
        }
        pc->last_adapter_telem_ms = eff_now;
        pc->last_telem_usb_on = usb_on;
        pc->last_telem_wls_on = wls_on;
        pc->last_telem_bypass = any_bypass_active;
        pc->cached_telem_max_w = s->adapter_max_w;
        pc->cached_telem_vmax_mv = s->adapter_vmax_mv;
        pc->cached_telem_imax_ma = s->adapter_imax_ma;
        pc->cached_telem_vmax_measured = ctx->adapter_vmax_measured;
        pc->cached_telem_imax_measured = ctx->adapter_imax_measured;
        pc->cached_telem_raw_vmax_mv = ctx->raw_adapter_vmax_mv;
        pc->cached_telem_raw_imax_ma = ctx->raw_adapter_imax_ma;
        pc->cached_telem_qtype = s->quick_charge_type;
        pc->cached_telem_pd_ver = s->pd_verified;
        pc->cached_telem_pd_adp = pd_adp_out;
        pc->cached_telem_fg_auth = s->fg_authentic;
        snprintf(pc->cached_telem_real_type, sizeof(pc->cached_telem_real_type), "%s", s->real_type);
        pc->adapter_telem_valid = true;
    }
}

static void publish_charge_policy_state_locked(w39_guard_ctx_t *ctx)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot,
                      "/data/vendor/dijun/charge_policy.state") != W39_OK) {
        return;
    }
    const w39_guard_snapshot_t *s = &ctx->snap;
    bool cutoff_confirmed = (ctx->chg_en_written_once && ctx->last_chg_en == 0 &&
                             ctx->inp_susp_written_once && ctx->last_inp_susp == 1);
    bool pub_lpd = (s->typec_lpd_active && cutoff_confirmed && !ctx->typec_alert_retry_pending);
    bool pub_ab = (s->typec_antiburn_active && cutoff_confirmed && !ctx->typec_alert_retry_pending);
    char buf[1536];
    int n = snprintf(buf, sizeof(buf),
                     "cap_pct=%d\nui_normalize=%d\nbypass_armed=%d\nbypass_active=%d\n"
                     "revchg_active=%d\nwireless_tx_status=%d\nusb_not_charging=%s\n"
                     "charge_temp_limit=%d\nbypass_ctrl=%d\npps_div4_active=%d\n"
                     "typec_lpd_active=%d\ntypec_antiburn_active=%d\ntypec_alert_seq=%llu\n"
                     "smart_fv=%d\npower_tier_w=%d\nbypass_scenes=0x%x\n"
                     "capacity_pct=%d\nbatt_temp_dc=%d\nvbat_mv=%d\n"
                     "charge_enable=%d\ninput_suspend=%d\nsmart_chg_hex=0x%08x\n"
                     "adapter_max_w=%d\nadapter_vmax_mv=%d\nadapter_imax_ma=%d\n"
                     "quick_charge_type=%d\npd_verified=%d\nfg_authentic=%d\nreal_type=%s\n"
                     "usb_online_state=%d\nwls_online_state=%d\npps_txn_state=%d\npps_demote_failed=%d\n"
                     "shutdown_clamp_write_failed=%d\n"
                     "cc_toggle_mode=%d\ncc_toggle_cur=%d\ncc_toggle_host=%d\ncc_toggle_writes=%llu\n"
                     "reverse10w=%d\nreverse10w_state=%s\nreverse10w_available=%d\nreverse10w_reason=%s\n",
                     s->eff_cap_pct,
                     s->eff_ui_normalize ? 1 : 0,
                     s->eff_bypass_armed ? 1 : 0,
                     s->eff_auto_bypass_active ? 1 : 0,
                     s->eff_revchg_mode ? 1 : 0,
                     s->wireless_tx_status,
                     s->usb_not_charging_active ? "STOP_SINK" : "START_SINK",
                     s->charge_temp_limit_active ? 1 : 0,
                     s->bypass_ctrl_active ? 1 : 0,
                     s->pps_div4_unlock_active ? 1 : 0,
                     pub_lpd ? 1 : 0,
                     pub_ab ? 1 : 0,
                     (unsigned long long)s->typec_alert_seq,
                     s->eff_smart_fv_mv,
                     s->eff_power_tier_w,
                     s->active_bypass_scenes,
                     s->capacity_pct,
                     s->batt_temp_dc,
                     s->vbat_mv,
                     s->eff_charge_enable,
                     s->eff_input_suspend,
                     s->eff_smart_chg_hex,
                     s->adapter_max_w,
                     s->adapter_vmax_mv,
                     s->adapter_imax_ma,
                     s->quick_charge_type,
                     s->pd_verified,
                     s->fg_authentic,
                     s->real_type[0] ? s->real_type : "none",
                     (int)s->usb_online_tri_state,
                     (int)s->wls_online_tri_state,
                     (int)s->pps_txn_state,
                     s->pps_demote_failed ? 1 : 0,
                     s->shutdown_clamp_write_failed ? 1 : 0,
                     s->cc_toggle_mode,
                     s->cc_toggle_cur,
                     s->cc_toggle_host_active,
                     (unsigned long long)s->cc_toggle_writes,
                     (s->wireless_tx_status == W39_WLS_TX_STATUS_STANDBY ||
                      s->wireless_tx_status == W39_WLS_TX_STATUS_TRANSFERRING) ? 1 : 0,
                     w39_wls_tx_status_name(s->wireless_tx_status),
                     s->reverse10w_available ? 1 : 0,
                     s->reverse10w_reason[0] ? s->reverse10w_reason : "none");
    if (n > 0 && (size_t)n < sizeof(buf)) {
        w39_guard_perf_cache_t *pc = guard_cache_acquire(ctx, false);
        guard_cache_reset_for_sysroot(pc, ctx, ctx->cfg.sysroot);
        if (pc && pc->policy_written && strcmp(pc->last_policy_body, buf) == 0 &&
            access(path, F_OK) == 0) {
            return;
        }
        ctx->policy_write_seq++;
        if (guard_write_text_atomic_nofollow(path, buf, (size_t)n, ctx->policy_write_seq) == W39_OK && pc &&
            (size_t)n < sizeof(pc->last_policy_body)) {
            memcpy(pc->last_policy_body, buf, (size_t)n + 1U);
            pc->policy_written = true;
        }
    }
}

static void persist_guard_status_locked(w39_guard_ctx_t *ctx)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot,
                      "/data/vendor/dijun/escape_hatch/pd_jeita_guard.status") != W39_OK) {
        return;
    }
    const w39_guard_snapshot_t *s = &ctx->snap;
    char json[3072];
    int n = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"active_fuses\":%u,\"port_mode\":\"%s\",\"xr_force_role\":%d,"
        "\"iin_ma\":%d,\"ichg_ma\":%d,\"wired_chg_ua\":%d,\"wired_ctrl_lvl\":%d,"
        "\"wls_ctrl_lvl\":%d,\"charge_enable\":%d,\"input_suspend\":%d,"
        "\"revchg_mode\":%d,\"wireless_tx_status\":%d,"
        "\"reverse10w\":%s,\"reverse10w_state\":\"%s\",\"reverse10w_available\":%s,\"reverse10w_reason\":\"%s\","
        "\"usb_not_charging\":\"%s\","
        "\"charge_temp_limit\":%d,\"bypass_ctrl\":%d,\"pps_div4_active\":%d,"
        "\"typec_lpd_active\":%d,\"typec_antiburn_active\":%d,\"typec_alert_seq\":%llu,"
        "\"wls_rx_sleep\":%d,\"smart_chg_hex\":\"0x%08x\","
        "\"cap_pct\":%d,\"bypass_armed\":%d,\"bypass_active\":%d,"
        "\"capacity\":%d,\"batt_temp_dc\":%d,\"eff_temp_dc\":%d,\"skin_temp_dc\":%d,"
        "\"charger_therm_dc\":%d,\"conn_temp_dc\":%d,\"screen_on\":%d,\"unattended_mode\":%d,"
        "\"vbat_mv\":%d,\"usb_online\":%d,\"wls_online\":%d,\"dp_connected\":%d,"
        "\"fod_detected\":%d,\"wireless_escape_online\":%s,\"escape_lost_ms\":%llu,"
        "\"fallback_trips\":%llu,\"fod_trips\":%llu,\"jeita_trips\":%llu,"
        "\"overtemp_43c_trips\":%llu,\"wdt_pets\":%llu,\"card0_fd_violations\":%u,"
        "\"cc_toggle_mode\":%d,\"cc_toggle_cur\":%d,\"cc_toggle_host\":%d,"
        "\"cc_toggle_audio_acc\":%d,\"cc_toggle_usb_audio\":%d,\"cc_toggle_writes\":%llu,"
        "\"pps_txn_state\":%d,\"pps_demote_failed\":%d,\"shutdown_clamp_write_failed\":%d,"
        "\"typec_cutoff_confirmed\":%d}\n",
        s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
        s->eff_iin_ma, s->eff_ichg_ma, s->eff_wired_chg_ua, s->eff_wired_ctrl_lvl,
        s->eff_wls_ctrl_lvl, s->eff_charge_enable, s->eff_input_suspend,
        s->eff_revchg_mode, s->wireless_tx_status,
        (s->wireless_tx_status == W39_WLS_TX_STATUS_STANDBY ||
         s->wireless_tx_status == W39_WLS_TX_STATUS_TRANSFERRING) ? "true" : "false",
        w39_wls_tx_status_name(s->wireless_tx_status),
        s->reverse10w_available ? "true" : "false",
        s->reverse10w_reason[0] ? s->reverse10w_reason : "none",
        s->usb_not_charging_active ? "STOP_SINK" : "START_SINK",
        s->charge_temp_limit_active ? 1 : 0,
        s->bypass_ctrl_active ? 1 : 0,
        s->pps_div4_unlock_active ? 1 : 0,
        s->typec_lpd_active ? 1 : 0,
        s->typec_antiburn_active ? 1 : 0,
        (unsigned long long)s->typec_alert_seq,
        s->eff_wls_rx_sleep, s->eff_smart_chg_hex,
        s->eff_cap_pct, s->eff_bypass_armed ? 1 : 0, s->eff_auto_bypass_active ? 1 : 0,
        s->capacity_pct, s->batt_temp_dc, s->eff_temp_dc, s->skin_temp_dc,
        s->charger_therm_dc, s->conn_temp_dc, s->screen_on, s->unattended_mode,
        s->vbat_mv, s->usb_online, s->wls_online, s->dp_connected,
        s->fod_detected, s->wireless_escape_online ? "true" : "false",
        (unsigned long long)s->escape_lost_ms,
        (unsigned long long)s->fallback_trip_count,
        (unsigned long long)s->fod_trip_count,
        (unsigned long long)s->jeita_trip_count,
        (unsigned long long)s->overtemp_43c_trip_count,
        (unsigned long long)s->watchdog_pet_count,
        s->card0_fd_violations,
        s->cc_toggle_mode, s->cc_toggle_cur, s->cc_toggle_host_active,
        s->cc_toggle_audio_acc, s->cc_toggle_usb_audio,
        (unsigned long long)s->cc_toggle_writes,
        (int)s->pps_txn_state, s->pps_demote_failed ? 1 : 0,
        s->shutdown_clamp_write_failed ? 1 : 0,
        (ctx->chg_en_written_once && ctx->last_chg_en == 0 &&
         ctx->inp_susp_written_once && ctx->last_inp_susp == 1) ? 1 : 0);
    if (n > 0 && (size_t)n < sizeof(json)) {
        w39_guard_perf_cache_t *pc = guard_cache_acquire(ctx, false);
        guard_cache_reset_for_sysroot(pc, ctx, ctx->cfg.sysroot);
        if (pc && pc->status_written && strcmp(pc->last_status_json, json) == 0 &&
            access(path, F_OK) == 0) {
            return;
        }
        ctx->policy_write_seq++;
        if (guard_write_text_atomic_nofollow(path, json, (size_t)n, ctx->policy_write_seq) == W39_OK && pc &&
            (size_t)n < sizeof(pc->last_status_json)) {
            memcpy(pc->last_status_json, json, (size_t)n + 1U);
            pc->status_written = true;
        }
    }
}

/* R3P3-B: Read-only Type-C OTG / USB Audio / Analog Accessory presence & adaptive
 * /sys/class/xm_power/typec/cc_toggle (Try.SNK DRP) management. */
static w39_otg_drp_mode_t read_otg_drp_mode_ro(const char *sysroot)
{
    char path[W39_PATH_MAX];
    char buf[256];
    if (w39_join_root(path, sizeof(path), sysroot, "/data/vendor/dijun/typec_otg_drp.conf") != W39_OK) {
        return W39_OTG_DRP_AUTO;
    }
    if (guard_read_text_safe(path, true, buf, sizeof(buf)) != W39_OK || buf[0] == '\0') {
        return W39_OTG_DRP_AUTO;
    }
    char *cur = buf;
    while (*cur != '\0') {
        char *eol = strchr(cur, '\n');
        if (eol) *eol = '\0';
        char *s = cur;
        while (*s == ' ' || *s == '\t') ++s;
        if (*s != '#' && *s != '\0') {
            char *eq = strchr(s, '=');
            char *val = eq ? (eq + 1) : s;
            if (eq) {
                *eq = '\0';
                char *ke = eq;
                while (ke > s && (ke[-1] == ' ' || ke[-1] == '\t')) *--ke = '\0';
                if (strcmp(s, "mode") != 0 && strcmp(s, "otg_drp") != 0 && strcmp(s, "cc_toggle") != 0) {
                    if (!eol) break;
                    cur = eol + 1;
                    continue;
                }
            }
            while (*val == ' ' || *val == '\t') ++val;
            size_t vlen = strlen(val);
            while (vlen > 0U && (val[vlen - 1U] == ' ' || val[vlen - 1U] == '\t' || val[vlen - 1U] == '\r')) {
                val[--vlen] = '\0';
            }
            if (strcmp(val, "always") == 0 || strcmp(val, "on") == 0 || strcmp(val, "1") == 0) {
                return W39_OTG_DRP_ALWAYS;
            }
            if (strcmp(val, "off") == 0 || strcmp(val, "disabled") == 0 || strcmp(val, "0") == 0) {
                return W39_OTG_DRP_OFF;
            }
            if (strcmp(val, "auto") == 0) {
                return W39_OTG_DRP_AUTO;
            }
        }
        if (!eol) break;
        cur = eol + 1;
    }
    return W39_OTG_DRP_AUTO;
}

static bool detect_typec_host_or_xhci_ro(const char *sysroot)
{
    char path[W39_PATH_MAX];
    char buf[256];
    if (w39_join_root(path, sizeof(path), sysroot, "/sys/class/typec/port0/data_role") == W39_OK &&
        guard_read_text_safe(path, false, buf, sizeof(buf)) == W39_OK &&
        strstr(buf, "[host]") != NULL) {
        return true;
    }
    if (w39_join_root(path, sizeof(path), sysroot, "/sys/class/typec/port0/power_role") == W39_OK &&
        guard_read_text_safe(path, false, buf, sizeof(buf)) == W39_OK &&
        strstr(buf, "[source]") != NULL) {
        return true;
    }
    static const char *const kExtcons[2] = {
        "/sys/class/extcon/extcon1/state",
        "/sys/class/extcon/extcon0/state",
    };
    for (size_t i = 0; i < 2U; ++i) {
        if (w39_join_root(path, sizeof(path), sysroot, kExtcons[i]) == W39_OK &&
            guard_read_text_safe(path, false, buf, sizeof(buf)) == W39_OK &&
            (strstr(buf, "USB-HOST=1") != NULL || strstr(buf, "HOST=1") != NULL)) {
            return true;
        }
    }
    int tm = 0;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/typec_mode", false, &tm) == W39_OK &&
        (tm == 5 || tm == 6)) {
        return true;
    }
    if (w39_join_root(path, sizeof(path), sysroot, "/sys/bus/platform/drivers/xring-xhci-hcd") == W39_OK) {
        DIR *d = opendir(path);
        if (d) {
            bool found = false;
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "xhci-hcd", 8U) == 0) {
                    found = true;
                    break;
                }
            }
            closedir(d);
            if (found) return true;
        }
    }
    return false;
}

static bool detect_typec_audio_accessory_ro(const char *sysroot)
{
    char path[W39_PATH_MAX];
    char buf[128];
    int iv = 0;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/typec_mode", false, &iv) == W39_OK && iv == 8) {
        return true;
    }
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/typec_accessory_mode", false, &iv) == W39_OK && iv == 1) {
        return true;
    }
    static const char *const kAccPaths[2] = {
        "/sys/class/typec/port0-partner/accessory_mode",
        "/sys/class/typec/port0/accessory_mode",
    };
    for (size_t i = 0; i < 2U; ++i) {
        if (w39_join_root(path, sizeof(path), sysroot, kAccPaths[i]) == W39_OK &&
            guard_read_text_safe(path, false, buf, sizeof(buf)) == W39_OK &&
            strstr(buf, "audio") != NULL) {
            return true;
        }
    }
    /* GAP-L2-P1-2: Scan /sys/bus/i2c/devices/<bus>-0042/audio_sw_switch_mode instead of
     * hardcoding 0-0042 (dijun fsa4480@42 sits on dw_i2c13 in entry05 DTBO). */
    char i2c_dir[W39_PATH_MAX];
    if (w39_join_root(i2c_dir, sizeof(i2c_dir), sysroot, "/sys/bus/i2c/devices") == W39_OK) {
        DIR *d = opendir(i2c_dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                size_t nl = strlen(de->d_name);
                if (nl < 6U || strcmp(de->d_name + nl - 5U, "-0042") != 0) continue;
                int pn = snprintf(path, sizeof(path), "%s/%s/audio_sw_switch_mode", i2c_dir, de->d_name);
                if (pn > 0 && (size_t)pn < sizeof(path) &&
                    guard_read_text_safe(path, false, buf, sizeof(buf)) == W39_OK &&
                    (strstr(buf, "HEADSET_MODE") != NULL || strstr(buf, ": 3") != NULL || strcmp(buf, "3") == 0)) {
                    closedir(d);
                    return true;
                }
            }
            closedir(d);
        }
    }
    return false;
}

static bool detect_usb_audio_card_ro(const char *sysroot)
{
    for (int card = 1; card <= 7; ++card) {
        char rel[64];
        snprintf(rel, sizeof(rel), "/proc/asound/card%d/usbid", card);
        if (w39_rel_exists(sysroot, rel)) {
            return true;
        }
    }
    return false;
}

static void sync_typec_otg_drp_locked(w39_guard_ctx_t *ctx,
                                      const char *sysroot,
                                      w39_chg_policy_t eff_policy,
                                      bool force_periph_fallback,
                                      int eff_xr_role,
                                      int usb_on,
                                      int screen_on,
                                      uint64_t eff_now)
{
    w39_otg_drp_mode_t mode = read_otg_drp_mode_ro(sysroot);
    bool host_active = detect_typec_host_or_xhci_ro(sysroot);
    bool audio_acc = detect_typec_audio_accessory_ro(sysroot);
    bool usb_audio = detect_usb_audio_card_ro(sysroot);

    ctx->snap.cc_toggle_mode = (int)mode;
    ctx->snap.cc_toggle_host_active = host_active ? 1 : 0;
    ctx->snap.cc_toggle_audio_acc = audio_acc ? 1 : 0;
    ctx->snap.cc_toggle_usb_audio = usb_audio ? 1 : 0;

    int cur_cc = -1;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/cc_toggle", false, &cur_cc) != W39_OK) {
        ctx->snap.cc_toggle_cur = -1;
        return;
    }
    ctx->snap.cc_toggle_cur = cur_cc;

    if (eff_policy != W39_CHG_POLICY_DRP_DAILY && mode != W39_OTG_DRP_ALWAYS) {
        return;
    }

    int usb_present = 0;
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/present", false, &usb_present);

    if (force_periph_fallback || eff_xr_role != 0 || usb_on != 0 || usb_present != 0) {
        return;
    }

    bool ext_attached = (host_active || audio_acc || usb_audio);
    int want_cc = 0;
    if (mode == W39_OTG_DRP_OFF) {
        want_cc = 0;
    } else if (mode == W39_OTG_DRP_ALWAYS) {
        want_cc = 1;
    } else {
        want_cc = (screen_on != 0) ? 1 : 0;
    }
    if (ext_attached && want_cc == 0) {
        return;
    }
    if (cur_cc == want_cc) {
        return;
    }
    if (ctx->cc_toggle_write_tracked &&
        ctx->last_cc_toggle_written == want_cc &&
        eff_now >= ctx->last_cc_toggle_write_ms &&
        (eff_now - ctx->last_cc_toggle_write_ms) < 5000ULL) {
        return;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/typec/cc_toggle", "%d\n", want_cc) == W39_OK) {
        ctx->cc_toggle_write_tracked = true;
        ctx->last_cc_toggle_written = want_cc;
        ctx->last_cc_toggle_write_ms = eff_now;
        ctx->snap.cc_toggle_cur = want_cc;
        ctx->snap.cc_toggle_writes++;
    }
}

static int scrub_disk_revchg_to_zero_locked(w39_guard_ctx_t *ctx);

int w39_guard_init(w39_guard_ctx_t *ctx, const w39_guard_config_t *cfg)
{
    if (!ctx || !cfg) {
        return W39_ERR_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->lock, NULL);

    ctx->cfg = *cfg;
    if (!ctx->cfg.sysroot[0]) {
        snprintf(ctx->cfg.sysroot, sizeof(ctx->cfg.sysroot), "/");
    }
    if (ctx->cfg.hb_max_age_ms == 0) {
        ctx->cfg.hb_max_age_ms = W39_DEFAULT_HB_MAX_AGE_MS;
    }
    if (ctx->cfg.escape_watchdog_timeout_ms == 0) {
        ctx->cfg.escape_watchdog_timeout_ms = W39_DEFAULT_WATCHDOG_TIMEOUT_MS;
    }
    if (ctx->cfg.requested_max_ma <= 0) {
        ctx->cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    } else if (ctx->cfg.requested_max_ma < 100) {
        ctx->cfg.requested_max_ma = W39_SAFE_FALLBACK_MA;
    }
    if (ctx->cfg.requested_max_ma > W39_MAX_FASTCHG_MA) {
        ctx->cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    }
    ctx->snap.xr_force_role = 2;
    ctx->snap.eff_iin_ma = 0;
    ctx->snap.eff_ichg_ma = 0;
    ctx->snap.eff_wired_chg_ua = W39_WIRED_CURR_UNLIMITED_UA;
    ctx->snap.eff_wired_ctrl_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    ctx->snap.eff_wls_ctrl_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    ctx->snap.eff_charge_enable = 1;
    ctx->snap.eff_input_suspend = 0;
    ctx->snap.eff_smart_chg_hex = W39_SMART_CHG_BYPASS80_OFF;
    (void)guard_cache_acquire(ctx, true);
    ctx->snap.cc_toggle_cur = -1;
    /* Wave H1-B R2 [P1-2]: Wireless reverse charging is session-only (RAM state).
     * Scrub any legacy reverse_10w_enabled=1 / revchg=1 left on disk at boot so
     * reboot never resurrects reverse TX; fail-closed if disk cannot be scrubbed. */
    if (scrub_disk_revchg_to_zero_locked(ctx) != W39_OK) {
        ctx->revchg_timeout_blocks_non_ipc = true;
    }
    ctx->initialized = true;
    return W39_OK;
}

void w39_guard_destroy(w39_guard_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    guard_cache_release(ctx);
    pthread_mutex_destroy(&ctx->lock);
    ctx->initialized = false;
}

static int w39_guard_step_locked(w39_guard_ctx_t *ctx, int64_t override_uptime_ms,
                                 uint64_t eff_now, w39_guard_snapshot_t *out_snap)
{
    const char *sysroot = ctx->cfg.sysroot;
    uint64_t boot_up_ms = 0;
    (void)w39_read_boot_uptime_ms(sysroot, override_uptime_ms, &boot_up_ms);

    int cap_raw = -1;
    int btemp_dc = 0;
    int vbat_raw = 0;
    int usb_on_raw = 0;
    int wls_on_raw = 0;
    int cap_rc = guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/battery/capacity",
                                         false, &cap_raw);
    /* R4P10-r4 P0-05: Periodic sampling & IPC share strict [0..100] capacity validity;
     * never clamp negative/out-of-range reads (e.g. -1 or 101) into valid cap_ok=true! */
    bool cap_ok = w39_capacity_is_valid(cap_rc, cap_raw);
    int cap = cap_ok ? cap_raw : 50;
    bool btemp_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/battery/temp",
                                             false, &btemp_dc) == W39_OK);
    bool vbat_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/battery/voltage_now",
                                            false, &vbat_raw) == W39_OK && vbat_raw > 0);
    bool usb_on_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/online",
                                              false, &usb_on_raw) == W39_OK &&
                      (usb_on_raw == 0 || usb_on_raw == 1));
    bool wls_on_ok = (guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/wireless/online",
                                              false, &wls_on_raw) == W39_OK &&
                      (wls_on_raw == 0 || wls_on_raw == 1));
    w39_online_state_t usb_online_tri = !usb_on_ok ? W39_ONLINE_UNKNOWN
                                        : ((usb_on_raw > 0) ? W39_ONLINE_ONLINE : W39_ONLINE_OFFLINE);
    w39_online_state_t wls_online_tri = !wls_on_ok ? W39_ONLINE_UNKNOWN
                                        : ((wls_on_raw > 0) ? W39_ONLINE_ONLINE : W39_ONLINE_OFFLINE);
    int usb_on = (usb_online_tri == W39_ONLINE_ONLINE) ? 1 : 0;
    int wls_on = (wls_online_tri == W39_ONLINE_ONLINE) ? 1 : 0;
    int vbat_mv = vbat_ok ? ((vbat_raw > 20000) ? (vbat_raw / 1000) : vbat_raw) : 0;

    w39_guard_perf_cache_t *pc = guard_cache_acquire(ctx, false);
    guard_cache_reset_for_sysroot(pc, ctx, sysroot);

    int quiet_dc = -1000;
    int charger_dc = -1000;
    int conn_dc = -1000;
    read_thermal_zones_dc_cached(pc, sysroot, eff_now, &quiet_dc, &charger_dc, &conn_dc);

    /* R4P10 P0-05: Unified tri-state (NORMAL / FAULT / UNKNOWN) sampling for LPD,
     * Connector Anti-Burn, JEITA & VBAT OVP. UNKNOWN NEVER clears a latched fault! */
    int lpd_status_hw = 0;
    bool has_lpd_sysfs = (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/lpd/lpd_status",
                                                  false, &lpd_status_hw) == W39_OK);
    if (has_lpd_sysfs && lpd_status_hw == 0) {
        ctx->uev_lpd_hint = false;
    }
    int lpd_inject = 0;
    (void)guard_read_int_rel_safe(sysroot, "/data/vendor/dijun/escape_hatch/typec_lpd_fault",
                                  true, &lpd_inject);
    int sbu1 = 0, sbu2 = 0, cc1 = 0, cc2 = 0;
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/lpd/sbu1", false, &sbu1);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/lpd/sbu2", false, &sbu2);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/lpd/cc1", false, &cc1);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/lpd/cc2", false, &cc2);

    bool uev_lpd_fresh = ctx->uev_lpd_seen &&
                         eff_now >= ctx->uev_lpd_ts_ms &&
                         (eff_now - ctx->uev_lpd_ts_ms) <= W39_LPD_UEVENT_TTL_MS;
    w39_tri_state_t lpd_tri = W39_TRI_UNKNOWN;
    int eff_lpd_status = 0;
    if (has_lpd_sysfs) {
        eff_lpd_status = (lpd_status_hw != 0) ? lpd_status_hw : lpd_inject;
        lpd_tri = (eff_lpd_status != 0) ? W39_TRI_FAULT : W39_TRI_NORMAL;
    } else if (lpd_inject > 0) {
        eff_lpd_status = lpd_inject;
        lpd_tri = W39_TRI_FAULT;
    } else if (uev_lpd_fresh) {
        eff_lpd_status = ctx->uev_lpd_hint ? 1 : 0;
        lpd_tri = ctx->uev_lpd_hint ? W39_TRI_FAULT : W39_TRI_NORMAL;
    } else {
        eff_lpd_status = ctx->lpd_active_latched ? 1 : 0;
        lpd_tri = W39_TRI_UNKNOWN;
    }

    int ntc_alarm_hw = 0;
    bool has_ntc_sysfs = (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/connector/ntc_alarm",
                                                  false, &ntc_alarm_hw) == W39_OK);
    if (has_ntc_sysfs && ntc_alarm_hw == 0) {
        ctx->uev_ntc_alarm_hint = false;
    }
    bool uev_ntc_fresh = ctx->uev_ntc_seen &&
                         eff_now >= ctx->uev_ntc_ts_ms &&
                         (eff_now - ctx->uev_ntc_ts_ms) <= W39_CONN_UEVENT_TTL_MS;
    w39_tri_state_t ntc_tri = W39_TRI_UNKNOWN;
    int eff_ntc_alarm = 0;
    if (has_ntc_sysfs) {
        eff_ntc_alarm = (ntc_alarm_hw != 0) ? 1 : 0;
        ntc_tri = (eff_ntc_alarm != 0) ? W39_TRI_FAULT : W39_TRI_NORMAL;
    } else if (uev_ntc_fresh) {
        eff_ntc_alarm = ctx->uev_ntc_alarm_hint ? 1 : 0;
        ntc_tri = ctx->uev_ntc_alarm_hint ? W39_TRI_FAULT : W39_TRI_NORMAL;
    }

    int vsafe0v_hw = 0;
    bool has_vsafe_sysfs = (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/connector/reset_vsafe0V",
                                                    false, &vsafe0v_hw) == W39_OK);
    if (has_vsafe_sysfs && vsafe0v_hw == 0) {
        ctx->uev_reset_vsafe0v_hint = false;
    }
    bool uev_vsafe_fresh = ctx->uev_vsafe_seen &&
                           eff_now >= ctx->uev_vsafe_ts_ms &&
                           (eff_now - ctx->uev_vsafe_ts_ms) <= W39_CONN_UEVENT_TTL_MS;
    w39_tri_state_t vsafe_tri = W39_TRI_UNKNOWN;
    int eff_reset_vsafe0v = 0;
    if (has_vsafe_sysfs) {
        eff_reset_vsafe0v = (vsafe0v_hw != 0) ? 1 : 0;
        vsafe_tri = (eff_reset_vsafe0v != 0) ? W39_TRI_FAULT : W39_TRI_NORMAL;
    } else if (uev_vsafe_fresh) {
        eff_reset_vsafe0v = ctx->uev_reset_vsafe0v_hint ? 1 : 0;
        vsafe_tri = ctx->uev_reset_vsafe0v_hint ? W39_TRI_FAULT : W39_TRI_NORMAL;
    }

    bool conn_temp_known = (conn_dc > -1000);
    bool has_conn_sysfs = false;
    int ctemp1 = -1000, ctemp2 = -1000;
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/connector/connector_temp_1",
                                false, &ctemp1) == W39_OK) {
        if (!conn_temp_known || ctemp1 > conn_dc) conn_dc = ctemp1;
        conn_temp_known = true;
        has_conn_sysfs = true;
    }
    if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/hw_monitor/connector/connector_temp_2",
                                false, &ctemp2) == W39_OK) {
        if (!conn_temp_known || ctemp2 > conn_dc) conn_dc = ctemp2;
        conn_temp_known = true;
        has_conn_sysfs = true;
    }
    /* When real connector sysfs confirms ntc_alarm==0, reset_vsafe0V==0, and temperature
     * has cooled to <= W39_TEMP_CONN_RESUME_DC, clear any stale trigger uevent hint so
     * anti-burn recovery is never blocked for up to 60s waiting for uevent TTL expiry. */
    if (has_ntc_sysfs && ntc_alarm_hw == 0 &&
        (!has_vsafe_sysfs || vsafe0v_hw == 0) &&
        has_conn_sysfs && conn_dc <= W39_TEMP_CONN_RESUME_DC) {
        ctx->uev_has_conn_temp_hint = false;
    }
    bool uev_ctemp_fresh = ctx->uev_has_conn_temp_hint &&
                           eff_now >= ctx->uev_conn_temp_ts_ms &&
                           (eff_now - ctx->uev_conn_temp_ts_ms) <= W39_CONN_UEVENT_TTL_MS;
    if (uev_ctemp_fresh) {
        if (!conn_temp_known || ctx->uev_conn_temp_dc_hint > conn_dc) {
            conn_dc = ctx->uev_conn_temp_dc_hint;
        }
        conn_temp_known = true;
    }
    /* Isolate charge-pump hotspot (charger_therm) from skin temp: use max(quiet_therm, battery) */
    int skin_temp_dc = -1000;
    if (btemp_ok && quiet_dc > -1000) {
        skin_temp_dc = (quiet_dc > btemp_dc) ? quiet_dc : btemp_dc;
    } else if (btemp_ok) {
        skin_temp_dc = btemp_dc;
    } else if (quiet_dc > -1000) {
        skin_temp_dc = quiet_dc;
    }
    int eff_temp_dc = skin_temp_dc;
    int screen_on = detect_screen_on_ro(sysroot);
    int unattended_on = read_unattended_mode_ro(sysroot);

    int dp_on = detect_dp_connected_ro(sysroot);
    int rx_fod_raw = detect_wireless_rx_fod(sysroot);
    int rev_fod_raw = detect_wireless_rev_fod(sysroot);
    w39_port_mode_t cur_mode = read_active_port_mode(sysroot);

    w39_escape_liveness_t live;
    memset(&live, 0, sizeof(live));
    /* Fast short-circuit: escape_online requires both boot_nonce and heartbeat.json.
     * When escape watchdog is disabled and no heartbeat exists (daily drp-daily default),
     * skip reading 32 KiB of /proc/net/tcp{,6} on every guard tick. */
    if (ctx->cfg.enable_escape_watchdog ||
        (w39_rel_exists(sysroot, "/data/vendor/dijun/escape_hatch/heartbeat.json") &&
         w39_rel_exists(sysroot, "/data/vendor/dijun/escape_hatch/boot_nonce"))) {
        (void)w39_escape_probe_liveness(sysroot, eff_now, ctx->cfg.hb_max_age_ms, &live);
    }

    /* R4P10-r2 P0-05: Strict tri-state online check for usb_not_charging Guardrails #2 & #4:
     *   - Clear stopsink on unplug ONLY when USB is CONFIRMED OFFLINE (never on UNKNOWN read failure!).
     *   - Clear stopsink on low SOC (<=15%) whenever capacity read succeeded, even if USB is UNKNOWN. */
    if (usb_online_tri == W39_ONLINE_OFFLINE) {
        if (ctx->usb_not_charging_stopsink) {
            ctx->usb_not_charging_stopsink = false;
            ctx->usb_not_charging_unplug_clear_count++;
        }
    } else if (ctx->usb_not_charging_stopsink && cap_ok && cap <= W39_USB_NOT_CHARGING_MIN_SOC) {
        ctx->usb_not_charging_stopsink = false;
        ctx->usb_not_charging_low_soc_clear_count++;
    }
    ctx->prev_usb_online = (int)usb_online_tri;

    w39_chg_policy_t eff_policy = ctx->cfg.policy;
    int rev_req = ctx->has_ipc_revchg_req ? ctx->ipc_revchg_req : ctx->cfg.revchg_request;
    int cfg_cap_pct = ctx->cfg.custom_cap_pct;
    int cfg_ui_norm = ctx->cfg.ui_normalize_cap;
    int cfg_auto_bypass = ctx->cfg.auto_bypass_master;
    uint32_t cfg_bypass_scenes = ctx->cfg.auto_bypass_scenes;
    int cfg_power_tier_w = ctx->cfg.power_tier_w;
    int cfg_pps_unlock = ctx->cfg.pps_full_unlock;
    int cfg_smart_fv = 0;
    bool has_conf_smart_fv = false;
    int cfg_temp_limit = ctx->cfg.charge_temp_limit;
    bool explicit_cap = (cfg_cap_pct != 0);
    bool explicit_bypass = (cfg_auto_bypass != 0);
    parse_smart_mode_file(sysroot, &eff_policy, &rev_req, &cfg_cap_pct,
                          &cfg_ui_norm, &cfg_auto_bypass, &cfg_bypass_scenes,
                          &cfg_power_tier_w, &explicit_cap, &explicit_bypass,
                          &cfg_pps_unlock, &cfg_smart_fv, &has_conf_smart_fv,
                          &cfg_temp_limit);

    bool eff_charge_temp_limit = ctx->has_ipc_charge_temp_limit
                                     ? (ctx->ipc_charge_temp_limit != 0)
                                     : (cfg_temp_limit > 0);
    bool eff_pps_unlock_req = ctx->has_ipc_pps_unlock
                                  ? (ctx->ipc_pps_unlock_req != 0)
                                  : (cfg_pps_unlock > 0);
    bool eff_bypass_ctrl = (ctx->has_ipc_bypass_ctrl && ctx->ipc_bypass_ctrl != 0);

    /* Unified Priority:
     *   1. User charging_policy.conf (policy_source=user) / CLI explicit settings
     *   2. IPC soc_control (from HwBatteryCare / battery_extra_host UID 5001 via pd_jeita.v1)
     *   3. unattended_mode == 1 (or explicit BYPASS80 policy) -> 80% bypass (0x00500011)
     *   4. DP-1 desktop power (or DP_DESK policy) -> 80% bypass (0x00500011)
     *   5. Default daily interactive mode -> 100% stock full charge (0x00500010) */
    bool bypass_armed = false;
    int eff_stop_soc = W39_DAILY_DEFAULT_CAP_PCT;
    int eff_resume_soc_override = -1;
    if (explicit_bypass || explicit_cap) {
        if (explicit_bypass && cfg_auto_bypass < 0) {
            bypass_armed = false;
            eff_stop_soc = W39_DAILY_DEFAULT_CAP_PCT;
        } else if (explicit_cap && cfg_cap_pct >= 50 && cfg_cap_pct < 100) {
            bypass_armed = true;
            eff_stop_soc = cfg_cap_pct;
        } else if (explicit_bypass && cfg_auto_bypass > 0) {
            bypass_armed = true;
            eff_stop_soc = (cfg_cap_pct >= 50 && cfg_cap_pct < 100)
                               ? cfg_cap_pct
                               : W39_UNATTENDED_CAP_PCT;
        } else {
            bypass_armed = false;
            eff_stop_soc = W39_DAILY_DEFAULT_CAP_PCT;
        }
    } else if (ctx->has_ipc_soc_ctrl && ctx->ipc_soc_ctrl_enable != 0 &&
               ctx->ipc_soc_ctrl_max_soc >= 50 && ctx->ipc_soc_ctrl_max_soc < 100) {
        bypass_armed = true;
        eff_stop_soc = ctx->ipc_soc_ctrl_max_soc;
        if (ctx->ipc_soc_ctrl_min_soc >= 45 && ctx->ipc_soc_ctrl_min_soc < eff_stop_soc) {
            eff_resume_soc_override = ctx->ipc_soc_ctrl_min_soc;
        }
    } else if (unattended_on != 0 || eff_policy == W39_CHG_POLICY_BYPASS80) {
        bypass_armed = true;
        eff_stop_soc = W39_UNATTENDED_CAP_PCT;
    } else if (dp_on != 0 || eff_policy == W39_CHG_POLICY_DP_DESK) {
        bypass_armed = true;
        eff_stop_soc = W39_UNATTENDED_CAP_PCT;
    } else {
        bypass_armed = false;
        eff_stop_soc = W39_DAILY_DEFAULT_CAP_PCT;
    }

    /* Strictly protect persist.dijun.unattended_mode=0 (100% stock charge/discharge):
     * USB_DATA_NCM / GAMING_LOAD auto-bypass activates ONLY when explicitly requested by user
     * charging_policy.conf/CLI OR while unattended_mode == 1 (never silently halts daily charging). */
    bool scene_auto_bypass_en = (explicit_bypass && cfg_auto_bypass > 0) ||
                                (unattended_on != 0 && !(explicit_bypass && cfg_auto_bypass < 0));
    uint32_t bypass_scenes_mask = (cfg_bypass_scenes != 0U) ? cfg_bypass_scenes : W39_BYPASS_SCENE_DEFAULT_ALL;
    bool ui_norm_en = (cfg_ui_norm == 1);
    int usb_ncm_on = detect_usb_highspeed_or_ncm(sysroot);
    int gaming_on = detect_gaming_high_load(sysroot);
    w39_thermal_game_state_t tg_st;
    read_thermal_scene_and_game_bridge_ro(sysroot, (screen_on == 0), eff_now,
                                          ctx->current_boot_id, &tg_st);

    bool killswitch = w39_is_killswitch_present(sysroot);
    bool rescue_hold = w39_is_rescue_hold_present(sysroot);

    uint32_t fuses = W39_FUSE_NONE;
    bool force_periph_fallback = false;

    /* 1. Gate 1 continuous enforcement inside 15s Golden Rescue Window or killswitch/rescue hold */
    if (boot_up_ms < W39_GOLDEN_WINDOW_MS || killswitch || rescue_hold) {
        fuses |= W39_FUSE_RESCUE_WINDOW_PERIPHERAL;
        force_periph_fallback = true;
    }

    /* 2. Gate 3a: Opt-in Wireless Escape Hatch Link Loss > 20s Watchdog Fuse
     *    Only active when ctx->cfg.enable_escape_watchdog is explicitly true. */
    uint64_t lost_ms = 0;
    bool drp_wloss_safe_500ma = false;
    bool watch_escape = ctx->cfg.enable_escape_watchdog &&
                        ((cur_mode != W39_PORT_PERIPHERAL) ||
                         (eff_policy == W39_CHG_POLICY_DRP_DAILY && !force_periph_fallback));
    if (watch_escape) {
        if (live.escape_online) {
            ctx->escape_loss_tracking = false;
            ctx->escape_lost_since_ms = 0ULL;
            ctx->escape_wdt_tripped = false;
        } else {
            if (!ctx->escape_loss_tracking) {
                ctx->escape_loss_tracking = true;
                ctx->escape_lost_since_ms = eff_now;
            }
            if (eff_now >= ctx->escape_lost_since_ms) {
                lost_ms = eff_now - ctx->escape_lost_since_ms;
            }
            if (ctx->escape_wdt_tripped || lost_ms > ctx->cfg.escape_watchdog_timeout_ms) {
                fuses |= W39_FUSE_ESCAPE_TIMEOUT_20S;
                if (!ctx->escape_wdt_tripped) {
                    ctx->snap.fallback_trip_count++;
                    ctx->escape_wdt_tripped = true;
                }
                if (eff_policy == W39_CHG_POLICY_DRP_DAILY &&
                    ctx->cfg.drp_wireless_loss_action == W39_DRP_WLOSS_SAFE_500MA) {
                    drp_wloss_safe_500ma = true;
                } else {
                    force_periph_fallback = true;
                    ctx->escape_loss_tracking = false;
                }
            }
        }
    } else {
        ctx->escape_loss_tracking = false;
        ctx->escape_lost_since_ms = 0ULL;
        ctx->escape_wdt_tripped = false;
    }

    /* 3. Gate 3b: Independent Disaster-Level JEITA / Connector Anti-Burn / Battery OVP Cutoffs
     *    R4P10 P0-05 tri-state: UNKNOWN NEVER clears any latched hardware protection! */
    bool jeita_trip_edge = false;
    w39_tri_state_t jeita_tri = W39_TRI_UNKNOWN;
    if (btemp_ok) {
        if (btemp_dc <= W39_TEMP_JEITA_COLD_DC || btemp_dc >= W39_TEMP_JEITA_HOT_CUTOFF_DC) {
            jeita_tri = W39_TRI_FAULT;
        } else {
            jeita_tri = W39_TRI_NORMAL;
        }
        if (ctx->jeita_cold_latched) {
            if (btemp_dc >= W39_TEMP_JEITA_COLD_RESUME_DC) {
                ctx->jeita_cold_latched = false;
            }
        } else if (btemp_dc <= W39_TEMP_JEITA_COLD_DC) {
            ctx->jeita_cold_latched = true;
            jeita_trip_edge = true;
        }

        if (ctx->jeita_hot_latched) {
            if (btemp_dc <= W39_TEMP_JEITA_HOT_RESUME_DC) {
                ctx->jeita_hot_latched = false;
            }
        } else if (btemp_dc >= W39_TEMP_JEITA_HOT_CUTOFF_DC) {
            ctx->jeita_hot_latched = true;
            jeita_trip_edge = true;
        }
    }

    w39_tri_state_t antiburn_tri = W39_TRI_UNKNOWN;
    /* R4P10-r2 P0-05: Never treat absent/unreadable NTC or vsafe0V telemetry as NORMAL/clearable! */
    bool ntc_clear_ok = (ntc_tri == W39_TRI_NORMAL);
    bool vsafe_clear_ok = (vsafe_tri == W39_TRI_NORMAL);
    if (ntc_tri == W39_TRI_FAULT || vsafe_tri == W39_TRI_FAULT ||
        (conn_temp_known && conn_dc >= W39_TEMP_CONN_ANTIBURN_DC)) {
        antiburn_tri = W39_TRI_FAULT;
    } else if (conn_temp_known && conn_dc <= W39_TEMP_CONN_RESUME_DC &&
               ntc_clear_ok && vsafe_clear_ok) {
        antiburn_tri = W39_TRI_NORMAL;
    } else if (conn_temp_known && ntc_clear_ok && vsafe_clear_ok) {
        /* Inside hysteresis band (55.0C..65.0C): hold if already latched, normal otherwise */
        antiburn_tri = ctx->conn_antiburn_latched ? W39_TRI_FAULT : W39_TRI_NORMAL;
    } else {
        antiburn_tri = W39_TRI_UNKNOWN;
    }

    if (antiburn_tri == W39_TRI_FAULT) {
        if (!ctx->conn_antiburn_latched) {
            ctx->conn_antiburn_latched = true;
            jeita_trip_edge = true;
        }
    } else if (antiburn_tri == W39_TRI_NORMAL) {
        if (ctx->conn_antiburn_latched && conn_temp_known && conn_dc <= W39_TEMP_CONN_RESUME_DC) {
            ctx->conn_antiburn_latched = false;
        }
    }
    /* Note: when antiburn_tri == W39_TRI_UNKNOWN, ctx->conn_antiburn_latched is preserved! */

    /* Type-C Liquid Presence Detection: clears ONLY on confirmed NORMAL (dry), NEVER on UNKNOWN */
    if (lpd_tri == W39_TRI_FAULT) {
        ctx->lpd_active_latched = true;
    } else if (lpd_tri == W39_TRI_NORMAL) {
        ctx->lpd_active_latched = false;
    }

    w39_tri_state_t ovp_tri = W39_TRI_UNKNOWN;
    if (vbat_ok) {
        ovp_tri = (vbat_mv >= W39_VBAT_OVP_ALARM_MV) ? W39_TRI_FAULT : W39_TRI_NORMAL;
        if (ctx->vbat_ovp_latched) {
            if (vbat_mv <= W39_VBAT_OVP_RESUME_MV) {
                ctx->vbat_ovp_latched = false;
            }
        } else if (vbat_mv >= W39_VBAT_OVP_ALARM_MV) {
            ctx->vbat_ovp_latched = true;
            jeita_trip_edge = true;
        }
    }

    if (jeita_trip_edge) {
        ctx->snap.jeita_trip_count++;
    }
    ctx->jeita_cutoff_latched = (ctx->jeita_cold_latched ||
                                 ctx->jeita_hot_latched ||
                                 ctx->conn_antiburn_latched ||
                                 ctx->vbat_ovp_latched);
    if (ctx->jeita_cutoff_latched) {
        fuses |= W39_FUSE_JEITA_CRITICAL_CUTOFF;
    }
    if (ctx->conn_antiburn_latched) {
        fuses |= W39_FUSE_CONN_ANTIBURN_ALARM;
    }
    if (ctx->lpd_active_latched) {
        fuses |= W39_FUSE_TYPEC_LPD_MOISTURE;
    }
    if (eff_charge_temp_limit) {
        fuses |= W39_FUSE_CHARGE_TEMP_LIMIT;
    }

    /* 4. Gate 3c: Extreme Board Hotspot Fallback (charger_therm >= 60.0C only; UNKNOWN preserves latch) */
    if (charger_dc > -1000) {
        if (ctx->charger_therm_hot_latched) {
            if (charger_dc <= W39_TEMP_CHARGER_THERM_RESUME_DC) {
                ctx->charger_therm_hot_latched = false;
            }
        } else if (charger_dc >= W39_TEMP_CHARGER_THERM_HOT_DC) {
            ctx->charger_therm_hot_latched = true;
            ctx->snap.overtemp_43c_trip_count++;
        }
    }
    ctx->thermal_43c_latched = ctx->charger_therm_hot_latched;
    if (ctx->charger_therm_hot_latched) {
        fuses |= W39_FUSE_TEMP_43C_THROTTLE_500MA;
    }

    /* 4b. Smooth Skin Thermal Curves (strict overlay when charge_temp_limit=1; stock when 0,
     *     NEVER relaxing stock JEITA / OVP / anti-burn hard ceilings!) */
    const w39_temp_tier_t *wired_skin_tbl = eff_charge_temp_limit ? kWiredSkinTiersStrict : kWiredSkinTiers;
    const w39_temp_tier_t *wired_scr_tbl  = eff_charge_temp_limit ? kWiredScreenTiersStrict : kWiredScreenTiers;
    const w39_temp_tier_t *wls_off_tbl    = eff_charge_temp_limit ? kWlsScreenOffTiersStrict : kWlsScreenOffTiers;
    const w39_temp_tier_t *wls_on_tbl     = eff_charge_temp_limit ? kWlsScreenOnTiersStrict : kWlsScreenOnTiers;

    ctx->wired_skin_tier = update_temp_tier(
        skin_temp_dc, ctx->wired_skin_tier,
        wired_skin_tbl, (int)(sizeof(kWiredSkinTiers) / sizeof(kWiredSkinTiers[0])));
    int thermal_wired_ua = wired_skin_tbl[ctx->wired_skin_tier].val;

    int thermal_wired_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    if (screen_on != 0) {
        ctx->wired_screen_tier = update_temp_tier(
            skin_temp_dc, ctx->wired_screen_tier,
            wired_scr_tbl, (int)(sizeof(kWiredScreenTiers) / sizeof(kWiredScreenTiers[0])));
        thermal_wired_lvl = wired_scr_tbl[ctx->wired_screen_tier].val;
    } else {
        ctx->wired_screen_tier = 0;
    }

    int thermal_wls_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    if (screen_on != 0) {
        ctx->wls_off_tier = 0;
        ctx->wls_on_tier = update_temp_tier(
            skin_temp_dc, ctx->wls_on_tier,
            wls_on_tbl, (int)(sizeof(kWlsScreenOnTiers) / sizeof(kWlsScreenOnTiers[0])));
        thermal_wls_lvl = wls_on_tbl[ctx->wls_on_tier].val;
    } else {
        ctx->wls_on_tier = 0;
        ctx->wls_off_tier = update_temp_tier(
            skin_temp_dc, ctx->wls_off_tier,
            wls_off_tbl, (int)(sizeof(kWlsScreenOffTiers) / sizeof(kWlsScreenOffTiers[0])));
        thermal_wls_lvl = wls_off_tbl[ctx->wls_off_tier].val;
    }

    /* 5. Gate 3d: Wireless FOD Emergency Stop:
     *    - Forward/lab RX FOD hook (wls_fod_fault): latches fod_fault_latched -> set_rx_sleep=1,
     *      500mA floor, revchg off, clears only when wireless/online == 0.
     *    - Reverse-TX FOD (kernel reverse_fod sysfs / POWER_SUPPLY_REVERSE_FOD=1 uevent):
     *      immediately stops TX, scrubs any stale disk reverse_10w_enabled=1 back to 0,
     *      enforces 5s cooldown, NEVER permanently bricks 50W forward wireless RX (set_rx_sleep)
     *      or #10B 30s standby backoff, and clears cleanly on explicit SET wireless_tx[_status] 0
     *      or post-cooldown SET 1. */
    if (rx_fod_raw) {
        if (!ctx->fod_fault_latched) {
            ctx->snap.fod_trip_count++;
        }
        ctx->fod_fault_latched = true;
        if (ctx->has_ipc_revchg_req && ctx->ipc_revchg_req == 1) {
            ctx->ipc_revchg_req = 0;
        }
        if (scrub_disk_revchg_to_zero_locked(ctx) != W39_OK) {
            ctx->revchg_timeout_blocks_non_ipc = true;
        }
    } else if (ctx->fod_fault_latched && wls_online_tri == W39_ONLINE_OFFLINE) {
        /* Clear RX FOD latch ONLY when wireless pad is CONFIRMED OFFLINE (never on UNKNOWN!) */
        ctx->fod_fault_latched = false;
    }

    bool uev_rev_fod_active = (ctx->uev_rev_fod_seen && ctx->uev_rev_fod_hint &&
                               eff_now >= ctx->uev_rev_fod_ts_ms &&
                               (eff_now - ctx->uev_rev_fod_ts_ms) <= W39_REVCHG_UEVENT_TTL_MS);
    bool rev_fod_hw_active = (rev_fod_raw != 0 || uev_rev_fod_active);
    bool rev_fod_in_cooldown = false;
    if (rev_fod_hw_active && !ctx->rev_fod_allow_rearm) {
        bool new_rev_fod = !ctx->rev_fod_latched ||
                           (uev_rev_fod_active && ctx->uev_rev_fod_ts_ms > ctx->rev_fod_ts_ms);
        if (new_rev_fod) {
            ctx->snap.fod_trip_count++;
            ctx->rev_fod_ts_ms = (uev_rev_fod_active && ctx->uev_rev_fod_ts_ms > 0ULL)
                                     ? ctx->uev_rev_fod_ts_ms
                                     : eff_now;
        }
        ctx->rev_fod_latched = true;
        ctx->revchg_timeout_blocks_non_ipc = true;
        if (ctx->has_ipc_revchg_req && ctx->ipc_revchg_req == 1) {
            ctx->ipc_revchg_req = 0;
        }
        (void)scrub_disk_revchg_to_zero_locked(ctx);
        rev_fod_in_cooldown = (ctx->rev_fod_ts_ms > 0ULL &&
                               eff_now >= ctx->rev_fod_ts_ms &&
                               (eff_now - ctx->rev_fod_ts_ms) < W39_REVCHG_FOD_COOLDOWN_MS);
    } else if (!rev_fod_hw_active) {
        ctx->rev_fod_latched = false;
        ctx->rev_fod_ts_ms = 0ULL;
    }
    bool rev_fod_blocks_tx = (ctx->rev_fod_latched && !ctx->rev_fod_allow_rearm);
    if (ctx->fod_fault_latched || rev_fod_in_cooldown) {
        fuses |= W39_FUSE_WIRELESS_FOD_EMERG_STOP;
    }

    /* 6. Dual-Mode 100%/80% Cap & Scene-Based Zero-Current Bypass */
    int eff_resume_soc = (eff_resume_soc_override >= 0)
                             ? eff_resume_soc_override
                             : ((eff_stop_soc > 5) ? (eff_stop_soc - 5) : 0);
    uint32_t active_scenes = 0U;

    bool cap_bypass_mode = bypass_armed && (eff_stop_soc < 100);
    if (cap_bypass_mode) {
        if (cap_ok) {
            if (cap >= eff_stop_soc) {
                ctx->bypass80_paused = true;
            } else if (cap < eff_resume_soc) {
                ctx->bypass80_paused = false;
            }
        }
        if (ctx->bypass80_paused) {
            active_scenes |= W39_BYPASS_SCENE_CAP_REACHED;
            if (dp_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_DP_CONNECTED) != 0U) {
                active_scenes |= W39_BYPASS_SCENE_DP_CONNECTED;
            }
        }
    } else {
        ctx->bypass80_paused = false;
    }

    bool scene_bypass_now = false;
    if (scene_auto_bypass_en && usb_on != 0 && cap_ok && cap >= 50) {
        if (usb_ncm_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_USB_DATA_NCM) != 0U) {
            active_scenes |= W39_BYPASS_SCENE_USB_DATA_NCM;
            scene_bypass_now = true;
        }
        if (gaming_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_GAMING_LOAD) != 0U) {
            active_scenes |= W39_BYPASS_SCENE_GAMING_LOAD;
            scene_bypass_now = true;
        }
    }

    /* R4P10 P0-06 + P1-03: Strict normal 80% bypass vs Contract A game bypass decoupling.
     * normal_bypass_enable=0 (cfg_auto_bypass < 0) NEVER disables Contract A game_bypass_enable=1,
     * and game_bypass_enable NEVER mutates normal daily 80% bypass. */
    int eff_tg_soc_min = W39_THERMAL_BYPASS_ENTER_SOC;
    if (tg_st.bridge_valid && tg_st.bridge_bypass_soc_min >= (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN) {
        eff_tg_soc_min = tg_st.bridge_bypass_soc_min;
    } else if (tg_st.scene_valid && tg_st.scene_bypass_soc_min >= (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN) {
        eff_tg_soc_min = tg_st.scene_bypass_soc_min;
    }
    int eff_tg_soc_exit = (eff_tg_soc_min > (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN)
                              ? (eff_tg_soc_min - 5)
                              : (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN;
    if (eff_tg_soc_exit < (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN) {
        eff_tg_soc_exit = (int)DIJUN_R4P10_GAME_BYPASS_SOC_MIN;
    }
    int tg_quiet_dc = (quiet_dc > -1000) ? quiet_dc : tg_st.scene_quiet_dc;
    int tg_batt_dc = btemp_ok ? btemp_dc : tg_st.scene_batt_dc;
    bool tg_bridge_active = tg_st.bridge_valid && tg_st.bridge_game_active;
    bool tg_scene_active = !tg_st.bridge_valid && tg_st.scene_valid &&
                           (tg_st.scene_game_active || tg_st.scene_request_bypass);
    bool tg_heavy_present = tg_bridge_active || tg_scene_active;
    bool tg_want_enter = false;
    bool tg_want_clear = false;
    if (tg_bridge_active) {
        tg_want_enter = tg_st.bridge_bypass_enable;
        tg_want_clear = !tg_st.bridge_bypass_enable;
    } else if (tg_scene_active) {
        tg_want_enter = (tg_st.scene_request_bypass &&
                         (tg_quiet_dc >= W39_THERMAL_BYPASS_QUIET_ON_DC ||
                          tg_batt_dc >= W39_THERMAL_BYPASS_BATT_ON_DC ||
                          tg_quiet_dc <= -1000)) ||
                        (tg_quiet_dc >= W39_THERMAL_BYPASS_QUIET_ON_DC ||
                         tg_batt_dc >= W39_THERMAL_BYPASS_BATT_ON_DC);
        tg_want_clear = !tg_st.scene_request_bypass &&
                        (tg_quiet_dc <= W39_THERMAL_BYPASS_QUIET_OFF_DC) &&
                        (tg_batt_dc <= W39_THERMAL_BYPASS_BATT_OFF_DC);
    } else {
        tg_want_clear = true;
    }

    if (usb_on == 0 ||
        (bypass_scenes_mask & W39_BYPASS_SCENE_GAMING_LOAD) == 0U ||
        (cap_ok && cap < eff_tg_soc_exit) ||
        ctx->jeita_cutoff_latched || ctx->conn_antiburn_latched ||
        ctx->lpd_active_latched || ctx->vbat_ovp_latched ||
        ctx->usb_not_charging_stopsink) {
        ctx->thermal_game_bypass_latched = false;
    } else if (ctx->thermal_game_bypass_latched) {
        if (tg_want_clear) {
            ctx->thermal_game_bypass_latched = false;
        }
    } else if (cap_ok && dijun_r4p10_should_engage_bypass(false, 100U, tg_heavy_present, tg_want_enter,
                                                          (uint32_t)eff_tg_soc_min, (uint32_t)cap)) {
        ctx->thermal_game_bypass_latched = true;
    }

    if (ctx->thermal_game_bypass_latched) {
        active_scenes |= W39_BYPASS_SCENE_GAMING_LOAD;
        scene_bypass_now = true;
    }

    bool normal_bypass_active = ctx->bypass80_paused;
    bool contract_bypass_active = cap_ok && dijun_r4p10_should_engage_bypass(
        normal_bypass_active,
        normal_bypass_active ? (uint32_t)eff_resume_soc : (uint32_t)eff_stop_soc,
        tg_heavy_present,
        ctx->thermal_game_bypass_latched,
        (uint32_t)(ctx->thermal_game_bypass_latched ? eff_tg_soc_exit : eff_tg_soc_min),
        (uint32_t)cap);
    bool any_bypass_active = normal_bypass_active || contract_bypass_active || scene_bypass_now ||
                             (eff_bypass_ctrl && (usb_on != 0 || wls_on != 0));
    if (ctx->bypass80_paused) {
        fuses |= W39_FUSE_BYPASS80_STOP_CHARGE;
    }
    if (scene_bypass_now) {
        fuses |= W39_FUSE_AUTO_BYPASS_SCENE;
    }
    if (ctx->usb_not_charging_stopsink) {
        fuses |= W39_FUSE_USB_NOT_CHARGING;
    }

    bool usb_plug_edge = (pc && (usb_on != pc->last_telem_usb_on || wls_on != pc->last_telem_wls_on));
    /* Sample adapter & fuel-gauge telemetry BEFORE computing PPS DIV_4 safe unlock & OCP caps */
    if (eff_pps_unlock_req || ctx->pps_userspace_promoted || ctx->pps_txn_state != W39_PPS_TXN_IDLE) {
        bool sysroot_changed = (!pc || !pc->adapter_telem_valid || strcmp(pc->cached_sysroot, sysroot) != 0);
        bool wired_plug_edge = (usb_on > 0) && (pc ? (sysroot_changed || pc->last_telem_usb_on <= 0) : false);
        int prev_pd_adp = (pc && !sysroot_changed && pc->last_telem_usb_on > 0) ? pc->cached_telem_pd_adp : 0;
        int pd_adp_out = 0;
        sample_adapter_negotiated_telemetry(ctx, sysroot, usb_on, wls_on, any_bypass_active,
                                            wired_plug_edge, prev_pd_adp, &pd_adp_out);
        if (pc) {
            const w39_guard_snapshot_t *s = &ctx->snap;
            if (strcmp(pc->cached_sysroot, sysroot) != 0) {
                snprintf(pc->cached_sysroot, sizeof(pc->cached_sysroot), "%s", sysroot);
            }
            if (!pc->adapter_telem_valid || usb_plug_edge) {
                pc->adapter_plug_since_ms = eff_now;
            }
            pc->last_adapter_telem_ms = eff_now;
            pc->last_telem_usb_on = usb_on;
            pc->last_telem_wls_on = wls_on;
            pc->last_telem_bypass = any_bypass_active;
            pc->cached_telem_max_w = s->adapter_max_w;
            pc->cached_telem_vmax_mv = s->adapter_vmax_mv;
            pc->cached_telem_imax_ma = s->adapter_imax_ma;
            pc->cached_telem_vmax_measured = ctx->adapter_vmax_measured;
            pc->cached_telem_imax_measured = ctx->adapter_imax_measured;
            pc->cached_telem_raw_vmax_mv = ctx->raw_adapter_vmax_mv;
            pc->cached_telem_raw_imax_ma = ctx->raw_adapter_imax_ma;
            pc->cached_telem_qtype = s->quick_charge_type;
            pc->cached_telem_pd_ver = s->pd_verified;
            pc->cached_telem_pd_adp = pd_adp_out;
            pc->cached_telem_fg_auth = s->fg_authentic;
            snprintf(pc->cached_telem_real_type, sizeof(pc->cached_telem_real_type), "%s", s->real_type);
            pc->adapter_telem_valid = true;
        }
    } else {
        sample_adapter_negotiated_telemetry_cached(ctx, pc, sysroot, eff_now, usb_on, wls_on, any_bypass_active);
    }

    /* 6b. R4P10-r2 P0-03/04/05: Strict tri-state PPS gate (NEVER let unlatched UNKNOWN pass!) */
    int pps_skin_ceiling_dc = eff_charge_temp_limit ? W39_PPS_DIV4_STRICT_SKIN_DC : W39_PPS_DIV4_MAX_SKIN_DC;
    bool pps_safe_gate_ok = eff_pps_unlock_req &&
                            (usb_online_tri == W39_ONLINE_ONLINE) &&
                            btemp_ok && vbat_ok &&
                            (skin_temp_dc > -1000) &&
                            (jeita_tri == W39_TRI_NORMAL) &&
                            (ovp_tri == W39_TRI_NORMAL) &&
                            (lpd_tri == W39_TRI_NORMAL) &&
                            (antiburn_tri == W39_TRI_NORMAL) &&
                            (ctx->snap.fg_authentic == 1) &&
                            !force_periph_fallback &&
                            !drp_wloss_safe_500ma &&
                            !ctx->jeita_cutoff_latched &&
                            !ctx->jeita_cold_latched &&
                            !ctx->jeita_hot_latched &&
                            !ctx->conn_antiburn_latched &&
                            !ctx->vbat_ovp_latched &&
                            !ctx->charger_therm_hot_latched &&
                            !ctx->lpd_active_latched &&
                            !ctx->usb_not_charging_stopsink &&
                            !any_bypass_active &&
                            (skin_temp_dc < pps_skin_ceiling_dc) &&
                            (btemp_dc >= W39_PPS_DIV4_MIN_BATT_DC && btemp_dc < W39_PPS_DIV4_MAX_BATT_DC) &&
                            (vbat_mv < W39_PPS_DIV4_MAX_VBAT_MV);

    bool pps_kmod_present = w39_rel_exists(sysroot,
                                           "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4");
    bool pps_path_a_disabled = !ctx->cfg.enable_legacy_pps_path_a;
    bool pps_div4_active = false;
    bool pps_path_b_eligible = false;
    unsigned int pps_cur_svid = 0U;
    int pps_cur_verified = 0;
    int pps_candidate_cap_ua = W39_WIRED_CURR_UNLIMITED_UA;
    int pps_ocp_cap_ua = W39_WIRED_CURR_UNLIMITED_UA;

    if (pps_kmod_present) {
        /* R4P10 P0-03: Path A is disabled by default; force enable_pps_div4=0 unless opt-in legacy */
        int kmod_want = (ctx->cfg.enable_legacy_pps_path_a && pps_safe_gate_ok) ? 1 : 0;
        if (!ctx->pps_kmod_written_once || kmod_want != ctx->last_pps_kmod_en) {
            if (w39_write_rel_fmt(sysroot,
                                  "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4",
                                  "%d\n", kmod_want) == W39_OK) {
                ctx->pps_kmod_written_once = true;
                ctx->last_pps_kmod_en = kmod_want;
            }
        }
        if (ctx->cfg.enable_legacy_pps_path_a && pps_safe_gate_ok &&
            usb_on > 0 && strstr(ctx->snap.real_type, "PPS") != NULL &&
            ctx->snap.adapter_max_w >= 45) {
            pps_div4_active = true;
            fuses |= W39_FUSE_PPS_DIV4_UNLOCKED;
        }
    }

    if (!ctx->cfg.enable_legacy_pps_path_a) {
        /* Path B strict Fail-Closed transactional FSM:
         *   - Requires REAL measured voltage_max >= 18000mV & current_max >= 3000mA (no 20V inference)
         *   - Requires readable verify_process==0, readable verified, readable non-zero non-Xiaomi SVID
         *   - Never relaxes wired_chg_curr until demotion verified=0 readback succeeds! */
        if (usb_on > 0 && pps_safe_gate_ok &&
            strstr(ctx->snap.real_type, "PPS") != NULL &&
            ctx->adapter_vmax_measured && ctx->adapter_imax_measured &&
            ctx->raw_adapter_vmax_mv >= 18000 && ctx->raw_adapter_imax_ma >= 3000 &&
            ctx->snap.adapter_max_w >= 45 && ctx->snap.adapter_max_w <= 240) {
            int verify_proc = 1;
            int verified_hw = -1;
            bool vp_ok = (guard_read_int_rel_safe(
                              sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process",
                              false, &verify_proc) == W39_OK);
            bool ver_ok = (guard_read_int_rel_safe(
                               sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                               false, &verified_hw) == W39_OK &&
                           (verified_hw == 0 || verified_hw == 1));
            if (vp_ok && verify_proc == 0 && ver_ok) {
                unsigned int svid = 0U;
                bool has_svid = read_adapter_svid_hex_ro(sysroot, &svid);
                /* Fail-Closed on SVID read failure, zero SVID, or Xiaomi 0x2717 */
                if (has_svid && svid != 0U && svid != W39_XIAOMI_PD_SVID) {
                    int cap_ma = W39_PPS_DIV4_MAX_FCC_MA;
                    if (ctx->raw_adapter_imax_ma < 4200) {
                        cap_ma = ctx->raw_adapter_imax_ma * 4 - W39_PPS_DIV4_OCP_MARGIN_MA;
                        if (cap_ma < 2000) cap_ma = 2000;
                        if (cap_ma > W39_PPS_DIV4_MAX_FCC_MA) cap_ma = W39_PPS_DIV4_MAX_FCC_MA;
                    }
                    pps_candidate_cap_ua = cap_ma * 1000;
                    pps_cur_svid = svid;
                    pps_cur_verified = verified_hw;
                    pps_path_b_eligible = true;
                }
            }
        }

        if (ctx->pps_txn_state == W39_PPS_TXN_PROMOTED ||
            ctx->pps_txn_state == W39_PPS_TXN_CAP_ARMED ||
            ctx->pps_txn_state == W39_PPS_TXN_DEMOTING) {
            bool adapter_svid_changed = (ctx->pps_promoted_svid != 0U &&
                                         pps_path_b_eligible &&
                                         pps_cur_svid != ctx->pps_promoted_svid);
            if (!pps_path_b_eligible || adapter_svid_changed) {
                ctx->pps_txn_state = W39_PPS_TXN_DEMOTING;
            }
        }

        if (ctx->pps_txn_state == W39_PPS_TXN_DEMOTING) {
            if (ctx->pps_promoted_cap_ua > 0 && ctx->pps_promoted_cap_ua < pps_ocp_cap_ua) {
                pps_ocp_cap_ua = ctx->pps_promoted_cap_ua;
            }
        } else if (pps_path_b_eligible) {
            pps_ocp_cap_ua = pps_candidate_cap_ua;
        }
    }

    /* Compute authoritative MCA buck voter & thermal targets:
     *   - Normal / smooth thermal / bypass: release buck voters ("dijun_pd_guard buck 0")
     *   - Disaster cutoff / board >=60C / LPD / Gate-1 rescue / explicit safe500: clamp 500mA */
    bool safe500_clamp = (force_periph_fallback ||
                          drp_wloss_safe_500ma ||
                          ctx->jeita_cutoff_latched ||
                          ctx->charger_therm_hot_latched ||
                          ctx->lpd_active_latched);
    int iin_ma = 0;
    int ichg_ma = 0;
    int base_wired_ua = W39_WIRED_CURR_UNLIMITED_UA;
    int wired_ua = W39_WIRED_CURR_UNLIMITED_UA;
    int wired_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    int wls_lvl = W39_CTRL_LIMIT_UNTHROTTLED;

    if (safe500_clamp) {
        iin_ma = W39_SAFE_FALLBACK_MA;
        ichg_ma = W39_SAFE_FALLBACK_MA;
        base_wired_ua = W39_SAFE_FALLBACK_UA;
        wired_ua = W39_SAFE_FALLBACK_UA;
        wired_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
        wls_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    } else {
        int eff_tier_w = cfg_power_tier_w;
        if (ctx->has_ipc_turbo_charge && ctx->ipc_turbo_charge_en == 0) {
            if (eff_tier_w == 0 || eff_tier_w > 30) {
                eff_tier_w = 30;
            }
        }
        int tier_cap_ua = power_tier_w_to_ua(eff_tier_w, ctx->cfg.requested_max_ma);
        base_wired_ua = (thermal_wired_ua < tier_cap_ua) ? thermal_wired_ua : tier_cap_ua;
        /* Fail-Closed conservative 2.0A cap when BOTH battery temp & skin temp are unreadable */
        if (!btemp_ok && quiet_dc <= -1000 && base_wired_ua > 2000000) {
            base_wired_ua = 2000000;
        }
        if (ctx->ipc_iin_limit_ma > 0) {
            iin_ma = ctx->ipc_iin_limit_ma;
        }
        if (ctx->ipc_ichg_limit_ma > 0) {
            ichg_ma = ctx->ipc_ichg_limit_ma;
            if (ctx->ipc_ichg_limit_ma * 1000 < base_wired_ua) {
                base_wired_ua = ctx->ipc_ichg_limit_ma * 1000;
            }
        }
        wired_ua = (pps_ocp_cap_ua < base_wired_ua) ? pps_ocp_cap_ua : base_wired_ua;
        wired_lvl = thermal_wired_lvl;
        wls_lvl = ctx->fod_fault_latched ? W39_CTRL_LIMIT_FLOOR_500MA : thermal_wls_lvl;
    }

    bool jeita_48c_game_cut = (tg_heavy_present && btemp_ok && btemp_dc >= W39_TEMP_JEITA_BYPASS_BATT_DC);
    int chg_enable = (ctx->jeita_cutoff_latched || jeita_48c_game_cut || ctx->lpd_active_latched ||
                      ctx->usb_not_charging_stopsink || any_bypass_active ||
                      (ctx->has_ipc_chrg_disable && ctx->ipc_chrg_disable)) ? 0 : 1;
    /* Connector anti-burn (>=65C / ntc_alarm / vsafe0V), VBAT OVP (>=4650mV), Type-C LPD liquid,
     * or volatile usb_not_charging stopsink asserts input_suspend=1 */
    int inp_suspend = (ctx->conn_antiburn_latched || ctx->vbat_ovp_latched ||
                       ctx->lpd_active_latched || ctx->usb_not_charging_stopsink) ? 1 : 0;

    /* R4P10 P1-02: timeout latch covers IPC, policy file & CLI; explicit 0 clears suppression */
    if (rev_req == 0) {
        ctx->revchg_timeout_blocks_non_ipc = false;
    }
    int rev_en = 0;
    bool wls_rev_hw_present = w39_rel_exists(
        sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode");
    bool rev_suppressed_by_timeout = (rev_req == 1 && ctx->revchg_timeout_blocks_non_ipc);
    if (rev_req == 1 && !rev_suppressed_by_timeout) {
        /* R4P10 P1-02 + R4P10-r2 P0-05 + Wave P1 B-1: Fail-Closed when hw node absent or UNKNOWN online */
        bool wls_rx_conflict = (wls_online_tri != W39_ONLINE_OFFLINE);
        if (!wls_rev_hw_present || force_periph_fallback ||
            ctx->fod_fault_latched || rev_fod_blocks_tx || ctx->jeita_cutoff_latched || ctx->charger_therm_hot_latched ||
            ctx->lpd_active_latched || ctx->conn_antiburn_latched ||
            !btemp_ok || !cap_ok ||
            skin_temp_dc >= W39_TEMP_REVCHG_HOT_DC || btemp_dc >= W39_TEMP_REVCHG_HOT_DC ||
            cap < W39_REVCHG_MIN_SOC || usb_online_tri != W39_ONLINE_OFFLINE || wls_rx_conflict) {
            rev_en = 0;
            fuses |= W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
        } else {
            rev_en = 1;
        }
    }

    /* Evaluate wireless_tx_status (0=off, 1=standby, 2=transferring, 19=timeout_closed) from kernel
     * mca_wireless_revchg reverse_chg_state + 30s no-load idle timeout (restarted on EVERY re-entry
     * to no-load, never suppressed by historical revchg_transfer_seen!). */
    int wls_tx_status = W39_WLS_TX_STATUS_OFF;
    if (rev_en == 1) {
        int hw_rev_state = W39_MCA_REV_STATE_WAITPING;
        int hw_rev_mode = 1;
        /* Wave P1 B-1: ignore stale pre-enable TIMEOUT/ENDTRANS/FORWARD/mode=0 until
         * reverse_chg_mode=1 is actually committed for the fresh re-arm request. */
        bool rev_already_armed = (!ctx->rev_rearm_pending && ctx->revchg_written_once && ctx->last_revchg == 1);
        bool has_hw_rev_state = (guard_read_int_rel_safe(
            sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_state",
            false, &hw_rev_state) == W39_OK);
        bool has_hw_rev_mode = (guard_read_int_rel_safe(
            sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
            false, &hw_rev_mode) == W39_OK);
        if (!has_hw_rev_mode && ctx->uev_rev_mode_seen &&
            eff_now >= ctx->uev_rev_mode_ts_ms &&
            (eff_now - ctx->uev_rev_mode_ts_ms) <= W39_REVCHG_UEVENT_TTL_MS &&
            rev_already_armed) {
            hw_rev_mode = ctx->uev_rev_mode_hint;
        }
        bool uev_rev_state_fresh = (ctx->uev_rev_state_seen && eff_now >= ctx->uev_rev_state_ts_ms &&
                                    (eff_now - ctx->uev_rev_state_ts_ms) <= W39_REVCHG_UEVENT_TTL_MS);
        if (uev_rev_state_fresh && rev_already_armed &&
            (ctx->uev_rev_state_hint == W39_MCA_REV_STATE_TIMEOUT ||
             ctx->uev_rev_state_hint == W39_MCA_REV_STATE_ENDTRANS ||
             ctx->uev_rev_state_hint == W39_MCA_REV_STATE_FORWARD)) {
            hw_rev_state = ctx->uev_rev_state_hint;
        } else if (uev_rev_state_fresh && rev_already_armed &&
                   ctx->uev_rev_state_hint == W39_MCA_REV_STATE_TRANSFER &&
                   (!has_hw_rev_state ||
                    hw_rev_state == W39_MCA_REV_STATE_OPEN ||
                    hw_rev_state == W39_MCA_REV_STATE_WAITPING)) {
            hw_rev_state = W39_MCA_REV_STATE_TRANSFER;
        }
        bool hw_async_closed = rev_already_armed &&
                               (hw_rev_mode == 0 ||
                                hw_rev_state == W39_MCA_REV_STATE_ENDTRANS ||
                                hw_rev_state == W39_MCA_REV_STATE_FORWARD);
        if (rev_already_armed && hw_rev_state == W39_MCA_REV_STATE_TRANSFER && hw_rev_mode != 0) {
            ctx->revchg_transfer_seen = true;
            ctx->revchg_enabled_since_ms = 0ULL; /* reset idle timer while actively transferring */
            ctx->revchg_timeout_latched = false;
            ctx->revchg_timeout_blocks_non_ipc = false;
            wls_tx_status = W39_WLS_TX_STATUS_TRANSFERRING;
        } else if (rev_already_armed && hw_rev_state == W39_MCA_REV_STATE_TIMEOUT) {
            rev_en = 0;
            ctx->revchg_enabled_since_ms = 0ULL;
            ctx->revchg_transfer_seen = false;
            ctx->revchg_timeout_latched = true;
            ctx->revchg_timeout_blocks_non_ipc = true;
            if (ctx->has_ipc_revchg_req && ctx->ipc_revchg_req == 1) {
                ctx->ipc_revchg_req = 0;
            }
            (void)scrub_disk_revchg_to_zero_locked(ctx);
            wls_tx_status = W39_WLS_TX_STATUS_TIMEOUT_CLOSED;
        } else if (hw_async_closed) {
            /* Wave H1-B: kernel asynchronously terminated reverse TX (ENDTRANS/FORWARD/FOD/force_stop) */
            rev_en = 0;
            ctx->revchg_enabled_since_ms = 0ULL;
            ctx->revchg_transfer_seen = false;
            ctx->revchg_timeout_latched = false;
            ctx->revchg_timeout_blocks_non_ipc = true;
            if (ctx->has_ipc_revchg_req && ctx->ipc_revchg_req == 1) {
                ctx->ipc_revchg_req = 0;
            }
            (void)scrub_disk_revchg_to_zero_locked(ctx);
            wls_tx_status = W39_WLS_TX_STATUS_OFF;
        } else {
            if (ctx->revchg_enabled_since_ms == 0ULL) {
                ctx->revchg_enabled_since_ms = eff_now;
            }
            if (eff_now >= ctx->revchg_enabled_since_ms &&
                (eff_now - ctx->revchg_enabled_since_ms) >= W39_REVCHG_IDLE_TIMEOUT_MS) {
                rev_en = 0;
                ctx->revchg_enabled_since_ms = 0ULL;
                ctx->revchg_transfer_seen = false;
                ctx->revchg_timeout_latched = true;
                ctx->revchg_timeout_blocks_non_ipc = true;
                if (ctx->has_ipc_revchg_req && ctx->ipc_revchg_req == 1) {
                    ctx->ipc_revchg_req = 0;
                }
                (void)scrub_disk_revchg_to_zero_locked(ctx);
                wls_tx_status = W39_WLS_TX_STATUS_TIMEOUT_CLOSED;
            } else {
                ctx->revchg_timeout_latched = false;
                wls_tx_status = W39_WLS_TX_STATUS_STANDBY;
            }
        }
    } else {
        ctx->revchg_enabled_since_ms = 0ULL;
        ctx->revchg_transfer_seen = false;
        wls_tx_status = ctx->revchg_timeout_latched
                            ? W39_WLS_TX_STATUS_TIMEOUT_CLOSED
                            : W39_WLS_TX_STATUS_OFF;
    }

    int wls_rx_sleep = ctx->fod_fault_latched ? 1 : 0;
    int smart_soc_arg = (eff_stop_soc >= 50 && eff_stop_soc < 100) ? eff_stop_soc : W39_BYPASS_STOP_SOC;
    uint32_t smart_hex = (bypass_armed || any_bypass_active)
                             ? W39_SMART_CHG_MAKE_ENDURANCE_ON(smart_soc_arg)
                             : W39_SMART_CHG_MAKE_ENDURANCE_OFF(W39_BYPASS_STOP_SOC);

    /* Execute fallback to peripheral ONLY for Gate 1 / killswitch / rescue_hold / opt-in escape periph */
    int eff_xr_role = 2;
    if (force_periph_fallback) {
        int lock_rc = w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_GUARD, false);
        cur_mode = W39_PORT_PERIPHERAL;
        eff_xr_role = 2;
        if (lock_rc == W39_OK) {
            /* Sync deduplication cache ONLY when enforce_peripheral_lock succeeded */
            ctx->iin_written_once = true;
            ctx->last_iin_vote_ma = W39_SAFE_FALLBACK_MA;
            ctx->ichg_written_once = true;
            ctx->last_ichg_vote_ma = W39_SAFE_FALLBACK_MA;
            ctx->wired_ua_written_once = true;
            ctx->last_wired_ua = W39_SAFE_FALLBACK_UA;
            ctx->wired_lvl_written_once = true;
            ctx->last_wired_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
            ctx->wls_lvl_written_once = true;
            ctx->last_wls_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
            ctx->revchg_written_once = true;
            ctx->last_revchg = 0;
        } else {
            ctx->iin_written_once = false;
            ctx->ichg_written_once = false;
            ctx->wired_ua_written_once = false;
            ctx->wired_lvl_written_once = false;
            ctx->wls_lvl_written_once = false;
            ctx->revchg_written_once = false;
        }
    } else if (eff_policy == W39_CHG_POLICY_DRP_DAILY) {
        if (cur_mode == W39_PORT_PERIPHERAL) {
            cur_mode = W39_PORT_DRP;
        }
        eff_xr_role = (cur_mode == W39_PORT_HOST_OTG) ? 1 : 0;
        int cur_hw_role = -1;
        if (w39_read_xr_force_role(sysroot, &cur_hw_role) != W39_OK || cur_hw_role != eff_xr_role) {
            const char *role_str = (eff_xr_role == 1) ? "host" : "none";
            (void)w39_write_xr_force_role(sysroot, eff_xr_role);
            (void)w39_write_rel_fmt(sysroot, "/sys/class/usb_role/e1ac0000.dwc3-role-switch/role",
                                    "%s\n", role_str);
            char apm_path[W39_PATH_MAX];
            if (w39_join_root(apm_path, sizeof(apm_path), sysroot,
                              "/data/vendor/dijun/escape_hatch/active_port_mode") == W39_OK) {
                char apm_buf[32];
                int apm_n = snprintf(apm_buf, sizeof(apm_buf), "%s\n", w39_port_mode_name(cur_mode));
                if (apm_n > 0 && (size_t)apm_n < sizeof(apm_buf)) {
                    ctx->policy_write_seq++;
                    (void)guard_write_text_atomic_nofollow(apm_path, apm_buf, (size_t)apm_n,
                                                           ctx->policy_write_seq);
                }
            }
        }
    } else {
        eff_xr_role = (cur_mode == W39_PORT_HOST_OTG) ? 1 :
                      (cur_mode == W39_PORT_PERIPHERAL ? 2 : 0);
    }

    /* Apply deduplicated MCA charger & wireless votes (R4P10 P0-05: update caches ONLY on W39_OK!) */
    if (!ctx->iin_written_once || iin_ma != ctx->last_iin_vote_ma) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                              "%s buck %d\n", W39_VOTER_GUARD, iin_ma) == W39_OK) {
            ctx->iin_written_once = true;
            ctx->last_iin_vote_ma = iin_ma;
        } else {
            ctx->iin_written_once = false;
        }
    }
    if (!ctx->ichg_written_once || ichg_ma != ctx->last_ichg_vote_ma) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                              "%s buck %d\n", W39_VOTER_GUARD, ichg_ma) == W39_OK) {
            ctx->ichg_written_once = true;
            ctx->last_ichg_vote_ma = ichg_ma;
        } else {
            ctx->ichg_written_once = false;
        }
    }
    if (!ctx->chg_en_written_once || chg_enable != ctx->last_chg_en) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                              "%s buck %d\n", W39_VOTER_GUARD, chg_enable) == W39_OK) {
            ctx->chg_en_written_once = true;
            ctx->last_chg_en = chg_enable;
        } else {
            ctx->chg_en_written_once = false;
        }
    }
    if (!ctx->inp_susp_written_once || inp_suspend != ctx->last_inp_susp) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                              "%s buck %d\n", W39_VOTER_GUARD, inp_suspend) == W39_OK) {
            ctx->inp_susp_written_once = true;
            ctx->last_inp_susp = inp_suspend;
        } else {
            ctx->inp_susp_written_once = false;
        }
    }

    /* R4P10 P0-04: Path B transactional commit ordering:
     *   - Demoting: NEVER relax wired_chg_curr before verified=0 write + readback confirms!
     *   - Promoting: write wired_chg_curr + readback confirm <= candidate_cap BEFORE verify_process=0 & verified=1! */
    if (!ctx->cfg.enable_legacy_pps_path_a && ctx->pps_txn_state == W39_PPS_TXN_DEMOTING) {
        /* Tighten wired_chg_curr first if safer cap is lower, never relax yet */
        if (!ctx->wired_ua_written_once || wired_ua != ctx->last_wired_ua) {
            if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                  "%d\n", wired_ua) == W39_OK) {
                ctx->wired_ua_written_once = true;
                ctx->last_wired_ua = wired_ua;
            } else {
                ctx->wired_ua_written_once = false;
            }
        }
        int dw_rc = w39_write_rel_fmt(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
        int rb_ver = -1;
        bool rb_ver_ok = (guard_read_int_rel_safe(
                              sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                              false, &rb_ver) == W39_OK);
        /* R4P10-r3 P0-04/05 strict Fail-Closed (immune to stock mca_pd_auth.ko fake-success):
         *   - Hard-forbid demote confirmation whenever usb_online_tri == W39_ONLINE_UNKNOWN.
         *   - On W39_ONLINE_ONLINE: require dw_rc==W39_OK && rb_ver==0 && live PD stack
         *     (current_state non-empty AND current_pr in {"sink","source"}).
         *   - Only confirmed W39_ONLINE_OFFLINE (independent buck usb/online==0) + rb_ver==0
         *     exempts online PD liveness check.
         *   - Even on confirmed demotion, NEVER relax wired_chg_curr while any safety fault
         *     (JEITA/OVP/LPD/antiburn/safe500) is active or latched! */
        bool demote_confirmed = pps_demote_confirmed_ro(sysroot, usb_online_tri,
                                                        dw_rc, rb_ver_ok, rb_ver);
        bool safety_fault_held = (safe500_clamp ||
                                  ctx->jeita_cutoff_latched ||
                                  ctx->jeita_cold_latched ||
                                  ctx->jeita_hot_latched ||
                                  ctx->conn_antiburn_latched ||
                                  ctx->vbat_ovp_latched ||
                                  ctx->charger_therm_hot_latched ||
                                  ctx->lpd_active_latched ||
                                  jeita_tri == W39_TRI_FAULT ||
                                  ovp_tri == W39_TRI_FAULT ||
                                  lpd_tri == W39_TRI_FAULT ||
                                  antiburn_tri == W39_TRI_FAULT);
        if (demote_confirmed) {
            int prev_cap_ua = ctx->pps_promoted_cap_ua;
            ctx->pps_txn_state = W39_PPS_TXN_IDLE;
            ctx->pps_demote_failed = false;
            ctx->pps_userspace_promoted = false;
            ctx->pps_promoted_svid = 0U;
            ctx->pps_promoted_cap_ua = 0;
            ctx->snap.pd_verified = 0;
            if (pc) pc->cached_telem_pd_ver = 0;
            /* Demotion confirmed -> relax to base_wired_ua ONLY if no safety fault is held */
            if (safety_fault_held) {
                int safe_cap = base_wired_ua;
                if (prev_cap_ua > 0 && prev_cap_ua < safe_cap) {
                    safe_cap = prev_cap_ua;
                }
                if (wired_ua < safe_cap) {
                    safe_cap = wired_ua;
                }
                wired_ua = safe_cap;
            } else {
                wired_ua = base_wired_ua;
            }
            pps_ocp_cap_ua = W39_WIRED_CURR_UNLIMITED_UA;
            if (!ctx->wired_ua_written_once || wired_ua != ctx->last_wired_ua) {
                if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                      "%d\n", wired_ua) == W39_OK) {
                    ctx->wired_ua_written_once = true;
                    ctx->last_wired_ua = wired_ua;
                } else {
                    ctx->wired_ua_written_once = false;
                }
            }
        } else {
            ctx->pps_demote_failed = true;
            ctx->pps_demote_fail_count++;
        }
    } else if (!ctx->cfg.enable_legacy_pps_path_a && pps_path_b_eligible) {
        bool cap_write_ok = true;
        if (!ctx->wired_ua_written_once || wired_ua != ctx->last_wired_ua ||
            ctx->pps_txn_state != W39_PPS_TXN_PROMOTED) {
            if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                  "%d\n", wired_ua) == W39_OK) {
                ctx->wired_ua_written_once = true;
                ctx->last_wired_ua = wired_ua;
            } else {
                ctx->wired_ua_written_once = false;
                cap_write_ok = false;
            }
        }
        int rb_ua = 0;
        bool cap_rb_ok = cap_write_ok &&
                         (guard_read_int_rel_safe(
                              sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                              false, &rb_ua) == W39_OK) &&
                         (rb_ua > 0 && rb_ua <= pps_candidate_cap_ua && rb_ua <= wired_ua);

        if (ctx->pps_txn_state == W39_PPS_TXN_PROMOTED) {
            if (cap_rb_ok && pps_cur_verified == 1) {
                ctx->pps_promoted_cap_ua = pps_candidate_cap_ua;
                pps_div4_active = true;
                fuses |= W39_FUSE_PPS_DIV4_UNLOCKED;
            } else {
                /* Internal cap write/readback failure or HW dropped verified -> immediate demote */
                ctx->pps_txn_state = W39_PPS_TXN_DEMOTING;
                int dw_rc = w39_write_rel_fmt(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
                int rb_ver = -1;
                bool rb_ver_ok = (guard_read_int_rel_safe(
                                      sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                                      false, &rb_ver) == W39_OK);
                if (pps_demote_confirmed_ro(sysroot, usb_online_tri, dw_rc, rb_ver_ok, rb_ver)) {
                    ctx->pps_txn_state = W39_PPS_TXN_IDLE;
                    ctx->pps_demote_failed = false;
                    ctx->pps_userspace_promoted = false;
                    ctx->pps_promoted_svid = 0U;
                    ctx->pps_promoted_cap_ua = 0;
                    ctx->snap.pd_verified = 0;
                    if (pc) pc->cached_telem_pd_ver = 0;
                } else {
                    ctx->pps_demote_failed = true;
                    ctx->pps_demote_fail_count++;
                }
            }
        } else if (cap_rb_ok) {
            /* wired_chg_curr written & readback confirmed -> arm cap, then commit verify_process=0 -> verified=1 */
            ctx->pps_txn_state = W39_PPS_TXN_CAP_ARMED;
            ctx->pps_promoted_cap_ua = pps_candidate_cap_ua;
            bool promoted_ok = false;
            if (pps_cur_verified == 1) {
                promoted_ok = true;
            } else {
                int vp_wrc = w39_write_rel_fmt(
                    sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n");
                if (vp_wrc == W39_OK) {
                    int ver_wrc = w39_write_rel_fmt(
                        sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n");
                    int rb_ver = -1;
                    bool rb_ver_ok = (guard_read_int_rel_safe(
                                          sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                                          false, &rb_ver) == W39_OK);
                    if (ver_wrc == W39_OK && rb_ver_ok && rb_ver == 1) {
                        promoted_ok = true;
                    } else {
                        /* Rollback partial auth promotion */
                        int r_wrc = w39_write_rel_fmt(
                            sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
                        int r_rb = -1;
                        bool r_ok = (guard_read_int_rel_safe(
                                         sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                                         false, &r_rb) == W39_OK);
                        if (pps_demote_confirmed_ro(sysroot, usb_online_tri, r_wrc, r_ok, r_rb)) {
                            ctx->pps_txn_state = W39_PPS_TXN_IDLE;
                            ctx->pps_demote_failed = false;
                            ctx->pps_promoted_cap_ua = 0;
                        } else {
                            ctx->pps_txn_state = W39_PPS_TXN_DEMOTING;
                            ctx->pps_demote_failed = true;
                            ctx->pps_demote_fail_count++;
                        }
                    }
                } else {
                    ctx->pps_txn_state = W39_PPS_TXN_IDLE;
                    ctx->pps_promoted_cap_ua = 0;
                }
            }
            if (promoted_ok) {
                ctx->pps_txn_state = W39_PPS_TXN_PROMOTED;
                ctx->pps_userspace_promoted = true;
                ctx->pps_promoted_svid = pps_cur_svid;
                ctx->pps_promoted_cap_ua = pps_candidate_cap_ua;
                ctx->snap.pd_verified = 1;
                if (pc) pc->cached_telem_pd_ver = 1;
                pps_div4_active = true;
                fuses |= W39_FUSE_PPS_DIV4_UNLOCKED;
            }
        } else {
            /* wired_chg_curr write or readback failed -> Fail-Closed abort BEFORE touching auth */
            ctx->pps_txn_state = W39_PPS_TXN_IDLE;
            ctx->pps_promoted_cap_ua = 0;
        }
    } else {
        if (!ctx->wired_ua_written_once || wired_ua != ctx->last_wired_ua) {
            if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                  "%d\n", wired_ua) == W39_OK) {
                ctx->wired_ua_written_once = true;
                ctx->last_wired_ua = wired_ua;
            } else {
                ctx->wired_ua_written_once = false;
            }
        }
    }
    if (!ctx->wired_lvl_written_once || wired_lvl != ctx->last_wired_lvl) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                              "%d\n", wired_lvl) == W39_OK) {
            ctx->wired_lvl_written_once = true;
            ctx->last_wired_lvl = wired_lvl;
        } else {
            ctx->wired_lvl_written_once = false;
        }
    }
    if (!ctx->wls_lvl_written_once || wls_lvl != ctx->last_wls_lvl) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit",
                              "%d\n", wls_lvl) == W39_OK) {
            ctx->wls_lvl_written_once = true;
            ctx->last_wls_lvl = wls_lvl;
        } else {
            ctx->wls_lvl_written_once = false;
        }
    }
    bool revchg_disable_write_failed = false;
    bool revchg_enable_write_failed = false;
    if (!ctx->revchg_written_once || rev_en != ctx->last_revchg ||
        ctx->revchg_disable_retry_pending || (rev_en == 0 && ctx->rev_fod_clear_pending) ||
        (rev_en == 1 && ctx->rev_rearm_pending)) {
        bool skip_rev_write = false;
        if (rev_en == 0 &&
            (!ctx->revchg_written_once || ctx->fod_fault_latched || ctx->rev_fod_latched) &&
            !ctx->revchg_disable_retry_pending && !ctx->rev_fod_clear_pending) {
            int cur_rev = -1;
            if (guard_read_int_rel_safe(
                    sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                    false, &cur_rev) == W39_OK && cur_rev == 0) {
                ctx->revchg_written_once = true;
                ctx->last_revchg = 0;
                ctx->uev_rev_state_seen = false;
                ctx->uev_rev_mode_seen = false;
                skip_rev_write = true;
            } else if (!ctx->revchg_written_once && pc && pc->revchg_zero_fail_backoff &&
                       eff_now >= pc->last_revchg_try_ms &&
                       (eff_now - pc->last_revchg_try_ms) < W39_REVCHG_FAIL_RETRY_MS) {
                skip_rev_write = true;
            }
        }
        if (!skip_rev_write) {
            int rwc = w39_write_rel_fmt(
                sysroot, "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                "%d\n", rev_en);
            if (rwc == W39_OK) {
                ctx->revchg_written_once = true;
                ctx->last_revchg = rev_en;
                ctx->revchg_disable_retry_pending = false;
                if (rev_en == 0) {
                    if (ctx->rev_fod_clear_pending) {
                        ctx->rev_fod_clear_pending = false;
                        ctx->rev_fod_latched = false;
                        ctx->rev_fod_ts_ms = 0ULL;
                    }
                    ctx->uev_rev_fod_hint = false;
                    ctx->uev_rev_fod_seen = false;
                    ctx->uev_rev_state_seen = false;
                    ctx->uev_rev_mode_seen = false;
                }
                if (pc) pc->revchg_zero_fail_backoff = false;
            } else if (rev_en == 1) {
                /* Fail-Closed: never report or cache revchg_mode=1 if kernel sysfs write failed */
                rev_en = 0;
                revchg_enable_write_failed = true;
                wls_tx_status = W39_WLS_TX_STATUS_OFF;
                fuses |= W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
            } else {
                /* R4P10 P1-02: if closing an active reverse TX (last_revchg==1 or retry/clear pending),
                 * NEVER mark closed or back off 60s; flag write failure and retry next tick! */
                if ((ctx->revchg_written_once && ctx->last_revchg == 1) ||
                    ctx->revchg_disable_retry_pending || ctx->rev_fod_clear_pending) {
                    ctx->revchg_disable_retry_pending = true;
                    revchg_disable_write_failed = true;
                    if (ctx->revchg_written_once && ctx->last_revchg == 1) {
                        rev_en = 1;
                    }
                } else if (pc && rwc == -ENOENT) {
                    pc->revchg_zero_fail_backoff = true;
                    pc->last_revchg_try_ms = eff_now;
                }
            }
        }
    }
    ctx->rev_rearm_pending = false;
    ctx->revchg_enable_write_failed = revchg_enable_write_failed;
    if (ctx->lpd_active_latched &&
        (!ctx->lpd_charging_written_once || ctx->last_lpd_charging != 1) &&
        w39_rel_exists(sysroot, "/sys/class/xm_power/hw_monitor/lpd/lpd_charging")) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/hw_monitor/lpd/lpd_charging", "1\n") == W39_OK) {
            ctx->lpd_charging_written_once = true;
            ctx->last_lpd_charging = 1;
        }
    }
    if (!ctx->wls_rx_sleep_written_once || wls_rx_sleep != ctx->last_wls_rx_sleep) {
        if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep",
                              "%d\n", wls_rx_sleep) == W39_OK) {
            ctx->wls_rx_sleep_written_once = true;
            ctx->last_wls_rx_sleep = wls_rx_sleep;
        } else {
            ctx->wls_rx_sleep_written_once = false;
        }
    }
    /* Deduplicate smart_chg writes: write immediately on init or state change, otherwise
     * refresh every W39_SMART_CHG_REFRESH_MS (60s) to avoid 1 Hz kernel dmesg/workqueue churn. */
    bool need_smart_write = (!ctx->smart_chg_written_once) ||
                            (smart_hex != ctx->last_smart_chg_hex) ||
                            (eff_now >= ctx->last_smart_chg_write_ms &&
                             (eff_now - ctx->last_smart_chg_write_ms) >= W39_SMART_CHG_REFRESH_MS);
    if (need_smart_write) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_chg",
                                "%u\n", smart_hex);
        ctx->smart_chg_written_once = true;
        ctx->last_smart_chg_hex = smart_hex;
        ctx->last_smart_chg_write_ms = eff_now;
    }
    /* Single-writer smart_fv anti-aging control:
     * Priority: IPC SET smart_fv (from BASP/battery_extra_host) > charging_policy.conf > default 0
     * (releasing true 6100mAh capacity when no anti-aging decrement is requested). Deduplicated. */
    int target_smart_fv = 0;
    if (ctx->has_ipc_smart_fv) {
        target_smart_fv = ctx->ipc_smart_fv_mv;
    } else if (has_conf_smart_fv) {
        target_smart_fv = cfg_smart_fv;
    }
    if (target_smart_fv < 0) target_smart_fv = 0;
    if (target_smart_fv > W39_SMART_FV_MAX_MV) target_smart_fv = W39_SMART_FV_MAX_MV;

    int eff_smart_fv = target_smart_fv;
    if (ctx->cfg.unlock_smart_fv_zero >= 0 || ctx->has_ipc_smart_fv || has_conf_smart_fv) {
        int cur_smart_fv = -1;
        bool need_smart_fv_write = (!ctx->smart_fv_written_once || target_smart_fv != ctx->last_smart_fv_val);
        bool due_recheck = (!pc) || usb_plug_edge ||
                           eff_now < pc->last_smart_fv_check_ms ||
                           (eff_now - pc->last_smart_fv_check_ms) >= W39_SMART_FV_RECHECK_MS;
        if (!need_smart_fv_write && due_recheck) {
            if (pc) pc->last_smart_fv_check_ms = eff_now;
            if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_fv",
                                        false, &cur_smart_fv) == W39_OK &&
                cur_smart_fv != target_smart_fv) {
                need_smart_fv_write = true;
            }
        }
        if (need_smart_fv_write) {
            (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_fv",
                                    "%d\n", target_smart_fv);
            ctx->smart_fv_written_once = true;
            ctx->last_smart_fv_val = target_smart_fv;
            ctx->smart_fv_write_count++;
            if (pc) pc->last_smart_fv_check_ms = eff_now;
        }
        eff_smart_fv = target_smart_fv;
    }

    /* Pet hardware watchdog ONLY after all safety votes have been committed */
    if (ctx->cfg.watchdog_path[0] != '\0') {
        if (w39_write_text_direct(ctx->cfg.watchdog_path, "1", 1) == W39_OK) {
            ctx->snap.watchdog_pet_count++;
        }
    }

    ctx->snap.active_fuses = fuses;
    ctx->snap.port_mode = cur_mode;
    ctx->snap.xr_force_role = eff_xr_role;
    ctx->snap.eff_iin_ma = iin_ma;
    ctx->snap.eff_ichg_ma = ichg_ma;
    ctx->snap.eff_wired_chg_ua = wired_ua;
    ctx->snap.eff_wired_ctrl_lvl = wired_lvl;
    ctx->snap.eff_wls_ctrl_lvl = wls_lvl;
    ctx->snap.eff_charge_enable = chg_enable;
    ctx->snap.eff_input_suspend = inp_suspend;
    ctx->snap.eff_revchg_mode = rev_en;
    ctx->snap.eff_wls_rx_sleep = wls_rx_sleep;
    ctx->snap.eff_smart_chg_hex = smart_hex;
    ctx->snap.eff_cap_pct = eff_stop_soc;
    ctx->snap.eff_smart_fv_mv = eff_smart_fv;
    ctx->snap.eff_power_tier_w = (cfg_power_tier_w > 0) ? cfg_power_tier_w : 90;
    ctx->snap.eff_ui_normalize = ui_norm_en;
    ctx->snap.eff_bypass_armed = bypass_armed;
    ctx->snap.eff_auto_bypass_active = any_bypass_active;
    ctx->snap.active_bypass_scenes = active_scenes;
    ctx->snap.capacity_pct = cap;
    ctx->snap.batt_temp_dc = btemp_dc;
    ctx->snap.board_temp_dc = quiet_dc;
    ctx->snap.conn_temp_dc = conn_dc;
    ctx->snap.eff_temp_dc = eff_temp_dc;
    ctx->snap.skin_temp_dc = skin_temp_dc;
    ctx->snap.charger_therm_dc = charger_dc;
    ctx->snap.screen_on = screen_on;
    ctx->snap.unattended_mode = unattended_on;
    ctx->snap.vbat_mv = vbat_mv;
    ctx->snap.usb_online = usb_on;
    ctx->snap.wls_online = wls_on;
    ctx->snap.dp_connected = dp_on;
    ctx->snap.fod_detected = (rx_fod_raw || rev_fod_in_cooldown) ? 1 : 0;
    ctx->snap.wireless_escape_online = live.escape_online;
    ctx->snap.escape_lost_ms = lost_ms;
    if (!pc || !pc->card0_audited || eff_now < pc->last_card0_audit_ms ||
        (eff_now - pc->last_card0_audit_ms) >= W39_CARD0_AUDIT_INTERVAL_MS) {
        uint32_t viol = w39_audit_card0_fds();
        ctx->snap.card0_fd_violations = viol;
        if (pc) {
            pc->cached_card0_violations = viol;
            pc->last_card0_audit_ms = eff_now;
            pc->card0_audited = true;
        }
    } else {
        ctx->snap.card0_fd_violations = pc->cached_card0_violations;
    }

    /* R3P3-B: Manage /sys/class/xm_power/typec/cc_toggle (Try.SNK DRP) safely */
    sync_typec_otg_drp_locked(ctx, sysroot, eff_policy, force_periph_fallback,
                              eff_xr_role, usb_on, screen_on, eff_now);

    ctx->snap.wireless_tx_status = (rev_en == 1 && wls_tx_status == W39_WLS_TX_STATUS_OFF)
                                       ? W39_WLS_TX_STATUS_STANDBY
                                       : ((rev_en == 0 && wls_tx_status != W39_WLS_TX_STATUS_TIMEOUT_CLOSED)
                                              ? W39_WLS_TX_STATUS_OFF
                                              : wls_tx_status);
    {
        const char *r10w_reason = "none";
        if (!wls_rev_hw_present) {
            r10w_reason = "hw_missing";
        } else if (force_periph_fallback) {
            r10w_reason = "rescue";
        } else if (ctx->fod_fault_latched) {
            r10w_reason = "fod";
        } else if (rev_fod_in_cooldown) {
            r10w_reason = "fod_cooldown";
        } else if (rev_fod_blocks_tx) {
            r10w_reason = "fod";
        } else if (ctx->lpd_active_latched) {
            r10w_reason = "lpd";
        } else if (ctx->conn_antiburn_latched) {
            r10w_reason = "antiburn";
        } else if (ctx->jeita_cutoff_latched || ctx->charger_therm_hot_latched) {
            r10w_reason = "jeita";
        } else if (!btemp_ok || btemp_dc >= W39_TEMP_REVCHG_HOT_DC || skin_temp_dc >= W39_TEMP_REVCHG_HOT_DC) {
            r10w_reason = "overtemp";
        } else if (!cap_ok || cap < W39_REVCHG_MIN_SOC) {
            r10w_reason = "low_soc";
        } else if (usb_online_tri != W39_ONLINE_OFFLINE) {
            r10w_reason = "usb_online";
        } else if (wls_online_tri != W39_ONLINE_OFFLINE) {
            r10w_reason = "wls_rx_online";
        } else if (revchg_enable_write_failed || revchg_disable_write_failed) {
            r10w_reason = "write_failed";
        } else if (ctx->revchg_timeout_latched || ctx->revchg_timeout_blocks_non_ipc) {
            r10w_reason = "timeout";
        }
        bool avail = (wls_rev_hw_present && !force_periph_fallback &&
                      !ctx->fod_fault_latched && !rev_fod_blocks_tx &&
                      !ctx->lpd_active_latched && !ctx->conn_antiburn_latched &&
                      !ctx->jeita_cutoff_latched && !ctx->charger_therm_hot_latched &&
                      btemp_ok && btemp_dc < W39_TEMP_REVCHG_HOT_DC &&
                      skin_temp_dc < W39_TEMP_REVCHG_HOT_DC &&
                      cap_ok && cap >= W39_REVCHG_MIN_SOC &&
                      usb_online_tri == W39_ONLINE_OFFLINE &&
                      wls_online_tri == W39_ONLINE_OFFLINE);
        ctx->snap.reverse10w_available = avail;
        snprintf(ctx->snap.reverse10w_reason, sizeof(ctx->snap.reverse10w_reason), "%s", r10w_reason);
    }
    ctx->snap.usb_not_charging_active = ctx->usb_not_charging_stopsink;
    ctx->snap.charge_temp_limit_active = eff_charge_temp_limit;
    ctx->snap.bypass_ctrl_active = eff_bypass_ctrl;
    ctx->snap.pps_div4_unlock_active = pps_div4_active;
    ctx->snap.pps_ocp_cap_ua = pps_ocp_cap_ua;
    ctx->snap.typec_lpd_active = ctx->lpd_active_latched;
    ctx->snap.typec_lpd_status = eff_lpd_status;
    ctx->snap.typec_antiburn_active = ctx->conn_antiburn_latched;
    ctx->snap.typec_ntc_alarm = eff_ntc_alarm;
    ctx->snap.typec_reset_vsafe0v = eff_reset_vsafe0v;
    ctx->snap.typec_sbu1 = sbu1;
    ctx->snap.typec_sbu2 = sbu2;
    ctx->snap.typec_cc1 = cc1;
    ctx->snap.typec_cc2 = cc2;
    ctx->snap.soc_ctrl_strategy = ctx->has_ipc_soc_ctrl ? ctx->ipc_soc_ctrl_strategy : 0;
    ctx->snap.soc_ctrl_min_soc = ctx->has_ipc_soc_ctrl ? ctx->ipc_soc_ctrl_min_soc : 0;
    ctx->snap.soc_ctrl_max_soc = ctx->has_ipc_soc_ctrl ? ctx->ipc_soc_ctrl_max_soc : eff_stop_soc;
    ctx->snap.soc_ctrl_enable = ctx->has_ipc_soc_ctrl ? ctx->ipc_soc_ctrl_enable : (bypass_armed ? 1 : 0);
    ctx->snap.thermal_game_bypass_active = ctx->thermal_game_bypass_latched;
    ctx->snap.thermal_scene_valid = tg_st.scene_valid;
    ctx->snap.game_bridge_valid = tg_st.bridge_valid;
    ctx->snap.thermal_bypass_soc_min = eff_tg_soc_min;
    ctx->snap.pps_txn_state = ctx->pps_txn_state;
    ctx->snap.pps_path_a_disabled = pps_path_a_disabled;
    ctx->snap.normal_bypass_active = normal_bypass_active;
    ctx->snap.lpd_tri_state = lpd_tri;
    ctx->snap.antiburn_tri_state = antiburn_tri;
    ctx->snap.jeita_tri_state = jeita_tri;
    ctx->snap.ovp_tri_state = ovp_tri;
    ctx->snap.revchg_disable_write_failed = revchg_disable_write_failed;
    ctx->snap.usb_online_tri_state = usb_online_tri;
    ctx->snap.wls_online_tri_state = wls_online_tri;
    ctx->snap.pps_demote_failed = ctx->pps_demote_failed;

    publish_typec_safety_alert_locked(ctx, eff_now);
    persist_guard_status_locked(ctx);
    publish_charge_policy_state_locked(ctx);
    if (out_snap) {
        *out_snap = ctx->snap;
    }

    return W39_OK;
}

int w39_guard_step(w39_guard_ctx_t *ctx, int64_t override_uptime_ms, uint64_t now_mono_ms,
                   w39_guard_snapshot_t *out_snap)
{
    if (!ctx || !ctx->initialized) {
        return W39_ERR_ARG;
    }
    uint64_t eff_now = (now_mono_ms > 0) ? now_mono_ms : w39_now_mono_ms();
    pthread_mutex_lock(&ctx->lock);
    int rc = w39_guard_step_locked(ctx, override_uptime_ms, eff_now, out_snap);
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int w39_guard_get_snapshot(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap)
{
    if (!ctx || !ctx->initialized || !out_snap) {
        return W39_ERR_ARG;
    }
    pthread_mutex_lock(&ctx->lock);
    *out_snap = ctx->snap;
    pthread_mutex_unlock(&ctx->lock);
    return W39_OK;
}

int w39_guard_compute_poll_interval_ms(const w39_guard_ctx_t *ctx,
                                       const w39_guard_snapshot_t *snap,
                                       int base_interval_ms)
{
    int base = (base_interval_ms >= 100) ? base_interval_ms : 1000;
    if (!snap) {
        return base;
    }
    /* Screen ON -> keep full interactive responsiveness */
    if (snap->screen_on != 0) {
        return base;
    }
    /* Any safety / thermal / escape / FOD / LPD / antiburn / revchg / DP condition -> immediate fast cadence.
     * R4P10 P1-01: Separate passive W39_FUSE_CHARGE_TEMP_LIMIT preference from real stop-charge /
     * bypass / input-suspend steady states so active plugged charging with charge_temp_limit=1
     * stays on fast guard cadence while unplugged cool standby still hits 30s deep-sleep backoff! */
    const uint32_t k_real_steady_bypass_mask =
        (W39_FUSE_BYPASS80_STOP_CHARGE | W39_FUSE_AUTO_BYPASS_SCENE);
    const uint32_t k_backoff_non_urgent_mask =
        (k_real_steady_bypass_mask | W39_FUSE_CHARGE_TEMP_LIMIT);
    if ((snap->active_fuses & ~k_backoff_non_urgent_mask) != 0U) {
        return base;
    }
    if (snap->fod_detected != 0 || snap->eff_revchg_mode != 0 || snap->dp_connected != 0 ||
        snap->typec_lpd_active || snap->typec_antiburn_active || snap->usb_not_charging_active ||
        snap->pps_txn_state != W39_PPS_TXN_IDLE || snap->pps_demote_failed ||
        snap->usb_online_tri_state == W39_ONLINE_UNKNOWN ||
        snap->wls_online_tri_state == W39_ONLINE_UNKNOWN ||
        snap->revchg_disable_write_failed) {
        return base;
    }
    if (snap->eff_temp_dc >= W39_TEMP_BACKOFF_GUARD_DC ||
        snap->batt_temp_dc >= W39_TEMP_BACKOFF_GUARD_DC ||
        snap->skin_temp_dc >= W39_TEMP_BACKOFF_GUARD_DC ||
        snap->board_temp_dc >= W39_TEMP_BACKOFF_GUARD_DC ||
        snap->charger_therm_dc >= W39_TEMP_BACKOFF_GUARD_DC ||
        snap->conn_temp_dc >= W39_TEMP_BACKOFF_GUARD_DC) {
        return base;
    }
    if (((snap->jeita_tri_state == W39_TRI_NORMAL || snap->batt_temp_dc > -1000) &&
         snap->batt_temp_dc > -1000 && snap->batt_temp_dc <= W39_TEMP_COLD_BACKOFF_GUARD_DC) ||
        snap->vbat_mv >= 4500) {
        return base;
    }
    if ((snap->usb_online != 0 || snap->wls_online != 0) &&
        (snap->jeita_tri_state == W39_TRI_UNKNOWN || snap->ovp_tri_state == W39_TRI_UNKNOWN)) {
        return base;
    }
    if (ctx && (ctx->cfg.enable_escape_watchdog || ctx->escape_loss_tracking ||
                ctx->thermal_43c_latched || ctx->jeita_cutoff_latched ||
                ctx->conn_antiburn_latched || ctx->vbat_ovp_latched ||
                ctx->charger_therm_hot_latched || ctx->fod_fault_latched ||
                ctx->lpd_active_latched || ctx->usb_not_charging_stopsink ||
                ctx->typec_alert_retry_pending || ctx->revchg_disable_retry_pending ||
                ctx->rev_fod_clear_pending || ctx->pps_demote_failed)) {
        return base;
    }
    /* Unplugged screen-off cool steady state -> 30s deep-sleep friendly backoff ONLY when CONFIRMED OFFLINE */
    if (snap->usb_online_tri_state == W39_ONLINE_OFFLINE &&
        snap->wls_online_tri_state == W39_ONLINE_OFFLINE &&
        snap->usb_online == 0 && snap->wls_online == 0) {
        return (W39_POLL_STANDBY_UNPLUGGED_MS > base) ? W39_POLL_STANDBY_UNPLUGGED_MS : base;
    }
    /* Plugged: if actively fast-charging (<98% and charge enabled and not bypassed/suspended),
     * stay on high-frequency guard cadence to protect PPS / JEITA / thermal ramp! */
    bool steady_plugged = (snap->eff_charge_enable == 0 ||
                           snap->eff_input_suspend != 0 ||
                           snap->eff_auto_bypass_active ||
                           (snap->active_fuses & k_real_steady_bypass_mask) != 0U ||
                           snap->capacity_pct >= 98);
    if (steady_plugged) {
        return (W39_POLL_STANDBY_STEADY_MS > base) ? W39_POLL_STANDBY_STEADY_MS : base;
    }
    return base;
}

int w39_guard_shutdown(w39_guard_ctx_t *ctx, w39_guard_snapshot_t *out_snap)
{
    if (!ctx || !ctx->initialized) {
        return W39_ERR_ARG;
    }
    pthread_mutex_lock(&ctx->lock);

    const char *sysroot = ctx->cfg.sysroot;
    int shutdown_rc = W39_OK;
    bool clamp_write_failed = false;
    int exit_wired_ua = W39_SAFE_FALLBACK_UA;
    /* Fail-safe restore on daemon stop: lock 5V/500mA + peripheral before disarming watchdog */
    if (w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_GUARD, false) != W39_OK) {
        clamp_write_failed = true;
    }

    /* R4P10-r3/r4 P0-04/05: Demote any active Path B PPS promotion cleanly on daemon exit
     * using strict tri-state usb/online + PD liveness cross-check (defeating stock
     * mca_pd_auth.ko fake-success). Propagate W39_ERR_IO if demotion or clamp write fails! */
    if (ctx->pps_txn_state != W39_PPS_TXN_IDLE || ctx->pps_userspace_promoted) {
        int usb_on_raw = -1;
        bool usb_on_ok = (guard_read_int_rel_safe(
                              sysroot, "/sys/class/power_supply/usb/online",
                              false, &usb_on_raw) == W39_OK &&
                          (usb_on_raw == 0 || usb_on_raw == 1));
        w39_online_state_t usb_online_tri = !usb_on_ok ? W39_ONLINE_UNKNOWN
                                            : ((usb_on_raw > 0) ? W39_ONLINE_ONLINE : W39_ONLINE_OFFLINE);
        ctx->snap.usb_online_tri_state = usb_online_tri;
        ctx->snap.usb_online = (usb_online_tri == W39_ONLINE_ONLINE) ? 1 : 0;

        int dw_rc = w39_write_rel_fmt(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n");
        int rb_ver = -1;
        bool rb_ok = (guard_read_int_rel_safe(
                          sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified",
                          false, &rb_ver) == W39_OK);
        bool demote_confirmed = pps_demote_confirmed_ro(sysroot, usb_online_tri,
                                                        dw_rc, rb_ok, rb_ver);
        if (demote_confirmed) {
            ctx->pps_txn_state = W39_PPS_TXN_IDLE;
            ctx->pps_demote_failed = false;
            ctx->pps_userspace_promoted = false;
            ctx->pps_promoted_svid = 0U;
            ctx->pps_promoted_cap_ua = 0;
            ctx->snap.pd_verified = 0;
        } else {
            ctx->pps_txn_state = W39_PPS_TXN_DEMOTING;
            ctx->pps_demote_failed = true;
            ctx->pps_demote_fail_count++;
            shutdown_rc = W39_ERR_IO;
            if (ctx->pps_promoted_cap_ua > 0 && ctx->pps_promoted_cap_ua < exit_wired_ua) {
                exit_wired_ua = ctx->pps_promoted_cap_ua;
            }
            if (w39_write_rel_fmt(sysroot,
                                  "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                  "%d\n", exit_wired_ua) != W39_OK) {
                clamp_write_failed = true;
            }
        }
        ctx->snap.pps_div4_unlock_active = false;
        ctx->snap.pps_txn_state = ctx->pps_txn_state;
        ctx->snap.pps_demote_failed = ctx->pps_demote_failed;
    }

    /* R4P10-r4 P0-04: Readback-verify wired_chg_curr hardware clamp acceptance on shutdown */
    {
        int rb_wired_ua = -1;
        if (guard_read_int_rel_safe(sysroot,
                                    "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                    false, &rb_wired_ua) != W39_OK ||
            rb_wired_ua <= 0 || rb_wired_ua > exit_wired_ua) {
            clamp_write_failed = true;
        }
    }

    /* R4P10 P0-05: Preserve active hardware safety latches on shutdown (NEVER blindly unlock!) */
    bool hw_safety_latched = (ctx->jeita_cutoff_latched || ctx->jeita_cold_latched ||
                              ctx->jeita_hot_latched || ctx->conn_antiburn_latched ||
                              ctx->vbat_ovp_latched || ctx->lpd_active_latched);
    int exit_chg_en = hw_safety_latched ? 0 : 1;
    int exit_inp_susp = (ctx->conn_antiburn_latched || ctx->vbat_ovp_latched ||
                         ctx->lpd_active_latched) ? 1 : 0;
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                          "%s buck %d\n", W39_VOTER_GUARD, exit_chg_en) != W39_OK) {
        clamp_write_failed = true;
    }
    if (w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                          "%s buck %d\n", W39_VOTER_GUARD, exit_inp_susp) != W39_OK) {
        clamp_write_failed = true;
    }
    if (clamp_write_failed) {
        shutdown_rc = W39_ERR_IO;
    }
    ctx->shutdown_clamp_write_failed = clamp_write_failed;
    ctx->snap.shutdown_clamp_write_failed = clamp_write_failed;
    ctx->snap.eff_charge_enable = exit_chg_en;
    ctx->snap.eff_input_suspend = exit_inp_susp;
    ctx->iin_written_once = false;
    ctx->ichg_written_once = false;
    ctx->chg_en_written_once = false;
    ctx->inp_susp_written_once = false;
    ctx->wired_ua_written_once = false;
    ctx->wired_lvl_written_once = false;
    ctx->wls_lvl_written_once = false;
    ctx->revchg_written_once = false;
    ctx->wls_rx_sleep_written_once = false;
    ctx->usb_not_charging_stopsink = false;
    if (ctx->pps_kmod_written_once) {
        (void)w39_write_rel_fmt(sysroot,
                                "/sys/module/dijun_pps_smartfv_unlock/parameters/enable_pps_div4",
                                "0\n");
        ctx->pps_kmod_written_once = false;
    }

    if (shutdown_rc == W39_OK &&
        ctx->cfg.watchdog_path[0] != '\0' && ctx->cfg.magic_close_on_shutdown) {
        (void)w39_write_text_direct(ctx->cfg.watchdog_path, "V", 1);
    }

    ctx->snap.port_mode = W39_PORT_PERIPHERAL;
    ctx->snap.xr_force_role = 2;
    ctx->snap.eff_iin_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_ichg_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_wired_chg_ua = exit_wired_ua;
    ctx->snap.eff_wired_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_wls_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_revchg_mode = 0;
    ctx->snap.card0_fd_violations = w39_audit_card0_fds();
    persist_guard_status_locked(ctx);
    publish_charge_policy_state_locked(ctx);

    if (out_snap) {
        *out_snap = ctx->snap;
    }
    pthread_mutex_unlock(&ctx->lock);
    return shutdown_rc;
}

/* ============================================================================
 * pd_jeita.v1 Single-Writer AF_UNIX Control Plane (SO_PEERCRED gated)
 * ============================================================================ */

bool w39_pd_jeita_peer_uid_allowed(uint32_t uid, bool allow_extra, uint32_t extra_uid)
{
    if (uid == (uint32_t)-1) {
        return false;
    }
    if (uid == W39_UID_ROOT || uid == W39_UID_SYSTEM ||
        uid == W39_UID_POWER_HOST || uid == W39_UID_BATTERY_EXTRA_HOST ||
        (uid >= W39_UID_BMS_EVENT && uid <= W39_UID_USB_PORT)) {
        return true;
    }
    if (allow_extra && uid == extra_uid) {
        return true;
    }
    return false;
}

bool w39_pd_jeita_check_peer_cred_raw(int gs_rc, size_t clen, size_t expected_len,
                                      int64_t pid, uint32_t uid,
                                      bool allow_extra, uint32_t extra_uid)
{
    if (gs_rc != 0 || clen != expected_len || pid <= 0) {
        return false;
    }
    return w39_pd_jeita_peer_uid_allowed(uid, allow_extra, extra_uid);
}

#ifdef DIJUN_HOST_TEST
void w39_guard_set_test_peer_uid(w39_guard_ctx_t *ctx, bool enable, uint32_t uid)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_lock(&ctx->lock);
    ctx->ipc_allow_extra_uid = enable;
    ctx->ipc_extra_uid = uid;
    pthread_mutex_unlock(&ctx->lock);
}
#endif

/* Validates batterycare_service cccv_ichg_ratio format: "<idx>@<pct>[,<idx>@<pct>...]"
 * where idx in [0..64] and pct in [10..100]. Sets *out_all_100 = true iff every pct == 100. */
bool w39_pd_jeita_validate_cccv_ratio(const char *val, bool *out_all_100)
{
    if (out_all_100) {
        *out_all_100 = false;
    }
    if (!val || val[0] == '\0' || strlen(val) >= 128U) {
        return false;
    }
    bool all_100 = true;
    int pairs = 0;
    const char *p = val;
    while (*p != '\0') {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
        char *ep = NULL;
        errno = 0;
        unsigned long idx = strtoul(p, &ep, 10);
        if (errno != 0 || ep == p || *ep != '@' || idx > 64UL) {
            return false;
        }
        p = ep + 1;
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
        errno = 0;
        unsigned long pct = strtoul(p, &ep, 10);
        if (errno != 0 || ep == p || pct < 10UL || pct > 100UL) {
            return false;
        }
        if (pct != 100UL) {
            all_100 = false;
        }
        pairs++;
        if (pairs > 16) {
            return false;
        }
        if (*ep == '\0') {
            break;
        }
        if (*ep != ',' || ep[1] == '\0') {
            return false;
        }
        p = ep + 1;
    }
    if (pairs == 0) {
        return false;
    }
    if (out_all_100) {
        *out_all_100 = all_100;
    }
    return true;
}

static int scrub_policy_file_revchg_locked(w39_guard_ctx_t *ctx,
                                           const char *rel_path,
                                           const char *canonical_key)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot, rel_path) != W39_OK) {
        return W39_ERR_NAMETOOLONG;
    }
    char existing[1024];
    existing[0] = '\0';
    int rrc = guard_read_text_safe(path, true, existing, sizeof(existing));
    if (rrc == -ENOENT) {
        return W39_OK; /* Absent file: nothing to scrub, never create */
    }
    if (rrc != W39_OK) {
        /* Refuse to touch symlink/FIFO/directory target */
        return rrc;
    }
    struct stat pst;
    if (lstat(path, &pst) == 0 && pst.st_size >= (off_t)(sizeof(existing) - 1U)) {
        /* Never silently truncate an oversized user config */
        return -EMSGSIZE;
    }

    /* Pass 1: inspect whether any active reverse_10w_enabled / revchg key is set to 1 */
    bool has_enabled_revchg = false;
    {
        char scan[1024];
        size_t ex_len = strlen(existing);
        if (ex_len >= sizeof(scan)) {
            ex_len = sizeof(scan) - 1U;
        }
        memcpy(scan, existing, ex_len);
        scan[ex_len] = '\0';
        char *cur = scan;
        while (*cur != '\0') {
            char *eol = strchr(cur, '\n');
            if (eol) {
                *eol = '\0';
            }
            char *s = cur;
            while (*s == ' ' || *s == '\t' || *s == '\r') {
                ++s;
            }
            if (s[0] != '\0' && s[0] != '#') {
                char *eq = strchr(s, '=');
                if (eq != NULL) {
                    const char *ke = eq;
                    while (ke > s && (ke[-1] == ' ' || ke[-1] == '\t')) {
                        --ke;
                    }
                    size_t klen = (size_t)(ke - s);
                    bool is_rev_key = (klen == 19U && strncmp(s, "reverse_10w_enabled", 19U) == 0) ||
                                      (klen == 6U && strncmp(s, "revchg", 6U) == 0);
                    if (is_rev_key) {
                        char *val = eq + 1;
                        while (*val == ' ' || *val == '\t') {
                            ++val;
                        }
                        size_t vlen = strlen(val);
                        while (vlen > 0U &&
                               (val[vlen - 1U] == ' ' || val[vlen - 1U] == '\t' || val[vlen - 1U] == '\r')) {
                            val[--vlen] = '\0';
                        }
                        int iv = 0;
                        if (parse_strict_int(val, &iv) && iv == 1) {
                            has_enabled_revchg = true;
                            break;
                        }
                    }
                }
            }
            if (!eol) {
                break;
            }
            cur = eol + 1;
        }
    }
    if (!has_enabled_revchg) {
        return W39_OK;
    }

    /* Pass 2: atomically scrub all reverse_10w_enabled/revchg keys to 0 (preserving other keys) */
    char out_buf[1280];
    size_t out_len = 0U;
    bool wrote_key = false;
    char *cur = existing;
    while (*cur != '\0') {
        char *eol = strchr(cur, '\n');
        if (eol) {
            *eol = '\0';
        }
        const char *s = cur;
        while (*s == ' ' || *s == '\t' || *s == '\r') {
            ++s;
        }
        /* Match parse_smart_mode_file() which trims whitespace around '=' */
        bool is_rev_key = false;
        const char *eq = strchr(s, '=');
        if (eq != NULL && s[0] != '#') {
            const char *ke = eq;
            while (ke > s && (ke[-1] == ' ' || ke[-1] == '\t')) {
                --ke;
            }
            size_t klen = (size_t)(ke - s);
            is_rev_key = (klen == 19U && strncmp(s, "reverse_10w_enabled", 19U) == 0) ||
                         (klen == 6U && strncmp(s, "revchg", 6U) == 0);
        }
        int wn = 0;
        if (is_rev_key) {
            if (!wrote_key) {
                wn = snprintf(out_buf + out_len, sizeof(out_buf) - out_len,
                              "%s=0\n", canonical_key);
                wrote_key = true;
            }
        } else {
            size_t llen = strlen(cur);
            while (llen > 0U && cur[llen - 1U] == '\r') {
                cur[--llen] = '\0';
            }
            if (llen > 0U) {
                wn = snprintf(out_buf + out_len, sizeof(out_buf) - out_len, "%s\n", cur);
            }
        }
        if (wn < 0 || (size_t)wn >= sizeof(out_buf) - out_len) {
            return W39_ERR_NAMETOOLONG;
        }
        out_len += (size_t)wn;
        if (!eol) {
            break;
        }
        cur = eol + 1;
    }
    ctx->policy_write_seq++;
    return guard_write_text_atomic_nofollow(path, out_buf, out_len, ctx->policy_write_seq);
}

static int scrub_disk_revchg_to_zero_locked(w39_guard_ctx_t *ctx)
{
    int rc1 = scrub_policy_file_revchg_locked(ctx, "/data/vendor/dijun/charging_policy.conf",
                                              "reverse_10w_enabled");
    int rc2 = scrub_policy_file_revchg_locked(ctx, "/data/vendor/dijun/charge_policy.cfg",
                                              "revchg");
    int rc3 = scrub_policy_file_revchg_locked(ctx, "/data/vendor/dijun_smart_chg.mode",
                                              "revchg");
    if (rc1 != W39_OK) return rc1;
    if (rc2 != W39_OK) return rc2;
    return rc3;
}

int w39_pd_jeita_ipc_listen_open(const char *sock_path)
{
    if (!sock_path || !sock_path[0] || !w39_pd_jeita_path_is_safe(sock_path)) {
        return W39_ERR_ARG;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        return W39_ERR_NAMETOOLONG;
    }
    guard_ensure_parent_dirs(sock_path);
    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (S_ISSOCK(st.st_mode)) {
            (void)unlink(sock_path);
        } else {
            /* Never unlink non-socket symlink/regular/dir target */
            return S_ISLNK(st.st_mode) ? -ELOOP : -EEXIST;
        }
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);

    /* Zero fchmod/chmod: use umask(0111) across bind() so power_host (3025) &
     * battery_extra_host (5001) can connect; SO_PEERCRED + SELinux gate callers. */
    mode_t prev_um = umask(0111);
    int brc = bind(fd, (const struct sockaddr *)&addr, sizeof(addr));
    (void)umask(prev_um);
    if (brc != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (listen(fd, 16) != 0) {
        int err = errno;
        close(fd);
        (void)unlink(sock_path);
        return -err;
    }
    return fd;
}

static int ipc_recv_line_bounded(int fd, char *buf, size_t cap, int timeout_ms)
{
    if (fd < 0 || !buf || cap < 4U) {
        return -EINVAL;
    }
    size_t got = 0U;
    uint64_t deadline = w39_now_mono_ms() + (uint64_t)timeout_ms;
    while (got + 1U < cap) {
        ssize_t r = recv(fd, buf + got, cap - 1U - got, MSG_DONTWAIT);
        if (r > 0) {
            for (ssize_t i = 0; i < r; ++i) {
                unsigned char ch = (unsigned char)buf[got + (size_t)i];
                if (ch == '\0') {
                    return -EPROTO;
                }
                if (ch == '\n') {
                    buf[got + (size_t)i] = '\0';
                    if (got + (size_t)i > 0U && buf[got + (size_t)i - 1U] == '\r') {
                        buf[got + (size_t)i - 1U] = '\0';
                    }
                    return 0;
                }
            }
            got += (size_t)r;
            continue;
        }
        if (r == 0) {
            return -ECONNRESET;
        }
        int err = errno;
        if (err == EINTR) {
            continue;
        }
        if (err != EAGAIN && err != EWOULDBLOCK) {
            return -err;
        }
        uint64_t now = w39_now_mono_ms();
        if (now >= deadline) {
            return -ETIMEDOUT;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr == 0) {
            return -ETIMEDOUT;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return -EIO;
        }
        if ((pfd.revents & POLLHUP) != 0 && (pfd.revents & POLLIN) == 0) {
            return -ECONNRESET;
        }
    }
    return -EMSGSIZE;
}

static int ipc_send_all_bounded(int fd, const char *buf, size_t len, int timeout_ms)
{
    if (fd < 0 || !buf) {
        return -EINVAL;
    }
    size_t sent = 0U;
    uint64_t deadline = w39_now_mono_ms() + (uint64_t)timeout_ms;
    while (sent < len) {
        ssize_t w = send(fd, buf + sent, len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w == 0) {
            return -EPIPE;
        }
        int err = errno;
        if (err == EINTR) {
            continue;
        }
        if (err != EAGAIN && err != EWOULDBLOCK) {
            return -err;
        }
        uint64_t now = w39_now_mono_ms();
        if (now >= deadline) {
            return -ETIMEDOUT;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr == 0) {
            return -ETIMEDOUT;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return -EPIPE;
        }
    }
    return 0;
}

int w39_pd_jeita_ipc_handle_line(w39_guard_ctx_t *ctx, int64_t override_uptime_ms,
                                 uint64_t now_mono_ms, const char *req_line,
                                 char *resp_buf, size_t resp_cap)
{
    if (!ctx || !ctx->initialized || !req_line || !resp_buf || resp_cap < 16U) {
        return W39_ERR_ARG;
    }
    size_t rlen = strlen(req_line);
    if (rlen == 0U || rlen >= W39_PD_JEITA_IPC_MAX_LINE) {
        snprintf(resp_buf, resp_cap, "ERR INVAL\n");
        return -EINVAL;
    }
    for (size_t i = 0U; i < rlen; ++i) {
        unsigned char c = (unsigned char)req_line[i];
        if (c < 0x20U || c >= 0x7FU) {
            snprintf(resp_buf, resp_cap, "ERR INVAL\n");
            return -EINVAL;
        }
    }

    uint64_t eff_now = (now_mono_ms > 0ULL) ? now_mono_ms : w39_now_mono_ms();
    pthread_mutex_lock(&ctx->lock);
    ctx->ipc_req_count++;

    if (strcmp(req_line, "PING") == 0) {
        snprintf(resp_buf, resp_cap, "OK PONG\n");
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET wireless_tx") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 ctx->snap.eff_revchg_mode ? 1 : 0, ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET wireless_tx_status") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 ctx->snap.wireless_tx_status, ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET reverse10w") == 0) {
        int active = (ctx->snap.wireless_tx_status == W39_WLS_TX_STATUS_STANDBY ||
                      ctx->snap.wireless_tx_status == W39_WLS_TX_STATUS_TRANSFERRING) ? 1 : 0;
        snprintf(resp_buf, resp_cap,
                 "OK %d status=%d state=%s available=%d reason=%s fuses=0x%x\n",
                 active,
                 ctx->snap.wireless_tx_status,
                 w39_wls_tx_status_name(ctx->snap.wireless_tx_status),
                 ctx->snap.reverse10w_available ? 1 : 0,
                 ctx->snap.reverse10w_reason[0] ? ctx->snap.reverse10w_reason : "none",
                 ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET status") == 0) {
        snprintf(resp_buf, resp_cap,
                 "OK cap=%d revchg=%d wls_tx_status=%d bypass=%d unattended=%d "
                 "usb_not_chg=%s temp_lim=%d lpd=%d antiburn=%d pps=%d fuses=0x%x\n",
                 ctx->snap.capacity_pct,
                 ctx->snap.eff_revchg_mode ? 1 : 0,
                 ctx->snap.wireless_tx_status,
                 ctx->snap.eff_auto_bypass_active ? 1 : 0,
                 ctx->snap.unattended_mode ? 1 : 0,
                 ctx->snap.usb_not_charging_active ? "STOP_SINK" : "START_SINK",
                 ctx->snap.charge_temp_limit_active ? 1 : 0,
                 ctx->snap.typec_lpd_active ? 1 : 0,
                 ctx->snap.typec_antiburn_active ? 1 : 0,
                 ctx->snap.pps_div4_unlock_active ? 1 : 0,
                 ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET usb_not_charging") == 0) {
        snprintf(resp_buf, resp_cap, "OK %s fuses=0x%x\n",
                 ctx->snap.usb_not_charging_active ? "STOP_SINK" : "START_SINK",
                 ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET usb_not_charging stopsink") == 0 ||
        strcmp(req_line, "SET usb_not_charging 1") == 0) {
        /* Guardrails #1 (RAM-only), #2 (requires usb_online==1), #4 (requires capacity > 15%)
         * R4P10-r3 P0-04/05: Strictly check usb/online (0/1) & battery/capacity (0..100) reads;
         * on ANY read failure return ERR read_failed (W39_ERR_IO) and preserve existing
         * usb_not_charging_stopsink & current limits untouched! */
        int cur_usb = -1;
        int cur_cap = -1;
        int usb_rc = guard_read_int_rel_safe(ctx->cfg.sysroot, "/sys/class/power_supply/usb/online",
                                             false, &cur_usb);
        int cap_rc = guard_read_int_rel_safe(ctx->cfg.sysroot, "/sys/class/power_supply/battery/capacity",
                                             false, &cur_cap);
        if (usb_rc != W39_OK || (cur_usb != 0 && cur_usb != 1) ||
            !w39_capacity_is_valid(cap_rc, cur_cap)) {
            snprintf(resp_buf, resp_cap, "ERR read_failed fuses=0x%x\n", ctx->snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return W39_ERR_IO;
        }
        if (cur_usb == 0 || cur_cap <= W39_USB_NOT_CHARGING_MIN_SOC) {
            ctx->usb_not_charging_stopsink = false;
            w39_guard_snapshot_t snap;
            (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
            snprintf(resp_buf, resp_cap, "ERR BUSY fuses=0x%x\n", snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return -EBUSY;
        }
        ctx->usb_not_charging_stopsink = true;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        if (snap.usb_not_charging_active) {
            snprintf(resp_buf, resp_cap, "OK STOP_SINK fuses=0x%x\n", snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return W39_OK;
        }
        snprintf(resp_buf, resp_cap, "ERR BUSY fuses=0x%x\n", snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    if (strcmp(req_line, "SET usb_not_charging startsink") == 0 ||
        strcmp(req_line, "SET usb_not_charging 0") == 0) {
        /* Guardrail #5: clearing stopsink NEVER bypasses JEITA / OVP / antiburn / LPD cutoffs */
        ctx->usb_not_charging_stopsink = false;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK START_SINK fuses=0x%x\n", snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET charge_temp_limit") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 ctx->snap.charge_temp_limit_active ? 1 : 0, ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET charge_temp_limit 1") == 0 ||
        strcmp(req_line, "SET charge_temp_limit 0") == 0) {
        int val = (req_line[22] == '1') ? 1 : 0;
        ctx->has_ipc_charge_temp_limit = true;
        ctx->ipc_charge_temp_limit = val;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 snap.charge_temp_limit_active ? 1 : 0, snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET bypass_ctrl") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 ctx->snap.bypass_ctrl_active ? 1 : 0, ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET bypass_ctrl 1") == 0 ||
        strcmp(req_line, "SET bypass_ctrl 0") == 0) {
        int val = (req_line[16] == '1') ? 1 : 0;
        ctx->has_ipc_bypass_ctrl = true;
        ctx->ipc_bypass_ctrl = val;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 snap.bypass_ctrl_active ? 1 : 0, snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET soc_control") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d %d %d %d cap=%d fuses=0x%x\n",
                 ctx->snap.soc_ctrl_strategy,
                 ctx->snap.soc_ctrl_min_soc,
                 ctx->snap.soc_ctrl_max_soc,
                 ctx->snap.soc_ctrl_enable,
                 ctx->snap.eff_cap_pct,
                 ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strncmp(req_line, "SET soc_control ", 16) == 0) {
        const char *p = req_line + 16;
        int vals[5] = { 0, 0, 100, 0, 0 };
        int matched = 0;
        bool parse_ok = true;
        while (*p != '\0') {
            while (*p == ' ') {
                p++;
            }
            if (*p == '\0') {
                break;
            }
            if (matched >= 5 || !isdigit((unsigned char)*p)) {
                parse_ok = false;
                break;
            }
            char *endp = NULL;
            errno = 0;
            long v = strtol(p, &endp, 10);
            if (errno != 0 || endp == p || (*endp != '\0' && *endp != ' ') ||
                v < 0L || v > 1000L) {
                parse_ok = false;
                break;
            }
            vals[matched++] = (int)v;
            p = endp;
        }
        int strat = vals[0], min_s = vals[1], max_s = vals[2], en = vals[3], aux = vals[4];
        if (parse_ok && matched == 1 && strat == 0) {
            ctx->has_ipc_soc_ctrl = false;
            ctx->ipc_soc_ctrl_enable = 0;
        } else if (parse_ok && matched == 3) {
            en = (max_s < 100) ? 1 : 0;
            if (strat < 0 || strat > 15 || min_s < 0 || min_s > 100 ||
                max_s < 50 || max_s > 100 || (min_s > 0 && min_s > max_s)) {
                snprintf(resp_buf, resp_cap, "ERR INVAL\n");
                pthread_mutex_unlock(&ctx->lock);
                return -EINVAL;
            }
            ctx->has_ipc_soc_ctrl = (en != 0 && max_s < 100);
            ctx->ipc_soc_ctrl_strategy = strat;
            ctx->ipc_soc_ctrl_min_soc = min_s;
            ctx->ipc_soc_ctrl_max_soc = max_s;
            ctx->ipc_soc_ctrl_enable = en;
        } else if (parse_ok && (matched == 4 || matched == 5)) {
            if (strat < 0 || strat > 15 || min_s < 0 || min_s > 100 ||
                max_s < 50 || max_s > 100 || (en != 0 && en != 1) ||
                (min_s > 0 && min_s > max_s) ||
                (matched == 5 && (aux < 0 || aux > 15))) {
                snprintf(resp_buf, resp_cap, "ERR INVAL\n");
                pthread_mutex_unlock(&ctx->lock);
                return -EINVAL;
            }
            ctx->has_ipc_soc_ctrl = (en != 0 && max_s < 100);
            ctx->ipc_soc_ctrl_strategy = strat;
            ctx->ipc_soc_ctrl_min_soc = min_s;
            ctx->ipc_soc_ctrl_max_soc = max_s;
            ctx->ipc_soc_ctrl_enable = en;
        } else {
            snprintf(resp_buf, resp_cap, "ERR INVAL\n");
            pthread_mutex_unlock(&ctx->lock);
            return -EINVAL;
        }
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d %d %d %d cap=%d fuses=0x%x\n",
                 snap.soc_ctrl_strategy, snap.soc_ctrl_min_soc,
                 snap.soc_ctrl_max_soc, snap.soc_ctrl_enable,
                 snap.eff_cap_pct, snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET smart_fv") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d\n", ctx->snap.eff_smart_fv_mv);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strncmp(req_line, "SET smart_fv ", 13) == 0) {
        int mv = -1;
        if (!parse_strict_int(req_line + 13, &mv) || mv < 0 || mv > W39_SMART_FV_MAX_MV) {
            snprintf(resp_buf, resp_cap, "ERR INVAL\n");
            pthread_mutex_unlock(&ctx->lock);
            return -EINVAL;
        }
        ctx->has_ipc_smart_fv = true;
        ctx->ipc_smart_fv_mv = mv;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d\n", snap.eff_smart_fv_mv);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET chrg_enable") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 ctx->snap.eff_charge_enable ? 1 : 0, ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET chrg_enable 0") == 0 || strcmp(req_line, "SET chrg_enable 1") == 0) {
        int en = (req_line[16] == '1') ? 1 : 0;
        ctx->has_ipc_chrg_disable = true;
        ctx->ipc_chrg_disable = (en == 0);
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d fuses=0x%x\n",
                 snap.eff_charge_enable ? 1 : 0, snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET iin_limit") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d\n", ctx->snap.eff_iin_ma);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strncmp(req_line, "SET iin_limit ", 14) == 0) {
        int ma = -1;
        if (!parse_strict_int(req_line + 14, &ma) ||
            (ma != 0 && (ma < 100 || ma > W39_MAX_FASTCHG_MA))) {
            snprintf(resp_buf, resp_cap, "ERR INVAL\n");
            pthread_mutex_unlock(&ctx->lock);
            return -EINVAL;
        }
        ctx->ipc_iin_limit_ma = ma;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d\n", snap.eff_iin_ma);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET ichg_limit") == 0) {
        snprintf(resp_buf, resp_cap, "OK %d\n", ctx->snap.eff_ichg_ma);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strncmp(req_line, "SET ichg_limit ", 15) == 0) {
        int ma = -1;
        if (!parse_strict_int(req_line + 15, &ma) ||
            (ma != 0 && (ma < 100 || ma > W39_MAX_FASTCHG_MA))) {
            snprintf(resp_buf, resp_cap, "ERR INVAL\n");
            pthread_mutex_unlock(&ctx->lock);
            return -EINVAL;
        }
        ctx->ipc_ichg_limit_ma = ma;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d\n", snap.eff_ichg_ma);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET turbo_charge_status") == 0) {
        int en = ctx->has_ipc_turbo_charge ? ctx->ipc_turbo_charge_en : 1;
        snprintf(resp_buf, resp_cap, "OK %d\n", en);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET turbo_charge_status 0") == 0 ||
        strcmp(req_line, "SET turbo_charge_status 1") == 0) {
        int en = (req_line[24] == '1') ? 1 : 0;
        ctx->has_ipc_turbo_charge = true;
        ctx->ipc_turbo_charge_en = en;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK %d\n", en);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET hpcd_recharge 1") == 0) {
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        if (ctx->jeita_cutoff_latched || ctx->lpd_active_latched || ctx->usb_not_charging_stopsink) {
            snprintf(resp_buf, resp_cap, "ERR BUSY fuses=0x%x\n", snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return -EBUSY;
        }
        snprintf(resp_buf, resp_cap, "OK 1\n");
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET pps_full_unlock") == 0) {
        int req = ctx->has_ipc_pps_unlock ? ctx->ipc_pps_unlock_req : (ctx->cfg.pps_full_unlock > 0 ? 1 : 0);
        snprintf(resp_buf, resp_cap, "OK req=%d active=%d cap_ua=%d demote_failed=%d fuses=0x%x\n",
                 req, ctx->snap.pps_div4_unlock_active ? 1 : 0,
                 ctx->snap.pps_ocp_cap_ua, ctx->snap.pps_demote_failed ? 1 : 0,
                 ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET pps_full_unlock 1") == 0 ||
        strcmp(req_line, "SET pps_full_unlock 0") == 0) {
        int val = (req_line[20] == '1') ? 1 : 0;
        ctx->has_ipc_pps_unlock = true;
        ctx->ipc_pps_unlock_req = val;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        snprintf(resp_buf, resp_cap, "OK req=%d active=%d cap_ua=%d fuses=0x%x\n",
                 val, snap.pps_div4_unlock_active ? 1 : 0,
                 snap.pps_ocp_cap_ua, snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "GET typec_safety") == 0) {
        bool alert = ctx->snap.typec_lpd_active || ctx->snap.typec_antiburn_active;
        const char *reason = w39_typec_safety_reason_name(ctx->snap.typec_lpd_active,
                                                          ctx->snap.typec_antiburn_active);
        snprintf(resp_buf, resp_cap,
                 "OK active=%d reason=%s lpd=%d antiburn=%d ntc_alarm=%d vsafe0v=%d conn_dc=%d seq=%llu\n",
                 alert ? 1 : 0, reason,
                 ctx->snap.typec_lpd_active ? 1 : 0,
                 ctx->snap.typec_antiburn_active ? 1 : 0,
                 ctx->snap.typec_ntc_alarm,
                 ctx->snap.typec_reset_vsafe0v,
                 ctx->snap.conn_temp_dc,
                 (unsigned long long)ctx->snap.typec_alert_seq);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET wireless_tx 1") == 0 ||
        strcmp(req_line, "SET wireless_tx_status 1") == 0 ||
        strcmp(req_line, "SET reverse10w 1") == 0) {
        /* Clear any latched timeout/state uevents on fresh explicit user request */
        ctx->revchg_timeout_latched = false;
        ctx->revchg_timeout_blocks_non_ipc = false;
        ctx->uev_rev_state_seen = false;
        ctx->uev_rev_mode_seen = false;
        /* Reject UI reverse-TX request while wireless RX pad is actively supplying power or unreadable (UNKNOWN) */
        int wls_rx_on = 0;
        bool wls_rx_ok = (guard_read_int_rel_safe(ctx->cfg.sysroot, "/sys/class/power_supply/wireless/online",
                                                  false, &wls_rx_on) == W39_OK &&
                          (wls_rx_on == 0 || wls_rx_on == 1));
        if (!wls_rx_ok || wls_rx_on > 0) {
            ctx->has_ipc_revchg_req = true;
            ctx->ipc_revchg_req = 0;
            (void)scrub_disk_revchg_to_zero_locked(ctx);
            (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, NULL);
            ctx->snap.eff_revchg_mode = 0;
            ctx->snap.active_fuses |= W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
            publish_charge_policy_state_locked(ctx);
            persist_guard_status_locked(ctx);
            ctx->ipc_revchg_busy_count++;
            snprintf(resp_buf, resp_cap, "ERR BUSY fuses=0x%x\n", ctx->snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return -EBUSY;
        }

        /* Reverse-TX FOD recovery: enforce W39_REVCHG_FOD_COOLDOWN_MS (5s) after RTX_INT_FOD;
         * once cooldown has elapsed, allow explicit user re-enable to write reverse_chg_mode=1
         * so kernel mca_wireless_rev_enable_reverse_charge(true) clears reverse_fod and re-probes. */
        int cur_rev_fod = detect_wireless_rev_fod(ctx->cfg.sysroot);
        bool uev_fod_fresh = (ctx->uev_rev_fod_seen && ctx->uev_rev_fod_hint &&
                              eff_now >= ctx->uev_rev_fod_ts_ms &&
                              (eff_now - ctx->uev_rev_fod_ts_ms) <= W39_REVCHG_UEVENT_TTL_MS);
        bool allow_fod_rearm = false;
        if (ctx->rev_fod_latched || cur_rev_fod != 0 || uev_fod_fresh) {
            if (ctx->rev_fod_ts_ms == 0ULL) {
                ctx->rev_fod_ts_ms = (uev_fod_fresh && ctx->uev_rev_fod_ts_ms > 0ULL)
                                         ? ctx->uev_rev_fod_ts_ms
                                         : eff_now;
            }
            if (eff_now >= ctx->rev_fod_ts_ms &&
                (eff_now - ctx->rev_fod_ts_ms) >= W39_REVCHG_FOD_COOLDOWN_MS) {
                allow_fod_rearm = true;
                ctx->uev_rev_fod_hint = false;
                ctx->uev_rev_fod_seen = false;
            }
        }

        ctx->has_ipc_revchg_req = true;
        ctx->ipc_revchg_req = 1;
        ctx->rev_fod_allow_rearm = allow_fod_rearm;
        ctx->rev_rearm_pending = true;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        ctx->rev_fod_allow_rearm = false;
        ctx->rev_rearm_pending = false;

        if (snap.eff_revchg_mode == 1 &&
            (snap.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) == 0U) {
            ctx->rev_fod_latched = false;
            ctx->rev_fod_ts_ms = 0ULL;
            ctx->rev_fod_clear_pending = false;
            /* Wave H1-B R2 [P1-2]: Keep reverse TX strictly session-only in RAM;
             * never persist reverse_10w_enabled=1 to disk and scrub any stale disk=1. */
            (void)scrub_disk_revchg_to_zero_locked(ctx);
            snprintf(resp_buf, resp_cap, "OK 1 fuses=0x%x\n", snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return W39_OK;
        }

        /* 0x20 interlock blocked: roll back request so UI toggle snap-back matches hardware
         * and unplugging later will NOT silently enable reverse TX unexpectedly. */
        uint32_t blocked_fuses = snap.active_fuses | W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
        ctx->ipc_revchg_req = 0;
        (void)scrub_disk_revchg_to_zero_locked(ctx);
        ctx->snap.eff_revchg_mode = 0;
        ctx->snap.active_fuses = blocked_fuses;
        publish_charge_policy_state_locked(ctx);
        persist_guard_status_locked(ctx);
        ctx->ipc_revchg_busy_count++;
        snprintf(resp_buf, resp_cap, "ERR BUSY fuses=0x%x\n", blocked_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    if (strcmp(req_line, "SET wireless_tx 0") == 0 ||
        strcmp(req_line, "SET wireless_tx_status 0") == 0 ||
        strcmp(req_line, "SET reverse10w 0") == 0) {
        ctx->revchg_timeout_latched = false;
        ctx->revchg_timeout_blocks_non_ipc = false;
        ctx->rev_rearm_pending = false;
        ctx->uev_rev_fod_hint = false;
        ctx->uev_rev_fod_seen = false;
        ctx->uev_rev_state_seen = false;
        ctx->uev_rev_mode_seen = false;
        if (ctx->rev_fod_latched || detect_wireless_rev_fod(ctx->cfg.sysroot) != 0) {
            ctx->rev_fod_clear_pending = true;
        }
        ctx->has_ipc_revchg_req = true;
        ctx->ipc_revchg_req = 0;
        (void)scrub_disk_revchg_to_zero_locked(ctx);
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
        if (snap.revchg_disable_write_failed) {
            snprintf(resp_buf, resp_cap, "ERR IO fuses=0x%x\n", snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return -EIO;
        }
        snprintf(resp_buf, resp_cap, "OK 0 fuses=0x%x\n", snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strncmp(req_line, "SET cccv_ichg_ratio ", 20) == 0) {
        const char *val = req_line + 20;
        bool all_100 = false;
        if (!w39_pd_jeita_validate_cccv_ratio(val, &all_100)) {
            snprintf(resp_buf, resp_cap, "ERR INVAL\n");
            pthread_mutex_unlock(&ctx->lock);
            return -EINVAL;
        }
        if (!all_100) {
            /* Non-100% ratios are explicitly rejected instead of blindly poking unsafe sysfs */
            snprintf(resp_buf, resp_cap, "ERR BUSY\n");
            pthread_mutex_unlock(&ctx->lock);
            return -EOPNOTSUPP;
        }
        snprintf(ctx->last_cccv_ratio, sizeof(ctx->last_cccv_ratio), "%s", val);
        snprintf(resp_buf, resp_cap, "OK 100\n");
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    snprintf(resp_buf, resp_cap, "ERR INVAL\n");
    pthread_mutex_unlock(&ctx->lock);
    return -EINVAL;
}

int w39_pd_jeita_ipc_handle_client_fd(w39_guard_ctx_t *ctx, int client_fd,
                                      int64_t override_uptime_ms, uint64_t now_mono_ms)
{
    if (!ctx || !ctx->initialized || client_fd < 0) {
        return W39_ERR_ARG;
    }
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    cred.uid = (uid_t)-1;
    socklen_t clen = sizeof(cred);
    int gs_rc = getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen);

    pthread_mutex_lock(&ctx->lock);
    bool allow_extra = ctx->ipc_allow_extra_uid;
    uint32_t extra_uid = ctx->ipc_extra_uid;
    pthread_mutex_unlock(&ctx->lock);

    if (!w39_pd_jeita_check_peer_cred_raw(gs_rc, (size_t)clen, sizeof(cred),
                                          (int64_t)cred.pid, (uint32_t)cred.uid,
                                          allow_extra, extra_uid)) {
        pthread_mutex_lock(&ctx->lock);
        ctx->ipc_denied_count++;
        pthread_mutex_unlock(&ctx->lock);
        static const char kDeny[] = "ERR EACCES\n";
        (void)ipc_send_all_bounded(client_fd, kDeny, sizeof(kDeny) - 1U,
                                   W39_PD_JEITA_IPC_IO_TIMEOUT_MS);
        return -EACCES;
    }

    char req[W39_PD_JEITA_IPC_MAX_LINE];
    int rrc = ipc_recv_line_bounded(client_fd, req, sizeof(req), W39_PD_JEITA_IPC_IO_TIMEOUT_MS);
    if (rrc != 0) {
        const char *msg = (rrc == -EMSGSIZE || rrc == -EPROTO) ? "ERR INVAL\n" : NULL;
        if (msg) {
            (void)ipc_send_all_bounded(client_fd, msg, strlen(msg), W39_PD_JEITA_IPC_IO_TIMEOUT_MS);
        }
        return rrc;
    }

    char resp[192];
    int hrc = w39_pd_jeita_ipc_handle_line(ctx, override_uptime_ms, now_mono_ms,
                                           req, resp, sizeof(resp));
    int wrc = ipc_send_all_bounded(client_fd, resp, strlen(resp), W39_PD_JEITA_IPC_IO_TIMEOUT_MS);
    return (wrc != 0) ? wrc : hrc;
}

int w39_pd_jeita_ipc_accept_pending(w39_guard_ctx_t *ctx, int listen_fd,
                                    int64_t override_uptime_ms, uint64_t now_mono_ms,
                                    int max_clients)
{
    if (!ctx || !ctx->initialized || listen_fd < 0 || max_clients <= 0) {
        return 0;
    }
    int handled = 0;
    int transient_retries = 0;
    const int max_transient_retries = (max_clients <= INT_MAX / 4) ? (max_clients * 4) : INT_MAX;
    while (handled < max_clients) {
        int cfd;
#ifdef DIJUN_HOST_TEST
        atomic_fetch_add(&g_w39_test_accept4_calls, 1ULL);
        int inj_err = atomic_load(&g_w39_test_accept4_err);
        if (inj_err > 0) {
            errno = inj_err;
            cfd = -1;
        } else {
            cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        }
#else
        cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#endif
        if (cfd < 0) {
            int err = errno;
            if (err == EINTR || err == ECONNABORTED) {
                if (++transient_retries >= max_transient_retries) {
                    break;
                }
                continue;
            }
            if (err == EAGAIN || err == EWOULDBLOCK) {
                break;
            }
            if (err == EACCES || err == EPERM || err == EMFILE ||
                err == ENFILE || err == ENOMEM) {
                return -err;
            }
            return (err > 0) ? -err : -EIO;
        }
        (void)w39_pd_jeita_ipc_handle_client_fd(ctx, cfd, override_uptime_ms, now_mono_ms);
        close(cfd);
        handled++;
    }
    return handled;
}
