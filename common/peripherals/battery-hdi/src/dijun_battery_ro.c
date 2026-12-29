/* SPDX-License-Identifier: MIT */
/*
 * Pure Read-Only Battery sysfs parser for dijun (XRING O1).
 * Fixes hilog telemetry anomalies:
 *   - pluggedMaxCurrent == 0 -> multi-path USB/wireless fallback + 500000 uA SDP floor
 *   - pluggedMaxVoltage == 4980 (mV) -> auto-scaled to uV (4980000)
 *   - curAverage == 175 (mA) vs currNow == -177000 (uA) -> unit normalization + curNow fallback
 *   - chargeState == 1 @ capacity == 100 -> promotes Full / <=150mA taper to CHARGE_STATE_FULL (3)
 *   - Multi-path fallback: power_supply/battery -> power_supply/bms -> subpmic-battery
 */

#define _POSIX_C_SOURCE 200809L
#include "dijun_battery_ro.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_BATT_FAST_SETTLE_WINDOW_MS 15000LL
#define DIJUN_BATT_FAST_SETTLE_STEP_MS   1000LL
#define DIJUN_BATT_SETTLE_WINDOW_MS      30000LL
#define DIJUN_BATT_SETTLE_STEP_MS        5000LL
#define DIJUN_BATT_TELEM_TTL_MS     60000LL
#define DIJUN_BATT_FULL_CURR_MAX_UA 800000LL
#define DIJUN_BATT_MAX_POWER_MW     300000LL

typedef struct DijunRoPolicyState {
    int32_t cap_pct;
    int8_t  ui_norm;
    int8_t  bypass_active;
    int8_t  revchg_active;
    int32_t wireless_tx_status;
    int8_t  has_wireless_tx_status;
    int8_t  usb_not_charging_active;
    int8_t  charge_temp_limit_active;
    int8_t  bypass_ctrl_active;
    int8_t  typec_lpd_active;
    int8_t  typec_antiburn_active;
    uint64_t typec_alert_seq;
    int32_t adapter_max_w;
    int32_t adapter_vmax_mv;
    int32_t adapter_imax_ma;
    int32_t quick_charge_type;
    int8_t  pd_verified;
    int8_t  fg_authentic;
    int8_t  usb_online_state;
    int8_t  has_usb_online_state;
    int8_t  wls_online_state;
    int8_t  has_wls_online_state;
    char    real_type[32];
} DijunRoPolicyState;

typedef struct DijunRoPolicySig {
    int8_t   present;
    uint64_t ino;
    int64_t  size;
    int64_t  mtime_sec;
    int64_t  mtime_nsec;
    uint64_t content_hash;
} DijunRoPolicySig;

typedef struct DijunRoTelemCache {
    int8_t   valid;
    int8_t   force_refresh;
    int8_t   wired_online;
    int8_t   wls_online;
    int64_t  plug_since_ms;
    int64_t  last_refresh_ms;
    char     usb_type[48];
    int64_t  apdo_power_w;
    int64_t  sysfs_power_w;
    int64_t  sub_power_w;
    int64_t  sub_quick_type;
    int64_t  sub_authentic;
    int64_t  sub_pd_verified;
    int8_t   sysfs_pd_verified;
    int64_t  is_pd_adapter;
    int8_t   wls_vi_valid;
    int32_t  wls_vmax_uv;
    int32_t  wls_imax_ua;
    int8_t   bus_vi_valid;
    int32_t  bus_volt_uv;
    int32_t  bus_curr_ua;
    int8_t   fb_vi_valid;
    int32_t  fb_volt_uv;
    int32_t  fb_curr_ua;
    DijunRoPolicySig   pol_sig;
    DijunRoPolicyState pol_snap;
} DijunRoTelemCache;

static pthread_mutex_t g_cfg_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_sysroot[PATH_MAX] = "";
static char g_custom_batt_dir[256] = "";
static uint64_t g_cfg_gen = 0;
static uint64_t g_telem_gen = 0;
static int g_fg_ever_valid = 0;
static int32_t g_fg_last_valid_cap = 50;
static int32_t g_fg_last_valid_volt_uv = 0;
static int g_wired_was_online = 0;
static int32_t g_last_wired_power_w = 0;
static DijunRoTelemCache g_telem_cache;

#ifdef DIJUN_HOST_TEST
static int g_test_use_fake_clock = 0;
static int64_t g_test_fake_mono_ms = 0;
static DijunBatteryRoOpenHook g_test_open_hook = NULL;
static void *g_test_open_hook_user = NULL;

void dijun_battery_ro_test_set_mono_ms(int enable, int64_t mono_ms)
{
    pthread_mutex_lock(&g_cfg_mtx);
    g_test_use_fake_clock = enable ? 1 : 0;
    g_test_fake_mono_ms = mono_ms;
    pthread_mutex_unlock(&g_cfg_mtx);
}

void dijun_battery_ro_test_set_open_hook(DijunBatteryRoOpenHook hook, void *user)
{
    pthread_mutex_lock(&g_cfg_mtx);
    g_test_open_hook = hook;
    g_test_open_hook_user = user;
    pthread_mutex_unlock(&g_cfg_mtx);
}

static void ro_notify_open_hook(const char *path)
{
    DijunBatteryRoOpenHook hook = NULL;
    void *user = NULL;
    pthread_mutex_lock(&g_cfg_mtx);
    hook = g_test_open_hook;
    user = g_test_open_hook_user;
    pthread_mutex_unlock(&g_cfg_mtx);
    if (hook)
        hook(path, user);
}
#endif

static int64_t ro_now_mono_ms(void)
{
#ifdef DIJUN_HOST_TEST
    pthread_mutex_lock(&g_cfg_mtx);
    if (g_test_use_fake_clock) {
        int64_t v = g_test_fake_mono_ms;
        pthread_mutex_unlock(&g_cfg_mtx);
        return v;
    }
    pthread_mutex_unlock(&g_cfg_mtx);
#endif
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void ro_reset_state_locked(void)
{
    g_cfg_gen++;
    g_telem_gen++;
    g_fg_ever_valid = 0;
    g_fg_last_valid_cap = 50;
    g_fg_last_valid_volt_uv = 0;
    g_wired_was_online = 0;
    g_last_wired_power_w = 0;
    memset(&g_telem_cache, 0, sizeof(g_telem_cache));
}

void dijun_battery_ro_invalidate_telem_cache(int full_plug_reset)
{
    pthread_mutex_lock(&g_cfg_mtx);
    g_telem_gen++;
    if (full_plug_reset) {
        g_wired_was_online = 0;
        g_last_wired_power_w = 0;
        memset(&g_telem_cache, 0, sizeof(g_telem_cache));
    } else if (g_telem_cache.valid) {
        g_telem_cache.force_refresh = 1;
    }
    pthread_mutex_unlock(&g_cfg_mtx);
}

int dijun_battery_ro_is_unready_low_transient(int32_t raw_cap, int32_t voltage_uv,
                                              int8_t present, int cap_ok, int volt_ok)
{
    if (present == 0)
        return 0;
    if (raw_cap > 1)
        return 0;
    /* Block false low-capacity frame (capacity <= 1 && present == 1) when:
     *   1) capacity node is not readable yet, OR
     *   2) voltage_now has not published a valid Li-poly voltage (>= 3300 mV), OR
     *   3) voltage_now indicates a healthy cell (>= 3700 mV), physically inconsistent with <= 1% SOC.
     * Real depleted cells (voltage_uv in [3300000, 3699999] with readable capacity <= 1) pass through! */
    if (!cap_ok || !volt_ok || voltage_uv < DIJUN_BATT_VALID_VOLT_MIN_UV)
        return 1;
    if (voltage_uv >= DIJUN_BATT_LOW_SOC_VOLT_MAX_UV)
        return 1;
    return 0;
}

static int is_safe_subpath(const char *p)
{
    if (!p || p[0] == '\0')
        return 0;
    if (strstr(p, "//") != NULL)
        return 0;
    const char *s = p;
    while (*s != '\0') {
        if (*s == '/') {
            s++;
            if (*s == '\0')
                break;
        }
        const char *seg = s;
        while (*s != '\0' && *s != '/')
            s++;
        size_t len = (size_t)(s - seg);
        if ((len == 1 && seg[0] == '.') ||
            (len == 2 && seg[0] == '.' && seg[1] == '.')) {
            return 0;
        }
    }
    return 1;
}

void dijun_battery_ro_set_sysroot(const char *root_dir)
{
    pthread_mutex_lock(&g_cfg_mtx);
    if (!root_dir || root_dir[0] == '\0' || strcmp(root_dir, "/") == 0) {
        g_sysroot[0] = '\0';
    } else if (is_safe_subpath(root_dir)) {
        snprintf(g_sysroot, sizeof(g_sysroot), "%s", root_dir);
        size_t n = strlen(g_sysroot);
        while (n > 1 && g_sysroot[n - 1] == '/')
            g_sysroot[--n] = '\0';
    }
    ro_reset_state_locked();
    pthread_mutex_unlock(&g_cfg_mtx);
}

const char *dijun_battery_ro_get_sysroot(void)
{
    pthread_mutex_lock(&g_cfg_mtx);
    const char *res = (g_sysroot[0] != '\0') ? g_sysroot : "/";
    pthread_mutex_unlock(&g_cfg_mtx);
    return res;
}

void dijun_battery_ro_set_battery_dir(const char *rel_or_abs_dir)
{
    pthread_mutex_lock(&g_cfg_mtx);
    if (!rel_or_abs_dir || rel_or_abs_dir[0] == '\0') {
        g_custom_batt_dir[0] = '\0';
    } else if (is_safe_subpath(rel_or_abs_dir)) {
        const char *p = rel_or_abs_dir;
        if (strncmp(p, "/sys/", 5) == 0)
            p += 5;
        else if (strncmp(p, "sys/", 4) == 0)
            p += 4;
        if (strncmp(p, "class/power_supply/", 19) == 0) {
            snprintf(g_custom_batt_dir, sizeof(g_custom_batt_dir), "%s", p);
            size_t n = strlen(g_custom_batt_dir);
            while (n > 1 && g_custom_batt_dir[n - 1] == '/')
                g_custom_batt_dir[--n] = '\0';
        }
    }
    ro_reset_state_locked();
    pthread_mutex_unlock(&g_cfg_mtx);
}

static int ro_read_rel_str_ex(const char *rel_under_sys, char *buf, size_t cap, int reject_trunc)
{
    if (!rel_under_sys || !buf || cap < 2 || !is_safe_subpath(rel_under_sys))
        return -EINVAL;

    char root_copy[PATH_MAX];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(root_copy, sizeof(root_copy), "%s", g_sysroot);
    pthread_mutex_unlock(&g_cfg_mtx);

    char path[PATH_MAX];
    size_t rlen = strlen(root_copy);
    size_t ulen = strlen(rel_under_sys);
    if (rlen == 0) {
        if (5U + ulen >= sizeof(path))
            return -ENAMETOOLONG;
        memcpy(path, "/sys/", 5U);
        memcpy(path + 5U, rel_under_sys, ulen + 1U);
    } else {
        if (rlen + 5U + ulen >= sizeof(path))
            return -ENAMETOOLONG;
        memcpy(path, root_copy, rlen);
        memcpy(path + rlen, "/sys/", 5U);
        memcpy(path + rlen + 5U, rel_under_sys, ulen + 1U);
    }

#ifdef DIJUN_HOST_TEST
    ro_notify_open_hook(rel_under_sys);
#endif
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        return -saved;
    }
    if (S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode) || S_ISSOCK(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t r = read(fd, buf + total, cap - 1 - total);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int saved = errno;
            close(fd);
            return -saved;
        }
        if (r == 0)
            break;
        total += (size_t)r;
    }
    if (reject_trunc && total + 1 == cap) {
        char extra = 0;
        for (;;) {
            ssize_t er = read(fd, &extra, 1);
            if (er < 0 && errno == EINTR)
                continue;
            if (er != 0) {
                int saved = (er < 0) ? errno : EOVERFLOW;
                close(fd);
                return -saved;
            }
            break;
        }
    }
    close(fd);

    if (total > 0 && memchr(buf, '\0', total) != NULL)
        return -EINVAL;

    buf[total] = '\0';
    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r' ||
                         buf[total - 1] == ' ' || buf[total - 1] == '\t')) {
        buf[--total] = '\0';
    }
    char *start = buf;
    while (*start == ' ' || *start == '\t')
        start++;
    if (start != buf)
        memmove(buf, start, strlen(start) + 1);

    return (buf[0] != '\0') ? 0 : -ENODATA;
}

static int ro_read_rel_str(const char *rel_under_sys, char *buf, size_t cap)
{
    return ro_read_rel_str_ex(rel_under_sys, buf, cap, 0);
}

static int parse_bool_str(const char *s, int *out_val)
{
    if (!s || !out_val)
        return -EINVAL;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n' || *s == '\v' || *s == '\f')
        s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n' ||
                       s[len - 1] == '\v' || s[len - 1] == '\f')) {
        len--;
    }
    if (len == 1) {
        if (s[0] == '1') {
            *out_val = 1;
            return 0;
        }
        if (s[0] == '0') {
            *out_val = 0;
            return 0;
        }
        return -EINVAL;
    }
    if (len == 4 &&
        tolower((unsigned char)s[0]) == 't' &&
        tolower((unsigned char)s[1]) == 'r' &&
        tolower((unsigned char)s[2]) == 'u' &&
        tolower((unsigned char)s[3]) == 'e') {
        *out_val = 1;
        return 0;
    }
    if (len == 5 &&
        tolower((unsigned char)s[0]) == 'f' &&
        tolower((unsigned char)s[1]) == 'a' &&
        tolower((unsigned char)s[2]) == 'l' &&
        tolower((unsigned char)s[3]) == 's' &&
        tolower((unsigned char)s[4]) == 'e') {
        *out_val = 0;
        return 0;
    }
    return -EINVAL;
}

#ifdef DIJUN_HOST_TEST
int dijun_battery_ro_test_parse_bool_str(const char *s, int *out_val)
{
    return parse_bool_str(s, out_val);
}
#endif

static int ro_read_rel_bool(const char *rel_under_sys, int *out_val)
{
    char buf[64];
    int rc = ro_read_rel_str_ex(rel_under_sys, buf, sizeof(buf), 1);
    if (rc != 0)
        return rc;
    return parse_bool_str(buf, out_val);
}

static int ro_read_rel_i64(const char *rel_under_sys, int64_t *out)
{
    char buf[96];
    int rc = ro_read_rel_str_ex(rel_under_sys, buf, sizeof(buf), 1);
    if (rc != 0)
        return rc;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0')
        return -EINVAL;
    *out = (int64_t)v;
    return 0;
}

static int ro_read_first_i64(const char *const *rels, size_t count, int64_t *out)
{
    for (size_t i = 0; i < count; i++) {
        if (rels[i] && ro_read_rel_i64(rels[i], out) == 0)
            return 0;
    }
    return -ENOENT;
}

static int ro_read_first_positive_i64(const char *const *rels, size_t count, int64_t *out)
{
    for (size_t i = 0; i < count; i++) {
        int64_t tmp = 0;
        if (rels[i] && ro_read_rel_i64(rels[i], &tmp) == 0 && tmp > 0) {
            *out = tmp;
            return 0;
        }
    }
    return -ENOENT;
}

static int ro_read_first_nonneg_i64(const char *const *rels, size_t count, int64_t *out)
{
    for (size_t i = 0; i < count; i++) {
        int64_t tmp = 0;
        if (rels[i] && ro_read_rel_i64(rels[i], &tmp) == 0 && tmp >= 0) {
            *out = tmp;
            return 0;
        }
    }
    return -ENOENT;
}

/* Strictly parse first unsigned decimal percentage (1..100) from a regular sysfs node
 * (O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC + S_ISREG; rejects truncation, NUL, signs). */
static int ro_read_first_pct_strict(const char *rel_under_sys, int32_t *out_pct)
{
    if (!rel_under_sys || !out_pct || !is_safe_subpath(rel_under_sys))
        return -EINVAL;

    char root_copy[PATH_MAX];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(root_copy, sizeof(root_copy), "%s", g_sysroot);
    pthread_mutex_unlock(&g_cfg_mtx);

    char path[PATH_MAX];
    size_t rlen = strlen(root_copy);
    size_t ulen = strlen(rel_under_sys);
    if (rlen == 0) {
        if (5U + ulen >= sizeof(path))
            return -ENAMETOOLONG;
        memcpy(path, "/sys/", 5U);
        memcpy(path + 5U, rel_under_sys, ulen + 1U);
    } else {
        if (rlen + 5U + ulen >= sizeof(path))
            return -ENAMETOOLONG;
        memcpy(path, root_copy, rlen);
        memcpy(path + rlen, "/sys/", 5U);
        memcpy(path + rlen + 5U, rel_under_sys, ulen + 1U);
    }

#ifdef DIJUN_HOST_TEST
    ro_notify_open_hook(rel_under_sys);
#endif
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    char buf[128];
    size_t got = 0;
    int truncated = 0;
    for (;;) {
        if (got >= sizeof(buf)) {
            truncated = 1;
            break;
        }
        ssize_t r = read(fd, buf + got, sizeof(buf) - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -errno;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    if (truncated || got == 0 || memchr(buf, '\0', got) != NULL)
        return -EINVAL;

    char zbuf[129];
    memcpy(zbuf, buf, got);
    zbuf[got] = '\0';
    const char *p = zbuf;
    while (*p == ' ' || *p == '\t')
        ++p;
    if (!isdigit((unsigned char)*p))
        return -EINVAL;
    char *endp = NULL;
    errno = 0;
    unsigned long v = strtoul(p, &endp, 10);
    if (errno != 0 || endp == p || (*endp != '\0' && !isspace((unsigned char)*endp)) ||
        v < 1UL || v > 100UL)
        return -ERANGE;
    *out_pct = (int32_t)v;
    return 0;
}

static int32_t clamp_i32(int64_t v)
{
    if (v > INT32_MAX) return INT32_MAX;
    if (v < INT32_MIN) return INT32_MIN;
    return (int32_t)v;
}

static int64_t llabs64(int64_t v)
{
    if (v == INT64_MIN)
        return INT64_MAX;
    return (v < 0) ? -v : v;
}

static int eq_ci(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int32_t parse_health_str(const char *s)
{
    if (eq_ci(s, "Good")) return 1;
    if (eq_ci(s, "Overheat")) return 2;
    if (eq_ci(s, "Over voltage")) return 3;
    if (eq_ci(s, "Cold")) return 4;
    if (eq_ci(s, "Dead")) return 5;
    if (eq_ci(s, "Unspecified failure") || eq_ci(s, "Safety timer expire")) return 6;
    return 0;
}

static int32_t parse_status_str(const char *s)
{
    if (eq_ci(s, "Charging")) return 1;
    if (eq_ci(s, "Discharging") || eq_ci(s, "Not charging")) return 2;
    if (eq_ci(s, "Full")) return 3;
    return 0;
}

static int32_t scale_mv_to_uv(int64_t raw)
{
    if (raw <= 0) return 0;
    if (raw <= 30000) raw *= 1000;
    return clamp_i32(raw);
}

static int is_pps_type_str(const char *t)
{
    return t && (eq_ci(t, "PD_PPS") || eq_ci(t, "USB_PD_PPS") || eq_ci(t, "PPS"));
}

static int is_pd_type_str(const char *t)
{
    return is_pps_type_str(t) ||
           (t && (eq_ci(t, "USB_PD") || eq_ci(t, "USB_PD_DRP") || eq_ci(t, "PD")));
}

static int is_wired_only_type_str(const char *t)
{
    return is_pd_type_str(t) ||
           (t && (eq_ci(t, "USB") || eq_ci(t, "USB_SDP") || eq_ci(t, "USB_DCP") ||
                  eq_ci(t, "USB_CDP") || eq_ci(t, "USB_FLOAT") || eq_ci(t, "USB_HVDCP") ||
                  eq_ci(t, "USB_HVDCP_3") || eq_ci(t, "USB_HVDCP_3P5") ||
                  eq_ci(t, "HVDCP") || eq_ci(t, "DCP") || eq_ci(t, "SDP") ||
                  eq_ci(t, "CDP") || eq_ci(t, "QC2") || eq_ci(t, "QC3") ||
                  eq_ci(t, "QC3_PLUS")));
}

static uint64_t fnv1a_64(const char *data, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)(unsigned char)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int policy_adapter_spec_equal(const DijunRoPolicyState *a, const DijunRoPolicyState *b)
{
    return a->adapter_max_w == b->adapter_max_w &&
           a->adapter_vmax_mv == b->adapter_vmax_mv &&
           a->adapter_imax_ma == b->adapter_imax_ma &&
           a->quick_charge_type == b->quick_charge_type &&
           a->pd_verified == b->pd_verified &&
           a->fg_authentic == b->fg_authentic &&
           strcmp(a->real_type, b->real_type) == 0;
}

static int policy_core_equal(const DijunRoPolicyState *a, const DijunRoPolicyState *b)
{
    return a->cap_pct == b->cap_pct &&
           a->ui_norm == b->ui_norm &&
           a->bypass_active == b->bypass_active &&
           a->revchg_active == b->revchg_active &&
           a->wireless_tx_status == b->wireless_tx_status &&
           a->has_wireless_tx_status == b->has_wireless_tx_status &&
           a->usb_not_charging_active == b->usb_not_charging_active &&
           a->charge_temp_limit_active == b->charge_temp_limit_active &&
           a->bypass_ctrl_active == b->bypass_ctrl_active &&
           a->typec_lpd_active == b->typec_lpd_active &&
           a->typec_antiburn_active == b->typec_antiburn_active &&
           a->typec_alert_seq == b->typec_alert_seq &&
           policy_adapter_spec_equal(a, b);
}

static int policy_sig_touched_or_changed(const DijunRoPolicySig *prev_sig,
                                         const DijunRoPolicyState *prev_pol,
                                         const DijunRoPolicySig *cur_sig,
                                         const DijunRoPolicyState *cur_pol)
{
    if (prev_sig->present != cur_sig->present)
        return 1;
    if (!cur_sig->present)
        return 0;
    if (!policy_core_equal(prev_pol, cur_pol))
        return 1;
    /* Explicit touch / atomic rewrite with identical content refreshes cache, while
     * volatile voltage/temp-only updates (same policy fields, different hash) do not bust it. */
    if (prev_sig->content_hash == cur_sig->content_hash &&
        (prev_sig->ino != cur_sig->ino ||
         prev_sig->mtime_sec != cur_sig->mtime_sec ||
         prev_sig->mtime_nsec != cur_sig->mtime_nsec)) {
        return 1;
    }
    return 0;
}

static int parse_line_i64_strict(const char *s, size_t len, int64_t *out)
{
    if (!s || !out)
        return -EINVAL;
    while (len > 0 && (*s == ' ' || *s == '\t')) {
        s++;
        len--;
    }
    while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (len == 0 || len >= 48U)
        return -EINVAL;
    char tmp[48];
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    char *end = NULL;
    errno = 0;
    long long v = strtoll(tmp, &end, 10);
    if (errno != 0 || end == tmp || *end != '\0')
        return -EINVAL;
    *out = (int64_t)v;
    return 0;
}

static int ro_read_data_policy_state(DijunRoPolicyState *out_pol, DijunRoPolicySig *out_sig)
{
    memset(out_pol, 0, sizeof(*out_pol));
    out_pol->cap_pct = 100;
    if (out_sig)
        memset(out_sig, 0, sizeof(*out_sig));

    char root_copy[PATH_MAX];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(root_copy, sizeof(root_copy), "%s", g_sysroot);
    pthread_mutex_unlock(&g_cfg_mtx);

    static const char kPolicyRel[] = "/data/vendor/dijun/charge_policy.state";
    const size_t kPolicyRelLen = sizeof(kPolicyRel) - 1U;
    char path[PATH_MAX];
    size_t rlen = strlen(root_copy);
    if (rlen == 0) {
        memcpy(path, kPolicyRel, kPolicyRelLen + 1U);
    } else {
        if (rlen + kPolicyRelLen >= sizeof(path))
            return -ENAMETOOLONG;
        memcpy(path, root_copy, rlen);
        memcpy(path + rlen, kPolicyRel, kPolicyRelLen + 1U);
    }

#ifdef DIJUN_HOST_TEST
    ro_notify_open_hook("data/vendor/dijun/charge_policy.state");
#endif
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    struct stat pst;
    if (fstat(fd, &pst) != 0 || !S_ISREG(pst.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    char buf[2048];
    if (pst.st_size == 0) {
        close(fd);
        return -ENODATA;
    }
    if (pst.st_size < 0 || (uint64_t)pst.st_size >= sizeof(buf)) {
        close(fd);
        return -EFBIG;
    }
    size_t r = 0;
    while (r + 1 < sizeof(buf)) {
        ssize_t nrd = read(fd, buf + r, sizeof(buf) - 1 - r);
        if (nrd < 0) {
            if (errno == EINTR)
                continue;
            int saved = errno;
            close(fd);
            return -saved;
        }
        if (nrd == 0)
            break;
        r += (size_t)nrd;
    }
    if (r + 1 == sizeof(buf)) {
        char extra = 0;
        for (;;) {
            ssize_t en = read(fd, &extra, 1);
            if (en < 0 && errno == EINTR)
                continue;
            if (en != 0) {
                int saved = (en < 0) ? errno : EFBIG;
                close(fd);
                return -saved;
            }
            break;
        }
    }
    close(fd);
    if (r == 0)
        return -ENODATA;
    if (memchr(buf, '\0', r) != NULL)
        return -EINVAL;
    buf[r] = '\0';

    if (out_sig) {
        out_sig->present = 1;
        out_sig->ino = (uint64_t)pst.st_ino;
        out_sig->size = (int64_t)pst.st_size;
        out_sig->mtime_sec = (int64_t)pst.st_mtim.tv_sec;
        out_sig->mtime_nsec = (int64_t)pst.st_mtim.tv_nsec;
        out_sig->content_hash = fnv1a_64(buf, r);
    }

    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (!*p)
            break;
        const char *line_end = strchr(p, '\n');
        size_t len = line_end ? (size_t)(line_end - p) : strlen(p);
        int64_t pv = 0;
        if (len > 8 && strncmp(p, "cap_pct=", 8) == 0) {
            if (parse_line_i64_strict(p + 8, len - 8, &pv) == 0 && pv >= 50 && pv <= 100)
                out_pol->cap_pct = (int32_t)pv;
        } else if (len > 13 && strncmp(p, "ui_normalize=", 13) == 0) {
            if (parse_line_i64_strict(p + 13, len - 13, &pv) == 0)
                out_pol->ui_norm = (pv != 0LL) ? 1 : 0;
        } else if (len > 14 && strncmp(p, "bypass_active=", 14) == 0) {
            if (parse_line_i64_strict(p + 14, len - 14, &pv) == 0)
                out_pol->bypass_active = (pv != 0LL) ? 1 : 0;
        } else if (len > 14 && strncmp(p, "revchg_active=", 14) == 0) {
            if (parse_line_i64_strict(p + 14, len - 14, &pv) == 0)
                out_pol->revchg_active = (pv != 0LL) ? 1 : 0;
        } else if (len > 19 && strncmp(p, "wireless_tx_status=", 19) == 0) {
            if (parse_line_i64_strict(p + 19, len - 19, &pv) == 0 &&
                (pv == 0LL || pv == 1LL || pv == 2LL || pv == 19LL)) {
                out_pol->wireless_tx_status = (int32_t)pv;
                out_pol->has_wireless_tx_status = 1;
            }
        } else if (len > 17 && strncmp(p, "usb_not_charging=", 17) == 0) {
            out_pol->usb_not_charging_active =
                (len - 17 >= 9 && strncmp(p + 17, "STOP_SINK", 9) == 0) ? 1 : 0;
        } else if (len > 18 && strncmp(p, "charge_temp_limit=", 18) == 0) {
            if (parse_line_i64_strict(p + 18, len - 18, &pv) == 0)
                out_pol->charge_temp_limit_active = (pv != 0LL) ? 1 : 0;
        } else if (len > 12 && strncmp(p, "bypass_ctrl=", 12) == 0) {
            if (parse_line_i64_strict(p + 12, len - 12, &pv) == 0)
                out_pol->bypass_ctrl_active = (pv != 0LL) ? 1 : 0;
        } else if (len > 17 && strncmp(p, "typec_lpd_active=", 17) == 0) {
            if (parse_line_i64_strict(p + 17, len - 17, &pv) == 0)
                out_pol->typec_lpd_active = (pv != 0LL) ? 1 : 0;
        } else if (len > 22 && strncmp(p, "typec_antiburn_active=", 22) == 0) {
            if (parse_line_i64_strict(p + 22, len - 22, &pv) == 0)
                out_pol->typec_antiburn_active = (pv != 0LL) ? 1 : 0;
        } else if (len > 16 && strncmp(p, "typec_alert_seq=", 16) == 0) {
            if (parse_line_i64_strict(p + 16, len - 16, &pv) == 0 && pv >= 0LL)
                out_pol->typec_alert_seq = (uint64_t)pv;
        } else if (len > 14 && strncmp(p, "adapter_max_w=", 14) == 0) {
            if (parse_line_i64_strict(p + 14, len - 14, &pv) == 0 && pv > 0 && pv <= 240)
                out_pol->adapter_max_w = (int32_t)pv;
        } else if (len > 16 && strncmp(p, "adapter_vmax_mv=", 16) == 0) {
            if (parse_line_i64_strict(p + 16, len - 16, &pv) == 0 && pv > 0 && pv <= 30000)
                out_pol->adapter_vmax_mv = (int32_t)pv;
        } else if (len > 16 && strncmp(p, "adapter_imax_ma=", 16) == 0) {
            if (parse_line_i64_strict(p + 16, len - 16, &pv) == 0 && pv > 0 && pv <= 20000)
                out_pol->adapter_imax_ma = (int32_t)pv;
        } else if (len > 18 && strncmp(p, "quick_charge_type=", 18) == 0) {
            if (parse_line_i64_strict(p + 18, len - 18, &pv) == 0 && pv >= 0 && pv <= 16)
                out_pol->quick_charge_type = (int32_t)pv;
        } else if (len > 12 && strncmp(p, "pd_verified=", 12) == 0) {
            if (parse_line_i64_strict(p + 12, len - 12, &pv) == 0)
                out_pol->pd_verified = (pv > 0LL) ? 1 : 0;
        } else if (len > 13 && strncmp(p, "fg_authentic=", 13) == 0) {
            if (parse_line_i64_strict(p + 13, len - 13, &pv) == 0)
                out_pol->fg_authentic = (pv > 0LL) ? 1 : 0;
        } else if (len > 10 && strncmp(p, "real_type=", 10) == 0) {
            const char *vs = p + 10;
            size_t vlen = len - 10;
            while (vlen > 0 && (*vs == ' ' || *vs == '\t')) {
                vs++;
                vlen--;
            }
            while (vlen > 0 && (vs[vlen - 1] == '\r' || vs[vlen - 1] == ' ' || vs[vlen - 1] == '\t'))
                vlen--;
            if (vlen > 0 && vlen < sizeof(out_pol->real_type)) {
                memcpy(out_pol->real_type, vs, vlen);
                out_pol->real_type[vlen] = '\0';
                if (eq_ci(out_pol->real_type, "none") || eq_ci(out_pol->real_type, "Unknown"))
                    out_pol->real_type[0] = '\0';
            }
        } else if (len > 17 && strncmp(p, "usb_online_state=", 17) == 0) {
            if (parse_line_i64_strict(p + 17, len - 17, &pv) == 0 && pv >= -1LL && pv <= 2LL) {
                out_pol->usb_online_state = (int8_t)pv;
                out_pol->has_usb_online_state = 1;
            }
        } else if (len > 17 && strncmp(p, "wls_online_state=", 17) == 0) {
            if (parse_line_i64_strict(p + 17, len - 17, &pv) == 0 && pv >= -1LL && pv <= 2LL) {
                out_pol->wls_online_state = (int8_t)pv;
                out_pol->has_wls_online_state = 1;
            }
        }
        p += len;
        if (line_end)
            p++;
    }
    return 0;
}

static int32_t clamp_soc_decimal_to_ui_cap(int64_t dec, int32_t ui_cap)
{
    if (ui_cap <= 0)
        return 0;
    if (ui_cap >= 100)
        return 10000;
    const int64_t lo = (int64_t)ui_cap * 100LL;
    const int64_t hi = lo + 99LL;
    if (dec < lo)
        dec = lo;
    if (dec > hi)
        dec = hi;
    return (int32_t)dec;
}

static int32_t compute_soc_decimal_10000(int32_t ui_cap, int32_t raw_cap,
                                         int32_t cap_pct, int8_t ui_norm,
                                         int64_t charge_counter_uah, int cnt_ok,
                                         int64_t full_uah,
                                         int64_t hw_soc_dec, int hw_soc_dec_ok,
                                         int64_t hw_cap_raw, int hw_cap_raw_ok)
{
    if (ui_cap <= 0)
        return 0;
    if (ui_cap >= 100)
        return 10000;

    int64_t phys_dec = (int64_t)raw_cap * 100LL;
    if (raw_cap <= 0) {
        phys_dec = 0;
    } else if (raw_cap >= 100) {
        phys_dec = 10000;
    } else {
        int have_phys = 0;
        if (hw_soc_dec_ok && hw_soc_dec >= 0) {
            if (hw_soc_dec <= 99) {
                /* Xiaomi/QCOM fuelgauge fractional part 0..99 (e.g., 25 -> .25%) */
                phys_dec = (int64_t)raw_cap * 100LL + hw_soc_dec;
                have_phys = 1;
            } else if (hw_soc_dec <= 10000) {
                /* Full 0..10000 scaled reading: accept when consistent with raw_cap */
                int64_t expected = (int64_t)raw_cap * 100LL;
                if (llabs64(hw_soc_dec - expected) <= 200LL) {
                    phys_dec = hw_soc_dec;
                    have_phys = 1;
                }
            }
        }
        if (!have_phys && hw_cap_raw_ok && hw_cap_raw >= 0 && hw_cap_raw <= 10000) {
            int64_t expected = (int64_t)raw_cap * 100LL;
            if (llabs64(hw_cap_raw - expected) <= 200LL) {
                phys_dec = hw_cap_raw;
                have_phys = 1;
            }
        }
        if (!have_phys && cnt_ok && full_uah > 0 && charge_counter_uah > 0) {
            int64_t num = charge_counter_uah;
            int64_t den = full_uah;
            if (num > INT64_MAX / 10000LL) {
                num >>= 14;
                den >>= 14;
            }
            if (den > 0) {
                phys_dec = (num * 10000LL) / den;
                have_phys = 1;
            }
        }
        if (have_phys) {
            phys_dec = clamp_soc_decimal_to_ui_cap(phys_dec, raw_cap);
        }
    }

    int64_t out_dec = phys_dec;
    if (ui_norm && cap_pct >= 50 && cap_pct < 100) {
        if (raw_cap >= cap_pct) {
            out_dec = 10000;
        } else {
            out_dec = (phys_dec * 100LL) / (int64_t)cap_pct;
        }
    }
    return clamp_soc_decimal_to_ui_cap(out_dec, ui_cap);
}

static int32_t normalize_ui_capacity(int32_t raw_soc, int32_t cap_pct, int8_t ui_norm)
{
    if (raw_soc < 0) raw_soc = 0;
    if (raw_soc > 100) raw_soc = 100;
    if (!ui_norm || cap_pct < 50 || cap_pct >= 100)
        return raw_soc;
    if (raw_soc >= cap_pct)
        return 100;
    int32_t norm = (raw_soc * 100 + (cap_pct / 2)) / cap_pct;
    if (norm < 0) norm = 0;
    if (norm > 100) norm = 100;
    return norm;
}

static int32_t scale_ma_to_ua_positive(int64_t raw)
{
    if (raw <= 0) return 0;
    if (raw <= 20000) raw *= 1000;
    return clamp_i32(raw);
}

static void ro_read_usb_type_str(char *out_buf, size_t cap)
{
    static const char *const type_rels[] = {
        "class/xm_power/charger/charger_common/real_type",
        "class/subpmic-battery/real_type",
        "class/power_supply/usb/real_type",
        "class/power_supply/usb/type",
    };
    out_buf[0] = '\0';
    for (size_t ti = 0; ti < 4; ++ti) {
        char cand[48] = {0};
        if (ro_read_rel_str(type_rels[ti], cand, sizeof(cand)) == 0 &&
            cand[0] != '\0' && !eq_ci(cand, "Unknown") && !eq_ci(cand, "none")) {
            snprintf(out_buf, cap, "%s", cand);
            return;
        }
    }
}

static void ro_fill_nominal_fast_vi(int32_t display_power_mw, int32_t adapter_vmax_mv,
                                    int32_t *out_volt_uv, int32_t *out_curr_ua)
{
    int64_t eff_mw = (int64_t)display_power_mw;
    if (eff_mw < 0)
        eff_mw = 0;
    if (eff_mw > DIJUN_BATT_MAX_POWER_MW)
        eff_mw = DIJUN_BATT_MAX_POWER_MW;

    int32_t nom_v_uv = 9000000;
    if (adapter_vmax_mv >= 9000) {
        nom_v_uv = clamp_i32((int64_t)adapter_vmax_mv * 1000LL);
    } else if (eff_mw >= 45000) {
        nom_v_uv = 20000000;
    } else if (eff_mw >= 27000) {
        nom_v_uv = 11000000;
    }
    if (nom_v_uv <= 0)
        nom_v_uv = 9000000;
    *out_volt_uv = nom_v_uv;
    *out_curr_ua = clamp_i32((eff_mw * 1000000000LL) / (int64_t)nom_v_uv);
}

int dijun_battery_ro_sample(DijunBatteryRoSnapshot *out)
{
    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));

    char custom_dir[256];
    uint64_t cfg_gen = 0;
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(custom_dir, sizeof(custom_dir), "%s", g_custom_batt_dir);
    cfg_gen = g_cfg_gen;
    pthread_mutex_unlock(&g_cfg_mtx);

    char c_cap[300] = {0}, c_volt[300] = {0}, c_temp[300] = {0}, c_hlth[300] = {0};
    char c_stat[300] = {0}, c_pres[300] = {0}, c_tech[300] = {0};
    char c_cnt[300] = {0}, c_full[300] = {0}, c_des[300] = {0}, c_cyc[300] = {0};
    char c_cavg[300] = {0}, c_cnow[300] = {0};
    char c_socdec[300] = {0}, c_capraw[300] = {0};

    if (custom_dir[0] != '\0') {
        snprintf(c_cap,  sizeof(c_cap),  "%s/capacity", custom_dir);
        snprintf(c_volt, sizeof(c_volt), "%s/voltage_now", custom_dir);
        snprintf(c_temp, sizeof(c_temp), "%s/temp", custom_dir);
        snprintf(c_hlth, sizeof(c_hlth), "%s/health", custom_dir);
        snprintf(c_stat, sizeof(c_stat), "%s/status", custom_dir);
        snprintf(c_pres, sizeof(c_pres), "%s/present", custom_dir);
        snprintf(c_tech, sizeof(c_tech), "%s/technology", custom_dir);
        snprintf(c_cnt,  sizeof(c_cnt),  "%s/charge_counter", custom_dir);
        snprintf(c_full, sizeof(c_full), "%s/charge_full", custom_dir);
        snprintf(c_des,  sizeof(c_des),  "%s/charge_full_design", custom_dir);
        snprintf(c_cyc,  sizeof(c_cyc),  "%s/cycle_count", custom_dir);
        snprintf(c_cavg, sizeof(c_cavg), "%s/current_avg", custom_dir);
        snprintf(c_cnow, sizeof(c_cnow), "%s/current_now", custom_dir);
        snprintf(c_socdec, sizeof(c_socdec), "%s/soc_decimal", custom_dir);
        snprintf(c_capraw, sizeof(c_capraw), "%s/capacity_raw", custom_dir);
    }

    const char *cap_paths[] = { c_cap[0] ? c_cap : NULL, "class/power_supply/battery/capacity", "class/power_supply/bms/capacity" };
    int64_t val = 0;
    int cap_ok = (ro_read_first_i64(cap_paths, 3, &val) == 0);
    if (cap_ok) {
        if (val < 0) val = 0;
        if (val > 100) val = 100;
        out->capacity = (int32_t)val;
    } else {
        out->capacity = 50;
    }

    const char *volt_paths[] = { c_volt[0] ? c_volt : NULL, "class/power_supply/battery/voltage_now", "class/power_supply/bms/voltage_now" };
    int volt_ok = (ro_read_first_i64(volt_paths, 3, &val) == 0);
    if (volt_ok) {
        out->voltage_uv = scale_mv_to_uv(val);
    }

    const char *temp_paths[] = { c_temp[0] ? c_temp : NULL, "class/power_supply/battery/temp", "class/power_supply/bms/temp" };
    if (ro_read_first_i64(temp_paths, 3, &val) == 0) {
        out->temperature_tenth_c = clamp_i32(val);
    } else {
        out->temperature_tenth_c = 250;
    }

    char sbuf[64] = {0};
    if ((c_hlth[0] && ro_read_rel_str(c_hlth, sbuf, sizeof(sbuf)) == 0) ||
        ro_read_rel_str("class/power_supply/battery/health", sbuf, sizeof(sbuf)) == 0 ||
        ro_read_rel_str("class/power_supply/bms/health", sbuf, sizeof(sbuf)) == 0) {
        out->health_state = parse_health_str(sbuf);
    } else {
        out->health_state = 1; /* Good fallback when node readable=no */
    }

    const char *pres_paths[] = { c_pres[0] ? c_pres : NULL, "class/power_supply/battery/present", "class/power_supply/bms/present" };
    if (ro_read_first_i64(pres_paths, 3, &val) == 0) {
        out->present = (int8_t)(val ? 1 : 0);
    } else {
        out->present = 1;
    }

    /* baseline-R7 (FINDING-W49D-LIVE-01 source guard):
     * Never emit capacity <= 1 && present == 1 before mca_fuelgauge publishes a valid
     * capacity > 0 or valid depleted voltage (>= 3300 mV && < 3700 mV). */
    if (dijun_battery_ro_is_unready_low_transient(out->capacity, out->voltage_uv,
                                                  out->present, cap_ok, volt_ok)) {
        out->fg_unready = 1;
        pthread_mutex_lock(&g_cfg_mtx);
        if (g_fg_ever_valid) {
            out->capacity = g_fg_last_valid_cap;
            if (!volt_ok || out->voltage_uv < DIJUN_BATT_VALID_VOLT_MIN_UV)
                out->voltage_uv = g_fg_last_valid_volt_uv;
        } else {
            out->present = 0;
            out->capacity = 50;
        }
        pthread_mutex_unlock(&g_cfg_mtx);
    } else {
        out->fg_unready = 0;
        if (cap_ok && out->capacity > 1) {
            pthread_mutex_lock(&g_cfg_mtx);
            if (cfg_gen == g_cfg_gen) {
                g_fg_ever_valid = 1;
                g_fg_last_valid_cap = out->capacity;
                if (volt_ok && out->voltage_uv >= DIJUN_BATT_VALID_VOLT_MIN_UV)
                    g_fg_last_valid_volt_uv = out->voltage_uv;
            }
            pthread_mutex_unlock(&g_cfg_mtx);
        }
    }

    if ((c_tech[0] && ro_read_rel_str(c_tech, out->technology, sizeof(out->technology)) == 0) ||
        ro_read_rel_str("class/power_supply/battery/technology", out->technology, sizeof(out->technology)) == 0 ||
        ro_read_rel_str("class/power_supply/bms/technology", out->technology, sizeof(out->technology)) == 0) {
        /* read ok */
    } else {
        snprintf(out->technology, sizeof(out->technology), "Li-poly");
    }

    /* Read-only policy snapshot first so negotiated adapter power & bypass state inform telemetry */
    DijunRoPolicyState pol;
    DijunRoPolicySig pol_sig;
    const int pol_ok = (ro_read_data_policy_state(&pol, &pol_sig) == 0);

    /* Plugged type: strictly gate wired protocols by usb/ac online and handle wireless */
    int64_t usb_online = 0, ac_online = 0, wls_online = 0;
    (void)ro_read_rel_i64("class/power_supply/usb/online", &usb_online);
    (void)ro_read_rel_i64("class/power_supply/ac/online", &ac_online);
    (void)ro_read_rel_i64("class/power_supply/wireless/online", &wls_online);

    const int8_t wired_online = (usb_online > 0 || ac_online > 0) ? 1 : 0;
    const int8_t wls_online_b = (wls_online > 0) ? 1 : 0;
    const int wls_only = (wls_online_b && !wired_online);
    const int pol_wls_ok = (pol_ok && !is_wired_only_type_str(pol.real_type) &&
                            !pol.pd_verified &&
                            !(pol.has_wls_online_state && pol.wls_online_state <= 0) &&
                            !(pol.has_usb_online_state && pol.usb_online_state > 0));
    const int pol_src_ok = wls_only ? pol_wls_ok : pol_ok;
    int in_settle_outer = 0;
    char usb_type[48] = {0};
    int64_t apdo_power_w = 0;
    int64_t sub_power_w = 0;
    int64_t sub_quick_type = 0;
    int64_t sub_authentic = 0;
    int64_t sub_pd_verified = 0;
    int64_t is_pd_adapter = 0;

    DijunRoTelemCache cache;
    uint64_t telem_gen = 0;
    int cache_dirty = 0;
    pthread_mutex_lock(&g_cfg_mtx);
    cache = g_telem_cache;
    telem_gen = g_telem_gen;
    pthread_mutex_unlock(&g_cfg_mtx);

    if (wired_online || wls_online_b) {
        const int64_t now_ms = ro_now_mono_ms();
        const int is_plug_edge = (!cache.valid ||
                                  cache.wired_online != wired_online ||
                                  cache.wls_online != wls_online_b);
        const int clock_rewound = (cache.valid &&
                                   (now_ms < cache.last_refresh_ms ||
                                    now_ms < cache.plug_since_ms));
        const int64_t plug_since_ms = (is_plug_edge || clock_rewound) ? now_ms : cache.plug_since_ms;
        const uint64_t since_plug_ms = (uint64_t)now_ms - (uint64_t)plug_since_ms;
        const uint64_t age_ms = (is_plug_edge || clock_rewound)
                                    ? (uint64_t)DIJUN_BATT_TELEM_TTL_MS
                                    : ((uint64_t)now_ms - (uint64_t)cache.last_refresh_ms);
        const int in_fast_settle = (since_plug_ms <= (uint64_t)DIJUN_BATT_FAST_SETTLE_WINDOW_MS);
        const int in_settle = (since_plug_ms <= (uint64_t)DIJUN_BATT_SETTLE_WINDOW_MS);
        const uint64_t settle_step_ms = in_fast_settle
                                            ? (uint64_t)DIJUN_BATT_FAST_SETTLE_STEP_MS
                                            : (uint64_t)DIJUN_BATT_SETTLE_STEP_MS;
        const int pol_has_adapter = (pol_src_ok && pol.adapter_max_w > 0 && pol.real_type[0] != '\0');
        in_settle_outer = in_settle;
        const int pol_adapter_spec_changed = (cache.valid &&
                                              (cache.pol_sig.present != pol_sig.present ||
                                               !policy_adapter_spec_equal(&cache.pol_snap, &pol)));
        const int pol_bypass_changed = (cache.valid && cache.pol_snap.bypass_active != pol.bypass_active);
        const int pol_changed = (cache.valid &&
                                 policy_sig_touched_or_changed(&cache.pol_sig, &cache.pol_snap,
                                                               &pol_sig, &pol));

        char probed_type[48] = {0};
        int have_probed_type = 0;
        int type_changed = 0;
        if (wired_online && !is_plug_edge && !clock_rewound && !cache.force_refresh && in_settle &&
            (!pol_ok || pol.real_type[0] == '\0') &&
            age_ms < settle_step_ms && !pol_changed) {
            /* During 30s settle without policy real_type, watch real_type for fast SDP->PPS transitions */
            ro_read_usb_type_str(probed_type, sizeof(probed_type));
            have_probed_type = 1;
            if (strcmp(probed_type, cache.usb_type) != 0)
                type_changed = 1;
        }

        /* 0 = cache hit, 1 = reuse pol.* (zero high-cost sysfs reads), 2 = full sysfs refresh */
        int refresh_mode = 0;
        if (is_plug_edge || clock_rewound || cache.force_refresh) {
            refresh_mode = 2;
        } else if (in_settle) {
            /* First 15s after wired or wireless plug: refresh every 1s even when pol.real_type
             * is already non-empty (e.g. PD -> PD_PPS or wireless ramp), then fall back to 5s
             * until 30s without busy-polling inside each step. */
            if (pol_changed || type_changed || age_ms >= settle_step_ms)
                refresh_mode = 2;
        } else if (pol_has_adapter) {
            if (pol_adapter_spec_changed || pol_bypass_changed || age_ms >= (uint64_t)DIJUN_BATT_TELEM_TTL_MS)
                refresh_mode = 1;
        } else {
            if (pol_changed || age_ms >= (uint64_t)DIJUN_BATT_TELEM_TTL_MS)
                refresh_mode = 2;
        }

        if (refresh_mode == 2) {
            int64_t common_power_w = 0;
            int64_t raw_sub_power_w = 0;
            int8_t sysfs_pd_ver = 0;

            if (wired_online) {
                if (have_probed_type) {
                    snprintf(usb_type, sizeof(usb_type), "%s", probed_type);
                } else {
                    ro_read_usb_type_str(usb_type, sizeof(usb_type));
                }
                if (usb_type[0] == '\0' && pol.real_type[0] != '\0') {
                    snprintf(usb_type, sizeof(usb_type), "%s", pol.real_type);
                }
                (void)ro_read_rel_i64("class/xm_power/typec/apdo_max", &apdo_power_w);
                if (apdo_power_w < 0 || apdo_power_w > 240) apdo_power_w = 0;
            } else if (pol_src_ok && pol.real_type[0] != '\0') {
                snprintf(usb_type, sizeof(usb_type), "%s", pol.real_type);
            }

            (void)ro_read_rel_i64("class/xm_power/charger/charger_common/power_max", &common_power_w);
            (void)ro_read_rel_i64("class/subpmic-battery/power_max", &raw_sub_power_w);
            if (common_power_w < 0 || common_power_w > 240) common_power_w = 0;
            if (raw_sub_power_w < 0 || raw_sub_power_w > 300) raw_sub_power_w = 0;

            int64_t sysfs_w = raw_sub_power_w;
            if (apdo_power_w > sysfs_w) sysfs_w = apdo_power_w;
            if (common_power_w > sysfs_w) sysfs_w = common_power_w;
            sub_power_w = sysfs_w;
            if (pol_src_ok && (int64_t)pol.adapter_max_w > sub_power_w) sub_power_w = pol.adapter_max_w;

            {
                int64_t common_qt = -1, sub_qt = -1;
                if (ro_read_rel_i64("class/xm_power/charger/charger_common/quick_charge_type", &common_qt) != 0)
                    common_qt = -1;
                if (common_qt <= 0) {
                    if (ro_read_rel_i64("class/subpmic-battery/quick_charge_type", &sub_qt) != 0)
                        sub_qt = -1;
                }
                if (common_qt > 0 || sub_qt > 0)
                    sub_quick_type = (common_qt >= sub_qt) ? common_qt : sub_qt;
                else if (common_qt == 0 || sub_qt == 0)
                    sub_quick_type = 0;
                else
                    sub_quick_type = pol_src_ok ? pol.quick_charge_type : 0;
            }
            if (ro_read_rel_i64("class/xm_power/fuelgauge/strategy_fg/authentic", &sub_authentic) != 0) {
                if (ro_read_rel_i64("class/subpmic-battery/authentic", &sub_authentic) != 0)
                    sub_authentic = pol.fg_authentic;
            }
            if (wired_online) {
                if (ro_read_rel_i64("class/xm_power/typec/strategy_pd_auth/verified", &sub_pd_verified) == 0 ||
                    ro_read_rel_i64("class/subpmic-battery/pd_verifed", &sub_pd_verified) == 0) {
                    sysfs_pd_ver = (sub_pd_verified > 0) ? 1 : 0;
                } else {
                    sub_pd_verified = pol.pd_verified;
                }

                /* Infer PD from already-read usb_type / pol.real_type / apdo_power_w first.
                 * Only read strategy_pd_auth/is_pd_adapter (which returns "true"/"false" and can
                 * sleep 500ms on non-PD adapters in OS4 mca_pd_auth.ko) on wired plug edge when all
                 * above indicators are empty. */
                if (is_pd_type_str(usb_type) || is_pd_type_str(pol.real_type) ||
                    apdo_power_w > 0 || sub_pd_verified == 1) {
                    is_pd_adapter = 1;
                } else if (usb_type[0] != '\0' || pol.real_type[0] != '\0') {
                    is_pd_adapter = 0;
                } else if (is_plug_edge) {
                    int pd_bool = 0;
                    if (ro_read_rel_bool("class/xm_power/typec/strategy_pd_auth/is_pd_adapter", &pd_bool) == 0)
                        is_pd_adapter = pd_bool ? 1 : 0;
                    else
                        is_pd_adapter = 0;
                } else {
                    is_pd_adapter = cache.is_pd_adapter ? 1 : 0;
                }
            } else {
                sub_pd_verified = 0;
                is_pd_adapter = 0;
            }

            memset(&cache, 0, sizeof(cache));
            cache.valid = 1;
            cache.wired_online = wired_online;
            cache.wls_online = wls_online_b;
            cache.plug_since_ms = plug_since_ms;
            cache.last_refresh_ms = now_ms;
            snprintf(cache.usb_type, sizeof(cache.usb_type), "%s", usb_type);
            cache.apdo_power_w = apdo_power_w;
            cache.sysfs_power_w = sysfs_w;
            cache.sub_power_w = sub_power_w;
            cache.sub_quick_type = sub_quick_type;
            cache.sub_authentic = sub_authentic;
            cache.sub_pd_verified = sub_pd_verified;
            cache.sysfs_pd_verified = sysfs_pd_ver;
            cache.is_pd_adapter = is_pd_adapter;
            cache.pol_sig = pol_sig;
            cache.pol_snap = pol;
            cache_dirty = 1;
        } else if (refresh_mode == 1) {
            /* Steady-state reuse of already-read charge_policy.state (zero apdo_max/power_max/verified I/O).
             * When policy adapter spec is unchanged (bypass toggle or 60s TTL only), preserve the full
             * merged same-session sysfs+policy attributes instead of downgrading authentic/verified/type. */
            if (!pol_adapter_spec_changed) {
                snprintf(usb_type, sizeof(usb_type), "%s", cache.usb_type);
                apdo_power_w = cache.apdo_power_w;
                sub_power_w = cache.sub_power_w;
                sub_quick_type = cache.sub_quick_type;
                sub_authentic = cache.sub_authentic;
                sub_pd_verified = cache.sub_pd_verified;
                is_pd_adapter = cache.is_pd_adapter;
                if (pol_bypass_changed || age_ms >= (uint64_t)DIJUN_BATT_TELEM_TTL_MS) {
                    cache.wls_vi_valid = 0;
                    cache.bus_vi_valid = 0;
                    cache.fb_vi_valid = 0;
                }
            } else {
                snprintf(usb_type, sizeof(usb_type), "%s", pol.real_type);
                sub_power_w = pol.adapter_max_w;
                apdo_power_w = (wired_online && is_pps_type_str(pol.real_type))
                                   ? (int64_t)pol.adapter_max_w
                                   : 0;
                sub_quick_type = pol.quick_charge_type;
                sub_authentic = pol.fg_authentic;
                sub_pd_verified = wired_online ? pol.pd_verified : 0;
                is_pd_adapter = (wired_online && (is_pd_type_str(pol.real_type) || pol.pd_verified == 1))
                                    ? 1
                                    : 0;
                snprintf(cache.usb_type, sizeof(cache.usb_type), "%s", usb_type);
                cache.apdo_power_w = apdo_power_w;
                cache.sysfs_power_w = 0;
                cache.sub_power_w = sub_power_w;
                cache.sub_quick_type = sub_quick_type;
                cache.sub_authentic = sub_authentic;
                cache.sub_pd_verified = sub_pd_verified;
                cache.sysfs_pd_verified = 0;
                cache.is_pd_adapter = is_pd_adapter;
                cache.wls_vi_valid = 0;
                cache.bus_vi_valid = 0;
                cache.fb_vi_valid = 0;
            }
            cache.last_refresh_ms = now_ms;
            cache.pol_sig = pol_sig;
            cache.pol_snap = pol;
            cache_dirty = 1;
        } else {
            snprintf(usb_type, sizeof(usb_type), "%s", cache.usb_type);
            apdo_power_w = cache.apdo_power_w;
            sub_power_w = cache.sub_power_w;
            sub_quick_type = cache.sub_quick_type;
            sub_authentic = cache.sub_authentic;
            sub_pd_verified = cache.sub_pd_verified;
            is_pd_adapter = cache.is_pd_adapter;
            if (pol_sig.present != cache.pol_sig.present ||
                pol_sig.ino != cache.pol_sig.ino ||
                pol_sig.size != cache.pol_sig.size ||
                pol_sig.content_hash != cache.pol_sig.content_hash ||
                pol_sig.mtime_sec != cache.pol_sig.mtime_sec ||
                pol_sig.mtime_nsec != cache.pol_sig.mtime_nsec) {
                cache.pol_sig = pol_sig;
                cache.pol_snap = pol;
                cache_dirty = 1;
            }
        }
    } else {
        pthread_mutex_lock(&g_cfg_mtx);
        if (cfg_gen == g_cfg_gen) {
            g_wired_was_online = 0;
            g_last_wired_power_w = 0;
            memset(&g_telem_cache, 0, sizeof(g_telem_cache));
            g_telem_gen++;
        }
        pthread_mutex_unlock(&g_cfg_mtx);
    }

    if (out->health_state == 0 && out->voltage_uv >= DIJUN_BATT_VALID_VOLT_MIN_UV &&
        out->temperature_tenth_c > 0 && out->temperature_tenth_c < 480) {
        out->health_state = 1;
    }

    const int pol_has_vi = (pol_src_ok && pol.adapter_max_w > 0 && pol.adapter_vmax_mv > 0);

    if (wls_online_b) {
        if (!wired_online) {
            /* Clear prior wired session wattage on direct wired->wireless swap (no 0/0 sample) */
            pthread_mutex_lock(&g_cfg_mtx);
            if (cfg_gen == g_cfg_gen && telem_gen == g_telem_gen) {
                g_wired_was_online = 0;
                g_last_wired_power_w = 0;
            }
            pthread_mutex_unlock(&g_cfg_mtx);
        }
        out->plugged_type = 3; /* PLUGGED_TYPE_WIRELESS */
        int32_t wls_vmax_uv = 0;
        int32_t wls_imax_ua = 0;
        if (!pol_has_vi) {
            if (!cache.wls_vi_valid) {
                int64_t wls_vmax = 0, wls_imax = 0;
                (void)ro_read_rel_i64("class/power_supply/wireless/voltage_max", &wls_vmax);
                (void)ro_read_rel_i64("class/power_supply/wireless/current_max", &wls_imax);
                cache.wls_vmax_uv = scale_mv_to_uv(wls_vmax);
                cache.wls_imax_ua = scale_ma_to_ua_positive(wls_imax);
                cache.wls_vi_valid = ((cache.wls_vmax_uv > 0 && cache.wls_imax_ua > 0) || !in_settle_outer) ? 1 : 0;
                cache_dirty = 1;
            }
            wls_vmax_uv = cache.wls_vmax_uv;
            wls_imax_ua = cache.wls_imax_ua;
        }
        int64_t calc_mw = ((int64_t)wls_vmax_uv * (int64_t)wls_imax_ua) / 1000000000LL;
        if (calc_mw > DIJUN_BATT_MAX_POWER_MW)
            calc_mw = DIJUN_BATT_MAX_POWER_MW;
        if (sub_power_w >= 20 || sub_quick_type >= 3 || calc_mw >= 20000) {
            int32_t fallback_mw = (sub_quick_type >= 4) ? 50000 : 30000;
            out->charge_type = 6; /* CHARGE_TYPE_WIRELESS_SUPER_QUICK */
            out->icon_type = 5;
            out->is_turbo = 1;
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000)
                                    : (calc_mw > 0 ? clamp_i32(calc_mw) : fallback_mw);
        } else if (sub_power_w >= 10 || sub_quick_type >= 2 || calc_mw >= 10000) {
            out->charge_type = 5; /* CHARGE_TYPE_WIRELESS_QUICK */
            out->icon_type = 4;
            out->is_turbo = 0;
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000)
                                    : (calc_mw > 0 ? clamp_i32(calc_mw) : 15000);
        } else {
            out->charge_type = 4; /* CHARGE_TYPE_WIRELESS_NORMAL */
            out->icon_type = 4;
            out->is_turbo = 0;
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000)
                                    : (calc_mw > 0 ? clamp_i32(calc_mw) : 5000);
        }
    } else if (wired_online) {
        if (sub_power_w <= 0 && !pol.bypass_active &&
            !eq_ci(usb_type, "USB") && !eq_ci(usb_type, "USB_SDP")) {
            if (!cache.bus_vi_valid) {
                int64_t bus_v = 0, bus_i = 0;
                const char *bv_paths[] = { "class/power_supply/usb/voltage_max", "class/power_supply/usb/voltage_now" };
                const char *bi_paths[] = { "class/power_supply/usb/current_max" };
                if (ro_read_first_positive_i64(bv_paths, 2, &bus_v) == 0)
                    cache.bus_volt_uv = scale_mv_to_uv(bus_v);
                else
                    cache.bus_volt_uv = 0;
                if (ro_read_first_positive_i64(bi_paths, 1, &bus_i) == 0)
                    cache.bus_curr_ua = scale_ma_to_ua_positive(bus_i);
                else
                    cache.bus_curr_ua = 0;
                cache.bus_vi_valid = 1;
                cache_dirty = 1;
            }
            if (cache.bus_curr_ua > 600000 && cache.bus_volt_uv >= 4500000) {
                /* uV * uA = pW (1e-12 W); max int32*int32 + 5e11 = 4.61e18 < INT64_MAX */
                int64_t bus_w = ((int64_t)cache.bus_volt_uv * (int64_t)cache.bus_curr_ua + 500000000000LL) /
                                1000000000000LL;
                if (bus_w > 0 && bus_w <= 240)
                    sub_power_w = bus_w;
            }
        }
        pthread_mutex_lock(&g_cfg_mtx);
        if (cfg_gen == g_cfg_gen && telem_gen == g_telem_gen) {
            if (sub_power_w > 0) {
                g_wired_was_online = 1;
                g_last_wired_power_w = (int32_t)sub_power_w;
            } else if (g_wired_was_online && g_last_wired_power_w > 0) {
                sub_power_w = g_last_wired_power_w;
            } else {
                g_wired_was_online = 1;
            }
        }
        pthread_mutex_unlock(&g_cfg_mtx);

        int is_pps_type = is_pps_type_str(usb_type) || apdo_power_w >= 25;
        int is_pd_type = is_pps_type || is_pd_type_str(usb_type) ||
                         is_pd_adapter == 1 || sub_pd_verified == 1;
        int is_pps_super = (sub_power_w >= 27 && (is_pd_type || sub_quick_type >= 3)) ||
                           (sub_authentic == 1 && sub_pd_verified == 1 &&
                            (sub_quick_type >= 3 || is_pps_type) && sub_power_w >= 25);
        int is_fast_proto = is_pd_type ||
                            eq_ci(usb_type, "USB_DCP") || eq_ci(usb_type, "DCP") ||
                            eq_ci(usb_type, "HVDCP") || eq_ci(usb_type, "HVDCP_3") ||
                            eq_ci(usb_type, "HVDCP_3_B") || eq_ci(usb_type, "HVDCP_3P5") ||
                            eq_ci(usb_type, "QC2") ||
                            eq_ci(usb_type, "QC3") || eq_ci(usb_type, "QC3P5") ||
                            eq_ci(usb_type, "USB_HVDCP") || eq_ci(usb_type, "USB_HVDCP_3") ||
                            eq_ci(usb_type, "USB_HVDCP_3P5") || sub_quick_type >= 1 ||
                            ac_online > 0;
        int64_t eff_bv_uv = cache.bus_vi_valid ? (int64_t)cache.bus_volt_uv : 0;
        int64_t eff_bi_ua = cache.bus_vi_valid ? (int64_t)cache.bus_curr_ua : 0;
        if (eff_bv_uv <= 0 && pol_ok && pol.adapter_vmax_mv > 0) {
            eff_bv_uv = (int64_t)pol.adapter_vmax_mv * 1000LL;
            eff_bi_ua = (pol.adapter_imax_ma > 0) ? ((int64_t)pol.adapter_imax_ma * 1000LL) : 0;
        } else if (cache.bus_vi_valid && cache.bus_volt_uv > 0 && eff_bi_ua == 0 &&
                   pol_ok && pol.adapter_imax_ma > 0) {
            eff_bi_ua = (int64_t)pol.adapter_imax_ma * 1000LL;
        }
        int64_t bus_uw_5v = (eff_bv_uv > 0 && eff_bv_uv < 6000000LL && eff_bi_ua > 0)
                                ? ((eff_bv_uv / 1000LL) * (eff_bi_ua / 1000LL))
                                : 0;
        int unverified_5v_pd = (is_pd_type && sub_power_w <= 0 && !is_pps_type &&
                                sub_pd_verified != 1 && sub_quick_type < 1 && ac_online <= 0 &&
                                eff_bv_uv > 0 && eff_bv_uv < 6000000LL);
        int is_low_5v_pc = (unverified_5v_pd &&
                            (eff_bi_ua <= 600000LL ||
                             (pol.bypass_active && bus_uw_5v < 7500000LL)));
        if (is_pps_super) {
            out->plugged_type = 1; /* PLUGGED_TYPE_AC */
            out->charge_type = 3;  /* CHARGE_TYPE_WIRED_SUPER_QUICK */
            out->display_power_mw = (int32_t)(sub_power_w * 1000);
            out->icon_type = 3;
            out->is_turbo = (sub_power_w >= 50 || (sub_authentic == 1 && sub_pd_verified == 1)) ? 1 : 0;
        } else if (is_fast_proto && !is_low_5v_pc) {
            out->plugged_type = 1; /* PLUGGED_TYPE_AC */
            out->charge_type = (sub_power_w >= 15 || is_pd_type || sub_quick_type >= 2) ? 2 : 1;
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000)
                                    : ((unverified_5v_pd && bus_uw_5v >= 7500000LL && bus_uw_5v < 18000000LL)
                                           ? (int32_t)(bus_uw_5v / 1000LL)
                                           : (is_pd_type ? 18000 : 10000));
            out->icon_type = (out->charge_type == 2) ? 2 : 1;
            out->is_turbo = 0;
        } else {
            out->plugged_type = 2; /* PLUGGED_TYPE_USB */
            out->charge_type = 1;  /* CHARGE_TYPE_WIRED_NORMAL */
            if (sub_power_w > 0) {
                out->display_power_mw = (int32_t)(sub_power_w * 1000);
            } else if (is_low_5v_pc) {
                int64_t calc_mw = (eff_bv_uv * eff_bi_ua) / 1000000000LL;
                if (calc_mw > DIJUN_BATT_MAX_POWER_MW) calc_mw = DIJUN_BATT_MAX_POWER_MW;
                out->display_power_mw = (calc_mw >= 500) ? clamp_i32(calc_mw) : 2500;
            } else {
                out->display_power_mw = 2500;
            }
            out->icon_type = 1;
            out->is_turbo = 0;
        }
    } else {
        out->plugged_type = 0;
        out->charge_type = 0;
        out->display_power_mw = 0;
        out->icon_type = 0;
        out->is_turbo = 0;
    }

    /* Current now (uA) */
    const char *cnow_paths[] = {
        c_cnow[0] ? c_cnow : NULL,
        "class/power_supply/battery/current_now",
        "class/power_supply/bms/current_now",
    };
    int64_t raw_cnow = 0;
    if (ro_read_first_i64(cnow_paths, 3, &raw_cnow) == 0) {
        out->current_now_ua = clamp_i32(raw_cnow);
    }

    /* Current average (normalize mA vs uA to match current_now uA order of magnitude) */
    const char *cavg_paths[] = {
        c_cavg[0] ? c_cavg : NULL,
        "class/power_supply/battery/current_avg",
        "class/power_supply/bms/current_avg",
        "class/power_supply/bms/avercurrent",
    };
    int64_t raw_cavg = 0;
    if (ro_read_first_i64(cavg_paths, 4, &raw_cavg) == 0) {
        int64_t abs_avg = llabs64(raw_cavg);
        int64_t abs_now = llabs64((int64_t)out->current_now_ua);
        if (abs_avg > 0 && abs_avg < 20000 && abs_now >= 20000 && (abs_now / abs_avg) >= 50) {
            raw_cavg *= 1000;
        } else if (abs_avg > 0 && abs_avg < 20000 && abs_now == 0) {
            /* Single-channel mA FG without instantaneous uA sample: promote mA -> uA */
            raw_cavg *= 1000;
        }
        if (raw_cavg == 0 && out->current_now_ua != 0)
            raw_cavg = out->current_now_ua;
        out->current_avg_ua = clamp_i32(raw_cavg);
    } else {
        out->current_avg_ua = out->current_now_ua;
    }

    /* Plugged Max Voltage / Current:
     * When charge_policy.state supplies negotiated adapter_max_w & adapter_vmax_mv, or when
     * display_power_mw >= 15000 (which overrides raw ADC anyway), compute directly and skip
     * blocking sc6601a ADC_VAC (usb/voltage_max) & ADC_IBUS (usb/current_now) I2C reads.
     * Only fall back to sysfs V/I when policy is missing, cached under the 60s adapter TTL. */
    if (out->plugged_type != 0) {
        if (pol_has_vi) {
            int32_t pol_v_uv = clamp_i32((int64_t)pol.adapter_vmax_mv * 1000LL);
            if (pol_v_uv <= 0)
                pol_v_uv = 5000000;
            int64_t pol_mw = (int64_t)pol.adapter_max_w * 1000LL;
            int32_t pol_i_ua = (pol.adapter_imax_ma > 0)
                                   ? clamp_i32((int64_t)pol.adapter_imax_ma * 1000LL)
                                   : clamp_i32((pol_mw * 1000000000LL) / (int64_t)pol_v_uv);
            int64_t raw_mw = ((int64_t)pol_v_uv * (int64_t)pol_i_ua) / 1000000000LL;
            if (out->display_power_mw >= 15000 &&
                raw_mw < ((int64_t)out->display_power_mw * 8LL) / 10LL) {
                ro_fill_nominal_fast_vi(out->display_power_mw, pol.adapter_vmax_mv,
                                        &out->plugged_max_volt_uv, &out->plugged_max_curr_ua);
            } else if (raw_mw < (pol_mw * 8LL) / 10LL) {
                out->plugged_max_volt_uv = pol_v_uv;
                out->plugged_max_curr_ua = clamp_i32((pol_mw * 1000000000LL) / (int64_t)pol_v_uv);
            } else {
                out->plugged_max_volt_uv = pol_v_uv;
                out->plugged_max_curr_ua = (pol_i_ua > 0)
                                               ? pol_i_ua
                                               : ((out->plugged_type == 1) ? 1500000 :
                                                  (out->plugged_type == 3) ? 1000000 : 500000);
            }
        } else if (out->display_power_mw >= 15000) {
            ro_fill_nominal_fast_vi(out->display_power_mw, pol_src_ok ? pol.adapter_vmax_mv : 0,
                                    &out->plugged_max_volt_uv, &out->plugged_max_curr_ua);
        } else if (out->plugged_type == 3) {
            out->plugged_max_volt_uv = (cache.wls_vmax_uv > 0) ? cache.wls_vmax_uv : 5000000;
            out->plugged_max_curr_ua = (cache.wls_imax_ua > 0) ? cache.wls_imax_ua : 1000000;
        } else {
            if (!cache.fb_vi_valid) {
                if (cache.bus_vi_valid && cache.bus_volt_uv > 0) {
                    cache.fb_volt_uv = cache.bus_volt_uv;
                } else if (cache.bus_vi_valid) {
                    /* usb/voltage_max & usb/voltage_now already probed <= 0 / missing during Site A */
                    const char *vmax_design_only[] = { "class/power_supply/battery/voltage_max_design" };
                    if (ro_read_first_positive_i64(vmax_design_only, 1, &val) == 0)
                        cache.fb_volt_uv = scale_mv_to_uv(val);
                    else
                        cache.fb_volt_uv = 0;
                } else {
                    const char *vmax_paths[] = {
                        "class/power_supply/usb/voltage_max",
                        "class/power_supply/usb/voltage_now",
                        "class/power_supply/battery/voltage_max_design",
                    };
                    if (ro_read_first_positive_i64(vmax_paths, 3, &val) == 0)
                        cache.fb_volt_uv = scale_mv_to_uv(val);
                    else
                        cache.fb_volt_uv = 0;
                }

                if (cache.bus_vi_valid && cache.bus_curr_ua > 0) {
                    cache.fb_curr_ua = cache.bus_curr_ua;
                } else if (cache.bus_vi_valid) {
                    /* usb/current_max already probed <= 0 / missing during Site A; only probe current_now */
                    const char *imax_now_only[] = { "class/power_supply/usb/current_now" };
                    if (ro_read_first_positive_i64(imax_now_only, 1, &val) == 0)
                        cache.fb_curr_ua = scale_ma_to_ua_positive(val);
                    else
                        cache.fb_curr_ua = 0;
                } else {
                    const char *imax_paths[] = {
                        "class/power_supply/usb/current_max",
                        "class/power_supply/usb/current_now",
                    };
                    if (ro_read_first_positive_i64(imax_paths, 2, &val) == 0)
                        cache.fb_curr_ua = scale_ma_to_ua_positive(val);
                    else
                        cache.fb_curr_ua = 0;
                }
                cache.fb_vi_valid = 1;
                cache_dirty = 1;
            }
            out->plugged_max_volt_uv = (cache.fb_volt_uv > 0) ? cache.fb_volt_uv : 5000000;
            out->plugged_max_curr_ua = (cache.fb_curr_ua > 0)
                                           ? cache.fb_curr_ua
                                           : ((out->plugged_type == 1) ? 1500000 : 500000);
        }
    }

    if (cache_dirty && (wired_online || wls_online_b)) {
        pthread_mutex_lock(&g_cfg_mtx);
        if (cfg_gen == g_cfg_gen && telem_gen == g_telem_gen) {
            g_telem_cache = cache;
            g_telem_gen++;
        }
        pthread_mutex_unlock(&g_cfg_mtx);
    }

    /* Energy / Charge Counter / Real Battery Health + Cycle Count normalization
     * Aligned with Xiaomi BMS fg_master (ui_soh + +10% raw soh guardrail, never soh_new)
     * so Battery HDI and libbms_hidl_interface.so report identical SOH/FCC/cycles. */
    const char *design_only_paths[] = {
        c_des[0] ? c_des : NULL,
        "class/power_supply/battery/charge_full_design",
        "class/power_supply/bms/charge_full_design",
        "class/xm_power/fg_master/charge_full_design",
        "class/xm_power/fuelgauge/strategy_fg/charge_full_design",
    };
    const char *full_only_paths[] = {
        c_full[0] ? c_full : NULL,
        "class/power_supply/battery/charge_full",
        "class/power_supply/bms/charge_full",
        "class/xm_power/fg_master/charge_full",
        "class/xm_power/fuelgauge/strategy_fg/charge_full",
    };
    const char *cycle_paths[] = {
        c_cyc[0] ? c_cyc : NULL,
        "class/power_supply/battery/cycle_count",
        "class/power_supply/bms/cycle_count",
        "class/xm_power/fg_master/cycle_count",
        "class/xm_power/fuelgauge/strategy_fg/cycle_count",
    };
    int64_t design_uah = DIJUN_BATT_RATED_UAH;
    int64_t full_uah = 0;
    if (ro_read_first_positive_i64(design_only_paths, 5, &val) == 0) {
        if (val < 20000) val *= 1000;
        design_uah = val;
    }
    if (ro_read_first_positive_i64(full_only_paths, 5, &val) == 0) {
        if (val < 20000) val *= 1000;
        full_uah = val;
    } else {
        full_uah = design_uah;
    }
    if (ro_read_first_nonneg_i64(cycle_paths, 5, &val) == 0) {
        out->cycle_count = clamp_i32(val);
    } else {
        out->cycle_count = 0;
    }
    out->total_energy_uah = clamp_i32(design_uah);
    out->charge_design_mah = clamp_i32(design_uah / 1000LL);
    out->charge_full_mah = clamp_i32(full_uah / 1000LL);
    int32_t fcc_hpct = 100;
    if (design_uah > 0 && full_uah > 0) {
        uint64_t f = (uint64_t)full_uah;
        uint64_t d = (uint64_t)design_uah;
        uint64_t hpct;
        if (f >= d) {
            hpct = 100U;
        } else if (f <= (UINT64_MAX - d / 2U) / 100U) {
            hpct = (f * 100U + d / 2U) / d;
        } else {
            /* Scale right by 7 bits (div 128): pure 64-bit udiv, zero __udivti3 & zero overflow */
            uint64_t fs = f >> 7;
            uint64_t ds = d >> 7;
            hpct = (ds > 0U) ? ((fs * 100U + ds / 2U) / ds) : 100U;
        }
        if (hpct < 1U) hpct = 1U;
        if (hpct > 100U) hpct = 100U;
        fcc_hpct = (int32_t)hpct;
    }
    out->battery_health_pct = fcc_hpct;

    /* Align with Xiaomi BMS fuelgauge SOH (fg_master/ui_soh[0] capped at +10% above raw soh) */
    {
        static const char *const kRawSohPaths[3] = {
            "class/xm_power/fg_master/soh",
            "class/power_supply/bms/soh",
            "class/power_supply/battery/soh",
        };
        int32_t ui_soh = 0;
        int has_ui = (ro_read_first_pct_strict("class/xm_power/fg_master/ui_soh", &ui_soh) == 0);
        int32_t raw_soh = 0;
        int has_raw = 0;
        for (size_t si = 0; si < 3; ++si) {
            if (ro_read_first_pct_strict(kRawSohPaths[si], &raw_soh) == 0) {
                has_raw = 1;
                break;
            }
        }
        int32_t gauge_soh = 0;
        int has_gauge_soh = 0;
        if (has_ui) {
            gauge_soh = (has_raw && ui_soh > raw_soh + 10) ? (raw_soh + 10) : ui_soh;
            has_gauge_soh = 1;
        } else if (has_raw) {
            gauge_soh = raw_soh;
            has_gauge_soh = 1;
        }
        if (has_gauge_soh && gauge_soh >= 1 && gauge_soh <= 100) {
            out->battery_health_pct = gauge_soh;
            if (out->charge_design_mah > 0 && gauge_soh != fcc_hpct) {
                out->charge_full_mah = (int32_t)(((int64_t)out->charge_design_mah *
                                                  (int64_t)gauge_soh + 50LL) / 100LL);
            }
        }
    }

    const char *cnt_paths[] = {
        c_cnt[0] ? c_cnt : NULL,
        "class/power_supply/battery/charge_counter",
        "class/power_supply/bms/charge_counter",
    };
    int cnt_ok = 0;
    if (ro_read_first_positive_i64(cnt_paths, 3, &val) == 0) {
        if (val < 20000) val *= 1000;
        out->charge_counter_uah = clamp_i32(val);
        cnt_ok = 1;
    } else {
        out->charge_counter_uah = (int32_t)(((int64_t)out->total_energy_uah * out->capacity) / 100);
    }
    out->remain_energy_uah = out->charge_counter_uah;
    out->charged_mah = out->charge_counter_uah / 1000;

    /* Read-only charge policy state (published by dijun_pd_jeita_guard) for UI 100% cap normalization */
    out->raw_capacity = out->capacity;
    int32_t cap_pct = pol.cap_pct;
    int8_t ui_norm = pol.ui_norm;
    int8_t bypass_on = pol.bypass_active;
    int8_t revchg_on = pol.revchg_active;
    out->charge_limit_pct = cap_pct;
    out->bypass_active = bypass_on;
    out->wireless_revchg_active = revchg_on;
    out->wireless_tx_status = pol.has_wireless_tx_status ? pol.wireless_tx_status : (revchg_on ? 1 : 0);
    out->usb_not_charging_active = pol.usb_not_charging_active;
    out->charge_temp_limit_active = pol.charge_temp_limit_active;
    out->bypass_ctrl_active = pol.bypass_ctrl_active;
    out->typec_lpd_active = pol.typec_lpd_active;
    out->typec_antiburn_active = pol.typec_antiburn_active;
    out->typec_alert_seq = pol.typec_alert_seq;
    if (ui_norm && cap_pct >= 50 && cap_pct < 100) {
        out->ui_normalized = 1;
        out->capacity = normalize_ui_capacity(out->raw_capacity, cap_pct, ui_norm);
    } else {
        out->ui_normalized = 0;
    }

    int64_t hw_soc_dec = 0;
    int hw_soc_dec_ok = 0;
    int64_t hw_cap_raw = 0;
    int hw_cap_raw_ok = 0;
    if (out->capacity > 0 && out->capacity < 100 && out->raw_capacity > 0 && out->raw_capacity < 100) {
        const char *socdec_paths[] = {
            c_socdec[0] ? c_socdec : NULL,
            "class/power_supply/battery/soc_decimal",
            "class/power_supply/bms/soc_decimal",
        };
        int soc_dec_usable = 0;
        if (ro_read_first_i64(socdec_paths, 3, &hw_soc_dec) == 0 && hw_soc_dec >= 0) {
            hw_soc_dec_ok = 1;
            int64_t expected = (int64_t)out->raw_capacity * 100LL;
            if (hw_soc_dec <= 99 ||
                (hw_soc_dec <= 10000 && llabs64(hw_soc_dec - expected) <= 200LL)) {
                soc_dec_usable = 1;
            }
        }
        if (!soc_dec_usable) {
            const char *capraw_paths[] = {
                c_capraw[0] ? c_capraw : NULL,
                "class/power_supply/battery/capacity_raw",
                "class/power_supply/bms/capacity_raw",
            };
            if (ro_read_first_i64(capraw_paths, 3, &hw_cap_raw) == 0 && hw_cap_raw >= 0) {
                hw_cap_raw_ok = 1;
            }
        }
    }
    /* OHOS metaballsturbo supercharge UI contract: 0..10000 (0.00%..100.00%),
     * using real full capacity (charge_full, not design) and monotonically anchored to UI capacity. */
    out->soc_decimal = compute_soc_decimal_10000(
        out->capacity, out->raw_capacity, cap_pct, out->ui_normalized,
        (int64_t)out->charge_counter_uah, cnt_ok, full_uah,
        hw_soc_dec, hw_soc_dec_ok, hw_cap_raw, hw_cap_raw_ok);

    /* Charge state: skip battery/status (avoids kernel usb/online re-entry) when unplugged
     * or in steady full/bypass state with |current_now| <= 800 mA. Active charging (<100% &&
     * !bypass) or high-current top-off (>800 mA) still reads battery/status for exact UI state. */
    int32_t raw_state = 0;
    const int64_t abs_cnow_ua = llabs64((int64_t)out->current_now_ua);
    const int is_full_or_bypass_cap =
        (out->capacity >= 100) ||
        (out->bypass_active != 0 && out->raw_capacity >= out->charge_limit_pct);

    if (out->plugged_type == 0) {
        /* Unplugged: never leak stale Full/Charging status onto UI */
        raw_state = 2; /* CHARGE_STATE_DISABLE */
    } else if (is_full_or_bypass_cap &&
               (out->bypass_active != 0 || abs_cnow_ua <= DIJUN_BATT_FULL_CURR_MAX_UA)) {
        raw_state = 3; /* CHARGE_STATE_FULL */
    } else {
        char stat_buf[64] = {0};
        if ((c_stat[0] && ro_read_rel_str(c_stat, stat_buf, sizeof(stat_buf)) == 0) ||
            ro_read_rel_str("class/power_supply/battery/status", stat_buf, sizeof(stat_buf)) == 0 ||
            ro_read_rel_str("class/power_supply/bms/status", stat_buf, sizeof(stat_buf)) == 0) {
            raw_state = parse_status_str(stat_buf);
        }
        if (is_full_or_bypass_cap) {
            if (raw_state == 3 || eq_ci(stat_buf, "Not charging") || out->bypass_active != 0)
                raw_state = 3; /* CHARGE_STATE_FULL */
            else if (raw_state == 0)
                raw_state = 1; /* CHARGE_STATE_ENABLE */
        } else if (raw_state == 0) {
            raw_state = 1; /* CHARGE_STATE_ENABLE */
        }
    }
    out->charge_state = raw_state;

    /* Normal telemetry MUST leave uevent empty so BatteryNotify publishes all 7 standard events */
    out->uevent_hint[0] = '\0';

    return 0;
}
