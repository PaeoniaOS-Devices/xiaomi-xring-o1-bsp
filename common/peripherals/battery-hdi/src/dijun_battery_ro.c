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
#include <unistd.h>

static pthread_mutex_t g_cfg_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_sysroot[PATH_MAX] = "";
static char g_custom_batt_dir[256] = "";
static int g_fg_ever_valid = 0;
static int32_t g_fg_last_valid_cap = 50;
static int32_t g_fg_last_valid_volt_uv = 0;
static int g_wired_was_online = 0;
static int32_t g_last_wired_power_w = 0;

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
    g_fg_ever_valid = 0;
    g_fg_last_valid_cap = 50;
    g_fg_last_valid_volt_uv = 0;
    g_wired_was_online = 0;
    g_last_wired_power_w = 0;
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
    g_fg_ever_valid = 0;
    g_fg_last_valid_cap = 50;
    g_fg_last_valid_volt_uv = 0;
    g_wired_was_online = 0;
    g_last_wired_power_w = 0;
    pthread_mutex_unlock(&g_cfg_mtx);
}

static int ro_read_rel_str(const char *rel_under_sys, char *buf, size_t cap)
{
    if (!rel_under_sys || !buf || cap < 2 || !is_safe_subpath(rel_under_sys))
        return -EINVAL;

    char root_copy[PATH_MAX];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(root_copy, sizeof(root_copy), "%s", g_sysroot);
    pthread_mutex_unlock(&g_cfg_mtx);

    char path[PATH_MAX];
    int n;
    if (root_copy[0] == '\0')
        n = snprintf(path, sizeof(path), "/sys/%s", rel_under_sys);
    else
        n = snprintf(path, sizeof(path), "%s/sys/%s", root_copy, rel_under_sys);

    if (n < 0 || (size_t)n >= sizeof(path))
        return -ENAMETOOLONG;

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
    close(fd);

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

static int ro_read_rel_i64(const char *rel_under_sys, int64_t *out)
{
    char buf[96];
    int rc = ro_read_rel_str(rel_under_sys, buf, sizeof(buf));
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
    if (raw < 30000) raw *= 1000;
    return clamp_i32(raw);
}

typedef struct DijunRoPolicyState {
    int32_t cap_pct;
    int8_t  ui_norm;
    int8_t  bypass_active;
    int8_t  revchg_active;
    int32_t adapter_max_w;
    int32_t adapter_vmax_mv;
    int32_t adapter_imax_ma;
    int32_t quick_charge_type;
    int8_t  pd_verified;
    int8_t  fg_authentic;
    char    real_type[32];
} DijunRoPolicyState;

static int ro_read_data_policy_state(DijunRoPolicyState *out_pol)
{
    memset(out_pol, 0, sizeof(*out_pol));
    out_pol->cap_pct = 100;

    char root_copy[PATH_MAX];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(root_copy, sizeof(root_copy), "%s", g_sysroot);
    pthread_mutex_unlock(&g_cfg_mtx);

    char path[PATH_MAX];
    int n;
    if (root_copy[0] == '\0')
        n = snprintf(path, sizeof(path), "/data/vendor/dijun/charge_policy.state");
    else
        n = snprintf(path, sizeof(path), "%s/data/vendor/dijun/charge_policy.state", root_copy);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -ENAMETOOLONG;

    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -errno;

    struct stat pst;
    if (fstat(fd, &pst) != 0 || !S_ISREG(pst.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    char buf[768];
    size_t r = 0;
    while (r + 1 < sizeof(buf)) {
        ssize_t nrd = read(fd, buf + r, sizeof(buf) - 1 - r);
        if (nrd < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -errno;
        }
        if (nrd == 0)
            break;
        r += (size_t)nrd;
    }
    close(fd);
    if (r == 0)
        return -ENODATA;
    buf[r] = '\0';

    const char *p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (!*p)
            break;
        const char *line_end = strchr(p, '\n');
        size_t len = line_end ? (size_t)(line_end - p) : strlen(p);
        if (strncmp(p, "cap_pct=", 8) == 0) {
            long v = strtol(p + 8, NULL, 10);
            if (v >= 50 && v <= 100)
                out_pol->cap_pct = (int32_t)v;
        } else if (strncmp(p, "ui_normalize=", 13) == 0) {
            out_pol->ui_norm = (strtol(p + 13, NULL, 10) != 0L) ? 1 : 0;
        } else if (strncmp(p, "bypass_active=", 14) == 0) {
            out_pol->bypass_active = (strtol(p + 14, NULL, 10) != 0L) ? 1 : 0;
        } else if (strncmp(p, "revchg_active=", 14) == 0) {
            out_pol->revchg_active = (strtol(p + 14, NULL, 10) != 0L) ? 1 : 0;
        } else if (strncmp(p, "adapter_max_w=", 14) == 0) {
            long v = strtol(p + 14, NULL, 10);
            if (v > 0 && v <= 240)
                out_pol->adapter_max_w = (int32_t)v;
        } else if (strncmp(p, "adapter_vmax_mv=", 16) == 0) {
            long v = strtol(p + 16, NULL, 10);
            if (v > 0 && v <= 30000)
                out_pol->adapter_vmax_mv = (int32_t)v;
        } else if (strncmp(p, "adapter_imax_ma=", 16) == 0) {
            long v = strtol(p + 16, NULL, 10);
            if (v > 0 && v <= 20000)
                out_pol->adapter_imax_ma = (int32_t)v;
        } else if (strncmp(p, "quick_charge_type=", 18) == 0) {
            long v = strtol(p + 18, NULL, 10);
            if (v >= 0 && v <= 16)
                out_pol->quick_charge_type = (int32_t)v;
        } else if (strncmp(p, "pd_verified=", 12) == 0) {
            out_pol->pd_verified = (strtol(p + 12, NULL, 10) > 0L) ? 1 : 0;
        } else if (strncmp(p, "fg_authentic=", 13) == 0) {
            out_pol->fg_authentic = (strtol(p + 13, NULL, 10) > 0L) ? 1 : 0;
        } else if (strncmp(p, "real_type=", 10) == 0) {
            size_t vlen = len > 10 ? (len - 10) : 0;
            while (vlen > 0 && (p[10 + vlen - 1] == '\r' || p[10 + vlen - 1] == ' '))
                vlen--;
            if (vlen > 0 && vlen < sizeof(out_pol->real_type)) {
                memcpy(out_pol->real_type, p + 10, vlen);
                out_pol->real_type[vlen] = '\0';
                if (eq_ci(out_pol->real_type, "none") || eq_ci(out_pol->real_type, "Unknown"))
                    out_pol->real_type[0] = '\0';
            }
        }
        p += len;
        if (line_end)
            p++;
    }
    return 0;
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
    if (raw < 20000) raw *= 1000;
    return clamp_i32(raw);
}

int dijun_battery_ro_sample(DijunBatteryRoSnapshot *out)
{
    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));

    char custom_dir[256];
    pthread_mutex_lock(&g_cfg_mtx);
    snprintf(custom_dir, sizeof(custom_dir), "%s", g_custom_batt_dir);
    pthread_mutex_unlock(&g_cfg_mtx);

    char c_cap[300] = {0}, c_volt[300] = {0}, c_temp[300] = {0}, c_hlth[300] = {0};
    char c_stat[300] = {0}, c_pres[300] = {0}, c_tech[300] = {0};
    char c_cnt[300] = {0}, c_full[300] = {0}, c_des[300] = {0};
    char c_cavg[300] = {0}, c_cnow[300] = {0};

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
        snprintf(c_cavg, sizeof(c_cavg), "%s/current_avg", custom_dir);
        snprintf(c_cnow, sizeof(c_cnow), "%s/current_now", custom_dir);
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
            g_fg_ever_valid = 1;
            g_fg_last_valid_cap = out->capacity;
            if (volt_ok && out->voltage_uv >= DIJUN_BATT_VALID_VOLT_MIN_UV)
                g_fg_last_valid_volt_uv = out->voltage_uv;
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
    (void)ro_read_data_policy_state(&pol);

    /* Plugged type: strictly gate wired protocols by usb/ac online and handle wireless */
    int64_t usb_online = 0, ac_online = 0, wls_online = 0;
    (void)ro_read_rel_i64("class/power_supply/usb/online", &usb_online);
    (void)ro_read_rel_i64("class/power_supply/ac/online", &ac_online);
    (void)ro_read_rel_i64("class/power_supply/wireless/online", &wls_online);

    int wired_online = (usb_online > 0 || ac_online > 0) ? 1 : 0;
    char usb_type[48] = {0};
    int64_t apdo_power_w = 0;
    int64_t common_power_w = 0;
    int64_t sub_power_w = 0;
    int64_t sub_quick_type = 0;
    int64_t sub_authentic = 0;
    int64_t sub_pd_verified = 0;
    int64_t is_pd_adapter = 0;

    if (wired_online || wls_online > 0) {
        const char *const type_rels[] = {
            "class/xm_power/charger/charger_common/real_type",
            "class/subpmic-battery/real_type",
            "class/power_supply/usb/real_type",
            "class/power_supply/usb/type",
        };
        for (size_t ti = 0; ti < 4; ++ti) {
            char cand[48] = {0};
            if (ro_read_rel_str(type_rels[ti], cand, sizeof(cand)) == 0 &&
                cand[0] != '\0' && !eq_ci(cand, "Unknown")) {
                snprintf(usb_type, sizeof(usb_type), "%s", cand);
                break;
            }
        }
        if (usb_type[0] == '\0' && pol.real_type[0] != '\0') {
            snprintf(usb_type, sizeof(usb_type), "%s", pol.real_type);
        }

        (void)ro_read_rel_i64("class/xm_power/typec/apdo_max", &apdo_power_w);
        (void)ro_read_rel_i64("class/xm_power/charger/charger_common/power_max", &common_power_w);
        (void)ro_read_rel_i64("class/subpmic-battery/power_max", &sub_power_w);
        if (apdo_power_w < 0 || apdo_power_w > 240) apdo_power_w = 0;
        if (common_power_w < 0 || common_power_w > 240) common_power_w = 0;
        if (sub_power_w < 0 || sub_power_w > 300) sub_power_w = 0;
        if (apdo_power_w > sub_power_w) sub_power_w = apdo_power_w;
        if (common_power_w > sub_power_w) sub_power_w = common_power_w;
        if ((int64_t)pol.adapter_max_w > sub_power_w) sub_power_w = pol.adapter_max_w;

        if (ro_read_rel_i64("class/xm_power/charger/charger_common/quick_charge_type", &sub_quick_type) != 0) {
            if (ro_read_rel_i64("class/subpmic-battery/quick_charge_type", &sub_quick_type) != 0)
                sub_quick_type = pol.quick_charge_type;
        }
        if (ro_read_rel_i64("class/xm_power/fuelgauge/strategy_fg/authentic", &sub_authentic) != 0) {
            if (ro_read_rel_i64("class/subpmic-battery/authentic", &sub_authentic) != 0)
                sub_authentic = pol.fg_authentic;
        }
        if (ro_read_rel_i64("class/xm_power/typec/strategy_pd_auth/verified", &sub_pd_verified) != 0) {
            if (ro_read_rel_i64("class/subpmic-battery/pd_verifed", &sub_pd_verified) != 0)
                sub_pd_verified = pol.pd_verified;
        }
        (void)ro_read_rel_i64("class/xm_power/typec/strategy_pd_auth/is_pd_adapter", &is_pd_adapter);
    } else {
        pthread_mutex_lock(&g_cfg_mtx);
        g_wired_was_online = 0;
        g_last_wired_power_w = 0;
        pthread_mutex_unlock(&g_cfg_mtx);
    }

    if (out->health_state == 0 && out->voltage_uv >= DIJUN_BATT_VALID_VOLT_MIN_UV &&
        out->temperature_tenth_c > 0 && out->temperature_tenth_c < 480) {
        out->health_state = 1;
    }

    if (wls_online > 0) {
        out->plugged_type = 3; /* PLUGGED_TYPE_WIRELESS */
        int64_t wls_vmax = 0, wls_imax = 0;
        (void)ro_read_rel_i64("class/power_supply/wireless/voltage_max", &wls_vmax);
        (void)ro_read_rel_i64("class/power_supply/wireless/current_max", &wls_imax);
        int32_t wls_vmax_uv = scale_mv_to_uv(wls_vmax);
        int32_t wls_imax_ua = scale_ma_to_ua_positive(wls_imax);
        int64_t calc_mw = ((int64_t)wls_vmax_uv * (int64_t)wls_imax_ua) / 1000000000LL;
        if (sub_power_w >= 20 || sub_quick_type >= 3 || calc_mw >= 20000) {
            out->charge_type = 6; /* CHARGE_TYPE_WIRELESS_SUPER_QUICK */
            out->icon_type = 5;
            out->is_turbo = 1;
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000)
                                    : (calc_mw > 0 ? clamp_i32(calc_mw) : 50000);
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
        if (sub_power_w <= 0) {
            int64_t bus_v = 0, bus_i = 0;
            const char *bv_paths[] = { "class/power_supply/usb/voltage_max", "class/power_supply/usb/voltage_now" };
            const char *bi_paths[] = { "class/power_supply/usb/current_max" };
            if (ro_read_first_positive_i64(bv_paths, 2, &bus_v) == 0 &&
                ro_read_first_positive_i64(bi_paths, 1, &bus_i) == 0) {
                int32_t bv_uv = scale_mv_to_uv(bus_v);
                int32_t bi_ua = scale_ma_to_ua_positive(bus_i);
                if (!pol.bypass_active && bi_ua > 600000 && bv_uv >= 4500000) {
                    int64_t bus_w = ((int64_t)bv_uv * (int64_t)bi_ua + 500000000LL) / 1000000000LL;
                    if (bus_w > 0 && bus_w <= 240)
                        sub_power_w = bus_w;
                }
            }
        }
        pthread_mutex_lock(&g_cfg_mtx);
        if (sub_power_w > 0) {
            g_wired_was_online = 1;
            g_last_wired_power_w = (int32_t)sub_power_w;
        } else if (g_wired_was_online && g_last_wired_power_w > 0) {
            sub_power_w = g_last_wired_power_w;
        } else {
            g_wired_was_online = 1;
        }
        pthread_mutex_unlock(&g_cfg_mtx);

        int is_pps_type = eq_ci(usb_type, "PD_PPS") || eq_ci(usb_type, "USB_PD_PPS") ||
                          eq_ci(usb_type, "PPS") || apdo_power_w >= 25;
        int is_pd_type = is_pps_type || eq_ci(usb_type, "USB_PD") || eq_ci(usb_type, "PD") ||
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
        if (is_pps_super) {
            out->plugged_type = 1; /* PLUGGED_TYPE_AC */
            out->charge_type = 3;  /* CHARGE_TYPE_WIRED_SUPER_QUICK */
            out->display_power_mw = (int32_t)(sub_power_w * 1000);
            out->icon_type = 3;
            out->is_turbo = (sub_power_w >= 50 || (sub_authentic == 1 && sub_pd_verified == 1)) ? 1 : 0;
        } else if (is_fast_proto) {
            out->plugged_type = 1; /* PLUGGED_TYPE_AC */
            out->charge_type = (sub_power_w >= 15 || is_pd_type || sub_quick_type >= 2) ? 2 : 1;
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000)
                                    : (is_pd_type ? 18000 : 10000);
            out->icon_type = (out->charge_type == 2) ? 2 : 1;
            out->is_turbo = 0;
        } else {
            out->plugged_type = 2; /* PLUGGED_TYPE_USB */
            out->charge_type = 1;  /* CHARGE_TYPE_WIRED_NORMAL */
            out->display_power_mw = (sub_power_w > 0) ? (int32_t)(sub_power_w * 1000) : 2500;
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

    /* Plugged Max Voltage (normalize mV -> uV) and Current (500mA SDP floor if online & 0) */
    if (out->plugged_type != 0) {
        const char *vmax_paths[] = {
            (out->plugged_type == 3) ? "class/power_supply/wireless/voltage_max" : "class/power_supply/usb/voltage_max",
            "class/power_supply/usb/voltage_now",
            "class/power_supply/battery/voltage_max_design",
        };
        if (ro_read_first_positive_i64(vmax_paths, 3, &val) == 0) {
            out->plugged_max_volt_uv = scale_mv_to_uv(val);
        } else {
            out->plugged_max_volt_uv = 5000000;
        }

        const char *imax_paths[] = {
            (out->plugged_type == 3) ? "class/power_supply/wireless/current_max" : "class/power_supply/usb/current_max",
            "class/power_supply/usb/current_now",
        };
        if (ro_read_first_positive_i64(imax_paths, 2, &val) == 0) {
            out->plugged_max_curr_ua = scale_ma_to_ua_positive(val);
        } else {
            out->plugged_max_curr_ua = (out->plugged_type == 1) ? 1500000 :
                                       (out->plugged_type == 3) ? 1000000 : 500000;
        }

        /* baseline-T5 (DEF-16): Decouple pluggedMaxVoltage * pluggedMaxCurrent from
         * >=80% bypass / thermal 500mA (482.5mA) maintenance current clamp so OHOS UI
         * dynamically displays real negotiated adapter wattage (18W/33W/65W/90W), NEVER Max 3W. */
        if (out->display_power_mw >= 15000) {
            int64_t raw_mw = ((int64_t)out->plugged_max_volt_uv * (int64_t)out->plugged_max_curr_ua) / 1000000000LL;
            if (raw_mw < ((int64_t)out->display_power_mw * 8LL) / 10LL) {
                int32_t nom_v_uv = 9000000;
                if (pol.adapter_vmax_mv >= 9000) {
                    nom_v_uv = scale_mv_to_uv(pol.adapter_vmax_mv);
                } else if (out->display_power_mw >= 45000) {
                    nom_v_uv = 20000000;
                } else if (out->display_power_mw >= 27000) {
                    nom_v_uv = 11000000;
                }
                if (nom_v_uv <= 0)
                    nom_v_uv = 9000000;
                out->plugged_max_volt_uv = nom_v_uv;
                out->plugged_max_curr_ua = clamp_i32(((int64_t)out->display_power_mw * 1000000000LL) / (int64_t)nom_v_uv);
            }
        }
    }

    /* Energy / Charge Counter / Real Battery Health normalization (uAh -> mAh & %) */
    const char *design_only_paths[] = {
        c_des[0] ? c_des : NULL,
        "class/power_supply/battery/charge_full_design",
        "class/power_supply/bms/charge_full_design",
    };
    const char *full_only_paths[] = {
        c_full[0] ? c_full : NULL,
        "class/power_supply/battery/charge_full",
        "class/power_supply/bms/charge_full",
    };
    int64_t design_uah = DIJUN_BATT_RATED_UAH;
    int64_t full_uah = 0;
    if (ro_read_first_positive_i64(design_only_paths, 3, &val) == 0) {
        if (val < 20000) val *= 1000;
        design_uah = val;
    }
    if (ro_read_first_positive_i64(full_only_paths, 3, &val) == 0) {
        if (val < 20000) val *= 1000;
        full_uah = val;
    } else {
        full_uah = design_uah;
    }
    out->total_energy_uah = clamp_i32(design_uah);
    out->charge_design_mah = clamp_i32(design_uah / 1000LL);
    out->charge_full_mah = clamp_i32(full_uah / 1000LL);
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
        out->battery_health_pct = (int32_t)hpct;
    } else {
        out->battery_health_pct = 100;
    }

    const char *cnt_paths[] = {
        c_cnt[0] ? c_cnt : NULL,
        "class/power_supply/battery/charge_counter",
        "class/power_supply/bms/charge_counter",
    };
    if (ro_read_first_positive_i64(cnt_paths, 3, &val) == 0) {
        if (val < 20000) val *= 1000;
        out->charge_counter_uah = clamp_i32(val);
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
    if (ui_norm && cap_pct >= 50 && cap_pct < 100) {
        out->ui_normalized = 1;
        out->capacity = normalize_ui_capacity(out->raw_capacity, cap_pct, ui_norm);
        if (out->raw_capacity >= cap_pct) {
            out->soc_decimal = 1000;
        } else {
            int64_t dec = ((int64_t)out->raw_capacity * 1000LL) / (int64_t)cap_pct;
            if (dec < 0) dec = 0;
            if (dec > 1000) dec = 1000;
            out->soc_decimal = (int32_t)dec;
        }
    } else {
        out->ui_normalized = 0;
        if (out->total_energy_uah > 0 && out->charge_counter_uah > 0) {
            int64_t dec = ((int64_t)out->charge_counter_uah * 1000LL) / (int64_t)out->total_energy_uah;
            if (dec < 0) dec = 0;
            if (dec > 1000) dec = 1000;
            out->soc_decimal = (int32_t)dec;
        } else {
            out->soc_decimal = out->capacity * 10;
        }
    }

    /* Charge state with unplug DISABLE enforcement and Full promotion at 100% / active cap bypass */
    char stat_buf[64] = {0};
    int32_t raw_state = 0;
    if ((c_stat[0] && ro_read_rel_str(c_stat, stat_buf, sizeof(stat_buf)) == 0) ||
        ro_read_rel_str("class/power_supply/battery/status", stat_buf, sizeof(stat_buf)) == 0 ||
        ro_read_rel_str("class/power_supply/bms/status", stat_buf, sizeof(stat_buf)) == 0) {
        raw_state = parse_status_str(stat_buf);
    }

    if (out->plugged_type == 0) {
        /* Unplugged: never leak stale Full/Charging status onto UI */
        raw_state = 2; /* CHARGE_STATE_DISABLE */
    } else if (out->capacity >= 100 ||
               (out->bypass_active != 0 && out->charge_limit_pct < 100 &&
                out->raw_capacity >= out->charge_limit_pct)) {
        if (raw_state == 3 || eq_ci(stat_buf, "Not charging") ||
            out->bypass_active != 0 || llabs64(out->current_now_ua) <= 800000)
            raw_state = 3; /* CHARGE_STATE_FULL */
    } else if (raw_state == 0) {
        raw_state = 1; /* CHARGE_STATE_ENABLE */
    }
    out->charge_state = raw_state;

    /* Normal telemetry MUST leave uevent empty so BatteryNotify publishes all 7 standard events */
    out->uevent_hint[0] = '\0';

    return 0;
}
