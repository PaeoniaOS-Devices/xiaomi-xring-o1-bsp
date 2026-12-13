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

static void read_thermal_zones_dc(const char *sysroot, int *out_quiet_dc,
                                  int *out_charger_dc, int *out_conn_dc)
{
    *out_quiet_dc = -1000;
    *out_charger_dc = -1000;
    *out_conn_dc = -1000;

    char tz_dir[W39_PATH_MAX];
    if (w39_join_root(tz_dir, sizeof(tz_dir), sysroot, "/sys/class/thermal") != W39_OK) {
        return;
    }
    DIR *d = opendir(tz_dir);
    if (!d) {
        return;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0) {
            continue;
        }
        char tpath[W39_PATH_MAX];
        char vpath[W39_PATH_MAX];
        char type_buf[64];
        char val_buf[64];
        int n1 = snprintf(tpath, sizeof(tpath), "%s/%s/type", tz_dir, ent->d_name);
        int n2 = snprintf(vpath, sizeof(vpath), "%s/%s/temp", tz_dir, ent->d_name);
        if (n1 <= 0 || (size_t)n1 >= sizeof(tpath) || n2 <= 0 || (size_t)n2 >= sizeof(vpath)) {
            continue;
        }
        if (guard_read_text_safe(tpath, false, type_buf, sizeof(type_buf)) != W39_OK ||
            guard_read_text_safe(vpath, false, val_buf, sizeof(val_buf)) != W39_OK) {
            continue;
        }
        char *endp = NULL;
        long mc = strtol(val_buf, &endp, 10);
        if (endp == val_buf) {
            continue;
        }
        int dc = (int)(mc / 100L); /* mC -> 0.1C */
        if (strcmp(type_buf, "quiet_therm") == 0) {
            if (dc > *out_quiet_dc) {
                *out_quiet_dc = dc;
            }
        } else if (strcmp(type_buf, "charger_therm") == 0) {
            if (dc > *out_charger_dc) {
                *out_charger_dc = dc;
            }
        } else if (strcmp(type_buf, "conn_therm") == 0) {
            if (dc > *out_conn_dc) {
                *out_conn_dc = dc;
            }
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

static int detect_wireless_fod(const char *sysroot)
{
    int fod = 0;
    /* Kernel does not expose wireless_master/fod_status; keep fault-injection hook only. */
    if (guard_read_int_rel_safe(sysroot, "/data/vendor/dijun/escape_hatch/wls_fod_fault",
                                true, &fod) == W39_OK &&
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
                                  bool *io_explicit_cap, bool *io_explicit_bypass)
{
    /* (DEF-11) + Mod10 Dual-Mode Charging Closure:
     * Read DijunControl charging_policy.conf FIRST, then charge_policy.cfg and legacy
     * dijun_smart_chg.mode. Parse each file independently so policy_source=seed|user
     * scopes strictly to the file containing it:
     *   - policy_source=user -> explicit user override (always wins over unattended/DP-1).
     *   - policy_source=seed -> factory default seed (does NOT block unattended_mode=1 / dp_on=1).
     *   - untagged file matching the exact legacy pre-Mod10 100/0 factory seed schema
     *     (7-key charging_policy.conf or 5-key charge_policy.cfg) -> treated as legacy seed
     *     so upgrades on existing R2 devices allow unattended_mode=1 / dp_on=1 immediately,
     *     while explicit user overrides (custom limit <100, bypass=1, or minimal override
     *     files such as S14) remain strictly respected!
     * Strict line-by-line parsing with O_NOFOLLOW | O_NONBLOCK. */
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
                    } else if ((strcmp(key, "bypass_80_enabled") == 0 || strcmp(key, "auto_bypass") == 0) &&
                               parse_strict_int(val, &iv)) {
                        f_bypass = (iv != 0) ? 1 : -1;
                        if (strcmp(key, "bypass_80_enabled") == 0 && iv == 0) f_seed_conf_mask |= (1U << 1);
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
                    } else if (strcmp(key, "pps_full_unlock") == 0 && parse_strict_int(val, &iv) && iv == 1) {
                        f_seed_conf_mask |= (1U << 2);
                    } else if (strcmp(key, "smart_fv") == 0 && parse_strict_int(val, &iv) && iv == 0) {
                        f_seed_conf_mask |= (1U << 3);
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
    if (!user_charge_decided && seed_charge_seen) {
        if (seed_cap != 0 && io_cap_pct && *io_cap_pct == 0) {
            *io_cap_pct = seed_cap;
        }
        if (seed_bypass != 0 && io_auto_bypass && *io_auto_bypass == 0) {
            *io_auto_bypass = seed_bypass;
        }
    }
}

static void sample_adapter_negotiated_telemetry(w39_guard_ctx_t *ctx, const char *sysroot,
                                                int usb_on, int wls_on, bool any_bypass_active)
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

    if (usb_on <= 0 && wls_on <= 0) {
        ctx->cached_adapter_max_w = 0;
        ctx->cached_adapter_vmax_mv = 0;
        ctx->cached_adapter_imax_ma = 0;
        return;
    }

    int apdo_w = 0;
    int common_w = 0;
    int qtype = 0;
    int pd_ver = 0;
    int pd_adp = 0;
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/apdo_max", false, &apdo_w);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/charger_common/power_max", false, &common_w);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/charger_common/quick_charge_type", false, &qtype);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/verified", false, &pd_ver);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter", false, &pd_adp);

    static const char *const kRealTypePaths[3] = {
        "/sys/class/xm_power/charger/charger_common/real_type",
        "/sys/class/power_supply/usb/real_type",
        "/sys/class/power_supply/usb/type"
    };
    for (size_t i = 0; i < 3; ++i) {
        char tp[W39_PATH_MAX];
        char tbuf[48];
        if (w39_join_root(tp, sizeof(tp), sysroot, kRealTypePaths[i]) == W39_OK &&
            guard_read_text_safe(tp, false, tbuf, sizeof(tbuf)) == W39_OK &&
            tbuf[0] != '\0' && strcmp(tbuf, "Unknown") != 0) {
            snprintf(s->real_type, sizeof(s->real_type), "%s", tbuf);
            break;
        }
    }

    int max_w = (apdo_w > common_w) ? apdo_w : common_w;
    if (max_w < 0 || max_w > 240) {
        max_w = 0;
    }

    int raw_vmax = 0;
    int raw_imax = 0;
    if (wls_on > 0) {
        (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/wireless/voltage_max", false, &raw_vmax);
        (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/wireless/current_max", false, &raw_imax);
    } else {
        (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/voltage_max", false, &raw_vmax);
        (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/current_max", false, &raw_imax);
    }
    int vmax_mv = (raw_vmax > 30000) ? (raw_vmax / 1000) : raw_vmax;
    int imax_ma = (raw_imax > 20000) ? (raw_imax / 1000) : raw_imax;

    /* Decouple negotiated adapter power from >=80% bypass / 500mA maintenance current clamp */
    if (!any_bypass_active && imax_ma > 600 && vmax_mv >= 4000) {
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
    } else if (pd_adp > 0 || pd_ver > 0 || strstr(s->real_type, "PD") != NULL) {
        max_w = 18;
    }

    if (max_w >= 45) {
        s->adapter_vmax_mv = (ctx->cached_adapter_vmax_mv >= 15000) ? ctx->cached_adapter_vmax_mv : 20000;
        s->adapter_imax_ma = (max_w * 1000) / (s->adapter_vmax_mv / 1000);
    } else if (max_w >= 27) {
        s->adapter_vmax_mv = (ctx->cached_adapter_vmax_mv >= 9000) ? ctx->cached_adapter_vmax_mv : 11000;
        s->adapter_imax_ma = (max_w * 1000) / (s->adapter_vmax_mv / 1000);
    } else if (max_w >= 15) {
        s->adapter_vmax_mv = (ctx->cached_adapter_vmax_mv >= 9000) ? ctx->cached_adapter_vmax_mv : 9000;
        s->adapter_imax_ma = (max_w * 1000) / (s->adapter_vmax_mv / 1000);
    } else {
        s->adapter_vmax_mv = (vmax_mv > 0) ? vmax_mv : 5000;
        s->adapter_imax_ma = (imax_ma > 0) ? imax_ma : 500;
    }

    s->adapter_max_w = max_w;
    s->quick_charge_type = (qtype > 0) ? qtype : 0;
    s->pd_verified = (pd_ver > 0) ? 1 : 0;
}

static void publish_charge_policy_state_locked(w39_guard_ctx_t *ctx)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot,
                      "/data/vendor/dijun/charge_policy.state") != W39_OK) {
        return;
    }
    const w39_guard_snapshot_t *s = &ctx->snap;
    char buf[640];
    int n = snprintf(buf, sizeof(buf),
                     "cap_pct=%d\nui_normalize=%d\nbypass_armed=%d\nbypass_active=%d\n"
                     "revchg_active=%d\nsmart_fv=%d\npower_tier_w=%d\nbypass_scenes=0x%x\n"
                     "capacity_pct=%d\nbatt_temp_dc=%d\nvbat_mv=%d\n"
                     "charge_enable=%d\ninput_suspend=%d\nsmart_chg_hex=0x%08x\n"
                     "adapter_max_w=%d\nadapter_vmax_mv=%d\nadapter_imax_ma=%d\n"
                     "quick_charge_type=%d\npd_verified=%d\nfg_authentic=%d\nreal_type=%s\n",
                     s->eff_cap_pct,
                     s->eff_ui_normalize ? 1 : 0,
                     s->eff_bypass_armed ? 1 : 0,
                     s->eff_auto_bypass_active ? 1 : 0,
                     s->eff_revchg_mode ? 1 : 0,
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
                     s->real_type[0] ? s->real_type : "none");
    if (n > 0 && (size_t)n < sizeof(buf)) {
        ctx->policy_write_seq++;
        (void)guard_write_text_atomic_nofollow(path, buf, (size_t)n, ctx->policy_write_seq);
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
    char json[1600];
    int n = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"active_fuses\":%u,\"port_mode\":\"%s\",\"xr_force_role\":%d,"
        "\"iin_ma\":%d,\"ichg_ma\":%d,\"wired_chg_ua\":%d,\"wired_ctrl_lvl\":%d,"
        "\"wls_ctrl_lvl\":%d,\"charge_enable\":%d,\"input_suspend\":%d,"
        "\"revchg_mode\":%d,\"wls_rx_sleep\":%d,\"smart_chg_hex\":\"0x%08x\","
        "\"cap_pct\":%d,\"bypass_armed\":%d,\"bypass_active\":%d,"
        "\"capacity\":%d,\"batt_temp_dc\":%d,\"eff_temp_dc\":%d,\"skin_temp_dc\":%d,"
        "\"charger_therm_dc\":%d,\"conn_temp_dc\":%d,\"screen_on\":%d,\"unattended_mode\":%d,"
        "\"vbat_mv\":%d,\"usb_online\":%d,\"wls_online\":%d,\"dp_connected\":%d,"
        "\"fod_detected\":%d,\"wireless_escape_online\":%s,\"escape_lost_ms\":%llu,"
        "\"fallback_trips\":%llu,\"fod_trips\":%llu,\"jeita_trips\":%llu,"
        "\"overtemp_43c_trips\":%llu,\"wdt_pets\":%llu,\"card0_fd_violations\":%u}\n",
        s->active_fuses, w39_port_mode_name(s->port_mode), s->xr_force_role,
        s->eff_iin_ma, s->eff_ichg_ma, s->eff_wired_chg_ua, s->eff_wired_ctrl_lvl,
        s->eff_wls_ctrl_lvl, s->eff_charge_enable, s->eff_input_suspend,
        s->eff_revchg_mode, s->eff_wls_rx_sleep, s->eff_smart_chg_hex,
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
        s->card0_fd_violations);
    if (n > 0 && (size_t)n < sizeof(json)) {
        ctx->policy_write_seq++;
        (void)guard_write_text_atomic_nofollow(path, json, (size_t)n, ctx->policy_write_seq);
    }
}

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
    ctx->initialized = true;
    return W39_OK;
}

void w39_guard_destroy(w39_guard_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized) {
        return;
    }
    pthread_mutex_destroy(&ctx->lock);
    ctx->initialized = false;
}

static int w39_guard_step_locked(w39_guard_ctx_t *ctx, int64_t override_uptime_ms,
                                 uint64_t eff_now, w39_guard_snapshot_t *out_snap)
{
    const char *sysroot = ctx->cfg.sysroot;
    uint64_t boot_up_ms = 0;
    (void)w39_read_boot_uptime_ms(sysroot, override_uptime_ms, &boot_up_ms);

    int cap = 50;
    int btemp_dc = 250;
    int vbat_raw = 3900000;
    int usb_on = 0;
    int wls_on = 0;
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/battery/capacity", false, &cap);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/battery/temp", false, &btemp_dc);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/battery/voltage_now", false, &vbat_raw);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/usb/online", false, &usb_on);
    (void)guard_read_int_rel_safe(sysroot, "/sys/class/power_supply/wireless/online", false, &wls_on);
    if (cap < 0) cap = 0;
    if (cap > 100) cap = 100;
    int vbat_mv = (vbat_raw > 20000) ? (vbat_raw / 1000) : vbat_raw;

    int quiet_dc = -1000;
    int charger_dc = -1000;
    int conn_dc = -1000;
    read_thermal_zones_dc(sysroot, &quiet_dc, &charger_dc, &conn_dc);
    /* Isolate charge-pump hotspot (charger_therm) from skin temp: use max(quiet_therm, battery) */
    int skin_temp_dc = (quiet_dc > -1000 && quiet_dc > btemp_dc) ? quiet_dc : btemp_dc;
    int eff_temp_dc = skin_temp_dc;
    int screen_on = detect_screen_on_ro(sysroot);
    int unattended_on = read_unattended_mode_ro(sysroot);

    int dp_on = detect_dp_connected_ro(sysroot);
    int fod_raw = detect_wireless_fod(sysroot);
    w39_port_mode_t cur_mode = read_active_port_mode(sysroot);

    w39_escape_liveness_t live;
    (void)w39_escape_probe_liveness(sysroot, eff_now, ctx->cfg.hb_max_age_ms, &live);

    w39_chg_policy_t eff_policy = ctx->cfg.policy;
    int rev_req = ctx->has_ipc_revchg_req ? ctx->ipc_revchg_req : ctx->cfg.revchg_request;
    int cfg_cap_pct = ctx->cfg.custom_cap_pct;
    int cfg_ui_norm = ctx->cfg.ui_normalize_cap;
    int cfg_auto_bypass = ctx->cfg.auto_bypass_master;
    uint32_t cfg_bypass_scenes = ctx->cfg.auto_bypass_scenes;
    int cfg_power_tier_w = ctx->cfg.power_tier_w;
    bool explicit_cap = (cfg_cap_pct != 0);
    bool explicit_bypass = (cfg_auto_bypass != 0);
    parse_smart_mode_file(sysroot, &eff_policy, &rev_req, &cfg_cap_pct,
                          &cfg_ui_norm, &cfg_auto_bypass, &cfg_bypass_scenes,
                          &cfg_power_tier_w, &explicit_cap, &explicit_bypass);

    /* Priority:
     *   1. User charging_policy.conf / CLI explicit settings
     *   2. unattended_mode == 1 (or explicit BYPASS80 policy) -> 80% bypass (0x00500011)
     *   3. DP-1 desktop power (or DP_DESK policy) -> 80% bypass (0x00500011)
     *   4. Default daily interactive mode -> 100% stock full charge (0x00500010) */
    bool bypass_armed = false;
    int eff_stop_soc = W39_DAILY_DEFAULT_CAP_PCT;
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
     *    Each condition latches and recovers independently on its own hysteresis; NEVER kicks USB role! */
    bool jeita_trip_edge = false;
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

    if (ctx->conn_antiburn_latched) {
        if (conn_dc <= W39_TEMP_CONN_RESUME_DC) {
            ctx->conn_antiburn_latched = false;
        }
    } else if (conn_dc >= W39_TEMP_CONN_ANTIBURN_DC) {
        ctx->conn_antiburn_latched = true;
        jeita_trip_edge = true;
    }

    if (ctx->vbat_ovp_latched) {
        if (vbat_mv <= W39_VBAT_OVP_RESUME_MV) {
            ctx->vbat_ovp_latched = false;
        }
    } else if (vbat_mv >= W39_VBAT_OVP_ALARM_MV) {
        ctx->vbat_ovp_latched = true;
        jeita_trip_edge = true;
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

    /* 4. Gate 3c: Extreme Board Hotspot Fallback (charger_therm >= 60.0C only; NEVER kicks USB role) */
    if (ctx->charger_therm_hot_latched) {
        if (charger_dc <= W39_TEMP_CHARGER_THERM_RESUME_DC) {
            ctx->charger_therm_hot_latched = false;
        }
    } else if (charger_dc >= W39_TEMP_CHARGER_THERM_HOT_DC) {
        ctx->charger_therm_hot_latched = true;
        ctx->snap.overtemp_43c_trip_count++;
    }
    ctx->thermal_43c_latched = ctx->charger_therm_hot_latched;
    if (ctx->charger_therm_hot_latched) {
        fuses |= W39_FUSE_TEMP_43C_THROTTLE_500MA;
    }

    /* 4b. Stock Smooth Skin Thermal Curves (Wired Off-Screen + OLED Screen-ON + Wireless Off/On) */
    ctx->wired_skin_tier = update_temp_tier(
        skin_temp_dc, ctx->wired_skin_tier,
        kWiredSkinTiers, (int)(sizeof(kWiredSkinTiers) / sizeof(kWiredSkinTiers[0])));
    int thermal_wired_ua = kWiredSkinTiers[ctx->wired_skin_tier].val;

    int thermal_wired_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    if (screen_on != 0) {
        ctx->wired_screen_tier = update_temp_tier(
            skin_temp_dc, ctx->wired_screen_tier,
            kWiredScreenTiers, (int)(sizeof(kWiredScreenTiers) / sizeof(kWiredScreenTiers[0])));
        thermal_wired_lvl = kWiredScreenTiers[ctx->wired_screen_tier].val;
    } else {
        ctx->wired_screen_tier = 0;
    }

    int thermal_wls_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    if (screen_on != 0) {
        ctx->wls_off_tier = 0;
        ctx->wls_on_tier = update_temp_tier(
            skin_temp_dc, ctx->wls_on_tier,
            kWlsScreenOnTiers, (int)(sizeof(kWlsScreenOnTiers) / sizeof(kWlsScreenOnTiers[0])));
        thermal_wls_lvl = kWlsScreenOnTiers[ctx->wls_on_tier].val;
    } else {
        ctx->wls_on_tier = 0;
        ctx->wls_off_tier = update_temp_tier(
            skin_temp_dc, ctx->wls_off_tier,
            kWlsScreenOffTiers, (int)(sizeof(kWlsScreenOffTiers) / sizeof(kWlsScreenOffTiers[0])));
        thermal_wls_lvl = kWlsScreenOffTiers[ctx->wls_off_tier].val;
    }

    /* 5. Gate 3d: Wireless FOD Emergency Stop (fault-injection hook -> RX sleep + revchg off) */
    if (fod_raw) {
        if (!ctx->fod_fault_latched) {
            ctx->snap.fod_trip_count++;
        }
        ctx->fod_fault_latched = true;
    } else if (ctx->fod_fault_latched && wls_on == 0) {
        /* Clear FOD latch only once foreign object / wireless pad is physically removed */
        ctx->fod_fault_latched = false;
    }
    if (ctx->fod_fault_latched) {
        fuses |= W39_FUSE_WIRELESS_FOD_EMERG_STOP;
    }

    /* 6. Dual-Mode 100%/80% Cap & Scene-Based Zero-Current Bypass */
    int eff_resume_soc = (eff_stop_soc > 5) ? (eff_stop_soc - 5) : 0;
    uint32_t active_scenes = 0U;

    bool cap_bypass_mode = bypass_armed && (eff_stop_soc < 100);
    if (cap_bypass_mode) {
        if (cap >= eff_stop_soc) {
            ctx->bypass80_paused = true;
        } else if (cap < eff_resume_soc) {
            ctx->bypass80_paused = false;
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
    if (scene_auto_bypass_en && usb_on != 0 && cap >= 50) {
        if (usb_ncm_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_USB_DATA_NCM) != 0U) {
            active_scenes |= W39_BYPASS_SCENE_USB_DATA_NCM;
            scene_bypass_now = true;
        }
        if (gaming_on != 0 && (bypass_scenes_mask & W39_BYPASS_SCENE_GAMING_LOAD) != 0U) {
            active_scenes |= W39_BYPASS_SCENE_GAMING_LOAD;
            scene_bypass_now = true;
        }
    }

    bool any_bypass_active = ctx->bypass80_paused || scene_bypass_now;
    if (ctx->bypass80_paused) {
        fuses |= W39_FUSE_BYPASS80_STOP_CHARGE;
    }
    if (scene_bypass_now) {
        fuses |= W39_FUSE_AUTO_BYPASS_SCENE;
    }

    /* Compute authoritative MCA buck voter & thermal targets:
     *   - Normal / smooth thermal / bypass: release buck voters ("dijun_pd_guard buck 0")
     *   - Disaster cutoff / board >=60C / Gate-1 rescue / explicit safe500: clamp 500mA */
    bool safe500_clamp = (force_periph_fallback ||
                          drp_wloss_safe_500ma ||
                          ctx->jeita_cutoff_latched ||
                          ctx->charger_therm_hot_latched);
    int iin_ma = 0;
    int ichg_ma = 0;
    int wired_ua = W39_WIRED_CURR_UNLIMITED_UA;
    int wired_lvl = W39_CTRL_LIMIT_UNTHROTTLED;
    int wls_lvl = W39_CTRL_LIMIT_UNTHROTTLED;

    if (safe500_clamp) {
        iin_ma = W39_SAFE_FALLBACK_MA;
        ichg_ma = W39_SAFE_FALLBACK_MA;
        wired_ua = W39_SAFE_FALLBACK_UA;
        wired_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
        wls_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    } else {
        int tier_cap_ua = power_tier_w_to_ua(cfg_power_tier_w, ctx->cfg.requested_max_ma);
        wired_ua = (thermal_wired_ua < tier_cap_ua) ? thermal_wired_ua : tier_cap_ua;
        wired_lvl = thermal_wired_lvl;
        wls_lvl = ctx->fod_fault_latched ? W39_CTRL_LIMIT_FLOOR_500MA : thermal_wls_lvl;
    }

    int chg_enable = (ctx->jeita_cutoff_latched || any_bypass_active) ? 0 : 1;
    /* Only connector anti-burn (>=65C) or battery OVP (>=4650mV) asserts input_suspend=1 */
    int inp_suspend = (ctx->conn_antiburn_latched || ctx->vbat_ovp_latched) ? 1 : 0;

    int rev_en = 0;
    if (rev_req == 1) {
        /* Enforce atomic wireless RX/TX mutual exclusion inside step_locked for all
         * IPC and policy-file requests (preserve legacy CLI cfg.revchg_request==1). */
        bool wls_rx_conflict = (ctx->cfg.revchg_request != 1 && wls_on != 0);
        if (force_periph_fallback ||
            ctx->fod_fault_latched || ctx->jeita_cutoff_latched || ctx->charger_therm_hot_latched ||
            skin_temp_dc >= W39_TEMP_REVCHG_HOT_DC || btemp_dc >= W39_TEMP_REVCHG_HOT_DC ||
            cap < W39_REVCHG_MIN_SOC || usb_on != 0 || wls_rx_conflict) {
            rev_en = 0;
            fuses |= W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
        } else {
            rev_en = 1;
        }
    }
    int wls_rx_sleep = ctx->fod_fault_latched ? 1 : 0;
    int smart_soc_arg = (eff_stop_soc >= 50 && eff_stop_soc < 100) ? eff_stop_soc : W39_BYPASS_STOP_SOC;
    uint32_t smart_hex = (bypass_armed || any_bypass_active)
                             ? W39_SMART_CHG_MAKE_ENDURANCE_ON(smart_soc_arg)
                             : W39_SMART_CHG_MAKE_ENDURANCE_OFF(W39_BYPASS_STOP_SOC);

    /* Execute fallback to peripheral ONLY for Gate 1 / killswitch / rescue_hold / opt-in escape periph */
    int eff_xr_role = 2;
    if (force_periph_fallback) {
        (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_GUARD, false);
        cur_mode = W39_PORT_PERIPHERAL;
        eff_xr_role = 2;
        /* Sync deduplication cache with values just written by enforce_peripheral_lock */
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

    /* Apply deduplicated MCA charger & wireless votes (write only on init or target change) */
    if (!ctx->iin_written_once || iin_ma != ctx->last_iin_vote_ma) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/iin_limit",
                                "%s buck %d\n", W39_VOTER_GUARD, iin_ma);
        ctx->iin_written_once = true;
        ctx->last_iin_vote_ma = iin_ma;
    }
    if (!ctx->ichg_written_once || ichg_ma != ctx->last_ichg_vote_ma) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/ichg_limit",
                                "%s buck %d\n", W39_VOTER_GUARD, ichg_ma);
        ctx->ichg_written_once = true;
        ctx->last_ichg_vote_ma = ichg_ma;
    }
    if (!ctx->chg_en_written_once || chg_enable != ctx->last_chg_en) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                                "%s buck %d\n", W39_VOTER_GUARD, chg_enable);
        ctx->chg_en_written_once = true;
        ctx->last_chg_en = chg_enable;
    }
    if (!ctx->inp_susp_written_once || inp_suspend != ctx->last_inp_susp) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                                "%s buck %d\n", W39_VOTER_GUARD, inp_suspend);
        ctx->inp_susp_written_once = true;
        ctx->last_inp_susp = inp_suspend;
    }
    if (!ctx->wired_ua_written_once || wired_ua != ctx->last_wired_ua) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr",
                                "%d\n", wired_ua);
        ctx->wired_ua_written_once = true;
        ctx->last_wired_ua = wired_ua;
    }
    if (!ctx->wired_lvl_written_once || wired_lvl != ctx->last_wired_lvl) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wired_ctrl_limit",
                                "%d\n", wired_lvl);
        ctx->wired_lvl_written_once = true;
        ctx->last_wired_lvl = wired_lvl;
    }
    if (!ctx->wls_lvl_written_once || wls_lvl != ctx->last_wls_lvl) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charger_thermal/wireless_ctrl_limit",
                                "%d\n", wls_lvl);
        ctx->wls_lvl_written_once = true;
        ctx->last_wls_lvl = wls_lvl;
    }
    if (!ctx->revchg_written_once || rev_en != ctx->last_revchg) {
        int rwc = w39_write_rel_fmt(sysroot,
                                    "/sys/class/xm_power/charger/wls_rev_charge/reverse_chg_mode",
                                    "%d\n", rev_en);
        if (rwc == W39_OK) {
            ctx->revchg_written_once = true;
            ctx->last_revchg = rev_en;
        } else if (rev_en == 1) {
            /* Fail-Closed: never report or cache revchg_mode=1 if kernel sysfs write failed */
            rev_en = 0;
            fuses |= W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
        }
    }
    if (!ctx->wls_rx_sleep_written_once || wls_rx_sleep != ctx->last_wls_rx_sleep) {
        (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/wls_basic_charge/set_rx_sleep",
                                "%d\n", wls_rx_sleep);
        ctx->wls_rx_sleep_written_once = true;
        ctx->last_wls_rx_sleep = wls_rx_sleep;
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
    /* + baseline-R7: Clear artificial smart_fv capacity lock -> release true 6100mAh
     * capacity, deduplicated via read-only sysfs check to eliminate 1 Hz kernel dmesg spam
     * ("[mca_smart_charge]smart_charge_sysfs_store:956 set the 1 value = 0"). */
    int eff_smart_fv = 0;
    if (ctx->cfg.unlock_smart_fv_zero >= 0) {
        int cur_smart_fv = -1;
        bool need_smart_fv_write = !ctx->smart_fv_written_once;
        if (!need_smart_fv_write) {
            if (guard_read_int_rel_safe(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_fv",
                                        false, &cur_smart_fv) == W39_OK &&
                cur_smart_fv != 0) {
                need_smart_fv_write = true;
            }
        }
        if (need_smart_fv_write) {
            (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/smart_charge/smart_fv",
                                    "0\n");
            ctx->smart_fv_written_once = true;
            ctx->last_smart_fv_val = 0;
            ctx->smart_fv_write_count++;
        }
        eff_smart_fv = 0;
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
    ctx->snap.fod_detected = fod_raw;
    ctx->snap.wireless_escape_online = live.escape_online;
    ctx->snap.escape_lost_ms = lost_ms;
    ctx->snap.card0_fd_violations = w39_audit_card0_fds();
    sample_adapter_negotiated_telemetry(ctx, sysroot, usb_on, wls_on, any_bypass_active);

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
    /* Any safety / thermal / escape / FOD / revchg / DP condition -> immediate fast cadence */
    const uint32_t k_steady_bypass_mask =
        (W39_FUSE_BYPASS80_STOP_CHARGE | W39_FUSE_AUTO_BYPASS_SCENE);
    if ((snap->active_fuses & ~k_steady_bypass_mask) != 0U) {
        return base;
    }
    if (snap->fod_detected != 0 || snap->eff_revchg_mode != 0 || snap->dp_connected != 0) {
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
    if (snap->batt_temp_dc <= W39_TEMP_COLD_BACKOFF_GUARD_DC ||
        snap->vbat_mv >= 4500) {
        return base;
    }
    if (ctx && (ctx->cfg.enable_escape_watchdog || ctx->escape_loss_tracking ||
                ctx->thermal_43c_latched || ctx->jeita_cutoff_latched ||
                ctx->conn_antiburn_latched || ctx->vbat_ovp_latched ||
                ctx->charger_therm_hot_latched || ctx->fod_fault_latched)) {
        return base;
    }
    /* Unplugged screen-off cool steady state -> 30s deep-sleep friendly backoff */
    if (snap->usb_online == 0 && snap->wls_online == 0) {
        return (W39_POLL_STANDBY_UNPLUGGED_MS > base) ? W39_POLL_STANDBY_UNPLUGGED_MS : base;
    }
    /* Plugged: if actively fast-charging (<98% and charge enabled and not bypassed/suspended),
     * stay on high-frequency guard cadence to protect PPS / JEITA / thermal ramp! */
    bool steady_plugged = (snap->eff_charge_enable == 0 ||
                           snap->eff_input_suspend != 0 ||
                           snap->eff_auto_bypass_active ||
                           (snap->active_fuses & k_steady_bypass_mask) != 0U ||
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
    /* Fail-safe restore on daemon stop: lock 5V/500mA + peripheral before disarming watchdog */
    (void)w39_escape_enforce_peripheral_lock(sysroot, W39_VOTER_GUARD, false);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/charge_enable",
                            "%s buck 1\n", W39_VOTER_GUARD);
    (void)w39_write_rel_fmt(sysroot, "/sys/class/xm_power/charger/charge_interface/input_suspend",
                            "%s buck %d\n", W39_VOTER_GUARD, 0);
    ctx->iin_written_once = false;
    ctx->ichg_written_once = false;
    ctx->chg_en_written_once = false;
    ctx->inp_susp_written_once = false;
    ctx->wired_ua_written_once = false;
    ctx->wired_lvl_written_once = false;
    ctx->wls_lvl_written_once = false;
    ctx->revchg_written_once = false;
    ctx->wls_rx_sleep_written_once = false;

    if (ctx->cfg.watchdog_path[0] != '\0' && ctx->cfg.magic_close_on_shutdown) {
        (void)w39_write_text_direct(ctx->cfg.watchdog_path, "V", 1);
    }

    ctx->snap.port_mode = W39_PORT_PERIPHERAL;
    ctx->snap.xr_force_role = 2;
    ctx->snap.eff_iin_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_ichg_ma = W39_SAFE_FALLBACK_MA;
    ctx->snap.eff_wired_chg_ua = W39_SAFE_FALLBACK_UA;
    ctx->snap.eff_wired_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_wls_ctrl_lvl = W39_CTRL_LIMIT_FLOOR_500MA;
    ctx->snap.eff_revchg_mode = 0;
    ctx->snap.card0_fd_violations = w39_audit_card0_fds();
    persist_guard_status_locked(ctx);

    if (out_snap) {
        *out_snap = ctx->snap;
    }
    pthread_mutex_unlock(&ctx->lock);
    return W39_OK;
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
        uid == W39_UID_POWER_HOST || uid == W39_UID_BATTERY_EXTRA_HOST) {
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

static int persist_revchg_in_policy_conf_locked(w39_guard_ctx_t *ctx, int revchg_val)
{
    char path[W39_PATH_MAX];
    if (w39_join_root(path, sizeof(path), ctx->cfg.sysroot,
                      "/data/vendor/dijun/charging_policy.conf") != W39_OK) {
        return W39_ERR_NAMETOOLONG;
    }
    char existing[1024];
    existing[0] = '\0';
    int rrc = guard_read_text_safe(path, true, existing, sizeof(existing));
    if (rrc != W39_OK && rrc != -ENOENT) {
        /* Refuse to touch symlink/FIFO/directory target */
        return rrc;
    }
    if (rrc == W39_OK) {
        struct stat pst;
        if (lstat(path, &pst) == 0 && pst.st_size >= (off_t)(sizeof(existing) - 1U)) {
            /* Never silently truncate an oversized user charging_policy.conf */
            return -EMSGSIZE;
        }
    }

    char out_buf[1280];
    size_t out_len = 0U;
    bool wrote_key = false;
    if (rrc == W39_OK && existing[0] != '\0') {
        char *cur = existing;
        while (*cur != '\0') {
            char *eol = strchr(cur, '\n');
            if (eol) {
                *eol = '\0';
            }
            const char *s = cur;
            while (*s == ' ' || *s == '\t') {
                ++s;
            }
            /* Match parse_smart_mode_file() which trims whitespace around '=' (first-match wins) */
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
                                  "reverse_10w_enabled=%d\n", revchg_val ? 1 : 0);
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
    }
    if (!wrote_key) {
        int wn = snprintf(out_buf + out_len, sizeof(out_buf) - out_len,
                          "reverse_10w_enabled=%d\n", revchg_val ? 1 : 0);
        if (wn < 0 || (size_t)wn >= sizeof(out_buf) - out_len) {
            return W39_ERR_NAMETOOLONG;
        }
        out_len += (size_t)wn;
    }
    ctx->policy_write_seq++;
    return guard_write_text_atomic_nofollow(path, out_buf, out_len, ctx->policy_write_seq);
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

    if (strcmp(req_line, "GET status") == 0) {
        snprintf(resp_buf, resp_cap,
                 "OK cap=%d revchg=%d bypass=%d unattended=%d fuses=0x%x\n",
                 ctx->snap.capacity_pct,
                 ctx->snap.eff_revchg_mode ? 1 : 0,
                 ctx->snap.eff_auto_bypass_active ? 1 : 0,
                 ctx->snap.unattended_mode ? 1 : 0,
                 ctx->snap.active_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return W39_OK;
    }

    if (strcmp(req_line, "SET wireless_tx 1") == 0) {
        /* Reject UI reverse-TX request while wireless RX pad is actively supplying power */
        int wls_rx_on = 0;
        (void)guard_read_int_rel_safe(ctx->cfg.sysroot, "/sys/class/power_supply/wireless/online",
                                      false, &wls_rx_on);
        if (wls_rx_on > 0) {
            ctx->has_ipc_revchg_req = true;
            ctx->ipc_revchg_req = 0;
            (void)persist_revchg_in_policy_conf_locked(ctx, 0);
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

        ctx->has_ipc_revchg_req = true;
        ctx->ipc_revchg_req = 1;
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);

        if (snap.eff_revchg_mode == 1 &&
            (snap.active_fuses & W39_FUSE_REVCHG_INTERLOCK_BLOCKED) == 0U) {
            (void)persist_revchg_in_policy_conf_locked(ctx, 1);
            snprintf(resp_buf, resp_cap, "OK 1 fuses=0x%x\n", snap.active_fuses);
            pthread_mutex_unlock(&ctx->lock);
            return W39_OK;
        }

        /* 0x20 interlock blocked: roll back request so UI toggle snap-back matches hardware
         * and unplugging later will NOT silently enable reverse TX unexpectedly. */
        uint32_t blocked_fuses = snap.active_fuses | W39_FUSE_REVCHG_INTERLOCK_BLOCKED;
        ctx->ipc_revchg_req = 0;
        (void)persist_revchg_in_policy_conf_locked(ctx, 0);
        ctx->snap.eff_revchg_mode = 0;
        ctx->snap.active_fuses = blocked_fuses;
        publish_charge_policy_state_locked(ctx);
        persist_guard_status_locked(ctx);
        ctx->ipc_revchg_busy_count++;
        snprintf(resp_buf, resp_cap, "ERR BUSY fuses=0x%x\n", blocked_fuses);
        pthread_mutex_unlock(&ctx->lock);
        return -EBUSY;
    }

    if (strcmp(req_line, "SET wireless_tx 0") == 0) {
        ctx->has_ipc_revchg_req = true;
        ctx->ipc_revchg_req = 0;
        (void)persist_revchg_in_policy_conf_locked(ctx, 0);
        w39_guard_snapshot_t snap;
        (void)w39_guard_step_locked(ctx, override_uptime_ms, eff_now, &snap);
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
    while (handled < max_clients) {
        int cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        (void)w39_pd_jeita_ipc_handle_client_fd(ctx, cfd, override_uptime_ms, now_mono_ms);
        close(cfd);
        handled++;
    }
    return handled;
}
