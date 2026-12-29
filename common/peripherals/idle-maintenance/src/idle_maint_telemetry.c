/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "idle_maint_util.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static bool contains_icase_bounded(const char *hay, const char *needle)
{
    size_t hlen = im_strnlen_s(hay, 64u);
    size_t nlen = im_strnlen_s(needle, 64u);
    if (nlen == 0u || nlen > hlen) {
        return false;
    }
    for (size_t i = 0u; i + nlen <= hlen; ++i) {
        size_t j = 0u;
        for (; j < nlen; ++j) {
            unsigned char a = (unsigned char)hay[i + j];
            unsigned char b = (unsigned char)needle[j];
            if (a >= 'A' && a <= 'Z') {
                a = (unsigned char)(a + ('a' - 'A'));
            }
            if (b >= 'A' && b <= 'Z') {
                b = (unsigned char)(b + ('a' - 'A'));
            }
            if (a != b) {
                break;
            }
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

static int read_first_i64(const char *sysroot, const char *const *rels,
                          size_t count, int64_t *out)
{
    char full[DIJUN_IM_PATH_MAX * 2u];
    for (size_t i = 0u; i < count; ++i) {
        if (!rels[i]) {
            continue;
        }
        if (im_join_sysroot_path(sysroot, rels[i], full, sizeof(full)) != 0) {
            continue;
        }
        if (im_read_first_line_i64(full, out) == 0) {
            return 0;
        }
    }
    return -ENOENT;
}

static int parse_loadavg_x100(const char *buf, size_t len, uint32_t *out_x100)
{
    if (!buf || !out_x100 || len == 0u) {
        return -EINVAL;
    }
    size_t i = 0u;
    while (i < len && (buf[i] == ' ' || buf[i] == '\t')) {
        ++i;
    }
    uint64_t whole = 0u;
    bool saw_digit = false;
    while (i < len && buf[i] >= '0' && buf[i] <= '9') {
        saw_digit = true;
        uint64_t d = (uint64_t)(buf[i] - '0');
        if (whole > (UINT64_MAX - d) / 10u) {
            return -ERANGE;
        }
        whole = whole * 10u + d;
        ++i;
    }
    if (!saw_digit) {
        return -EINVAL;
    }
    uint64_t frac = 0u;
    if (i < len && buf[i] == '.') {
        ++i;
        uint32_t mult = 10u;
        while (i < len && buf[i] >= '0' && buf[i] <= '9') {
            if (mult > 0u) {
                frac += (uint64_t)(buf[i] - '0') * mult;
                mult /= 10u;
            }
            ++i;
        }
    }
    if (i < len && buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\n' && buf[i] != '\r') {
        return -EINVAL;
    }
    uint64_t val = im_sat_add_u64(im_sat_mul_u64(whole, 100u), frac);
    if (val > UINT32_MAX) {
        return -ERANGE;
    }
    *out_x100 = (uint32_t)val;
    return 0;
}

static void sample_charge_policy_ro(const char *sysroot, DijunImTelemetry *out)
{
    char path[DIJUN_IM_PATH_MAX * 2u];
    if (im_join_sysroot_path(sysroot, "/data/vendor/dijun/charge_policy.state",
                             path, sizeof(path)) != 0) {
        return;
    }
    char buf[4096];
    size_t n = 0u;
    int rc = im_read_file_exact_no_symlink(path, buf, sizeof(buf), &n);
    if (rc == -ENOENT) {
        return;
    }
    if (rc != 0 || memchr(buf, '\0', n) != NULL) {
        /* Fail-closed if policy file exists but is unreadable/symlink/truncated/corrupt */
        out->typec_lpd_active = true;
        return;
    }
    size_t pos = 0u;
    while (pos < n) {
        size_t nl = pos;
        while (nl < n && buf[nl] != '\n') {
            ++nl;
        }
        size_t llen = nl - pos;
        const char *ln = buf + pos;
        if (llen > 0u && ln[llen - 1u] == '\r') {
            --llen;
        }
        int64_t v = 0;
        if (llen > 17u && memcmp(ln, "typec_lpd_active=", 17u) == 0) {
            if (im_parse_i64_strict(ln + 17u, llen - 17u, &v) == 0) {
                out->typec_lpd_active = (v != 0);
            } else {
                out->typec_lpd_active = true;
            }
        } else if (llen > 22u && memcmp(ln, "typec_antiburn_active=", 22u) == 0) {
            if (im_parse_i64_strict(ln + 22u, llen - 22u, &v) == 0) {
                out->typec_antiburn_active = (v != 0);
            } else {
                out->typec_antiburn_active = true;
            }
        }
        pos = (nl < n) ? (nl + 1u) : n;
    }
}

static void sample_perf_status_ro(const char *sysroot, DijunImTelemetry *out)
{
    char path[DIJUN_IM_PATH_MAX * 2u];
    if (im_join_sysroot_path(sysroot, "/data/vendor/dijun/perf_daemon.status",
                             path, sizeof(path)) != 0) {
        out->foreground_active = true;
        return;
    }
    char buf[4096];
    size_t n = 0u;
    int rc = im_read_file_exact_no_symlink(path, buf, sizeof(buf), &n);
    if (rc == -ENOENT) {
        return;
    }
    if (rc != 0 || memchr(buf, '\0', n) != NULL) {
        out->foreground_active = true;
        return;
    }
    size_t pos = 0u;
    while (pos < n) {
        size_t nl = pos;
        while (nl < n && buf[nl] != '\n') {
            ++nl;
        }
        size_t llen = nl - pos;
        const char *ln = buf + pos;
        if (llen > 0u && ln[llen - 1u] == '\r') {
            --llen;
        }
        if (im_has_ctrl_chars(ln, llen)) {
            out->foreground_active = true;
            return;
        }
        int64_t v = 0;
        if (llen > 18u && memcmp(ln, "foreground_active=", 18u) == 0) {
            if (im_parse_i64_strict(ln + 18u, llen - 18u, &v) == 0) {
                out->foreground_active = (v != 0);
            } else {
                out->foreground_active = true;
            }
        } else if (llen > 10u && memcmp(ln, "fg_active=", 10u) == 0) {
            if (im_parse_i64_strict(ln + 10u, llen - 10u, &v) == 0) {
                out->foreground_active = (v != 0);
            } else {
                out->foreground_active = true;
            }
        }
        pos = (nl < n) ? (nl + 1u) : n;
    }
}

static void sample_screen_ro(const char *sysroot, DijunImTelemetry *out)
{
    static const char *const k_drm_en[] = {
        "/sys/class/drm/card0-DSI-1/enabled",
        "/sys/class/drm/card1-DSI-1/enabled",
    };
    static const char *const k_bl[] = {
        "/sys/class/backlight/panel0-backlight/actual_brightness",
        "/sys/class/backlight/panel0-backlight/brightness",
    };
    bool drm_known = false;
    bool drm_on = false;
    char full[DIJUN_IM_PATH_MAX * 2u];
    char sbuf[32];
    for (size_t i = 0u; i < 2u; ++i) {
        if (im_join_sysroot_path(sysroot, k_drm_en[i], full, sizeof(full)) == 0 &&
            im_read_first_line_str(full, sbuf, sizeof(sbuf)) == 0) {
            size_t slen = im_strnlen_s(sbuf, sizeof(sbuf));
            if (slen == 8u && memcmp(sbuf, "disabled", 8u) == 0) {
                drm_known = true;
                drm_on = false;
            } else if (slen == 7u && memcmp(sbuf, "enabled", 7u) == 0) {
                drm_known = true;
                drm_on = true;
            } else {
                drm_known = false;
            }
            break;
        }
    }
    int64_t bri = 0;
    bool bri_known = (read_first_i64(sysroot, k_bl, 2u, &bri) == 0);
    if (drm_known && !drm_on) {
        out->screen_known = true;
        out->screen_on = false;
    } else if (bri_known) {
        out->screen_known = true;
        out->screen_on = (bri > 0);
    } else if (drm_known) {
        out->screen_known = true;
        out->screen_on = drm_on;
    } else {
        out->screen_known = false;
        out->screen_on = true; /* fail-closed when unknown */
    }
}

static void sample_thermal_zones_ro(const char *sysroot, DijunImTelemetry *out)
{
    int32_t max_board_tc = -1000;
    bool board_found = false;
    char p_type[DIJUN_IM_PATH_MAX * 2u];
    char p_temp[DIJUN_IM_PATH_MAX * 2u];
    char rel_t[96];
    char rel_v[96];
    char tname[64];

    for (int z = 0; z < 40; ++z) {
        int n1 = snprintf(rel_t, sizeof(rel_t), "/sys/class/thermal/thermal_zone%d/type", z);
        int n2 = snprintf(rel_v, sizeof(rel_v), "/sys/class/thermal/thermal_zone%d/temp", z);
        if (n1 <= 0 || n1 >= (int)sizeof(rel_t) || n2 <= 0 || n2 >= (int)sizeof(rel_v)) {
            continue;
        }
        if (im_join_sysroot_path(sysroot, rel_t, p_type, sizeof(p_type)) != 0 ||
            im_join_sysroot_path(sysroot, rel_v, p_temp, sizeof(p_temp)) != 0) {
            continue;
        }
        if (im_read_first_line_str(p_type, tname, sizeof(tname)) != 0) {
            continue;
        }
        int64_t raw = 0;
        if (im_read_first_line_i64(p_temp, &raw) != 0) {
            continue;
        }
        int64_t tc = (raw >= 1000 || raw <= -1000) ? (raw / 100) : raw;
        if (tc < -500 || tc > 1500) {
            continue;
        }
        if (!out->batt_temp_valid &&
            (contains_icase_bounded(tname, "battery") ||
             (im_strnlen_s(tname, 64u) == 3u && memcmp(tname, "bms", 3u) == 0))) {
            out->batt_temp_tenth_c = (int32_t)tc;
            out->batt_temp_valid = true;
        } else if (contains_icase_bounded(tname, "quiet_therm") ||
                   contains_icase_bounded(tname, "soc-thermal") ||
                   contains_icase_bounded(tname, "cpu_therm")) {
            if (!board_found || (int32_t)tc > max_board_tc) {
                max_board_tc = (int32_t)tc;
                board_found = true;
            }
        }
    }
    if (board_found) {
        out->board_temp_tenth_c = max_board_tc;
        out->board_temp_valid = true;
    }
}

int dijun_im_sample_telemetry(const DijunImConfig *cfg,
                              DijunImTelemetry *out,
                              char *diag, size_t diag_cap)
{
    if (!cfg || !out) {
        im_set_diag(diag, diag_cap, "null telemetry arg");
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    const char *sr = cfg->sysroot;

    static const char *const k_cap[] = {
        "/sys/class/power_supply/battery/capacity",
        "/sys/class/power_supply/bms/capacity",
    };
    static const char *const k_temp[] = {
        "/sys/class/power_supply/battery/temp",
        "/sys/class/power_supply/bms/temp",
    };
    static const char *const k_pres[] = {
        "/sys/class/power_supply/battery/present",
        "/sys/class/power_supply/bms/present",
    };
    static const char *const k_cycle[] = {
        "/sys/class/power_supply/battery/cycle_count",
        "/sys/class/power_supply/bms/cycle_count",
    };
    static const char *const k_full[] = {
        "/sys/class/power_supply/battery/charge_full",
        "/sys/class/power_supply/bms/charge_full",
    };
    static const char *const k_des[] = {
        "/sys/class/power_supply/battery/charge_full_design",
        "/sys/class/power_supply/bms/charge_full_design",
    };
    static const char *const k_online[] = {
        "/sys/class/power_supply/usb/online",
        "/sys/class/power_supply/ac/online",
        "/sys/class/power_supply/wireless/online",
    };

    int64_t val = 0;
    if (read_first_i64(sr, k_cap, 2u, &val) == 0 && val >= 0 && val <= 100) {
        out->battery_pct = (int32_t)val;
    } else {
        out->battery_pct = -1;
    }

    if (read_first_i64(sr, k_temp, 2u, &val) == 0 && val >= -500 && val <= 1500) {
        out->batt_temp_tenth_c = (int32_t)val;
        out->batt_temp_valid = true;
    }

    if (read_first_i64(sr, k_pres, 2u, &val) == 0) {
        out->battery_present = (val != 0);
    } else {
        out->battery_present = (out->battery_pct >= 0);
    }

    if (read_first_i64(sr, k_cycle, 2u, &val) == 0 && val >= 0 && val <= 100000) {
        out->cycle_count = (int32_t)val;
        out->cycle_count_valid = true;
    }

    int64_t full_uah = 0;
    int64_t des_uah = 0;
    if (read_first_i64(sr, k_full, 2u, &full_uah) == 0 && full_uah > 0) {
        out->charge_full_mah = (int32_t)(full_uah / 1000);
    }
    if (read_first_i64(sr, k_des, 2u, &des_uah) == 0 && des_uah > 0) {
        out->charge_design_mah = (int32_t)(des_uah / 1000);
    }
    if (full_uah > 0 && des_uah > 0) {
        uint64_t soh = im_sat_mul_u64((uint64_t)full_uah, 100u) / (uint64_t)des_uah;
        if (soh > 100u) {
            soh = 100u;
        }
        out->soh_pct = (int32_t)soh;
    }

    char full[DIJUN_IM_PATH_MAX * 2u];
    for (size_t i = 0u; i < 3u; ++i) {
        if (im_join_sysroot_path(sr, k_online[i], full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val > 0) {
            out->charging = true;
            break;
        }
    }

    sample_charge_policy_ro(sr, out);
    sample_perf_status_ro(sr, out);
    sample_screen_ro(sr, out);
    sample_thermal_zones_ro(sr, out);

    /* Loadavg (1-min) strictly read-only; fail-closed UINT32_MAX on read/parse/overflow */
    out->load_x100 = UINT32_MAX;
    if (im_join_sysroot_path(sr, "/proc/loadavg", full, sizeof(full)) == 0) {
        char lbuf[128];
        size_t ln = 0u;
        int lrc = im_read_file_exact_bounded(full, lbuf, sizeof(lbuf), &ln);
        if (lrc == 0) {
            if (parse_loadavg_x100(lbuf, ln, &out->load_x100) != 0) {
                out->load_x100 = UINT32_MAX;
            }
        } else if (lrc == -ENOENT) {
            out->load_x100 = UINT32_MAX;
        }
    }

    /* Read-only UFS FBO capability probe */
    if (cfg->fbo_support_node.verified_from_device && cfg->fbo_support_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->fbo_support_node.path, full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val == 1) {
            out->fbo_supported = true;
        }
    }
    if (cfg->fbo_version_node.verified_from_device && cfg->fbo_version_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->fbo_version_node.path, full, sizeof(full)) == 0) {
            (void)im_read_first_line_str(full, out->fbo_version, sizeof(out->fbo_version));
        }
    }
    if (cfg->fbo_prog_node.verified_from_device && cfg->fbo_prog_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->fbo_prog_node.path, full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val >= 0 && val <= 0xFF) {
            out->fbo_prog_state = (uint32_t)val;
            out->fbo_prog_valid = true;
        }
    }
    if (cfg->cld_status_node.verified_from_device && cfg->cld_status_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->cld_status_node.path, full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val >= 0 && val <= 16) {
            out->cld_op_status = (uint32_t)val;
            out->cld_op_valid = true;
        }
    }
    if (cfg->cld_req_stat_node.verified_from_device && cfg->cld_req_stat_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->cld_req_stat_node.path, full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val >= -100 && val <= 100) {
            out->cld_req_stat = (int32_t)val;
            out->cld_req_stat_valid = true;
        }
    }
    /* Optional health metrics only read when explicitly marked verified_from_device=true */
    if (cfg->fbo_frag_node.verified_from_device && cfg->fbo_frag_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->fbo_frag_node.path, full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val >= 0 && val <= 100) {
            out->ufs_frag_pct = (uint32_t)val;
            out->ufs_frag_valid = true;
        }
    }
    if (cfg->fbo_life_node.verified_from_device && cfg->fbo_life_node.path[0] != '\0') {
        if (im_join_sysroot_path(sr, cfg->fbo_life_node.path, full, sizeof(full)) == 0 &&
            im_read_first_line_i64(full, &val) == 0 && val >= 0 && val <= 100) {
            out->ufs_life_used_pct = (uint32_t)val;
            out->ufs_life_valid = true;
        }
    }

    im_set_diag(diag, diag_cap, "telemetry_ok");
    return 0;
}
