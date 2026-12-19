/* SPDX-License-Identifier: Apache-2.0
 * xring_charger_adapter.c - Xiaomi 15S Pro (`dijun` / XRING O1) Board-Level
 * Off-Mode Charger Adapter (`--mode=charger`, 10B.6).
 *
 * Security Isolation Guarantee:
 *   This translation unit intentionally has ZERO references to USB gadget/FFS,
 *   Fastbootd, HDC, WLAN, or userdata mount/wipe code.
 */
#define _GNU_SOURCE
#include "xring_charger_adapter.h"
#include "rec_boot_ctrl.h"
#include "xring_platform.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/input.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

static uint64_t chg_monotonic_ms(void) {
    struct timespec ts = { 0, 0 };
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t chg_now_ms(const xring_charger_ops_t *ops) {
    if (ops && ops->now_ms_cb) {
        return ops->now_ms_cb(ops->user_ctx);
    }
    return chg_monotonic_ms();
}

static void chg_sleep_ms(uint32_t ms) {
    if (ms == 0U) return;
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

static int read_sysfs_text(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2U) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *nl = strpbrk(buf, "\r\n");
    if (nl) *nl = '\0';
    return 0;
}

static int read_sysfs_i64_strict(const char *path, long long *out_val) {
    if (!path || !out_val) return -1;
    char buf[64];
    if (read_sysfs_text(path, buf, sizeof(buf)) != 0) return -1;
    const char *p = buf;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0') return -1;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(p, &end, 10);
    if (errno != 0 || end == p) return -1;
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0') return -1;
    *out_val = v;
    return 0;
}

static int write_bri_sysfs_u32(const char *backlight_dir, uint32_t val) {
    if (!backlight_dir || !backlight_dir[0]) return -1;
    char p[320];
    snprintf(p, sizeof(p), "%s/brightness", backlight_dir);
    int fd = open(p, O_WRONLY | O_TRUNC | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%u\n", val);
    ssize_t wr = (n > 0) ? write(fd, buf, (size_t)n) : -1;
    close(fd);
    return (wr > 0) ? 0 : -1;
}

static unsigned long long safe_abs_i64(long long v) {
    if (v >= 0LL) return (unsigned long long)v;
    return (unsigned long long)(-(v + 1LL)) + 1ULL;
}

static int str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        size_t i = 0U;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

int xring_charger_poll_sysfs(const char *sys_root, rec_charger_telemetry_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));

    const char *sroot = (sys_root && sys_root[0]) ? sys_root : "/sys";
    char p[512];
    long long v = 0;

    /* 1. Wired USB / AC & Wireless charger online status */
    snprintf(p, sizeof(p), "%s/class/power_supply/usb/online", sroot);
    if (read_sysfs_i64_strict(p, &v) == 0) {
        out->online_valid = 1;
        if (v > 0) out->usb_online = 1;
    }
    snprintf(p, sizeof(p), "%s/class/power_supply/ac/online", sroot);
    if (read_sysfs_i64_strict(p, &v) == 0) {
        out->online_valid = 1;
        if (v > 0) out->usb_online = 1;
    }
    snprintf(p, sizeof(p), "%s/class/power_supply/wireless/online", sroot);
    if (read_sysfs_i64_strict(p, &v) == 0) {
        out->online_valid = 1;
        if (v > 0) out->wireless_online = 1;
    }
    if (out->online_valid) {
        out->charger_online = (out->usb_online || out->wireless_online) ? 1 : 0;
    }

    /* 2. Battery capacity: strictly validate raw [0, 100]; never mark out-of-range values valid */
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/capacity", sroot);
    int have_cap = (read_sysfs_i64_strict(p, &v) == 0);
    if (!have_cap) {
        snprintf(p, sizeof(p), "%s/class/power_supply/bms/capacity", sroot);
        have_cap = (read_sysfs_i64_strict(p, &v) == 0);
    }
    if (have_cap && v >= 0LL && v <= 100LL) {
        out->capacity_valid = 1;
        out->capacity_pct = (int)v;
    }

    /* 3. Battery status string */
    int is_discharging = 0;
    char status_s[48] = {0};
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/status", sroot);
    if (read_sysfs_text(p, status_s, sizeof(status_s)) != 0) {
        snprintf(p, sizeof(p), "%s/class/power_supply/bms/status", sroot);
        (void)read_sysfs_text(p, status_s, sizeof(status_s));
    }
    if (status_s[0] != '\0') {
        if (str_contains_ci(status_s, "full")) {
            out->is_full = 1;
        }
        if (str_contains_ci(status_s, "discharging")) {
            is_discharging = 1;
        }
    }

    /* 4. Voltage (mV), Current (mA), and live Power (mW)
     * Linux power_supply ABI (`battery/current_now` & `bms/current_now` on XRING O1 /
     * bq27z561 / mca_fuelgauge) is strictly microamps (uA). Never apply a 50000 threshold
     * that turns 35mA (35000 uA) trickle charging into 35A (154W)! */
    int volt_ok = 0;
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/voltage_now", sroot);
    if (read_sysfs_i64_strict(p, &v) != 0) {
        snprintf(p, sizeof(p), "%s/class/power_supply/bms/voltage_now", sroot);
        if (read_sysfs_i64_strict(p, &v) != 0) v = 0LL;
    }
    if (v > 0LL) {
        long long mv = (v > 100000LL) ? (v / 1000LL) : v;
        if (mv > 0LL && mv <= 20000LL) {
            out->voltage_mv = (int)mv;
            volt_ok = 1;
        }
    }

    int curr_ok = 0;
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/current_now", sroot);
    int have_cnow = (read_sysfs_i64_strict(p, &v) == 0);
    if (!have_cnow) {
        snprintf(p, sizeof(p), "%s/class/power_supply/bms/current_now", sroot);
        have_cnow = (read_sysfs_i64_strict(p, &v) == 0);
    }
    if (have_cnow) {
        if (v != LLONG_MIN) {
            unsigned long long abs_u = safe_abs_i64(v);
            unsigned long long ma = (abs_u + 500ULL) / 1000ULL;
            if (ma <= 40000ULL) {
                out->current_ma = (int)ma;
                curr_ok = 1;
            }
        }
    } else if (out->charger_online && !is_discharging) {
        snprintf(p, sizeof(p), "%s/class/xm_power/charger/charge_interface/iin_limit", sroot);
        if (read_sysfs_i64_strict(p, &v) == 0 && v >= 0LL) {
            unsigned long long uv = (unsigned long long)v;
            unsigned long long ma = (uv > 50000ULL) ? ((uv + 500ULL) / 1000ULL) : uv;
            if (ma <= 40000ULL) {
                out->current_ma = (int)ma;
                curr_ok = 1;
            }
        }
    }

    if (volt_ok && curr_ok && out->charger_online && !is_discharging) {
        long long mw = ((long long)out->voltage_mv * (long long)out->current_ma) / 1000LL;
        if (mw >= 0LL && mw <= 240000LL) {
            out->power_mw = (int)mw;
            out->power_valid = 1;
        }
    } else {
        out->power_mw = 0;
        out->power_valid = 0;
    }

    /* 5. Battery temperature: Linux power_supply ABI is strictly 0.1 deg C.
     * Validate raw reading directly against physical bounds [-200, 800] (-20.0C..+80.0C)
     * with ZERO /100 heuristic that could turn sentinel 9999 into fake 9.9C! */
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/temp", sroot);
    int have_temp = (read_sysfs_i64_strict(p, &v) == 0);
    if (!have_temp) {
        snprintf(p, sizeof(p), "%s/class/power_supply/bms/temp", sroot);
        have_temp = (read_sysfs_i64_strict(p, &v) == 0);
    }
    if (have_temp &&
        v >= (long long)REC_CHG_VALID_TEMP_MIN_DECI_C &&
        v <= (long long)REC_CHG_VALID_TEMP_MAX_DECI_C) {
        out->batt_temp_deci_c = (int)v;
        out->temp_valid = 1;
    }

    /* 6. Fast-charge protocol hints from XRING `xm_power` / `subpmic-battery` / `power_supply/usb` */
    long long quick_type = 0LL;
    long long power_max_w = 0LL;
    char real_type[64] = {0};

    if (out->charger_online) {
        snprintf(p, sizeof(p), "%s/class/xm_power/charger/charger_common/quick_charge_type", sroot);
        if (read_sysfs_i64_strict(p, &quick_type) != 0) {
            snprintf(p, sizeof(p), "%s/class/subpmic-battery/quick_charge_type", sroot);
            (void)read_sysfs_i64_strict(p, &quick_type);
        }

        long long apdo_w = 0LL, common_w = 0LL, sub_w = 0LL;
        snprintf(p, sizeof(p), "%s/class/xm_power/typec/apdo_max", sroot);
        if (read_sysfs_i64_strict(p, &apdo_w) == 0 && apdo_w > 0LL && apdo_w <= 240LL) {
            power_max_w = apdo_w;
        }
        snprintf(p, sizeof(p), "%s/class/xm_power/charger/charger_common/power_max", sroot);
        if (read_sysfs_i64_strict(p, &common_w) == 0 && common_w > power_max_w && common_w <= 240LL) {
            power_max_w = common_w;
        }
        snprintf(p, sizeof(p), "%s/class/subpmic-battery/power_max", sroot);
        if (read_sysfs_i64_strict(p, &sub_w) == 0 && sub_w > power_max_w && sub_w <= 240LL) {
            power_max_w = sub_w;
        }

        static const char *const kTypeRels[4] = {
            "class/xm_power/charger/charger_common/real_type",
            "class/subpmic-battery/real_type",
            "class/power_supply/usb/real_type",
            "class/power_supply/usb/type"
        };
        for (size_t i = 0U; i < 4U; ++i) {
            snprintf(p, sizeof(p), "%s/%s", sroot, kTypeRels[i]);
            if (read_sysfs_text(p, real_type, sizeof(real_type)) == 0 &&
                real_type[0] != '\0' && !str_contains_ci(real_type, "unknown")) {
                break;
            }
            real_type[0] = '\0';
        }

        if (out->is_full || (out->capacity_valid && out->capacity_pct >= 100)) {
            out->speed = REC_CHG_SPEED_FULL;
        } else if (out->wireless_online) {
            out->speed = REC_CHG_SPEED_WIRELESS;
        } else if ((out->power_valid && out->power_mw >= 40000) ||
                   quick_type >= 3LL || power_max_w >= 40LL ||
                   str_contains_ci(real_type, "pps") ||
                   str_contains_ci(real_type, "turbo") ||
                   str_contains_ci(real_type, "hyper")) {
            out->speed = REC_CHG_SPEED_SUPER_FAST;
        } else if ((out->power_valid && out->power_mw >= 15000) ||
                   quick_type >= 2LL || power_max_w >= 15LL ||
                   str_contains_ci(real_type, "pd") ||
                   str_contains_ci(real_type, "hvdcp") ||
                   str_contains_ci(real_type, "qc") ||
                   str_contains_ci(real_type, "fast")) {
            out->speed = REC_CHG_SPEED_FAST;
        } else {
            out->speed = REC_CHG_SPEED_NORMAL;
        }
    }

    rec_charger_sanitize_telemetry(out);
    return 0;
}

static int test_bit_ul_chg(unsigned int bit, const unsigned long *arr, size_t nlongs) {
    size_t idx = bit / (sizeof(unsigned long) * 8U);
    unsigned int shift = bit % (sizeof(unsigned long) * 8U);
    if (idx >= nlongs) return 0;
    return (int)((arr[idx] >> shift) & 1UL);
}

static int charger_open_power_key_fds(const char *dev_dir, int out_fds[XRING_MAX_KEY_FDS]) {
    int cnt = 0;
    for (int i = 0; i < XRING_MAX_KEY_FDS; ++i) out_fds[i] = -1;

    char idir[256];
    snprintf(idir, sizeof(idir), "%s/input", (dev_dir && dev_dir[0]) ? dev_dir : "/dev");
    DIR *d = opendir(idir);
    if (!d) return 0;

    struct dirent *de;
    while ((de = readdir(d)) != NULL && cnt < XRING_MAX_KEY_FDS) {
        if (strncmp(de->d_name, "event", 5) != 0) continue;
        char ep[320];
        snprintf(ep, sizeof(ep), "%s/%s", idir, de->d_name);
        int fd = open(ep, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;

        unsigned long evbits[4] = {0};
        unsigned long keybits[32] = {0};
        if (ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) >= 0 &&
            test_bit_ul_chg(EV_KEY, evbits, 4U) &&
            ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) >= 0 &&
            (test_bit_ul_chg(REC_CHG_KEY_POWER, keybits, 32U) ||
             test_bit_ul_chg(REC_CHG_KEY_WAKEUP, keybits, 32U))) {
            out_fds[cnt++] = fd;
        } else {
            close(fd);
        }
    }
    closedir(d);
    return cnt;
}

static void charger_smooth_blank(xring_drm_ctx_t *drm,
                                 const xring_charger_ops_t *ops,
                                 xring_charger_run_result_t *res) {
    if (!drm) return;
    if (drm->screen_blanked) return;

    int steps = (ops && ops->smooth_fade_steps >= 0) ? ops->smooth_fade_steps : 5;
    uint32_t step_ms = ops ? ops->smooth_fade_step_ms : 20U;
    uint32_t start_bri = drm->current_brightness;

    if (steps > 1 && start_bri > 0U) {
        for (int i = 1; i < steps; ++i) {
            uint32_t lvl = (start_bri * (uint32_t)(steps - i)) / (uint32_t)steps;
            (void)write_bri_sysfs_u32(drm->backlight_dir, lvl);
            drm->current_brightness = lvl;
            if (res) res->fade_step_writes++;
            if (ops && ops->backlight_trace_cb) {
                ops->backlight_trace_cb(lvl, 0, ops->user_ctx);
            }
            if (step_ms > 0U) {
                if (ops && ops->sleep_advance_cb) {
                    ops->sleep_advance_cb(step_ms, ops->user_ctx);
                } else {
                    chg_sleep_ms(step_ms);
                }
            }
        }
    }

    (void)xring_drm_set_blanked(drm, 1);
    if (res) res->fade_step_writes++;
    if (ops && ops->backlight_trace_cb) {
        ops->backlight_trace_cb(drm->current_brightness, drm->screen_blanked, ops->user_ctx);
    }
}

static void charger_render_and_present(xring_drm_ctx_t *drm,
                                       const rec_charger_fsm_t *fsm,
                                       const xring_charger_ops_t *ops,
                                       uint64_t now_ms,
                                       int force_unblank,
                                       xring_charger_run_result_t *res) {
    if (!drm || !drm->shadow_fb || !fsm) return;
    rec_lang_t lang = ops ? ops->lang : REC_LANG_ZH;

    rec_charger_render_stats_t st;
    memset(&st, 0, sizeof(st));
    int want_stats = (res != NULL && (res->frames_rendered == 0U || force_unblank)) ? 1 : 0;
    if (rec_charger_render_frame(drm->shadow_fb, XRING_FB_WIDTH, XRING_FB_HEIGHT,
                                 fsm, lang, now_ms, want_stats ? &st : NULL) != 0) {
        return;
    }
    if (force_unblank && drm->screen_blanked) {
        (void)xring_drm_set_blanked(drm, 0);
        if (ops && ops->backlight_trace_cb) {
            ops->backlight_trace_cb(drm->current_brightness, drm->screen_blanked, ops->user_ctx);
        }
    }
    if (!drm->screen_blanked) {
        xring_drm_present_shadow_band(drm, 0, (int32_t)XRING_FB_HEIGHT - 1);
    }
    if (res) {
        res->frames_rendered++;
        if (want_stats) {
            res->last_render_stats = st;
        }
    }
}

int xring_charger_prepare_power_transition(const char *misc_path,
                                           xring_drm_ctx_t *drm,
                                           int clear_misc) {
    int cleared = 0;
    if (clear_misc) {
        if (!misc_path || !misc_path[0]) {
            return -1;
        }
        /* Clear BCB at misc+0x0000 and consume any one-shot DJBC at misc+0x1000 with full
         * fsync + readback verification (strictly leaving 0x0800 BCAB untouched!).
         * Fail closed BEFORE blanking OLED if misc cannot be cleared! */
        if (xring_prepare_reboot_misc(XRING_PWR_CMD_REBOOT_SYSTEM, misc_path,
                                      NULL, NULL, NULL, 0U, NULL, 0U) != 0) {
            return -1;
        }
        cleared = 1;
    }
    if (drm) {
        (void)xring_drm_set_blanked(drm, 1);
        (void)xring_drm_force_bri0(drm);
    }
    return cleared;
}

int xring_charger_run_session(const rec_charger_config_t *cfg,
                              const xring_charger_ops_t *ops,
                              xring_charger_run_result_t *out_res) {
    xring_charger_run_result_t local_res;
    memset(&local_res, 0, sizeof(local_res));

    const char *sys_root  = (ops && ops->sys_root && ops->sys_root[0]) ? ops->sys_root : "/sys";
    const char *bl_dir    = (ops && ops->backlight_dir && ops->backlight_dir[0])
                                ? ops->backlight_dir
                                : "/sys/class/backlight/panel0-backlight";
    const char *misc_path = (ops && ops->misc_path && ops->misc_path[0])
                                ? ops->misc_path
                                : "/dev/block/by-name/misc";
    const char *dev_dir   = (ops && ops->dev_dir && ops->dev_dir[0]) ? ops->dev_dir : "/dev";
    int headless          = ops ? ops->headless : 0;
    uint8_t bri_pct       = (ops && ops->awake_brightness_pct >= 5U && ops->awake_brightness_pct <= 100U)
                                ? ops->awake_brightness_pct
                                : 25U;

    uint64_t t0 = chg_now_ms(ops);

    xring_drm_ctx_t drm;
    if (xring_drm_init(&drm, headless, bl_dir, t0) != 0) {
        return -1;
    }
    xring_drm_set_auto_brightness(&drm, 0);
    (void)xring_drm_set_brightness_pct(&drm, bri_pct);
    if (ops && ops->backlight_trace_cb) {
        ops->backlight_trace_cb(drm.current_brightness, drm.screen_blanked, ops->user_ctx);
    }

    /* Open ONLY physical power/wakeup key fds (or use caller override fds in unit tests) */
    int own_key_fds[XRING_MAX_KEY_FDS];
    int own_key_cnt = 0;
    struct pollfd pfds[XRING_MAX_KEY_FDS];
    nfds_t npfds = 0U;

    for (int i = 0; i < XRING_MAX_KEY_FDS; ++i) {
        own_key_fds[i] = -1;
        pfds[i].fd = -1;
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }

    if (ops && ops->key_fd_override_count > 0) {
        int n = ops->key_fd_override_count;
        if (n > XRING_MAX_KEY_FDS) n = XRING_MAX_KEY_FDS;
        for (int i = 0; i < n; ++i) {
            if (ops->key_fds_override[i] >= 0) {
                pfds[npfds].fd = ops->key_fds_override[i];
                pfds[npfds].events = POLLIN;
                pfds[npfds].revents = 0;
                npfds++;
            }
        }
    } else if (!ops || !ops->skip_hw_key_scan) {
        own_key_cnt = charger_open_power_key_fds(dev_dir, own_key_fds);
        for (int i = 0; i < own_key_cnt; ++i) {
            pfds[npfds].fd = own_key_fds[i];
            pfds[npfds].events = POLLIN;
            pfds[npfds].revents = 0;
            npfds++;
        }
    }

    int local_wdt_fd = -1;
    int *wdt_ptr = (ops && ops->wdt_fd_ptr) ? ops->wdt_fd_ptr : &local_wdt_fd;

    rec_charger_fsm_t fsm;
    rec_charger_fsm_init(&fsm, cfg, t0);

    /* Initial sysfs poll & initial OLED frame */
    rec_charger_telemetry_t tel;
    (void)xring_charger_poll_sysfs(sys_root, &tel);
    local_res.sysfs_polls++;
    (void)rec_charger_fsm_update_telemetry(&fsm, &tel, t0);
    charger_render_and_present(&drm, &fsm, ops, t0, 0, &local_res);

    uint64_t last_wdt_ms = t0;
    uint32_t iter = 0U;
    uint32_t max_iter = ops ? ops->max_iterations : 0U;

    for (;;) {
        if (max_iter > 0U && iter >= max_iter) {
            break;
        }
        iter++;

        uint64_t now = chg_now_ms(ops);
        if (now >= last_wdt_ms && (now - last_wdt_ms) >= 1500ULL) {
            if (ops && ops->pet_wdt_cb) {
                ops->pet_wdt_cb(ops->user_ctx);
            } else if (!headless) {
                xring_pet_watchdog(wdt_ptr, dev_dir);
            }
            last_wdt_ms = now;
        }

        uint32_t wait_ms = rec_charger_fsm_next_wait_ms(&fsm, now);
        /* Guard hardware watchdog against starvation when custom sleep_poll_ms > 4s
         * without increasing sysfs polling frequency (rec_charger_fsm_should_poll_sysfs
         * still honors the full configured sleep_poll_ms cadence). */
        if (!headless || (ops && ops->pet_wdt_cb)) {
            const uint64_t kWdtMaxGapMs = 4000ULL;
            uint64_t wdt_elapsed = (now >= last_wdt_ms) ? (now - last_wdt_ms) : 0ULL;
            uint32_t wdt_rem = (wdt_elapsed >= kWdtMaxGapMs)
                                   ? 0U
                                   : (uint32_t)(kWdtMaxGapMs - wdt_elapsed);
            if (wait_ms > wdt_rem) {
                wait_ms = wdt_rem;
            }
        }
        uint32_t ev = REC_CHG_EV_NONE;

        if (wait_ms > 0U) {
            int active_fds = 0;
            for (nfds_t i = 0U; i < npfds; ++i) {
                if (pfds[i].fd >= 0) active_fds++;
            }
            if (active_fds == 0 && (!ops || (!ops->skip_hw_key_scan && ops->key_fd_override_count <= 0))) {
                if (!headless) {
                    (void)xring_populate_sysfs_dev_nodes(sys_root, dev_dir);
                }
                for (int i = 0; i < own_key_cnt; ++i) {
                    if (own_key_fds[i] >= 0) {
                        close(own_key_fds[i]);
                        own_key_fds[i] = -1;
                    }
                }
                own_key_cnt = charger_open_power_key_fds(dev_dir, own_key_fds);
                npfds = 0U;
                for (int i = 0; i < own_key_cnt; ++i) {
                    pfds[npfds].fd = own_key_fds[i];
                    pfds[npfds].events = POLLIN;
                    pfds[npfds].revents = 0;
                    npfds++;
                    active_fds++;
                }
            }
            if (active_fds > 0) {
                int poll_to = (ops && ops->sleep_advance_cb) ? 0 : (int)wait_ms;
                int prc = poll(pfds, npfds, poll_to);
                now = chg_now_ms(ops);
                if (prc > 0) {
                    for (nfds_t i = 0U; i < npfds; ++i) {
                        if (pfds[i].fd < 0) continue;
                        if (pfds[i].revents & POLLIN) {
                            struct input_event iev;
                            for (;;) {
                                ssize_t r = read(pfds[i].fd, &iev, sizeof(iev));
                                if (r == (ssize_t)sizeof(iev)) {
                                    if (iev.type == EV_KEY && (iev.value == 0 || iev.value == 1)) {
                                        if (iev.code == REC_CHG_KEY_POWER ||
                                            iev.code == REC_CHG_KEY_WAKEUP) {
                                            local_res.poll_key_wakeups++;
                                            ev |= rec_charger_fsm_on_key(&fsm, iev.code,
                                                                         iev.value, now);
                                        }
                                    }
                                } else if (r == 0) {
                                    /* EOF on injected pipe: disable fd to prevent POLLHUP spin */
                                    pfds[i].fd = -1;
                                    break;
                                } else {
                                    if (errno == EINTR) continue;
                                    break;
                                }
                            }
                        } else if (pfds[i].revents & (POLLHUP | POLLERR | POLLNVAL)) {
                            pfds[i].fd = -1;
                        }
                    }
                } else if (prc == 0 && ops && ops->sleep_advance_cb) {
                    ops->sleep_advance_cb(wait_ms, ops->user_ctx);
                    now = chg_now_ms(ops);
                }
            } else {
                if (ops && ops->sleep_advance_cb) {
                    ops->sleep_advance_cb(wait_ms, ops->user_ctx);
                } else {
                    chg_sleep_ms(wait_ms);
                }
                now = chg_now_ms(ops);
            }
        }

        if (rec_charger_fsm_should_poll_sysfs(&fsm, now)) {
            (void)xring_charger_poll_sysfs(sys_root, &tel);
            local_res.sysfs_polls++;
            ev |= rec_charger_fsm_update_telemetry(&fsm, &tel, now);
        }

        ev |= rec_charger_fsm_tick(&fsm, now);

        if (ev & REC_CHG_EV_ACTION_TRIGGERED) {
            if (fsm.pending_action == REC_CHG_ACT_REBOOT_SYSTEM) {
                /* Safety first: force a live sysfs re-poll & recheck right before committing OS reboot
                 * so unplugging, overheating, or battery drop during the 3s hold cannot force-boot! */
                rec_charger_telemetry_t fresh_tel;
                (void)xring_charger_poll_sysfs(sys_root, &fresh_tel);
                local_res.sysfs_polls++;
                fsm.pending_action = REC_CHG_ACT_NONE;
                (void)rec_charger_fsm_update_telemetry(&fsm, &fresh_tel, now);
                if (fsm.pending_action == REC_CHG_ACT_POWER_OFF) {
                    /* Unplug debounce completed during fresh poll -> fall through to safe poweroff */
                } else {
                    rec_chg_boot_block_reason_t blk = rec_charger_fsm_boot_block_reason(&fsm);
                    if (blk != REC_CHG_BOOT_BLOCK_NONE) {
                        fsm.last_boot_block_reason = blk;
                        fsm.screen_awake_since_ms = now;
                        local_res.exit_action = REC_CHG_ACT_NONE;
                        if (ops && ops->log_cb) {
                            ops->log_cb("charger: long-press boot blocked by live safety recheck",
                                        ops->user_ctx);
                        }
                        if (fsm.screen_state == REC_CHG_SCR_AWAKE) {
                            charger_render_and_present(&drm, &fsm, ops, now,
                                                       drm.screen_blanked ? 1 : 0, &local_res);
                        }
                        continue;
                    }
                    fsm.last_boot_block_reason = REC_CHG_BOOT_BLOCK_NONE;
                    fsm.pending_action = REC_CHG_ACT_REBOOT_SYSTEM;
                }
            }

            if (fsm.pending_action == REC_CHG_ACT_REBOOT_SYSTEM) {
                int prep_rc = xring_charger_prepare_power_transition(misc_path, &drm, 1);
                if (prep_rc != 1) {
                    /* Fail closed: BCB/DJBC clear failed -> abort reboot and stay safely in charger UI */
                    fsm.pending_action = REC_CHG_ACT_NONE;
                    fsm.power_key_down = 0;
                    fsm.power_started_awake = 0;
                    fsm.last_boot_block_reason = REC_CHG_BOOT_BLOCK_MISC_CLEAR_FAIL;
                    fsm.screen_state = REC_CHG_SCR_AWAKE;
                    fsm.screen_awake_since_ms = now;
                    local_res.misc_cleared = 0;
                    local_res.misc_clear_failed = 1;
                    local_res.exit_action = REC_CHG_ACT_NONE;
                    if (ops && ops->log_cb) {
                        ops->log_cb("charger: misc BCB/DJBC clear FAILED -> reboot aborted, staying safe",
                                    ops->user_ctx);
                    }
                    charger_render_and_present(&drm, &fsm, ops, now, drm.screen_blanked ? 1 : 0, &local_res);
                    continue;
                }
                local_res.misc_cleared = 1;
                local_res.misc_clear_failed = 0;
                local_res.exit_action = REC_CHG_ACT_REBOOT_SYSTEM;
                if (ops && ops->log_cb) {
                    ops->log_cb("charger: long-press >=3s -> misc cleared & verified, RB_AUTOBOOT",
                                ops->user_ctx);
                }
                if (ops && ops->backlight_trace_cb) {
                    ops->backlight_trace_cb(drm.current_brightness, drm.screen_blanked, ops->user_ctx);
                }
                if (ops && ops->reboot_system_cb) {
                    ops->reboot_system_cb(ops->user_ctx);
                } else {
                    sync();
                    xring_reboot_system();
                }
                break;
            }
            if (fsm.pending_action == REC_CHG_ACT_POWER_OFF) {
                local_res.exit_action = REC_CHG_ACT_POWER_OFF;
                if (ops && ops->log_cb) {
                    ops->log_cb("charger: unplugged >=3s -> RB_POWER_OFF", ops->user_ctx);
                }
                (void)xring_charger_prepare_power_transition(NULL, &drm, 0);
                if (ops && ops->backlight_trace_cb) {
                    ops->backlight_trace_cb(drm.current_brightness, drm.screen_blanked, ops->user_ctx);
                }
                if (ops && ops->power_off_cb) {
                    ops->power_off_cb(ops->user_ctx);
                } else {
                    sync();
                    xring_power_off();
                }
                break;
            }
        }

        /* Synchronize hardware OLED state strictly against authoritative `fsm.screen_state`
         * so multi-event batches (e.g. AWAKE -> short-press BLANK -> press WAKE in one read())
         * can NEVER desync `drm.screen_blanked` from `fsm.screen_state`! */
        if (fsm.screen_state == REC_CHG_SCR_BLANKED) {
            if (!drm.screen_blanked) {
                charger_smooth_blank(&drm, ops, &local_res);
            }
        } else {
            if (drm.screen_blanked || (ev & REC_CHG_EV_SCREEN_WOKE)) {
                charger_render_and_present(&drm, &fsm, ops, now, 1, &local_res);
            } else if (ev & REC_CHG_EV_REDRAW_NEEDED) {
                charger_render_and_present(&drm, &fsm, ops, now, 0, &local_res);
            }
        }
    }

    local_res.final_blanked = drm.screen_blanked;
    local_res.final_bri = drm.current_brightness;
    local_res.wake_count = fsm.wake_count;
    local_res.fastbootd_started = 0;
    local_res.hdc_started = 0;
    local_res.wifi_started = 0;
    local_res.data_mounted = 0;

    for (int i = 0; i < own_key_cnt; ++i) {
        if (own_key_fds[i] >= 0) close(own_key_fds[i]);
    }
    if (local_wdt_fd >= 0) close(local_wdt_fd);
    xring_drm_destroy(&drm);

    if (out_res) *out_res = local_res;
    return (local_res.misc_clear_failed && local_res.exit_action == REC_CHG_ACT_NONE) ? -2 : 0;
}
