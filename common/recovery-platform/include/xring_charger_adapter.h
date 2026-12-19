/* SPDX-License-Identifier: Apache-2.0
 * xring_charger_adapter.h - Xiaomi 15S Pro (`dijun` / XRING O1) Board-Level
 * Off-Mode Charger Adapter (`--mode=charger`, 10B.6).
 *
 * Strictly isolated from Fastbootd, HDC, WLAN, and `/data` mount/wipe paths.
 * Drives `xring-drm.ko` OLED DPMS/backlight, `/sys/class/power_supply` +
 * `/sys/class/xm_power` telemetry, physical power-key `poll()` wakeup,
 * watchdog petting, and safe `misc` clear + `RB_AUTOBOOT` / `RB_POWER_OFF`.
 */
#ifndef XRING_O1_CHARGER_ADAPTER_H
#define XRING_O1_CHARGER_ADAPTER_H

#include "rec_charger.h"
#include "xring_drm_fb.h"
#include "xring_input_haptics.h"

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *sys_root;           /* Default "/sys" */
    const char *backlight_dir;      /* Default "/sys/class/backlight/panel0-backlight" */
    const char *misc_path;          /* Default "/dev/block/by-name/misc" */
    const char *dev_dir;            /* Default "/dev" */

    int smooth_fade_steps;          /* Default 5; set 0 for instant blanking in tests */
    uint32_t smooth_fade_step_ms;   /* Default 20ms; set 0 in fast unit tests */
    uint8_t awake_brightness_pct;   /* Default 25% (OLED-safe luminance) */
    rec_lang_t lang;                /* Default REC_LANG_ZH */
    int headless;                   /* 0 on real hardware, 1 in host unit tests */
    int skip_hw_key_scan;           /* 1 in unit tests when no physical /dev/input scan wanted */

    /* Optional caller-supplied key fds (e.g., pipes in unit tests for real poll() wakeup).
     * Caller retains ownership of override fds. */
    int key_fds_override[XRING_MAX_KEY_FDS];
    int key_fd_override_count;

    int *wdt_fd_ptr;                /* Optional shared watchdog fd from PID 1 bring-up */
    uint32_t max_iterations;        /* 0 = infinite (production); > 0 = safety cap for tests */

    /* Optional callbacks for deterministic host testing (NULL = real hardware primitives) */
    uint64_t (*now_ms_cb)(void *user_ctx);
    void (*sleep_advance_cb)(uint32_t wait_ms, void *user_ctx);
    void (*reboot_system_cb)(void *user_ctx);
    void (*power_off_cb)(void *user_ctx);
    void (*pet_wdt_cb)(void *user_ctx);
    void (*backlight_trace_cb)(uint32_t level, int blanked, void *user_ctx);
    void (*log_cb)(const char *msg, void *user_ctx);
    void *user_ctx;
} xring_charger_ops_t;

typedef struct {
    rec_chg_action_t exit_action;
    int misc_cleared;
    int misc_clear_failed;          /* 1 if long-press reboot was blocked by misc BCB/DJBC clear failure */
    int final_blanked;
    uint32_t final_bri;
    uint32_t wake_count;
    uint32_t sysfs_polls;
    uint32_t frames_rendered;
    uint32_t poll_key_wakeups;
    uint32_t fade_step_writes;
    int fastbootd_started;          /* Always 0 in --mode=charger */
    int hdc_started;                /* Always 0 in --mode=charger */
    int wifi_started;               /* Always 0 in --mode=charger */
    int data_mounted;               /* Always 0 in --mode=charger */
    rec_charger_render_stats_t last_render_stats;
} xring_charger_run_result_t;

/* Read dijun `/sys/class/power_supply` & `/sys/class/xm_power` charger telemetry.
 * Strictly validates raw capacity [0, 100] and raw temp [-200, 800] (0.1 deg C); invalidates out-of-range values. */
int xring_charger_poll_sysfs(const char *sys_root, rec_charger_telemetry_t *out);

/* Prepare clean power transition: when `clear_misc != 0`, clears & readback-verifies misc BCB+DJBC
 * (preserving 0x0800 BCAB) BEFORE blanking OLED. Returns 1 if cleared, 0 if !clear_misc, -1 on failure. */
int xring_charger_prepare_power_transition(const char *misc_path,
                                           xring_drm_ctx_t *drm,
                                           int clear_misc);

/* Run isolated `--mode=charger` session until long-press OS reboot or unplug power-off. */
int xring_charger_run_session(const rec_charger_config_t *cfg,
                              const xring_charger_ops_t *ops,
                              xring_charger_run_result_t *out_res);

#endif
