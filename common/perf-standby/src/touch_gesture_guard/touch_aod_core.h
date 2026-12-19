/* SPDX-License-Identifier: Apache-2.0
 * touch_aod_core.h - Pure Event-Driven Screen-Off Single-Tap 5s 1Hz AOD,
 * Double-Tap Wake, Lockscreen Double-Tap Sleep, Pocket Guard & /dev/xiaomi-touch
 * 90W/50W Fast-Charge Hardware Anti-Noise Controller.
 *
 * Hard Invariants:
 *   - Zero /dev/dri/card0 opens (strictly sysfs backlight/doze + uinput/evdev)
 *   - Zero abort(), zero fchmod(), zero emutls
 *   - Post-test blanking lock: force_aod_off=1 OR aod_enabled=0 immediately forces BRI=0
 *     and suppresses any AOD illumination!
 *   - Pocket guard: (prox_near == 1 && ambient_lux <= pocket_lux_max [default 5.0f])
 *     with hysteresis suppresses single-tap/double-tap wake and drives DATA_MODE_17 NONUI.
 *   - Single-writer / single-consumer (#09 rev2 Option A):
 *       * Exclusive /dev/xiaomi-touch mode writer (relays /data/vendor/tp_host/tp_feature.state)
 *       * Never emits DIJUN_AOD_CMD_TAP_WAKE (KEY_GOTO 354 is owned solely by dijun_smart_aod_daemon)
 *       * Uses XM_TOUCH_MODE_REPORT_RATE_62 (1011) with {60,68,120,135,240,300}Hz in PWR_ON only
 *       * DATA_MODE_61 (1010) is a kernel NO-OP on OS4 synaptics_tcm2.ko (telemetry only)
 */
#ifndef DIJUN_TOUCH_AOD_CORE_H
#define DIJUN_TOUCH_AOD_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Exact ABI from dijun-kernel-oss/xiaomi-modules/touch_driver/xiaomi/ */
#define XM_TOUCH_MAGIC               'T'
#define XM_TOUCH_CMD_COMMON_DATA     0U
#define XM_TOUCH_CMD_SELECT_TOUCH_ID 3U

#define XM_TOUCH_OP_SET_CUR_VALUE    0U
#define XM_TOUCH_OP_GET_CUR_VALUE    1U

#define XM_TOUCH_MODE_GAME           0U
#define XM_TOUCH_MODE_EDGE_FILTER    7U
#define XM_TOUCH_MODE_ORIENTATION    8U    /* DATA_MODE_8: panel orientation 0..3 */
#define XM_TOUCH_MODE_REPORT_RATE    9U    /* DEPRECATED: rejected by OS4 xiaomi_touch jump table (0..41 -> 0x9bf4) */
#define XM_TOUCH_MODE_SINGLE_TAP     11U   /* 0x02 -> KEY_GOTO (0x162 = 354) */
#define XM_TOUCH_MODE_DOUBLE_TAP     14U   /* 0x04 -> KEY_WAKEUP (143) */
#define XM_TOUCH_MODE_NONUI          17U   /* DATA_MODE_17: 0=off, 1=block tap/dt2w keep FOD, 2=block all incl FOD */
#define XM_TOUCH_MODE_CHARGING_STATE 1010U /* DATA_MODE_61: OS4 synaptics_tcm2.ko NO-OP (kernel auto); telemetry only */
#define XM_TOUCH_MODE_REPORT_RATE_62 1011U /* DATA_MODE_62: syna_set_report_rate ({60,68,120,135,240,300}Hz, PWR_ON) */
#define XM_TOUCH_DEFAULT_REPORT_RATE 240   /* 240Hz standard LBP touch reporting */
#define XM_TOUCH_GAME_REPORT_RATE    300   /* 300Hz game high-sampling touch reporting */

#define AOD_DEFAULT_POCKET_LUX_MAX   5.0f  /* Default thin-fabric pocket ambient lux threshold */
#define AOD_POCKET_LUX_HYST_ADD      5.0f  /* Hysteresis exit margin: lux > pocket_lux_max + 5.0f */
#define TOUCH_MAX_LUX_CLAMP          100000.0f

#define TOUCH_RETRY_BACKOFF_MIN_MS   500ULL
#define TOUCH_RETRY_BACKOFF_MID_MS   2000ULL
#define TOUCH_RETRY_BACKOFF_MAX_MS   5000ULL

#define TOUCH_DEFAULT_TP_HOST_DIR    "/data/vendor/tp_host"
#define TOUCH_TP_FEATURE_FILENAME    "tp_feature.state"
#define TOUCH_SENSOR_STATE_FILENAME  "sensor_als_prox.state"

#define XM_CHG_STATE_NONE            0
#define XM_CHG_STATE_WIRED_FAST      3     /* CHARGING | WIRED_CHARGING (90W PPS/MiTurbo) */
#define XM_CHG_STATE_WIRELESS_FAST   5     /* CHARGING | WIRELESS_CHARGING (50W Wireless) */

#define TOUCH_KEY_WAKEUP             143U
#define TOUCH_KEY_POWER              116U
#define TOUCH_KEY_SLEEP              142U
#define TOUCH_KEY_GOTO_SINGLE_TAP    354U  /* 0x162 */
#define TOUCH_WAKEUP_EMIT_KEY_CODE   TOUCH_KEY_POWER /* OHOS MMI only wakes on KEY_POWER (116) */

#define AOD_DEFAULT_DURATION_MS      5000ULL
#define AOD_TICK_INTERVAL_MS         1000ULL /* Strict 1Hz AOD refresh cadence */
#define AOD_HW_MAX_BRIGHTNESS        327U    /* Hardware safe low-power AOD ceiling */
#define AOD_PIXEL_SHIFT_MAX_PX       8       /* +/-8px anti-burn-in orbit */

/* R3/R3.2-A/R3.3-A anti-self-excitation & anti-accidental-screen-off wakeup guard constants */
#define TOUCH_WAKEUP_COOLDOWN_MS          400ULL   /* Minimum interval between accepted wakeups */
#define TOUCH_POWER_WAKE_SETTLE_MS        1200ULL  /* Post-KEY_POWER panel ramp settle guard */
#define TOUCH_PHYS_PWRKEY_GUARD_MS        1500ULL  /* Post-physical-KEY_POWER suppression window */
#define TOUCH_WAKEUP_RATE_WINDOW_MS       10000ULL /* Sliding window duration (10s) */
#define TOUCH_WAKEUP_RATE_MAX_IN_WINDOW   8U       /* Max wakeups allowed per 10s window */
#define TOUCH_WAKEUP_FUSE_LOCKOUT_MS      15000ULL /* Protective lockout when fuse trips */
/* Verified on live R2/R3.1 silicon (#375): OHOS libinput/MMI drops KEY_WAKEUP(143) as
 * "Unknown key code" from BOTH Xiaomi_Touch_Input_0 and uinput; system wake requires
 * KEY_POWER(116) via pure-EV_KEY uinput bridge guarded by strict screen-OFF/DOZE + settle
 * + dual-sided 400ms cooldown & 8/10s sliding-window fuse (15s lockout). */
#define TOUCH_DEFAULT_FORWARD_WAKEUP      1U

#define TOUCH_UINPUT_VENDOR_ID            0x2717U
#define TOUCH_UINPUT_PRODUCT_ID           0xD14AU
#define TOUCH_UINPUT_BRIDGE_NAME          "dijun_touch_wake_bridge"

/* Verified Xiaomi 15S Pro kernel wrapper (xiaomi_touch_dijun.ko::register_xiaomi_input_dev:129) */
#define XM_KERNEL_TOUCH_BUS_TYPE          0x0000U
#define XM_KERNEL_TOUCH_VENDOR_ID         0x06C2U  /* 1730 */
#define XM_KERNEL_TOUCH_PRODUCT_ID        0x0040U  /* 64 */

/* Return codes for touch_aod_rate_limiter_check() */
#define TOUCH_RATE_ALLOW                  0
#define TOUCH_RATE_DROP_COOLDOWN          1
#define TOUCH_RATE_DROP_FUSE_TRIPPED      2
#define TOUCH_RATE_DROP_FUSE_LOCKED       3

typedef struct {
    uint8_t  has_last;
    uint8_t  window_count;
    uint64_t last_ms;
    uint64_t lockout_until_ms;
    uint64_t window_ts[TOUCH_WAKEUP_RATE_MAX_IN_WINDOW];
    uint64_t debounce_drops;
    uint64_t fuse_trips;
    uint64_t fuse_drops;
} touch_rate_limiter_t;

typedef struct {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
} xm_touch_common_data_t;

typedef enum {
    AOD_DISP_SCREEN_OFF = 0,
    AOD_DISP_AOD_5S_1HZ = 1,
    AOD_DISP_SCREEN_ON  = 2,
} aod_disp_state_t;

typedef struct {
    uint8_t  aod_enabled;            /* 1=allow 5s 1Hz AOD, 0=disabled */
    uint8_t  force_aod_off;          /* 1=hard test/burn-in override -> lock BRI=0 */
    uint8_t  single_tap_aod_5s;      /* 1=0x02 triggers 5s 1Hz AOD */
    uint8_t  double_tap_wake;        /* 1=0x04 triggers KEY_POWER(116) wake via bridge */
    uint8_t  lockscreen_dt2s;        /* 1=double-tap blank lockscreen sleeps display */
    uint8_t  pocket_guard;           /* 1=block wake/AOD & drive NONUI when occluded */
    uint32_t aod_duration_ms;        /* default 5000 ms */
    uint32_t aod_max_bri_hw;         /* clamped <= 327 */
    uint8_t  edge_reject_level;      /* 0..3 curved edge filter */
    uint8_t  game_touch_boost;       /* 0 or 1 */
    uint8_t  fastchg_antinoise_auto; /* 0 or 1 (telemetry only on OS4; kernel auto-syncs) */
    float    pocket_lux_max;         /* default 5.0f lux (configurable 0.0..100.0) */
    uint8_t  nonui_pocket_mode;      /* 1=keep FOD (default), 2=block all incl FOD */
    uint8_t  forward_wakeup_uinput;  /* 1=forward DT2W as guarded KEY_POWER(116) via uinput */
    int32_t  normal_report_rate_hz;  /* default 240, must be in {60,68,120,135,240,300} */
    int32_t  game_report_rate_hz;    /* default 300, must be in {60,68,120,135,240,300} */
    char     extra_game_pkgs[256];   /* optional CSV game package whitelist extension */
} touch_aod_policy_t;

typedef int (*xm_touch_ioctl_hook_t)(unsigned long req, const xm_touch_common_data_t *pkt, void *user);
typedef int (*key_emit_hook_t)(uint16_t key_code, void *user);

typedef struct {
    char vendor_dir[256];
    char sysfs_root[256];
    char xm_touch_dev_path[256];

    touch_aod_policy_t policy;
    aod_disp_state_t   disp_state;

    uint8_t  prox_near;
    float    ambient_lux;
    uint8_t  on_lockscreen;
    uint8_t  pocket_occluded_latched; /* hysteresis-debounced pocket occlusion state */
    uint64_t sensor_mono_ms;          /* last parsed mono_ms from sensor_als_prox.state */

    /* Option A tp_host relay snapshot (/data/vendor/tp_host/tp_feature.state) */
    uint8_t  tp_host_has_state;
    int8_t   tp_host_tap_override;    /* -1=unset, 0=off, 1=on (feature=6) */
    int8_t   tp_host_power;           /* -1=unset, 1 or 2 (feature=11) */
    uint8_t  tp_host_game_match;      /* 1 if fg_pkg matched game whitelist (feature=14) */
    int32_t  want_orientation;        /* -1=unset, 0..3 (slot 22) */
    uint64_t tp_host_seq;
    char     tp_host_fg_pkg[128];
    char     tp_host_rect[64];
    uint8_t  last_aod_force_off_valid;
    uint8_t  last_aod_force_off_ipc;

    uint64_t aod_start_ms;
    uint64_t aod_expire_ms;
    uint64_t aod_last_1hz_tick_ms;
    uint32_t aod_1hz_ticks;
    int32_t  pixel_shift_dx;
    int32_t  pixel_shift_dy;
    uint32_t last_written_bri;

    /* Lockscreen blank-area double-tap to sleep tracker */
    uint64_t last_ls_tap_ms;
    int32_t  last_ls_tap_x;
    int32_t  last_ls_tap_y;

    /* Cached xiaomi-touch mode states (updated ONLY after ioctl returns 0) */
    int32_t  applied_chg_state;       /* stays -1 on OS4: DATA_MODE_61 (1010) is kernel NO-OP */
    int32_t  observed_chg_state;      /* telemetry shadow for usb/wireless online state */
    int32_t  applied_edge_level;
    int32_t  applied_game_boost;
    int32_t  applied_report_rate;     /* -1=unknown, else {60,68,120,135,240,300} */
    int32_t  applied_single_tap;
    int32_t  applied_double_tap;
    int32_t  applied_nonui_mode;      /* -1=unknown, else 0, 1, or 2 */
    int32_t  applied_orientation;     /* -1=unknown, else 0..3 */

    /* Exponential retry backoff (500ms -> 2000ms -> 5000ms cap; cleared to -1 on success) */
    uint8_t  hw_sync_pending;
    uint8_t  hw_sync_retry_stage;
    uint64_t hw_sync_next_retry_ms;
    int32_t  hw_sync_last_err;

    /* DEF-02 coldboot touch health sync telemetry */
    uint8_t  coldboot_sync_done;
    uint8_t  coldboot_sync_attempts;
    uint8_t  first_touch_seen;
    uint32_t evdev_touch_fds;
    uint64_t first_screen_on_ms;
    uint64_t touch_raw_resets;
    uint64_t touch_irq_syncs;
    uint8_t  sensorhub_nonui_disabled;
    uint64_t sensorhub_nonui_disables;

    /* R3 anti-self-excitation wakeup limiter + evdev filter telemetry */
    touch_rate_limiter_t wakeup_limiter;
    uint64_t evdev_virtual_rejected;
    uint64_t evdev_probe_failed;
    uint64_t wakeup_debounce_drops;
    uint64_t wakeup_fuse_trips;
    uint64_t wakeup_fuse_drops;
    uint64_t uinput_egress_drops;
    uint64_t power_on_guard_drops;
    uint64_t phys_pwrkey_guard_drops;

    /* Telemetry counters */
    uint64_t pocket_blocks;
    uint64_t aod_activations;
    uint64_t aod_auto_sleeps;
    uint64_t aod_forced_off_blocks;
    uint64_t dt2w_wakeups;
    uint64_t dt2s_sleeps;
    uint64_t chg_antinoise_updates;
    uint64_t chg_noop_telemetry_events;
    uint64_t ioctl_calls;
    uint64_t ioctl_failures;
    uint64_t ioctl_retries;
    uint64_t rate_deferred_screen_off;
    uint64_t nonui_transitions;
    uint64_t orientation_updates;
    uint64_t tp_host_updates;
    uint64_t malformed_state_reads;
    char     last_snapshot_body[2048];

    xm_touch_ioctl_hook_t ioctl_hook;
    void                 *ioctl_user;
    key_emit_hook_t       key_hook;
    void                 *key_user;
} touch_aod_ctx_t;

void touch_aod_init(touch_aod_ctx_t *ctx, const char *vendor_dir,
                    const char *sysfs_root, const char *xm_touch_dev);

int touch_aod_reload_policy(touch_aod_ctx_t *ctx);

/* DEF-02: Non-flicker coldboot touch health sync
 * (unconditional enable_touch_raw=0 + DATA_MODE_62 report_rate=240 IRQ activation). */
int touch_aod_coldboot_health_sync(touch_aod_ctx_t *ctx, uint64_t now_ms);
/* R3.3-A: Write "11\n" to touch_doze_analysis -> xiaomi_set_sensorhub_nonui_enable(0)
 * so xiaomi_touch_dijun.ko keeps AP IRQ 223 + irq_wake live during screen-off for DT2W & FOD. */
int touch_aod_disable_sensorhub_nonui(touch_aod_ctx_t *ctx);
void touch_aod_note_touch_activity(touch_aod_ctx_t *ctx);

void touch_aod_update_environment(touch_aod_ctx_t *ctx, uint8_t prox_near,
                                  float ambient_lux, uint8_t screen_on,
                                  uint8_t on_lockscreen);

/* Validate OS4 syna_set_report_rate 6-tier whitelist: {60, 68, 120, 135, 240, 300}Hz */
int touch_aod_is_valid_report_rate(int32_t hz);

/* Query hysteresis-debounced pocket occlusion state (0=clear, 1=occluded) */
int touch_aod_is_pocket_occluded(const touch_aod_ctx_t *ctx);

/* Sync touch modes with strict error checking & 500ms->2s->5s exponential backoff.
 * DATA_MODE_61 (1010) is telemetry-only on OS4 (no ioctl issued).
 * DATA_MODE_62 (1011) is issued strictly in screen_on (PWR_ON) state. */
int touch_aod_sync_hw_modes_at(touch_aod_ctx_t *ctx, int wired_online,
                               int wireless_online, uint64_t now_ms);
int touch_aod_sync_hw_modes(touch_aod_ctx_t *ctx, int wired_online, int wireless_online);

/* Return ms until next failed-ioctl retry, or -1 if settled (deep-sleep safe) */
int touch_aod_next_retry_timeout_ms(const touch_aod_ctx_t *ctx, uint64_t now_ms);
void touch_aod_reset_retry_backoff(touch_aod_ctx_t *ctx);

/* Set panel orientation (0..3) directly or via tp_feature.state (DATA_MODE_8) */
int touch_aod_set_orientation(touch_aod_ctx_t *ctx, int32_t orientation);

/* Exact package match against OS4 game whitelist + optional CSV extra_list */
int touch_aod_is_game_package(const char *pkg, const char *extra_list);

/* Strict safe regular-file reader (absolute path, rejects //, trailing /, ., .., symlinks, FIFOs) */
int touch_aod_read_file_safe(const char *path, char *buf, size_t cap, size_t *out_len);

/* Strict locale-independent ASCII float/KV parser for sensor_als_prox.state */
int touch_aod_parse_sensor_state_text(const char *txt, size_t len,
                                      uint8_t *prox_io, float *lux_io,
                                      uint64_t *mono_ms_out,
                                      uint8_t *got_prox_out, uint8_t *got_lux_out);

/* Parse & apply /data/vendor/tp_host/tp_feature.state snapshot (Option A single writer) */
int touch_aod_apply_tp_feature_text(touch_aod_ctx_t *ctx, const char *txt,
                                    size_t len, uint64_t now_ms);

/* Check CLOCK_MONOTONIC cooldown (>=400ms) + sliding-window fuse (<=8 per 10s, 15s lockout).
 * Fail-Closed on non-monotonic (backward) timestamps and NULL pointer. */
int touch_aod_rate_limiter_check(touch_rate_limiter_t *lim, uint64_t now_ms,
                                 uint64_t cooldown_ms, uint64_t window_ms,
                                 uint8_t max_in_window, uint64_t lockout_ms);

/* Handle screen-off gesture key (TOUCH_KEY_GOTO_SINGLE_TAP or TOUCH_KEY_WAKEUP)
 * Returns: 0=handled/already-on, 1=pocket blocked, 2=policy disabled, 3=rate-limited,
 *          4=screen-on/egress-blocked, -1=invalid/emit-error */
int touch_aod_handle_gesture_key(touch_aod_ctx_t *ctx, uint16_t key_code, uint64_t now_ms);

/* Handle lockscreen tap coordinate (1440x3200 panel space) for blank-area double-tap sleep */
int touch_aod_handle_lockscreen_tap(touch_aod_ctx_t *ctx, int32_t x_px, int32_t y_px, uint64_t now_ms);

/* Advance 1Hz AOD pixel-shift & 5000ms auto-BRI=0 timer; returns next timeout_ms (-1 if infinite) */
int touch_aod_tick(touch_aod_ctx_t *ctx, uint64_t now_ms);

/* Notify composer_vdi <2ms 120Hz touch boost on screen-ON touch down */
int touch_aod_notify_touch_boost(touch_aod_ctx_t *ctx, uint64_t now_ms);

/* Export runtime state snapshot to /data/vendor/dijun/touch_aod.state in-place */
int touch_aod_write_state_snapshot(touch_aod_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif
