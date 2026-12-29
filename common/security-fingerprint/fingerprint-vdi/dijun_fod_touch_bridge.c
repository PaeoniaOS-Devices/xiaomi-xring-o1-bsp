/* SPDX-License-Identifier: Apache-2.0
 * dijun_fod_touch_bridge.c - Calibrated Ultrasonic FOD Touch Bridge
 * Target: /vendor/bin/dijun_fod_touch_bridge (Static AArch64 PIE/Exec, PAC+BTI)
 *
 * Security & Hardware Invariants:
 *   - Pure spatial touch coordinate notifier ONLY. Carries ZERO biometric ridge data.
 *   - req.finger_sample_id is ALWAYS DIJUN_FP_SAMPLE_TOUCH_ONLY (0ULL).
 *   - Monitors touchscreen evdev strictly READ-ONLY (O_RDONLY | O_NONBLOCK | O_CLOEXEC,
 *     NEVER EVIOCGRAB) so normal touch dispatch is 100% undisturbed.
 *   - Calibrated strictly to Xiaomi 15S Pro physical ultrasonic bullseye:
 *     center=(720, 2502), r=92px, ODM us.target=[616,2388,824,2616] (old 2848 offset removed).
 *   - Dual-mode screen-off blind unlock via /data/vendor/dijun/fp_mode.conf + battery SOC:
 *       * Screen-off FOD haptics are OFF by default (immune to --keep-data legacy haptic_ms=12):
 *         evdev open and EVIOCSFF/write are short-circuited unless fp_mode.conf explicitly sets
 *         fod_haptic_enable=1 AND a valid fod_haptic_profile (crisp|blue_switch|ram7) AND
 *         haptic_ms > 0.
 *       * When explicitly enabled, blind_unlock=1 && SOC >= low_bat_cutoff_pct triggers
 *         CS40L26A OWT Bank-2 Type-12 DVL+CLAB PWLE (crisp/blue_switch) or Bank-0 RAM[7]
 *         (default crisp peak 60% VBST, taper 24%, explicit kernel-legal EV_FF/FF_GAIN=100
 *         [0 dB] reset before playback, style=7 mute, optional fod_peak_pct clamped [36%, 64%];
 *         fallback Bank-0 RAM[5] 14ms, never RAM[1] or FF_RUMBLE), protected by triple
 *         anti-reentry single-buzz lock (>=450ms cooldown + per-op_gen single fire + >=50ms lift).
 *       * Screen-off lpwg=0->1 micro-glitch suppression: 30ms deferred UP confirmation window
 *         absorbs kernel syna_dev_enter_lowpwr_sensing synthetic UP + LPWG slot 9 re-press
 *         without premature UP, without swallowing genuine lifts, and without duplicate buzz.
 *       * blind_unlock=0 || SOC < cutoff: BRI=0 touch completely suppressed (zero scan power).
 *   - ZERO /dev/dri/card0 opens, ZERO /dev/rpmb0 opens, ZERO OLED HBM spot,
 *     ZERO fchmod(), ZERO abort(), ZERO EVIOCGRAB.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_fp_proto.h"
#include "dijun_fp_sock_client.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/input.h>
#include <linux/uinput.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_FOD_BRIDGE_TAG          "r8r9-e-fod-touch-bridge-20261218"
#define DIJUN_FOD_LOCK_FILE_DEFAULT   "/data/vendor/dijun/fod_touch_bridge.lock"
#define DIJUN_FOD_TOUCH_AOD_STATE_DEF "/data/vendor/dijun/touch_aod.state"
#define DIJUN_FOD_SCREEN_W            1440
#define DIJUN_FOD_SCREEN_H            3200
#define DIJUN_FOD_DEFAULT_CX          DIJUN_FP_PHYS_SENSOR_CX_PX
#define DIJUN_FOD_DEFAULT_CY          DIJUN_FP_PHYS_SENSOR_CY_PX
#define DIJUN_FOD_DEFAULT_UI_CY       0
#define DIJUN_FOD_DEFAULT_RADIUS      DIJUN_FP_PHYS_SENSOR_RADIUS_PX
#define DIJUN_FOD_DTS_LEFT_PX         607
#define DIJUN_FOD_DTS_TOP_PX          2389
#define DIJUN_FOD_DTS_RIGHT_PX        833
#define DIJUN_FOD_DTS_BOTTOM_PX       2615
#define DIJUN_FOD_MAX_SLOTS           10
#define DIJUN_FOD_SYNTH_ECHO_SLOT     9   /* synaptics_tcm2.ko syna_touch_fod_down/up synthetic slot */
#define DIJUN_FOD_DIAG_LOG            "/data/vendor/fingerprint_vdi_diag.log"
#define DIJUN_FOD_BACKLIGHT_DEFAULT   "/sys/class/backlight/panel0-backlight/brightness"
#define DIJUN_FOD_PRESS_SYSFS_DEFAULT "/sys/class/touch/touch_dev/fod_press_status"
#define DIJUN_XM_TOUCH_DEV_DEFAULT    "/dev/xiaomi-touch"
#define DIJUN_XM_TOUCH_CMD_SET_CUR    0u
#define DIJUN_XM_TOUCH_CMD_SET_LONG   7u    /* SET_LONG_VALUE: xiaomi_touch_mode @ 0x90e8 */
#define DIJUN_XM_TOUCH_MODE_FOD_EN    10u   /* Xiaomi Touch_Fod_Enable = 10 */
#define DIJUN_XM_TOUCH_MODE_FOD_VAL   0x20u /* FOD trigger: syna_tcm_set_fod_value @ 0xc184 */
#define DIJUN_XM_TOUCH_FOD_VAL_DOWN   0x80  /* syna_touch_fod_down_event -> update_fod_press_status(1) */
#define DIJUN_XM_TOUCH_FOD_VAL_UP     0x81  /* syna_touch_fod_up_event   -> update_fod_press_status(0) */
#define DIJUN_XM_TOUCH_BTN_INFO       0x152 /* 338: THP screen-off FOD gesture key */
#define DIJUN_FOD_HAPTICS_PROFILE_DEFAULT   "/data/vendor/dijun/haptics_profile.conf"
#define DIJUN_FOD_HAPTICS_OVERLAY_DEFAULT   "/data/vendor/dijun/haptics_cs40l26.conf"
#define DIJUN_CS40L26_GAIN_CAP              0x4000u /* <= 64% VBST safety ceiling (eff.u.periodic.magnitude) */
#define DIJUN_CS40L26_SAFE_VBST_CAP_PCT     64u     /* <= 64% VBST excursion cap (Ipk=0.817A @ 11V/8.618 Ohm) */
#define DIJUN_CS40L26_SAFE_PWLE_MAX_DRIVE_QMS 11u   /* <= 2.75 ms hard crisp drive ceiling (0.36 T0) */
#define DIJUN_CS40L26_FOD_MIN_PEAK_PCT      36u     /* >= 36% VBST crisp tactile floor */
#define DIJUN_CS40L26_FOD_BASE_PEAK_PCT     60u     /* R12 Cand-1 CrispTick default peak (60% VBST = 0x04CC) */
#define DIJUN_CS40L26_FOD_BASE_TAPER_PCT    24u     /* R12 Cand-1 CrispTick default taper (24% VBST = 0x01EB) */
#define DIJUN_CS40L26_FOD_REF_TAP_PCT       60u     /* Reference full-scale FOD peak % VBST */
#define DIJUN_CS40L26_FOD_ATK_QMS           6u      /* 1.50 ms crisp overdrive attack (6 * 0.25 ms) */
#define DIJUN_CS40L26_FOD_TAPER_QMS         4u      /* 1.00 ms taper (4 * 0.25 ms; 10 qms = 2.50 ms = 0.32 T0 <= 11) */
#define DIJUN_CS40L26_FOD_BRAKE_QMS         22u     /* 5.50 ms 30 Hz CLAB active brake (total 32 qms = 8.00 ms) */
#define DIJUN_CS40L26_FOD_ATK_HZ            200u    /* 200 Hz Cand-1 CrispTick attack start frequency */
#define DIJUN_CS40L26_FOD_SETTLE_HZ         135u    /* 135 Hz Cand-1 CrispTick settle frequency */
#define DIJUN_CS40L26_FOD_PWLE_REPLAY_MS    16u     /* replay.length floor >= 16 ms so DSP never clips CLAB */
#define DIJUN_CS40L26_FOD_RAM5_REPLAY_MS    14u     /* replay.length=14 ms for 12.38 ms Bank-0 RAM[5] fallback */
#define DIJUN_CS40L26_FF_GAIN_FULL_PCT      100u    /* Kernel-legal 0..100% FF_GAIN (cs40l26_set_gain rejects >=101 incl. 0xFFFF) -> 0 dB */
#define DIJUN_CS40L26_BANK0_RAM_FALLBACK    5       /* Bank-0 RAM[5]: 12.38 ms smooth Gaussian sine (27.6% VBST); NEVER RAM[1] */
#define DIJUN_CS40L26_BANK0_RAM7            7       /* Bank-0 RAM[7]: 8 ms optional native RAM slot (fp_mode.conf ram7) */
#define DIJUN_CS40L26_PWLE_WORDS_S16        32u     /* 64 bytes = 32 int16_t */
#define DIJUN_CS40L26_PWLE_HEADER_DVL_WORD  0x02000Cu /* PWLE_FTR_DVL_BIT (0x02) | WT_TYPE_V6_PWLE (0x0C) */
#define DIJUN_CS40L26_PWLE_CLAB_FREQ_Q10_2  0x0078u /* 30.0 Hz CLAB sentinel (30 * 4 = 120 = 0x78) */
#define DIJUN_CS40L26_PWLE_FLAG_VALID       0x01u
#define DIJUN_CS40L26_PWLE_FLAG_BRAKE       0x05u   /* PWLE_BRAKE_BIT (0x04) | VALID (0x01) */
#define DIJUN_CS40L26_PWLE_FLAG_CHIRP       0x09u   /* PWLE_CHIRP_BIT (0x08) | VALID (0x01) */
#define DIJUN_CS40L26_PWLE_LVL12_MIN        0x02E1u /* (36 * 0x07FF + 50) / 100 = 737 = 0x02E1 */
#define DIJUN_CS40L26_PWLE_LVL12_MAX        0x051Eu /* (64 * 0x07FF + 50) / 100 = 1310 = 0x051E */
#define DIJUN_FOD_HAPTIC_COOLDOWN_MS        450ULL  /* R10: >= 450 ms minimum haptic cooldown window */
#define DIJUN_FOD_OP_END_LIFT_HOLD_MS       50ULL   /* R10: >= 50 ms continuous all-slots physical lift after op_end */
#define DIJUN_FOD_LPWG_GLITCH_UP_WINDOW_MS  30ULL   /* R11: 30 ms deferred UP confirmation for screen-off lpwg=0->1 micro-glitch */
#define DIJUN_FOD_WAKE_COOLDOWN_MS    400ULL
#define DIJUN_FOD_WAKE_WINDOW_MS      10000ULL
#define DIJUN_FOD_WAKE_MAX_WINDOW     8u
#define DIJUN_FOD_WAKE_LOCKOUT_MS     15000ULL
#define DIJUN_FOD_PHYS_PWRKEY_GUARD_MS  1500ULL
#define DIJUN_FOD_LPWG_HANDOFF_GRACE_MS 2000ULL
#define DIJUN_FOD_LPWG_ORPHAN_RELEASE_MS 500ULL
#define DIJUN_FOD_MAX_PWRKEY_FDS        4

enum dijun_fod_disp_pwr {
    DIJUN_FOD_DISP_UNKNOWN = -1,
    DIJUN_FOD_DISP_OFF     = 0,
    DIJUN_FOD_DISP_ON      = 1,
    DIJUN_FOD_DISP_DOZE    = 2
};

#ifndef BUS_VIRTUAL
#define BUS_VIRTUAL 0x06
#endif
#ifndef INPUT_PROP_DIRECT
#define INPUT_PROP_DIRECT 0x01
#endif
#ifndef INPUT_PROP_MAX
#define INPUT_PROP_MAX 0x1f
#endif
#ifndef EVIOCGPROP
#define EVIOCGPROP(len) _IOC(_IOC_READ, 'E', 0x09, len)
#endif

struct dijun_fod_wake_limiter {
    bool     has_last;
    uint8_t  window_count;
    uint64_t last_ms;
    uint64_t lockout_until_ms;
    uint64_t window_ts[DIJUN_FOD_WAKE_MAX_WINDOW];
    uint32_t drops;
    uint32_t fuse_trips;
};

/* Verified against xiaomi-modules/touch_driver/xiaomi/xiaomi_touch.h (1032 bytes) */
struct dijun_xm_touch_pkt {
    int8_t   touch_id;
    uint8_t  cmd;
    uint16_t mode;
    uint16_t data_len;
    int32_t  data_buf[256];
};
DIJUN_FP_STATIC_ASSERT(sizeof(struct dijun_xm_touch_pkt) == 1032, "dijun_xm_touch_pkt must be 1032B");

#define DIJUN_XM_TOUCH_IOC_SELECT     _IOC(_IOC_NONE, 'T', 3, 0)
#define DIJUN_XM_TOUCH_IOC_COMMON     _IOWR('T', 0, struct dijun_xm_touch_pkt)

struct fod_slot {
    int32_t tracking_id;
    int32_t raw_x;
    int32_t raw_y;
    bool    active;
};

struct fod_bridge_cfg {
    const char *evdev_override;
    const char *haptics_evdev_override;
    const char *xiaomi_touch_override;
    const char *fod_press_sysfs_override;
    const char *uinput_override;
    const char *sock_dir_override;
    const char *sock_name;
    const char *diag_path;
    const char *fp_mode_conf_path;
    const char *haptics_profile_conf_path;
    const char *haptics_overlay_conf_path;
    const char *battery_cap_path;
    const char *backlight_path;
    const char *sysfs_root;
    const char *pwrkey_evdev_override;
    const char *touch_aod_state_path;
    const char *ready_file_path;
    const char *lock_file_path;
    int32_t     fod_cx;
    int32_t     fod_cy;
    int32_t     fod_ui_cy;
    int32_t     fod_radius;
    int32_t     screen_w;
    int32_t     screen_h;
    bool        read_stream_until_eof;
};

struct dijun_fod_mode_conf {
    int32_t blind_unlock;
    int32_t low_bat_cutoff_pct;
    int32_t haptic_ms;
    int32_t haptic_on_enroll_touch;
    int32_t fingerdown_delay_ms;
    bool    has_fingerdown_delay;
};

struct dijun_fod_haptic_ctx {
    int     fd;
    int16_t effect_id;
    int32_t uploaded_ms;
    bool    uploaded;
};

struct dijun_fod_haptics_conf {
    bool     muted;
    bool     has_tap_pct;
    int32_t  style;
    uint32_t tap_pct;
    uint32_t peak_pct;
    uint32_t taper_pct;
    bool     has_fod_peak_pct;
    uint32_t fod_peak_pct;
};

struct dijun_fod_haptic_result {
    bool     owt_ok;
    bool     fallback_ram5;
    bool     muted;
    uint32_t peak_pct;
    uint32_t taper_pct;
    bool     ff_gain_applied;
    uint16_t ff_gain_val;
};

struct dijun_fod_up_glitch_state {
    bool     pending;
    uint64_t since_ms;
    uint64_t due_ms;
    int32_t  last_x;
    int32_t  last_y;
    bool     was_from_lpwg;
    uint32_t merged_cnt;
    uint32_t flushed_cnt;
};

enum dijun_fod_haptic_deny_reason {
    DIJUN_FOD_HAPTIC_ALLOW               = 0,
    DIJUN_FOD_HAPTIC_DENY_POLICY         = 1,
    DIJUN_FOD_HAPTIC_DENY_AWAIT_LIFT     = 2,
    DIJUN_FOD_HAPTIC_DENY_OP_GEN_REENTRY = 3,
    DIJUN_FOD_HAPTIC_DENY_COOLDOWN       = 4
};

enum dijun_fod_haptic_profile {
    DIJUN_FOD_HAPTIC_PROFILE_OFF         = -1,
    DIJUN_FOD_HAPTIC_PROFILE_CRISP       = 0,
    DIJUN_FOD_HAPTIC_PROFILE_BLUE_SWITCH = 1,
    DIJUN_FOD_HAPTIC_PROFILE_RAM7        = 2
};

struct dijun_fod_pwle_spec {
    uint32_t atk_qms, taper_qms, brake_qms, base_peak_pct, base_taper_pct, atk_hz, settle_hz;
};

struct dijun_fod_haptic_guard {
    bool     has_last_haptic;
    uint64_t last_haptic_mono_ms;
    uint64_t cur_op_gen;
    uint64_t haptic_fired_op_gen;
    bool     await_finger_lift_after_op_end;
    bool     lift_clear_tracking;
    uint64_t lift_clear_since_ms;
    uint32_t suppressed_reentry_cnt;
    uint32_t suppressed_cooldown_cnt;
};

struct dijun_fod_haptic_ops {
    void    *user_ctx;
    int    (*open_fn)(void *user_ctx);
    int    (*ioctl_sff_fn)(void *user_ctx, int fd, struct ff_effect *eff);
    int    (*ioctl_rmff_fn)(void *user_ctx, int fd, int16_t effect_id);
    ssize_t(*write_fn)(void *user_ctx, int fd, const struct input_event *ev, size_t len);
    int    (*close_fn)(void *user_ctx, int fd);
};

struct dijun_fod_debounce_state {
    bool     pending;
    uint64_t since_ms;
    int32_t  x;
    int32_t  y;
};

struct fod_bridge_state {
    struct fod_bridge_cfg cfg;
    int32_t abs_x_min;
    int32_t abs_x_max;
    int32_t abs_y_min;
    int32_t abs_y_max;
    int32_t cur_slot;
    bool    cur_slot_ignored;
    struct fod_slot slots[DIJUN_FOD_MAX_SLOTS];
    bool    seen_mt_protocol;
    bool    single_touch_down;
    bool    fod_btn_info_down;
    int32_t single_raw_x;
    int32_t single_raw_y;
    bool    fod_pressed;
    bool    fod_pressed_from_lpwg_slot;
    uint64_t lpwg_screen_on_since_ms;
    uint64_t lpwg_op_end_defer_ms;
    bool    wait_lift_before_rearm;
    int32_t wait_lift_slot;
    int32_t wait_lift_tid;
    int32_t active_press_slot;
    int32_t active_press_tid;
    bool    host_fod_press_armed;
    bool    pending_kernel_fod_up;
    uint64_t last_kernel_fod_up_ms;
    uint32_t kernel_fod_ups_sent;
    int     pwrkey_fds[DIJUN_FOD_MAX_PWRKEY_FDS];
    int     pwrkey_cnt;
    bool    has_phys_pwrkey;
    uint64_t last_phys_pwrkey_ms;
    uint32_t phys_pwrkey_guard_drops;
    int32_t last_fod_x;
    int32_t last_fod_y;
    struct dijun_fod_debounce_state debounce;
    int32_t debounce_slot;
    int32_t debounce_tid;
    struct dijun_fod_up_glitch_state up_glitch;
    bool    up_glitch_redeliver_on_merge;
    bool    ev_stream_has_ts;
    uint64_t cur_ev_ms;
    int32_t last_delay_ms;
    int32_t last_xm_fod_en;
    bool    pending_fod_enable_refresh;
    int32_t last_screen_on;
    int64_t last_touch_raw_resets;
    uint32_t evdev_attach_cnt;
    uint64_t last_xm_sync_ms;
    uint32_t last_enrolled_cnt;
    bool    last_active_op;
    bool    last_enroll_op;
    struct dijun_fod_haptic_ctx haptic;
    struct dijun_fod_haptic_guard haptic_guard;
    uint32_t haptic_eacces_cnt;
    uint32_t ghost_drop_cnt;
    int     uinput_fd;
    bool    uinput_is_real;
    uint32_t sent_downs;
    uint32_t sent_ups;
    uint32_t wakeups_sent;
    struct dijun_fod_wake_limiter wake_limiter;
    /* R8-r9 Lane E: Deferred KEY_POWER(116) fallback when an active auth session is already
     * running on screen-off/DOZE (lets SceneBoard PRE_BRIGHT / screen_lock_auth_ok wake first). */
    bool     pending_wakeup;
    uint64_t pending_wakeup_armed_ms;
    uint64_t pending_wakeup_due_ms;
    int32_t  pending_wakeup_delay_ms;
    uint32_t wakeups_deferred;
    uint32_t wakeups_canceled_screen_on;
    uint32_t wakeups_canceled_phys_pwrkey;
    uint32_t wakeups_fallback_fired;
};

static volatile sig_atomic_t g_stop_req = 0;

static void on_term_signal(int sig)
{
    (void)sig;
    g_stop_req = 1;
}

static uint64_t fod_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

#define DIJUN_FOD_DIAG_MAX_BYTES (256u * 1024u)

static pthread_mutex_t g_fod_diag_mu = PTHREAD_MUTEX_INITIALIZER;

static void fod_diag_ensure_0644(const char *diag_path, const struct stat *st)
{
    if (!diag_path || !st || (st->st_mode & 0777) == 0644) {
        return;
    }
    struct stat lst;
    if (lstat(diag_path, &lst) == 0 && S_ISREG(lst.st_mode) &&
        lst.st_dev == st->st_dev && lst.st_ino == st->st_ino) {
        (void)chmod(diag_path, 0644);
    }
}

static int fod_diag_write_v(const char *diag_path, const char *fmt, va_list ap)
{
    if (!diag_path || !diag_path[0] || !fmt) {
        return -EINVAL;
    }
    char line[320];
    int n = snprintf(line, sizeof(line), "[%llu] %s: ",
                     (unsigned long long)fod_mono_ms(), DIJUN_FOD_BRIDGE_TAG);
    size_t pos = (n > 0) ? (size_t)n : 0u;
    if (pos >= sizeof(line) - 1u) {
        pos = sizeof(line) - 2u;
    } else if (pos < sizeof(line) - 2u) {
        int m = vsnprintf(line + pos, sizeof(line) - pos - 1u, fmt, ap);
        if (m > 0) {
            size_t add = (size_t)m;
            if (add >= sizeof(line) - pos - 1u) {
                pos = sizeof(line) - 2u;
            } else {
                pos += add;
            }
        }
    }
    line[pos++] = '\n';

    pthread_mutex_lock(&g_fod_diag_mu);
    int fd = open(diag_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    if (fd < 0) {
        int err = -errno;
        pthread_mutex_unlock(&g_fod_diag_mu);
        return err;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        pthread_mutex_unlock(&g_fod_diag_mu);
        return -EINVAL;
    }
    /* Ensure world-readable 0644 for non-privileged shell diagnostics (self-heals legacy 0640
     * or umask-restricted files without following symlinks and without calling fchmod). */
    fod_diag_ensure_0644(diag_path, &st);

    /* b000042 P1-2: Safe 256 KiB log rotation (single .prev generation + O_NOFOLLOW + in-place
     * ftruncate fallback when rename is disallowed or .prev is non-regular), NEW_CIL_RULES=0. */
    if (st.st_size >= (off_t)DIJUN_FOD_DIAG_MAX_BYTES ||
        (st.st_size > 0 && st.st_size + (off_t)pos > (off_t)DIJUN_FOD_DIAG_MAX_BYTES)) {
        bool rotated = false;
        char prev_path[PATH_MAX];
        int pn = snprintf(prev_path, sizeof(prev_path), "%s.prev", diag_path);
        if (pn > 0 && (size_t)pn < sizeof(prev_path)) {
            struct stat lst;
            struct stat pst;
            bool src_same = (lstat(diag_path, &lst) == 0 && S_ISREG(lst.st_mode) &&
                             lst.st_dev == st.st_dev && lst.st_ino == st.st_ino);
            int prc = lstat(prev_path, &pst);
            bool prev_safe = (prc != 0 && errno == ENOENT) ||
                             (prc == 0 && S_ISREG(pst.st_mode));
            if (src_same && prev_safe) {
                close(fd);
                fd = -1;
                if (rename(diag_path, prev_path) == 0) {
                    fd = open(diag_path,
                              O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                              0644);
                    if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                        fod_diag_ensure_0644(diag_path, &st);
                        rotated = true;
                    } else if (fd >= 0) {
                        close(fd);
                        fd = -1;
                    }
                }
                if (!rotated && fd < 0) {
                    /* Re-open original regular file for safe in-place truncate fallback. */
                    fd = open(diag_path,
                              O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                              0644);
                    if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))) {
                        close(fd);
                        fd = -1;
                    }
                }
            }
        }
        if (!rotated) {
            if (fd < 0) {
                pthread_mutex_unlock(&g_fod_diag_mu);
                return -EIO;
            }
            if (ftruncate(fd, 0) != 0) {
                int err = -errno;
                close(fd);
                pthread_mutex_unlock(&g_fod_diag_mu);
                return err;
            }
            (void)lseek(fd, 0, SEEK_SET);
        }
    }

    int rc = 0;
    size_t off = 0u;
    while (off < pos) {
        ssize_t wr = write(fd, line + off, pos - off);
        if (wr < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        off += (size_t)wr;
    }
    close(fd);
    pthread_mutex_unlock(&g_fod_diag_mu);
    return rc;
}

static void fod_diag_log(const struct fod_bridge_cfg *cfg, const char *fmt, ...)
{
    if (!cfg || !cfg->diag_path || !cfg->diag_path[0]) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)fod_diag_write_v(cfg->diag_path, fmt, ap);
    va_end(ap);
}

static int fod_diag_write_fmt(const char *diag_path, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = fod_diag_write_v(diag_path, fmt, ap);
    va_end(ap);
    return rc;
}

int dijun_fod_write_diag_line(const char *diag_path, const char *msg)
{
    if (!diag_path || !diag_path[0] || !msg) {
        return -EINVAL;
    }
    return fod_diag_write_fmt(diag_path, "%s", msg);
}

static int32_t scale_coord(int32_t raw, int32_t rmin, int32_t rmax, int32_t out_max)
{
    if (out_max <= 0) {
        return 0;
    }
    if (rmax <= rmin) {
        if (raw < 0) return 0;
        if (raw >= out_max) return out_max - 1;
        return raw;
    }
    int64_t diff = (int64_t)raw - (int64_t)rmin;
    int64_t den  = (int64_t)rmax - (int64_t)rmin;
    if (diff <= 0) {
        return 0;
    }
    if (diff >= den) {
        return out_max - 1;
    }
    int64_t v = (diff * (int64_t)(out_max - 1)) / den;
    if (v < 0) v = 0;
    if (v >= out_max) v = out_max - 1;
    return (int32_t)v;
}

static bool contains_icase(const char *haystack, const char *needle);

static int fod_read_int_file(const char *path, int32_t *out_val)
{
    if (!path || !path[0] || !out_val) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    char buf[64];
    ssize_t n = -1;
    do {
        n = read(fd, buf, sizeof(buf) - 1u);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0 || memchr(buf, '\0', (size_t)n) != NULL) {
        return -EIO;
    }
    buf[n] = '\0';
    errno = 0;
    char *ep = NULL;
    long v = strtol(buf, &ep, 10);
    if (errno == ERANGE || ep == buf || v < (long)INT32_MIN || v > (long)INT32_MAX) {
        return -EINVAL;
    }
    *out_val = (int32_t)v;
    return 0;
}

static int fod_read_text_file(const char *path, char *out_buf, size_t out_cap)
{
    if (!path || !path[0] || !out_buf || out_cap < 2u) {
        return -EINVAL;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    ssize_t n = -1;
    do {
        n = read(fd, out_buf, out_cap - 1u);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0 || memchr(out_buf, '\0', (size_t)n) != NULL) {
        return -EIO;
    }
    out_buf[n] = '\0';
    while (n > 0 && (out_buf[n - 1] == '\n' || out_buf[n - 1] == '\r' ||
                     out_buf[n - 1] == ' '  || out_buf[n - 1] == '\t')) {
        out_buf[--n] = '\0';
    }
    return 0;
}

static bool fod_str_eq_icase(const char *a, const char *b)
{
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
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

static void fod_inspect_drm_dsi_dir(const char *dir_path,
                                    bool *out_on,
                                    bool *out_off,
                                    bool *out_doze,
                                    bool *out_dpms_off,
                                    bool *out_dpms_on_disabled)
{
    char p[320];
    char buf[64];
    bool c_on = false;
    bool c_dpms_on = false;
    bool c_off = false;
    bool c_doze = false;
    bool c_dpms_off = false;
    bool c_disabled = false;
    int n = snprintf(p, sizeof(p), "%s/dpms", dir_path);
    if (n > 0 && (size_t)n < sizeof(p) && fod_read_text_file(p, buf, sizeof(buf)) == 0) {
        if (fod_str_eq_icase(buf, "On")) {
            c_on = true;
            c_dpms_on = true;
        } else if (fod_str_eq_icase(buf, "Standby") ||
                   fod_str_eq_icase(buf, "Suspend")) {
            c_doze = true;
            c_off = true;
        } else if (fod_str_eq_icase(buf, "Off")) {
            c_dpms_off = true;
            c_off = true;
        }
    }
    n = snprintf(p, sizeof(p), "%s/enabled", dir_path);
    if (n > 0 && (size_t)n < sizeof(p) && fod_read_text_file(p, buf, sizeof(buf)) == 0) {
        if (fod_str_eq_icase(buf, "enabled")) {
            c_on = true;
        } else if (fod_str_eq_icase(buf, "disabled")) {
            c_disabled = true;
            c_off = true;
        }
    }
    /* Per-connector semantics (R2-K9 + R3.5 Track A): connector is ON iff at least one
     * flag is ON and neither dpms nor enabled reports Off/Standby/Suspend/disabled.
     * Track dpms=Off separately from dpms=On+disabled so mid-modeset dpms=Off beats
     * latched o2s doze_brightness=2 without masking an active connector's dpms=On DOZE. */
    if (c_off) {
        if (out_off) *out_off = true;
        if (c_doze && out_doze) *out_doze = true;
        if (c_dpms_off && out_dpms_off) *out_dpms_off = true;
        if (c_dpms_on && c_disabled && out_dpms_on_disabled) *out_dpms_on_disabled = true;
    } else if (c_on) {
        if (out_on) *out_on = true;
    }
}

static void fod_query_drm_dsi_power_flags(const char *sysfs_root,
                                          bool *out_on,
                                          bool *out_off,
                                          bool *out_doze,
                                          bool *out_explicit_off)
{
    if (out_on) *out_on = false;
    if (out_off) *out_off = false;
    if (out_doze) *out_doze = false;
    if (out_explicit_off) *out_explicit_off = false;
    if (!sysfs_root || !sysfs_root[0] || !out_on || !out_off) {
        return;
    }
    bool any_dpms_off = false;
    bool any_dpms_on_disabled = false;
    char fast_dir[256];
    int fn = snprintf(fast_dir, sizeof(fast_dir), "%s/class/drm/card0-DSI-1", sysfs_root);
    if (fn > 0 && (size_t)fn < sizeof(fast_dir)) {
        fod_inspect_drm_dsi_dir(fast_dir, out_on, out_off, out_doze,
                                &any_dpms_off, &any_dpms_on_disabled);
    }
    char drm_dir[256];
    int dn = snprintf(drm_dir, sizeof(drm_dir), "%s/class/drm", sysfs_root);
    if (dn <= 0 || (size_t)dn >= sizeof(drm_dir)) {
        if (out_explicit_off) *out_explicit_off = any_dpms_off && !any_dpms_on_disabled;
        return;
    }
    DIR *d = opendir(drm_dir);
    if (!d) {
        if (out_explicit_off) *out_explicit_off = any_dpms_off && !any_dpms_on_disabled;
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "card", 4) != 0 || strstr(de->d_name, "-DSI-") == NULL) {
            continue;
        }
        if (strcmp(de->d_name, "card0-DSI-1") == 0) {
            continue;
        }
        char cdir[320];
        int cn = snprintf(cdir, sizeof(cdir), "%s/%s", drm_dir, de->d_name);
        if (cn > 0 && (size_t)cn < sizeof(cdir)) {
            fod_inspect_drm_dsi_dir(cdir, out_on, out_off, out_doze,
                                    &any_dpms_off, &any_dpms_on_disabled);
        }
    }
    closedir(d);
    if (out_explicit_off) {
        *out_explicit_off = any_dpms_off && !any_dpms_on_disabled;
    }
}

static const char *fod_effective_sysfs_root(const struct fod_bridge_cfg *cfg)
{
    if (!cfg) {
        return NULL;
    }
    if (cfg->sysfs_root && cfg->sysfs_root[0]) {
        return cfg->sysfs_root;
    }
    if (cfg->backlight_path && strncmp(cfg->backlight_path, "/sys/", 5) == 0) {
        return "/sys";
    }
    return NULL;
}

int dijun_fod_query_display_power_at(const char *sysfs_root,
                                     const char *backlight_path,
                                     int32_t *out_bri,
                                     bool *out_drm_on)
{
    int32_t bri = -1;
    bool have_bri = false;
    if (backlight_path && backlight_path[0] && fod_read_int_file(backlight_path, &bri) == 0) {
        have_bri = true;
    }
    if (out_bri) {
        *out_bri = have_bri ? bri : -1;
    }
    if (out_drm_on) {
        *out_drm_on = false;
    }

    if (sysfs_root && sysfs_root[0]) {
        char p[320];
        char txt[64];
        int32_t val = 0;
        bool mi_doze_bl_pos = false;
        bool explicit_aod = false;
        bool mi_power_doze = false;
        bool mi_power_on = false;
        bool mi_power_off = false;
        bool bl_powerdown = false;

        /* R3.5 Track A (S0 + #1 root fix):
         * On XRING O1 o2s silicon (hwc_set_doze_brightness / panel+0x899==1), the kernel
         * permanently latches /sys/class/mi_display/disp-DSI-0/doze_brightness=2 after
         * the first AOD/blank and silently ignores userspace writes of 0. Therefore we
         * MUST query authoritative DRM DSI state (dpms/enabled) and backlight/bl_power
         * FIRST and NEVER allow latched doze_brightness=1|2 to override an active ON screen! */
        bool drm_on = false, drm_off = false, drm_doze = false, drm_explicit_off = false;
        fod_query_drm_dsi_power_flags(sysfs_root, &drm_on, &drm_off, &drm_doze, &drm_explicit_off);
        if (out_drm_on) {
            *out_drm_on = drm_on;
        }

        int n = snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/bl_power", sysfs_root);
        if (n > 0 && (size_t)n < sizeof(p) && fod_read_int_file(p, &val) == 0 && val >= 4) {
            bl_powerdown = true;
        }

        n = snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/aod_state", sysfs_root);
        if (n > 0 && (size_t)n < sizeof(p) && fod_read_int_file(p, &val) == 0 && val > 0) {
            explicit_aod = true;
        }
        n = snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sysfs_root);
        if (n > 0 && (size_t)n < sizeof(p) && fod_read_text_file(p, txt, sizeof(txt)) == 0) {
            /* Per mi_disp.h enum disp_power_state: 0=ON, 1=LP1(DOZE), 2=LP2(DOZE), 3=STANDBY, 4=SUSPEND, 5=OFF */
            if (strcmp(txt, "1") == 0 || strcmp(txt, "2") == 0 ||
                fod_str_eq_icase(txt, "doze") || fod_str_eq_icase(txt, "lp1") ||
                fod_str_eq_icase(txt, "lp2") || fod_str_eq_icase(txt, "doze_suspend")) {
                mi_power_doze = true;
            } else if (strcmp(txt, "0") == 0 || fod_str_eq_icase(txt, "on")) {
                mi_power_on = true;
            } else if (strcmp(txt, "3") == 0 || strcmp(txt, "4") == 0 || strcmp(txt, "5") == 0 ||
                       fod_str_eq_icase(txt, "off") || fod_str_eq_icase(txt, "power_off") ||
                       fod_str_eq_icase(txt, "powerdown") || fod_str_eq_icase(txt, "standby") ||
                       fod_str_eq_icase(txt, "suspend")) {
                mi_power_off = true;
            }
        }
        n = snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/doze_brightness", sysfs_root);
        if (n > 0 && (size_t)n < sizeof(p) && fod_read_int_file(p, &val) == 0 && val > 0) {
            mi_doze_bl_pos = true;
        }

        /* 1. Explicit backlight hardware power-down (bl_power >= 4, R2-K9) -> OFF */
        if (bl_powerdown) {
            return DIJUN_FOD_DISP_OFF;
        }
        /* 2. Non-latched explicit hardware DOZE indicators (aod_state / power_state=1|2;
         *    absent on o2s silicon, never poisoned by latched doze_brightness=2).
         *    Guard against high normal brightness (>327) on an actively ON DRM connector. */
        if ((explicit_aod || mi_power_doze) && !(drm_on && have_bri && bri > 327)) {
            return DIJUN_FOD_DISP_DOZE;
        }
        /* 3. Authoritative DRM Screen-ON (dpms=On && enabled=enabled && !bl_powerdown):
         *    Beats latched o2s doze_brightness=1|2 at ALL brightness levels (including
         *    post-power-key bri==0 wake ramp) so lit-screen FOD touches NEVER fire KEY_POWER! */
        if (drm_on && !mi_power_off) {
            return DIJUN_FOD_DISP_ON;
        }
        /* 4. Authoritative DRM Hardware DOZE (dpms=Standby|Suspend) -> DOZE */
        if (drm_doze) {
            return DIJUN_FOD_DISP_DOZE;
        }
        /* 5. Authoritative DRM OFF or explicit mi_display OFF (R2-K6/R2-K9):
         *    - Explicit blank (dpms=Off && enabled=disabled) returns OFF even with stale
         *      actual_brightness=104 or latched o2s doze_brightness=2.
         *    - Non-ON connector with positive doze_brightness and non-bright panel (e.g.
         *      enabled=disabled + dpms=On + bri<=327) reports DOZE for AOD blind-unlock. */
        if (drm_off || mi_power_off) {
            if (mi_doze_bl_pos && !drm_explicit_off && (!have_bri || bri <= 327)) {
                return DIJUN_FOD_DISP_DOZE;
            }
            return DIJUN_FOD_DISP_OFF;
        }
        /* 6. Fallback when DRM sysfs is completely absent:
         *    Active backlight > 0 or mi_power_on beats latched doze_brightness=2 -> ON. */
        if ((have_bri && bri > 0) || mi_power_on) {
            return DIJUN_FOD_DISP_ON;
        }
        if (mi_doze_bl_pos) {
            return DIJUN_FOD_DISP_DOZE;
        }
        if (have_bri && bri == 0) {
            return DIJUN_FOD_DISP_OFF;
        }
        return DIJUN_FOD_DISP_UNKNOWN;
    }

    if (!have_bri) {
        return DIJUN_FOD_DISP_UNKNOWN;
    }
    return (bri > 0) ? DIJUN_FOD_DISP_ON : DIJUN_FOD_DISP_OFF;
}

bool dijun_fod_in_phys_pwrkey_window(bool has_phys_pwrkey,
                                     uint64_t last_phys_pwrkey_ms,
                                     uint64_t now_ms)
{
    if (!has_phys_pwrkey) {
        return false;
    }
    if (now_ms < last_phys_pwrkey_ms) {
        return false;
    }
    return (now_ms - last_phys_pwrkey_ms) < DIJUN_FOD_PHYS_PWRKEY_GUARD_MS;
}

static bool parse_strict_i32(const char *s, int32_t *out_val)
{
    if (!s || !out_val) {
        return false;
    }
    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    if (*s == '\0') {
        return false;
    }
    errno = 0;
    char *ep = NULL;
    long v = strtol(s, &ep, 10);
    if (errno == ERANGE || ep == s || v < (long)INT32_MIN || v > (long)INT32_MAX) {
        return false;
    }
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') {
        ++ep;
    }
    if (*ep != '\0' && *ep != '#') {
        return false;
    }
    *out_val = (int32_t)v;
    return true;
}

bool dijun_fod_point_in_calibrated_zone(int32_t x, int32_t y,
                                        int32_t cx, int32_t cy, int32_t radius)
{
    if (radius < 0) {
        return false;
    }
    int64_t dx = (int64_t)x - (int64_t)cx;
    int64_t dy = (int64_t)y - (int64_t)cy;
    int64_t r  = (int64_t)radius;
    uint64_t adx = (dx < 0) ? (uint64_t)(-(dx + 1)) + 1ULL : (uint64_t)dx;
    uint64_t ady = (dy < 0) ? (uint64_t)(-(dy + 1)) + 1ULL : (uint64_t)dy;
    uint64_t ur  = (uint64_t)r;
    if (adx <= ur && ady <= ur && (adx * adx + ady * ady) <= (ur * ur)) {
        return true;
    }
    /* Official ODM us.target [616..824, 2388..2616] (208x228) + DTS fod-rect [607..833, 2389..2615] (226x226) */
    if (cx == DIJUN_FP_PHYS_SENSOR_CX_PX && cy == DIJUN_FP_PHYS_SENSOR_CY_PX) {
        if (x >= DIJUN_FP_US_TARGET_LEFT_PX && x <= DIJUN_FP_US_TARGET_RIGHT_PX &&
            y >= DIJUN_FP_US_TARGET_TOP_PX  && y <= DIJUN_FP_US_TARGET_BOTTOM_PX) {
            return true;
        }
        if (x >= DIJUN_FOD_DTS_LEFT_PX && x <= DIJUN_FOD_DTS_RIGHT_PX &&
            y >= DIJUN_FOD_DTS_TOP_PX  && y <= DIJUN_FOD_DTS_BOTTOM_PX) {
            return true;
        }
    }
    return false;
}

int dijun_fod_build_xiaomi_touch_pkt(bool enable, struct dijun_xm_touch_pkt *out_pkt)
{
    if (!out_pkt) {
        return -EINVAL;
    }
    memset(out_pkt, 0, sizeof(*out_pkt));
    out_pkt->touch_id    = 0;
    out_pkt->cmd         = DIJUN_XM_TOUCH_CMD_SET_CUR;
    out_pkt->mode        = DIJUN_XM_TOUCH_MODE_FOD_EN;
    out_pkt->data_len    = 1u;
    out_pkt->data_buf[0] = enable ? 1 : 0;
    return 0;
}

int dijun_fod_build_xiaomi_fod_press_pkt(bool down, int32_t x, int32_t y,
                                         int32_t minor, int32_t major,
                                         struct dijun_xm_touch_pkt *out_pkt)
{
    if (!out_pkt) {
        return -EINVAL;
    }
    memset(out_pkt, 0, sizeof(*out_pkt));
    out_pkt->touch_id = 0;
    out_pkt->cmd      = DIJUN_XM_TOUCH_CMD_SET_LONG;
    out_pkt->mode     = DIJUN_XM_TOUCH_MODE_FOD_VAL;
    out_pkt->data_len = 5u;
    if (down) {
        int32_t cx = (x > 0 && x < DIJUN_FOD_SCREEN_W) ? x : DIJUN_FOD_DEFAULT_CX;
        int32_t cy = (y > 0 && y < DIJUN_FOD_SCREEN_H) ? y : DIJUN_FOD_DEFAULT_CY;
        int32_t mi = (minor > 0) ? minor : 64;
        int32_t ma = (major > 0) ? major : 64;
        if (mi > 255) mi = 255;
        if (ma > 255) ma = 255;
        out_pkt->data_buf[0] = DIJUN_XM_TOUCH_FOD_VAL_DOWN;
        out_pkt->data_buf[1] = cx;
        out_pkt->data_buf[2] = cy;
        out_pkt->data_buf[3] = mi;
        out_pkt->data_buf[4] = ma;
    } else {
        out_pkt->data_buf[0] = DIJUN_XM_TOUCH_FOD_VAL_UP;
    }
    return 0;
}

bool dijun_fod_is_idle_no_session(uint32_t enrolled, bool active_op, bool enroll_op)
{
    return (enrolled == 0u && !active_op && !enroll_op);
}

bool dijun_fod_should_skip_screen_on_idle(int32_t brightness, bool active_op, bool enroll_op)
{
    return (brightness != 0 && !active_op && !enroll_op);
}

bool dijun_fod_should_force_fod_enable_refresh(int32_t prev_screen_on,
                                               int32_t cur_screen_on,
                                               bool prev_active_op,
                                               bool cur_active_op,
                                               int64_t prev_touch_resets,
                                               int64_t cur_touch_resets,
                                               bool evdev_reattached)
{
    if (evdev_reattached) {
        return true;
    }
    if (prev_screen_on == 0 && cur_screen_on == 1) {
        return true;
    }
    if (!prev_active_op && cur_active_op) {
        return true;
    }
    if (prev_touch_resets >= 0 && cur_touch_resets > prev_touch_resets) {
        return true;
    }
    return false;
}

bool dijun_fod_should_defer_fod_enable_refresh(int32_t last_xm_fod_en, int32_t want_en,
                                               bool finger_actively_pressed,
                                               bool touch_resets_increased, bool evdev_reattached)
{
    if (last_xm_fod_en != 1 || want_en != 1 || touch_resets_increased || evdev_reattached) return false;
    return finger_actively_pressed;
}

int dijun_fod_parse_touch_raw_resets(const char *state_path, int64_t *out_resets)
{
    if (!state_path || !state_path[0] || !out_resets) {
        return -EINVAL;
    }
    int fd = open(state_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    char buf[4096];
    size_t off = 0u;
    while (off < sizeof(buf) - 1u) {
        ssize_t n = read(fd, buf + off, sizeof(buf) - 1u - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -EIO;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    if (off == 0u || memchr(buf, '\0', off) != NULL) {
        return -ENOENT;
    }
    buf[off] = '\0';
    const char *p = buf;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[128];
        if (len >= sizeof(line)) len = sizeof(line) - 1u;
        memcpy(line, p, len);
        line[len] = '\0';
        const char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (strncmp(s, "touch_raw_resets=", 17) == 0) {
            const char *vs = s + 17;
            while (*vs == ' ' || *vs == '\t') vs++;
            if (*vs != '\0') {
                char *endp = NULL;
                errno = 0;
                long long v = strtoll(vs, &endp, 10);
                if (endp != vs && errno == 0 && v >= 0) {
                    while (*endp == ' ' || *endp == '\t' || *endp == '\r') endp++;
                    if (*endp == '\0') {
                        *out_resets = (int64_t)v;
                        return 0;
                    }
                }
            }
            return -EINVAL;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return -ENOENT;
}

bool dijun_fod_is_synthetic_echo_slot(int32_t slot)
{
    return (slot == DIJUN_FOD_SYNTH_ECHO_SLOT);
}

bool dijun_fod_should_accept_slot(int32_t slot,
                                  bool screen_on,
                                  bool host_fod_press_armed,
                                  bool any_normal_slot_active,
                                  bool lpwg_slot_latched)
{
    if (slot < 0 || slot >= DIJUN_FOD_MAX_SLOTS) {
        return false;
    }
    if (!dijun_fod_is_synthetic_echo_slot(slot)) {
        return true;
    }
    /* R3.3-A 1B Root Fix (binary-verified on synaptics_tcm2.ko::syna_touch_fod_down_event):
     * Slot 9 (TOUCH_FOD_ID = 9) is dual-purpose on Xiaomi 15S Pro:
     *  - On active screen (or when host fallback 0x80 is armed or normal slots 0..8 are active),
     *    slot 9 is a synthetic echo injected by xiaomi_touch_dijun.ko -> reject to prevent latch loops.
     *  - On screen-off / AOD LPWG (!screen_on && !host_fod_press_armed && !any_normal_slot_active),
     *    slot 9 IS the real hardware LPWG FOD press event -> accept!
     *  - Keep accepting an already-latched LPWG slot 9 during the bounded screen-on handoff window
     *    until finger lift or a normal slot 0..8 takes over. */
    if (host_fod_press_armed || any_normal_slot_active) {
        return false;
    }
    return (!screen_on || lpwg_slot_latched);
}

bool dijun_fod_should_defer_lpwg_op_end(bool slot9_active,
                                         bool host_fod_press_armed,
                                         bool screen_on,
                                         uint64_t defer_since_ms,
                                         uint64_t now_ms)
{
    if (!slot9_active || host_fod_press_armed) {
        return false;
    }
    if (!screen_on) {
        return true;
    }
    if (defer_since_ms == 0ULL) {
        return true;
    }
    if (now_ms >= defer_since_ms &&
        (now_ms - defer_since_ms) >= DIJUN_FOD_LPWG_ORPHAN_RELEASE_MS) {
        return false;
    }
    return true;
}

bool dijun_fod_should_release_kernel_slot9(bool op_ended,
                                           bool finger_lifted,
                                           bool screen_on,
                                           bool active_op,
                                           bool enroll_op,
                                           bool fod_pressed,
                                           bool lpwg_latched,
                                           bool host_fod_press_armed,
                                           bool slot9_active,
                                           bool fod_press_sysfs_high,
                                           bool pending_kernel_fod_up)
{
    /* Never emit 0x81 while a legitimate biometric capture press is still in progress. */
    if ((active_op || enroll_op) && fod_pressed) {
        return false;
    }
    if (pending_kernel_fod_up) {
        return true;
    }
    if (op_ended) {
        return (host_fod_press_armed || slot9_active || fod_press_sysfs_high || fod_pressed);
    }
    if (finger_lifted) {
        return (host_fod_press_armed || slot9_active || fod_press_sysfs_high || lpwg_latched);
    }
    /* Screen-ON idle orphan recovery: clears kernel tcm->fod_finger / MT slot 9 when
     * syna_dev_resume() skipped syna_dev_free_input_events() or MMI iplugin timed out. */
    if (screen_on && !active_op && !enroll_op && !fod_pressed && !lpwg_latched) {
        return (slot9_active || fod_press_sysfs_high || host_fod_press_armed);
    }
    return false;
}

static int fod_parse_mode_conf_ex(const char *conf_path,
                                  struct dijun_fod_mode_conf *out_conf,
                                  int32_t *out_wakeup_fallback_delay_ms)
{
    if (!out_conf) {
        return -EINVAL;
    }
    out_conf->blind_unlock           = 1;
    out_conf->low_bat_cutoff_pct     = DIJUN_FP_LOW_BAT_CUTOFF_PCT;
    out_conf->haptic_ms              = DIJUN_FP_HAPTIC_DEFAULT_MS;
    out_conf->haptic_on_enroll_touch = DIJUN_FP_HAPTIC_ON_ENROLL_DEFAULT;
    out_conf->fingerdown_delay_ms    = DIJUN_FP_FINGERDOWN_DELAY_DEFAULT_MS;
    out_conf->has_fingerdown_delay   = false;
    if (out_wakeup_fallback_delay_ms) {
        *out_wakeup_fallback_delay_ms = DIJUN_FP_WAKEUP_FALLBACK_DELAY_DEFAULT_MS;
    }

    if (!conf_path || !conf_path[0]) {
        return 0;
    }
    int fd = open(conf_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    char buf[4096];
    size_t off = 0u;
    while (off < sizeof(buf) - 1u) {
        ssize_t n = read(fd, buf + off, sizeof(buf) - 1u - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -EIO;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    if (off == 0u) {
        return 0;
    }
    if (memchr(buf, '\0', off) != NULL) {
        return -EINVAL;
    }
    buf[off] = '\0';
    const char *p = buf;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[256];
        if (len >= sizeof(line)) len = sizeof(line) - 1u;
        memcpy(line, p, len);
        line[len] = '\0';
        const char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s != '#' && *s != '\0') {
            int32_t v = 0;
            if (strncmp(s, "blind_unlock=", 13) == 0 && parse_strict_i32(s + 13, &v)) {
                out_conf->blind_unlock = (v != 0) ? 1 : 0;
            } else if (strncmp(s, "low_bat_cutoff_pct=", 19) == 0 && parse_strict_i32(s + 19, &v)) {
                if (v >= 0 && v <= 80) out_conf->low_bat_cutoff_pct = v;
            } else if (strncmp(s, "haptic_ms=", 10) == 0 && parse_strict_i32(s + 10, &v)) {
                if (v >= 0 && v <= 40) out_conf->haptic_ms = v;
            } else if (strncmp(s, "haptic_on_enroll_touch=", 23) == 0 && parse_strict_i32(s + 23, &v)) {
                if (v == 0 || v == 1) out_conf->haptic_on_enroll_touch = v;
            } else if (strncmp(s, "fingerdown_delay_ms=", 20) == 0 && parse_strict_i32(s + 20, &v)) {
                if (v >= 0 && v <= DIJUN_FP_FINGERDOWN_DELAY_MAX_MS) {
                    out_conf->fingerdown_delay_ms = v;
                    out_conf->has_fingerdown_delay = true;
                }
            } else if (out_wakeup_fallback_delay_ms &&
                       strncmp(s, "wakeup_fallback_delay_ms=", 25) == 0 &&
                       parse_strict_i32(s + 25, &v)) {
                if (v >= 0 && v <= DIJUN_FP_WAKEUP_FALLBACK_DELAY_MAX_MS) {
                    *out_wakeup_fallback_delay_ms = v;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return 0;
}

/* Keep struct dijun_fod_mode_conf layout and dijun_fod_parse_mode_conf ABI strictly unchanged
 * for host test callers (e.g. test_mod08_fod_edge_and_haptics.c). */
int dijun_fod_parse_mode_conf(const char *conf_path, struct dijun_fod_mode_conf *out_conf)
{
    return fod_parse_mode_conf_ex(conf_path, out_conf, NULL);
}

int32_t dijun_fod_parse_wakeup_fallback_delay_ms(const char *conf_path)
{
    struct dijun_fod_mode_conf mc;
    int32_t delay_ms = DIJUN_FP_WAKEUP_FALLBACK_DELAY_DEFAULT_MS;
    (void)fod_parse_mode_conf_ex(conf_path, &mc, &delay_ms);
    return delay_ms;
}

bool dijun_fod_should_defer_wakeup(bool active_op, bool enroll_op, int32_t wakeup_fallback_delay_ms)
{
    return (active_op && !enroll_op && wakeup_fallback_delay_ms > 0);
}

int32_t dijun_fod_should_trigger_haptic(int32_t brightness,
                                        bool active_op,
                                        bool enroll_op,
                                        int32_t haptic_ms,
                                        int32_t haptic_on_enroll_touch)
{
    if (haptic_ms <= 0) {
        return 0;
    }
    if (brightness == 0) {
        /* Screen-off blind unlock: emit crisp single confirmation pulse. */
        return haptic_ms;
    }
    if (!active_op) {
        return 0;
    }
    if (!enroll_op) {
        /* Screen-on unlock: stay silent so framework/SceneBoard haptic never double-vibrates. */
        return 0;
    }
    if (haptic_on_enroll_touch == 0) {
        /* Suppress bridge touch haptic during screen-on enroll so framework vibrator_agent
         * (triggered by OnTip 10002/10003/10005) produces a single crisp vibration. */
        return 0;
    }
    return haptic_ms;
}

void dijun_fod_haptic_guard_init(struct dijun_fod_haptic_guard *g)
{
    if (!g) return;
    memset(g, 0, sizeof(*g));
    g->cur_op_gen = 1ULL;
}

void dijun_fod_haptic_guard_on_op_start(struct dijun_fod_haptic_guard *g, bool screen_is_on)
{
    if (!g) return;
    g->cur_op_gen++;
    if (g->cur_op_gen == 0ULL) {
        g->cur_op_gen = 1ULL;
    }
    if (screen_is_on) {
        /* Screen-ON new biometric session re-arms cleanly even if prior op_end lift was missed. */
        g->await_finger_lift_after_op_end = false;
        g->lift_clear_tracking = false;
        g->lift_clear_since_ms = 0ULL;
    }
}

void dijun_fod_haptic_guard_on_op_end(struct dijun_fod_haptic_guard *g)
{
    if (!g) return;
    g->await_finger_lift_after_op_end = true;
    g->lift_clear_tracking = false;
    g->lift_clear_since_ms = 0ULL;
}

bool dijun_fod_haptic_guard_update_lift(struct dijun_fod_haptic_guard *g,
                                        bool all_phys_slots_clear,
                                        uint64_t now_ms)
{
    if (!g || !g->await_finger_lift_after_op_end) {
        return false;
    }
    if (!all_phys_slots_clear) {
        g->lift_clear_tracking = false;
        g->lift_clear_since_ms = 0ULL;
        return true;
    }
    if (!g->lift_clear_tracking || now_ms < g->lift_clear_since_ms) {
        g->lift_clear_tracking = true;
        g->lift_clear_since_ms = now_ms;
        return true;
    }
    if ((now_ms - g->lift_clear_since_ms) >= DIJUN_FOD_OP_END_LIFT_HOLD_MS) {
        g->await_finger_lift_after_op_end = false;
        g->lift_clear_tracking = false;
        g->lift_clear_since_ms = 0ULL;
        return false;
    }
    return true;
}

int32_t dijun_fod_should_trigger_haptic_guarded(struct dijun_fod_haptic_guard *g,
                                                int32_t brightness,
                                                bool active_op,
                                                bool enroll_op,
                                                int32_t haptic_ms,
                                                int32_t haptic_on_enroll_touch,
                                                uint64_t now_ms,
                                                uint64_t op_gen,
                                                int32_t *out_deny_reason)
{
    if (out_deny_reason) *out_deny_reason = DIJUN_FOD_HAPTIC_ALLOW;
    int32_t base_ms = dijun_fod_should_trigger_haptic(brightness, active_op, enroll_op,
                                                      haptic_ms, haptic_on_enroll_touch);
    if (base_ms <= 0) {
        if (out_deny_reason) *out_deny_reason = DIJUN_FOD_HAPTIC_DENY_POLICY;
        return 0;
    }
    if (!g) {
        return base_ms;
    }
    if (g->await_finger_lift_after_op_end) {
        g->suppressed_reentry_cnt++;
        if (out_deny_reason) *out_deny_reason = DIJUN_FOD_HAPTIC_DENY_AWAIT_LIFT;
        return 0;
    }
    if (op_gen != 0ULL && g->haptic_fired_op_gen == op_gen) {
        g->suppressed_reentry_cnt++;
        if (out_deny_reason) *out_deny_reason = DIJUN_FOD_HAPTIC_DENY_OP_GEN_REENTRY;
        return 0;
    }
    if (g->has_last_haptic &&
        (now_ms < g->last_haptic_mono_ms ||
         (now_ms - g->last_haptic_mono_ms) < DIJUN_FOD_HAPTIC_COOLDOWN_MS)) {
        g->suppressed_cooldown_cnt++;
        if (out_deny_reason) *out_deny_reason = DIJUN_FOD_HAPTIC_DENY_COOLDOWN;
        return 0;
    }
    return base_ms;
}

void dijun_fod_haptic_guard_record_fired(struct dijun_fod_haptic_guard *g,
                                         uint64_t now_ms,
                                         uint64_t op_gen)
{
    if (!g) return;
    g->has_last_haptic = true;
    g->last_haptic_mono_ms = now_ms;
    if (op_gen != 0ULL) {
        g->haptic_fired_op_gen = op_gen;
    }
}

bool dijun_fod_should_defer_lpwg_glitch_up(bool fod_pressed,
                                           bool from_lpwg_slot,
                                           bool screen_is_on,
                                           bool allow_defer)
{
    return (fod_pressed && !from_lpwg_slot && !screen_is_on && allow_defer);
}

void dijun_fod_up_glitch_arm(struct dijun_fod_up_glitch_state *ug,
                             uint64_t now_ms,
                             int32_t last_x,
                             int32_t last_y,
                             bool was_from_lpwg)
{
    if (!ug || ug->pending) {
        return;
    }
    ug->pending       = true;
    ug->since_ms      = now_ms;
    ug->due_ms        = (now_ms > (UINT64_MAX - DIJUN_FOD_LPWG_GLITCH_UP_WINDOW_MS))
                            ? UINT64_MAX
                            : (now_ms + DIJUN_FOD_LPWG_GLITCH_UP_WINDOW_MS);
    ug->last_x        = last_x;
    ug->last_y        = last_y;
    ug->was_from_lpwg = was_from_lpwg;
}

bool dijun_fod_up_glitch_expired(const struct dijun_fod_up_glitch_state *ug, uint64_t now_ms)
{
    if (!ug || !ug->pending) {
        return false;
    }
    if (now_ms < ug->since_ms) {
        return true;
    }
    return (now_ms >= ug->due_ms);
}

bool dijun_fod_up_glitch_try_merge(struct dijun_fod_up_glitch_state *ug, uint64_t now_ms)
{
    if (!ug || !ug->pending) {
        return false;
    }
    if (dijun_fod_up_glitch_expired(ug, now_ms)) {
        return false;
    }
    ug->pending       = false;
    ug->since_ms      = 0ULL;
    ug->due_ms        = 0ULL;
    ug->was_from_lpwg = false;
    ug->merged_cnt++;
    return true;
}

bool dijun_fod_debounce_step(struct dijun_fod_debounce_state *db,
                             bool any_in_fod,
                             int32_t hit_x,
                             int32_t hit_y,
                             uint64_t now_ms,
                             int32_t delay_ms,
                             int32_t *out_x,
                             int32_t *out_y)
{
    if (!db) {
        return false;
    }
    if (!any_in_fod) {
        db->pending  = false;
        db->since_ms = 0ULL;
        return false;
    }
    if (delay_ms <= 0) {
        db->pending  = false;
        db->since_ms = 0ULL;
        if (out_x) *out_x = hit_x;
        if (out_y) *out_y = hit_y;
        return true;
    }
    if (!db->pending || now_ms < db->since_ms) {
        db->pending  = true;
        db->since_ms = now_ms;
        db->x        = hit_x;
        db->y        = hit_y;
        return false;
    }
    db->x = hit_x;
    db->y = hit_y;
    if ((now_ms - db->since_ms) >= (uint64_t)delay_ms) {
        db->pending  = false;
        db->since_ms = 0ULL;
        if (out_x) *out_x = db->x;
        if (out_y) *out_y = db->y;
        return true;
    }
    return false;
}

static bool mode_conf_allows_dispatch(int32_t brightness,
                                      const struct dijun_fod_mode_conf *mc,
                                      const char *bat_cap_path)
{
    /* Screen ON (brightness > 0 or unknown < 0): always allow FOD touch dispatch */
    if (brightness != 0) {
        return true;
    }
    /* Screen OFF (BRI == 0): gate by blind_unlock=1 AND (low_bat_cutoff_pct == 0 || SOC >= cutoff) */
    if (!mc || !mc->blind_unlock) {
        return false;
    }
    int32_t soc = -1;
    if (mc->low_bat_cutoff_pct > 0 &&
        bat_cap_path && bat_cap_path[0] && fod_read_int_file(bat_cap_path, &soc) == 0) {
        if (soc >= 0 && soc < mc->low_bat_cutoff_pct) {
            return false;
        }
    }
    return true;
}

bool dijun_fod_should_dispatch_touch(int32_t brightness,
                                     const char *conf_path,
                                     const char *bat_cap_path,
                                     int32_t *out_haptic_ms)
{
    struct dijun_fod_mode_conf mc;
    (void)dijun_fod_parse_mode_conf(conf_path, &mc);

    if (out_haptic_ms) {
        *out_haptic_ms = (brightness == 0) ? mc.haptic_ms : 0;
    }
    return mode_conf_allows_dispatch(brightness, &mc, bat_cap_path);
}

static void fod_write_unpacked24_be(uint8_t dst[4], uint32_t word24)
{
    dst[0] = 0x00u;
    dst[1] = (uint8_t)((word24 >> 16) & 0xFFu);
    dst[2] = (uint8_t)((word24 >> 8) & 0xFFu);
    dst[3] = (uint8_t)(word24 & 0xFFu);
}

uint32_t dijun_fod_resolve_pwle_peak_pct(bool has_tap_pct, int32_t tap_pct)
{
    uint32_t peak = DIJUN_CS40L26_FOD_BASE_PEAK_PCT;
    if (has_tap_pct) {
        /* Direct 1:1 linear mapping from haptics_cs40l26.conf tap_pct (% VBST) without
         * double attenuation against a reduced baseline, hard-clamped to [36%, 64%] VBST. */
        peak = (tap_pct <= 0) ? 0u : ((tap_pct > 200) ? 200u : (uint32_t)tap_pct);
    }
    if (peak < DIJUN_CS40L26_FOD_MIN_PEAK_PCT) {
        peak = DIJUN_CS40L26_FOD_MIN_PEAK_PCT;
    }
    if (peak > DIJUN_CS40L26_SAFE_VBST_CAP_PCT) {
        peak = DIJUN_CS40L26_SAFE_VBST_CAP_PCT;
    }
    return peak;
}

uint32_t dijun_fod_resolve_pwle_taper_pct(uint32_t peak_pct)
{
    uint32_t pk = peak_pct;
    if (pk < DIJUN_CS40L26_FOD_MIN_PEAK_PCT) {
        pk = DIJUN_CS40L26_FOD_MIN_PEAK_PCT;
    }
    if (pk > DIJUN_CS40L26_SAFE_VBST_CAP_PCT) {
        pk = DIJUN_CS40L26_SAFE_VBST_CAP_PCT;
    }
    uint32_t tp = (pk * DIJUN_CS40L26_FOD_BASE_TAPER_PCT +
                   (DIJUN_CS40L26_FOD_BASE_PEAK_PCT / 2u)) /
                  DIJUN_CS40L26_FOD_BASE_PEAK_PCT;
    uint32_t max_tp = (pk * 50u) / 100u;
    if (max_tp < 4u) max_tp = 4u;
    if (tp < 4u) tp = 4u;
    if (tp > max_tp) tp = max_tp;
    return tp;
}

static bool fod_parse_haptics_style_val(const char *val, int32_t *out_style)
{
    if (!val || !val[0] || !out_style) return false;
    int32_t v = 0;
    if (parse_strict_i32(val, &v) && v >= 0 && v <= 7) {
        *out_style = v;
        return true;
    }
    if (strcmp(val, "off") == 0) {
        *out_style = 7;
        return true;
    }
    if (strcmp(val, "taptic_heavy") == 0) {
        *out_style = 0;
        return true;
    }
    if (strcmp(val, "blue_switch") == 0) {
        *out_style = 1;
        return true;
    }
    if (strcmp(val, "hald8_color_shutter") == 0) {
        *out_style = 2;
        return true;
    }
    if (strcmp(val, "pebble_night") == 0) {
        *out_style = 3;
        return true;
    }
    if (strcmp(val, "heavy_cannon") == 0) {
        *out_style = 4;
        return true;
    }
    if (strcmp(val, "stock_xiaomi_ram") == 0) {
        *out_style = 5;
        return true;
    }
    if (strcmp(val, "custom_lab") == 0) {
        *out_style = 6;
        return true;
    }
    return false;
}

static void fod_merge_haptics_conf_buf(const char *buf, size_t len,
                                       struct dijun_fod_haptics_conf *io_conf)
{
    size_t pos = 0u;
    while (pos < len) {
        size_t lstart = pos;
        while (pos < len && buf[pos] != '\n' && buf[pos] != '\r') pos++;
        size_t lend = pos;
        while (pos < len && (buf[pos] == '\n' || buf[pos] == '\r')) pos++;
        while (lstart < lend && (buf[lstart] == ' ' || buf[lstart] == '\t')) lstart++;
        if (lstart >= lend || buf[lstart] == '#') continue;

        size_t eq = lstart;
        while (eq < lend && buf[eq] != '=') eq++;
        if (eq >= lend) continue;

        size_t kend = eq;
        while (kend > lstart && (buf[kend - 1u] == ' ' || buf[kend - 1u] == '\t')) kend--;
        size_t vstart = eq + 1u;
        while (vstart < lend && (buf[vstart] == ' ' || buf[vstart] == '\t')) vstart++;
        size_t vend = lend;
        for (size_t c = vstart; c < vend; ++c) {
            if (buf[c] == '#') {
                vend = c;
                break;
            }
        }
        while (vend > vstart && (buf[vend - 1u] == ' ' || buf[vend - 1u] == '\t')) vend--;

        size_t klen = kend - lstart;
        size_t vlen = vend - vstart;
        if (klen == 0u || vlen == 0u || klen >= 48u || vlen >= 48u) continue;

        char key[48];
        char val[48];
        memcpy(key, buf + lstart, klen);
        key[klen] = '\0';
        memcpy(val, buf + vstart, vlen);
        val[vlen] = '\0';

        if (strcmp(key, "style") == 0 || strcmp(key, "preset_id") == 0) {
            int32_t st = 0;
            if (fod_parse_haptics_style_val(val, &st)) {
                io_conf->style = st;
                io_conf->muted = (st == 7);
            }
        } else if (strcmp(key, "tap_pct") == 0) {
            int32_t v = 0;
            if (parse_strict_i32(val, &v) && v >= 0 && v <= 200) {
                io_conf->has_tap_pct = true;
                io_conf->tap_pct = (uint32_t)v;
            }
        } else if (strcmp(key, "fod_peak_pct") == 0) {
            int32_t v = 0;
            if (parse_strict_i32(val, &v) && v >= 0 && v <= 200) {
                io_conf->has_fod_peak_pct = true;
                io_conf->fod_peak_pct = (uint32_t)v;
            }
        }
    }
}

static bool fod_read_reg_small_file(const char *path, char *buf, size_t cap,
                                    size_t *out_len, struct timespec *out_mtim)
{
    if (!path || !path[0] || !buf || cap < 2u || !out_len) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return false;
    }
    size_t off = 0u;
    while (off < cap - 1u) {
        ssize_t n = read(fd, buf + off, cap - 1u - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    if (off == 0u || memchr(buf, '\0', off) != NULL) {
        return false;
    }
    buf[off] = '\0';
    *out_len = off;
    if (out_mtim) {
        *out_mtim = sb.st_mtim;
    }
    return true;
}

int dijun_fod_load_haptics_conf(const char *profile_path,
                                const char *overlay_path,
                                struct dijun_fod_haptics_conf *out_conf)
{
    if (!out_conf) {
        return -EINVAL;
    }
    out_conf->muted            = false;
    out_conf->has_tap_pct      = false;
    out_conf->style            = 0;
    out_conf->tap_pct          = DIJUN_CS40L26_FOD_REF_TAP_PCT;
    out_conf->peak_pct         = DIJUN_CS40L26_FOD_BASE_PEAK_PCT;
    out_conf->taper_pct        = DIJUN_CS40L26_FOD_BASE_TAPER_PCT;
    out_conf->has_fod_peak_pct = false;
    out_conf->fod_peak_pct     = DIJUN_CS40L26_FOD_BASE_PEAK_PCT;

    char pbuf[2048];
    char obuf[2048];
    size_t plen = 0u;
    size_t olen = 0u;
    struct timespec pmt = { 0, 0 };
    struct timespec omt = { 0, 0 };
    bool p_ok = fod_read_reg_small_file(profile_path, pbuf, sizeof(pbuf), &plen, &pmt);
    bool o_ok = fod_read_reg_small_file(overlay_path, obuf, sizeof(obuf), &olen, &omt);

    if (p_ok && o_ok) {
        /* Match cs40l26_evdev.cpp mtime merge order; overlay wins on equal mtime. */
        bool o_newer_or_eq = (omt.tv_sec > pmt.tv_sec) ||
                             (omt.tv_sec == pmt.tv_sec && omt.tv_nsec >= pmt.tv_nsec);
        if (o_newer_or_eq) {
            fod_merge_haptics_conf_buf(pbuf, plen, out_conf);
            fod_merge_haptics_conf_buf(obuf, olen, out_conf);
        } else {
            fod_merge_haptics_conf_buf(obuf, olen, out_conf);
            fod_merge_haptics_conf_buf(pbuf, plen, out_conf);
        }
    } else if (p_ok) {
        fod_merge_haptics_conf_buf(pbuf, plen, out_conf);
    } else if (o_ok) {
        fod_merge_haptics_conf_buf(obuf, olen, out_conf);
    }

    /* R11 Scheme A: screen-off FOD runs at full 64% VBST safety ceiling by default so UI
     * tap_pct (e.g. tap_pct=52) never weakens blind-unlock click; honor explicit fod_peak_pct
     * overrides clamped strictly to [36%, 64%] VBST and honor style=7 / off mute. */
    out_conf->peak_pct  = dijun_fod_resolve_pwle_peak_pct(out_conf->has_fod_peak_pct,
                                                          (int32_t)out_conf->fod_peak_pct);
    out_conf->taper_pct = dijun_fod_resolve_pwle_taper_pct(out_conf->peak_pct);
    return 0;
}

/* Encodes 64-byte (32 x int16_t) OWT Bank-2 Type-12 DVL+CLAB PWLE (R11 Scheme A Touch ID click):
 *   - Driver cs40l26.c:2874 checks raw_custom_data[1] == CS40L26_WT_TYPE12_IDENTIFIER (0x0C00),
 *     which matches LE bytes [2..4] of big-endian unpacked 24-bit Header word0 0x02000C (DVL on).
 *   - Measured board LRA: f0=129.85 Hz (T0=7.70 ms), Q=12.29, ReDC=8.618 Ohm, VBST=11.0 V.
 *   - Drive: 140 Hz -> 130 Hz ATK 22 qms (5.50 ms) @ 64% VBST (0x051E, Ipk=0.817A) +
 *     130 Hz TAPER 9 qms (2.25 ms, 64%->24% VBST, 0x01EB) = 7.75 ms (1.00 T0);
 *   - CLAB active brake: 30 Hz (0x0078), 26 qms (6.50 ms); total = 57 qms = 14.25 ms (114 samples @ 8 kHz).
 *   - replay.length floor >= 18 ms so DSP TIMEOUT_MS never clips the 6.50 ms CLAB tail. */
static const struct dijun_fod_pwle_spec k_pwle_spec_crisp = {
    DIJUN_CS40L26_FOD_ATK_QMS, DIJUN_CS40L26_FOD_TAPER_QMS, DIJUN_CS40L26_FOD_BRAKE_QMS,
    DIJUN_CS40L26_FOD_BASE_PEAK_PCT, DIJUN_CS40L26_FOD_BASE_TAPER_PCT,
    DIJUN_CS40L26_FOD_ATK_HZ, DIJUN_CS40L26_FOD_SETTLE_HZ
};
static const struct dijun_fod_pwle_spec k_pwle_spec_blue_switch = { 5u, 3u, 21u, 58u, 22u, 215u, 140u };

static bool fod_conf_tail_clean(const char *tail)
{
    if (!tail) return false;
    while (*tail == ' ' || *tail == '\t') tail++;
    return (*tail == '\0' || *tail == '\r' || *tail == '\n' || *tail == '#');
}

/* Explicit opt-in gate for screen-off FOD haptics (immune to --keep-data legacy haptic_ms=12):
 * returns 1 ONLY when conf_path explicitly contains fod_haptic_enable=1; otherwise returns 0. */
int32_t dijun_fod_parse_haptic_enable(const char *conf_path)
{
    char buf[4096];
    size_t len = 0u;
    int32_t enabled = 0;
    if (!fod_read_reg_small_file(conf_path, buf, sizeof(buf), &len, NULL)) return 0;
    for (const char *p = buf; *p; ) {
        const char *eol = strchr(p, '\n');
        const char *s = p;
        while (*s == ' ' || *s == '\t') s++;
        if (*s != '#' && strncmp(s, "fod_haptic_enable=", 18) == 0) {
            const char *vp = s + 18;
            while (*vp == ' ' || *vp == '\t') vp++;
            size_t vn = strcspn(vp, " \t\r\n#");
            if (fod_conf_tail_clean(vp + vn) && vn == 1u && vp[0] == '1') {
                enabled = 1;
            } else {
                enabled = 0;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return enabled;
}

int32_t dijun_fod_parse_haptic_profile(const char *conf_path)
{
    char buf[4096];
    size_t len = 0u;
    int32_t prof = DIJUN_FOD_HAPTIC_PROFILE_OFF;
    if (!fod_read_reg_small_file(conf_path, buf, sizeof(buf), &len, NULL)) return prof;
    for (const char *p = buf; *p; ) {
        const char *eol = strchr(p, '\n');
        const char *s = p;
        while (*s == ' ' || *s == '\t') s++;
        if (*s != '#' && strncmp(s, "fod_haptic_profile=", 19) == 0) {
            const char *vp = s + 19;
            while (*vp == ' ' || *vp == '\t') vp++;
            size_t vn = strcspn(vp, " \t\r\n#");
            if (!fod_conf_tail_clean(vp + vn)) {
                prof = DIJUN_FOD_HAPTIC_PROFILE_OFF;
            } else if (vn == 3u && memcmp(vp, "off", 3u) == 0) {
                prof = DIJUN_FOD_HAPTIC_PROFILE_OFF;
            } else if (vn == 5u && memcmp(vp, "crisp", 5u) == 0) {
                prof = DIJUN_FOD_HAPTIC_PROFILE_CRISP;
            } else if (vn == 11u && memcmp(vp, "blue_switch", 11u) == 0) {
                prof = DIJUN_FOD_HAPTIC_PROFILE_BLUE_SWITCH;
            } else if (vn == 4u && memcmp(vp, "ram7", 4u) == 0) {
                prof = DIJUN_FOD_HAPTIC_PROFILE_RAM7;
            } else {
                prof = DIJUN_FOD_HAPTIC_PROFILE_OFF;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return prof;
}

int dijun_fod_build_cs40l26_pwle_effect_spec(const struct dijun_fod_pwle_spec *spec,
                                             uint32_t peak_pct,
                                             int32_t duration_ms,
                                             struct ff_effect *out_eff,
                                             int16_t custom_data[DIJUN_CS40L26_PWLE_WORDS_S16])
{
    if (!spec || !out_eff || !custom_data || spec->atk_qms < 3u || spec->taper_qms < 2u ||
        (spec->atk_qms + spec->taper_qms) > DIJUN_CS40L26_SAFE_PWLE_MAX_DRIVE_QMS ||
        spec->brake_qms < 18u || spec->brake_qms > 28u || spec->base_peak_pct == 0u ||
        spec->atk_hz < 120u || spec->atk_hz > 260u || spec->settle_hz < 120u || spec->settle_hz > 200u) {
        return -EINVAL;
    }
    uint32_t pk = peak_pct;
    if (pk < DIJUN_CS40L26_FOD_MIN_PEAK_PCT) pk = DIJUN_CS40L26_FOD_MIN_PEAK_PCT;
    if (pk > DIJUN_CS40L26_SAFE_VBST_CAP_PCT) pk = DIJUN_CS40L26_SAFE_VBST_CAP_PCT;
    uint32_t tp = (pk * spec->base_taper_pct + (spec->base_peak_pct / 2u)) / spec->base_peak_pct;
    uint32_t max_tp = (pk * 50u) / 100u;
    if (max_tp < 4u) max_tp = 4u;
    if (tp < 4u) tp = 4u;
    if (tp > max_tp) tp = max_tp;

    uint32_t pk_lvl12 = (pk * 0x07FFu + 50u) / 100u;
    if (pk_lvl12 < DIJUN_CS40L26_PWLE_LVL12_MIN) pk_lvl12 = DIJUN_CS40L26_PWLE_LVL12_MIN;
    if (pk_lvl12 > DIJUN_CS40L26_PWLE_LVL12_MAX) pk_lvl12 = DIJUN_CS40L26_PWLE_LVL12_MAX;
    uint32_t tp_lvl12 = (tp * 0x07FFu + 50u) / 100u;
    if (tp_lvl12 > DIJUN_CS40L26_PWLE_LVL12_MAX) tp_lvl12 = DIJUN_CS40L26_PWLE_LVL12_MAX;

    const uint32_t aq = spec->atk_qms;
    const uint32_t tq = spec->taper_qms;
    const uint32_t bq = spec->brake_qms;
    const uint32_t seg_cnt = 5u;
    const uint32_t payload_words = 2u + seg_cnt * 2u + 1u; /* 13 words */
    const uint32_t atk_fq = spec->atk_hz * 4u;
    const uint32_t set_fq = spec->settle_hz * 4u;
    const uint32_t clab_fq = DIJUN_CS40L26_PWLE_CLAB_FREQ_Q10_2; /* 30.0 Hz = 0x0078 */

    uint8_t raw[64];
    memset(raw, 0, sizeof(raw));

    /* Header (3 unpacked 24-bit BE words = 12 bytes) */
    fod_write_unpacked24_be(&raw[0], DIJUN_CS40L26_PWLE_HEADER_DVL_WORD);
    fod_write_unpacked24_be(&raw[4], 0x000003u);
    fod_write_unpacked24_be(&raw[8], payload_words);

    /* Payload word 0: 0x800000 | samples@8kHz (2 samples/qms -> 57*2 = 114 = 0x72) */
    uint32_t total_qms = aq + tq + bq;
    uint32_t wlen_samples = (total_qms * 2u) & 0x3FFFFFu;
    fod_write_unpacked24_be(&raw[12], 0x800000u | wlen_samples);
    fod_write_unpacked24_be(&raw[16], 0x000000u);

    const uint32_t seg_hdr[5]   = { seg_cnt, 0u, 0u, 0u, 0u };
    const uint32_t seg_qms[5]   = { 0u, aq, tq, 0u, bq };
    const uint32_t seg_lv[5]    = { pk_lvl12, pk_lvl12, tp_lvl12, 0u, 0u };
    const uint32_t seg_fq[5]    = { atk_fq, set_fq, set_fq, clab_fq, clab_fq };
    const uint32_t seg_flags[5] = {
        DIJUN_CS40L26_PWLE_FLAG_VALID,
        DIJUN_CS40L26_PWLE_FLAG_CHIRP,
        DIJUN_CS40L26_PWLE_FLAG_VALID,
        DIJUN_CS40L26_PWLE_FLAG_BRAKE,
        DIJUN_CS40L26_PWLE_FLAG_BRAKE,
    };
    for (size_t i = 0u; i < 5u; ++i) {
        uint32_t hi = ((seg_hdr[i] & 0x0Fu) << 20) |
                      ((seg_qms[i] & 0xFFFFu) << 4) |
                      ((seg_lv[i] >> 8) & 0x0Fu);
        uint32_t lo = ((seg_lv[i] & 0xFFu) << 16) |
                      ((seg_fq[i] & 0x0FFFu) << 4) |
                      (seg_flags[i] & 0x0Fu);
        size_t off = 12u + (2u + i * 2u) * 4u;
        fod_write_unpacked24_be(&raw[off], hi);
        fod_write_unpacked24_be(&raw[off + 4u], lo);
    }
    fod_write_unpacked24_be(&raw[60], 0x000000u);

    memcpy(custom_data, raw, sizeof(raw));

    int32_t dur = duration_ms;
    if (dur < (int32_t)DIJUN_CS40L26_FOD_PWLE_REPLAY_MS) {
        dur = (int32_t)DIJUN_CS40L26_FOD_PWLE_REPLAY_MS;
    }
    if (dur > 30) dur = 30;

    memset(out_eff, 0, sizeof(*out_eff));
    out_eff->type                   = FF_PERIODIC;
    out_eff->id                     = -1;
    out_eff->direction              = 0x0000u;
    out_eff->replay.length          = (uint16_t)dur;
    out_eff->replay.delay           = 0u;
    out_eff->u.periodic.waveform    = FF_CUSTOM;
    out_eff->u.periodic.magnitude   = (int16_t)DIJUN_CS40L26_GAIN_CAP;
    out_eff->u.periodic.custom_len  = DIJUN_CS40L26_PWLE_WORDS_S16;
    out_eff->u.periodic.custom_data = custom_data;
    return 0;
}

int dijun_fod_build_cs40l26_pwle_effect(uint32_t peak_pct, int32_t duration_ms,
                                        struct ff_effect *out_eff,
                                        int16_t custom_data[DIJUN_CS40L26_PWLE_WORDS_S16])
{
    return dijun_fod_build_cs40l26_pwle_effect_spec(&k_pwle_spec_crisp, peak_pct,
                                                    duration_ms, out_eff, custom_data);
}

int dijun_fod_build_cs40l26_ram_slot_effect(int16_t slot, int32_t duration_ms,
                                            struct ff_effect *out_eff, int16_t custom_data[2])
{
    if (!out_eff || !custom_data ||
        (slot != DIJUN_CS40L26_BANK0_RAM_FALLBACK && slot != DIJUN_CS40L26_BANK0_RAM7)) {
        return -EINVAL;
    }
    int32_t dur = duration_ms;
    if (dur <= 0) dur = (int32_t)DIJUN_CS40L26_FOD_RAM5_REPLAY_MS;
    if (dur < 5)  dur = 5;
    if (dur > 30) dur = 30;

    memset(out_eff, 0, sizeof(*out_eff));
    custom_data[0] = 0x0000; /* Bank-0 RAM bank */
    custom_data[1] = slot;

    out_eff->type                   = FF_PERIODIC;
    out_eff->id                     = -1;
    out_eff->direction              = 0x0000u;
    out_eff->replay.length          = (uint16_t)dur;
    out_eff->replay.delay           = 0u;
    out_eff->u.periodic.waveform    = FF_CUSTOM;
    out_eff->u.periodic.magnitude   = (int16_t)DIJUN_CS40L26_GAIN_CAP;
    out_eff->u.periodic.custom_len  = 2u;
    out_eff->u.periodic.custom_data = custom_data;
    return 0;
}

int dijun_fod_build_safe_cs40l26_effect(int32_t duration_ms, struct ff_effect *out_eff,
                                        int16_t custom_data[2])
{
    return dijun_fod_build_cs40l26_ram_slot_effect(DIJUN_CS40L26_BANK0_RAM_FALLBACK,
                                                   duration_ms, out_eff, custom_data);
}

void dijun_fod_haptic_init(struct dijun_fod_haptic_ctx *ctx)
{
    if (!ctx) return;
    ctx->fd          = -1;
    ctx->effect_id   = -1;
    ctx->uploaded_ms = 0;
    ctx->uploaded    = false;
}

void dijun_fod_haptic_release_with_ops(struct dijun_fod_haptic_ctx *ctx,
                                       const struct dijun_fod_haptic_ops *ops)
{
    if (!ctx || !ops) return;
    if (ctx->fd >= 0) {
        if (ctx->uploaded && ctx->effect_id >= 0 && ops->ioctl_rmff_fn) {
            (void)ops->ioctl_rmff_fn(ops->user_ctx, ctx->fd, ctx->effect_id);
        }
        if (ops->close_fn) {
            (void)ops->close_fn(ops->user_ctx, ctx->fd);
        }
    }
    ctx->fd          = -1;
    ctx->effect_id   = -1;
    ctx->uploaded_ms = 0;
    ctx->uploaded    = false;
}

static ssize_t fod_haptic_write_retry_eintr(const struct dijun_fod_haptic_ops *ops,
                                            int fd,
                                            const void *buf,
                                            size_t len,
                                            int *out_err)
{
    int last_err = EIO;
    for (int attempt = 0; attempt < 4; ++attempt) {
        errno = 0;
        ssize_t n = ops->write_fn(ops->user_ctx, fd, buf, len);
        if (n == (ssize_t)len) {
            if (out_err) *out_err = 0;
            return n;
        }
        last_err = (errno != 0) ? errno : EIO;
        if (n < 0 && last_err == EINTR) {
            continue;
        }
        break;
    }
    if (out_err) *out_err = last_err;
    return -1;
}

int dijun_fod_haptic_trigger_with_ops_v3(struct dijun_fod_haptic_ctx *ctx,
                                         const struct dijun_fod_haptic_ops *ops,
                                         int32_t duration_ms,
                                         const char *profile_path,
                                         const char *overlay_path,
                                         int32_t haptic_profile,
                                         struct dijun_fod_haptic_result *out_res)
{
    if (out_res) {
        memset(out_res, 0, sizeof(*out_res));
    }
    if (!ctx || !ops || !ops->open_fn || !ops->ioctl_sff_fn || !ops->write_fn) {
        return -EINVAL;
    }
    if (duration_ms <= 0 ||
        haptic_profile == DIJUN_FOD_HAPTIC_PROFILE_OFF ||
        haptic_profile < DIJUN_FOD_HAPTIC_PROFILE_CRISP ||
        haptic_profile > DIJUN_FOD_HAPTIC_PROFILE_RAM7) {
        if (out_res) {
            out_res->muted = true;
        }
        return 0;
    }

    struct dijun_fod_haptics_conf hconf;
    (void)dijun_fod_load_haptics_conf(profile_path, overlay_path, &hconf);
    const struct dijun_fod_pwle_spec *spec =
        (haptic_profile == DIJUN_FOD_HAPTIC_PROFILE_BLUE_SWITCH) ? &k_pwle_spec_blue_switch : &k_pwle_spec_crisp;
    uint32_t eff_peak = hconf.has_fod_peak_pct ? hconf.peak_pct
                        : ((haptic_profile == DIJUN_FOD_HAPTIC_PROFILE_RAM7) ? 37u : spec->base_peak_pct);
    uint32_t eff_taper = (haptic_profile == DIJUN_FOD_HAPTIC_PROFILE_RAM7) ? 0u
                         : ((eff_peak * spec->base_taper_pct + (spec->base_peak_pct / 2u)) / spec->base_peak_pct);
    if (out_res) {
        out_res->muted     = hconf.muted;
        out_res->peak_pct  = eff_peak;
        out_res->taper_pct = eff_taper;
    }
    if (hconf.muted) {
        /* style=7 (off): skip vibration completely with zero evdev ioctl/write. */
        return 0;
    }

    struct ff_effect pwle_eff;
    int16_t pwle_data[DIJUN_CS40L26_PWLE_WORDS_S16];
    int16_t ram7_data[2];
    int32_t fb_dur = (duration_ms < (int32_t)DIJUN_CS40L26_FOD_RAM5_REPLAY_MS)
                         ? (int32_t)DIJUN_CS40L26_FOD_RAM5_REPLAY_MS
                         : duration_ms;
    if (fb_dur > 30) fb_dur = 30;
    int brc = (haptic_profile == DIJUN_FOD_HAPTIC_PROFILE_RAM7)
                  ? dijun_fod_build_cs40l26_ram_slot_effect(DIJUN_CS40L26_BANK0_RAM7, fb_dur, &pwle_eff, ram7_data)
                  : dijun_fod_build_cs40l26_pwle_effect_spec(spec, eff_peak, duration_ms, &pwle_eff, pwle_data);
    if (brc != 0) {
        return brc;
    }
    const int32_t want_pwle_sig = ((haptic_profile == DIJUN_FOD_HAPTIC_PROFILE_RAM7) ? 0x30000 : 0x10000) |
                                  ((haptic_profile & 0x3) << 18) |
                                  ((int32_t)(eff_peak & 0xFFu) << 8) |
                                  ((int32_t)pwle_eff.replay.length & 0xFF);
    const int32_t want_ram5_sig = 0x20000 |
                                  ((haptic_profile & 0x3) << 18) |
                                  ((int32_t)(eff_peak & 0xFFu) << 8) |
                                  (fb_dur & 0xFF);

    if (ctx->fd < 0) {
        errno = 0;
        int fd = ops->open_fn(ops->user_ctx);
        if (fd < 0) {
            return (errno != 0) ? -errno : -ENODEV;
        }
        ctx->fd          = fd;
        ctx->effect_id   = -1;
        ctx->uploaded_ms = 0;
        ctx->uploaded    = false;
    }

    if (!ctx->uploaded || ctx->effect_id < 0 ||
        (ctx->uploaded_ms != want_pwle_sig && ctx->uploaded_ms != want_ram5_sig)) {
        /* Always erase previous effect via EVIOCRMFF before uploading a new OWT waveform so
         * cs40l26_erase_owt() reclaims DSP OWT memory and never leaks OWT slots. */
        if (ctx->uploaded && ctx->effect_id >= 0 && ops->ioctl_rmff_fn) {
            (void)ops->ioctl_rmff_fn(ops->user_ctx, ctx->fd, ctx->effect_id);
        }
        ctx->effect_id   = -1;
        ctx->uploaded    = false;
        ctx->uploaded_ms = 0;

        pwle_eff.id = -1;
        errno = 0;
        if (ops->ioctl_sff_fn(ops->user_ctx, ctx->fd, &pwle_eff) == 0 && pwle_eff.id >= 0) {
            ctx->effect_id   = pwle_eff.id;
            ctx->uploaded_ms = want_pwle_sig;
            ctx->uploaded    = true;
        } else {
            int serr = (errno != 0) ? errno : EIO;
            if (serr == EBADF) {
                dijun_fod_haptic_init(ctx);
                return -EBADF;
            }
            if (serr == ENODEV || serr == ENXIO) {
                dijun_fod_haptic_release_with_ops(ctx, ops);
                return -serr;
            }
            /* OWT PWLE upload failed: fall back strictly to smooth Bank-0 RAM[5] (14 ms),
             * NEVER RAM[1] and NEVER FF_RUMBLE. */
            struct ff_effect fb_eff;
            int16_t fb_data[2];
            (void)dijun_fod_build_safe_cs40l26_effect(fb_dur, &fb_eff, fb_data);
            fb_eff.id = -1;
            errno = 0;
            if (ops->ioctl_sff_fn(ops->user_ctx, ctx->fd, &fb_eff) != 0 || fb_eff.id < 0) {
                int ferr = (errno != 0) ? errno : EIO;
                if (ferr == EBADF) {
                    dijun_fod_haptic_init(ctx);
                } else if (ferr == ENODEV || ferr == EIO || ferr == ENXIO) {
                    dijun_fod_haptic_release_with_ops(ctx, ops);
                }
                return -ferr;
            }
            ctx->effect_id   = fb_eff.id;
            ctx->uploaded_ms = want_ram5_sig;
            ctx->uploaded    = true;
        }
    }

    /* R11 Scheme A: Explicitly reset DSP SOURCE_ATTENUATION to 0 dB before every screen-off
     * playback so residual tap/kbd scene attenuation (-1.75..-2.75 dB) from vibrator_host never
     * crushes OWT PWLE amplitude. Kernel cs40l26_set_gain() validates gain < 101 (0..100%),
     * mapping 100 -> 0 dB on the ordered highpri vibe_workqueue strictly before playback, and
     * vibrator_host calls SetGainLocked() before every screen-on effect (zero side effects). */
    struct input_event gain_ev;
    memset(&gain_ev, 0, sizeof(gain_ev));
    gain_ev.type  = EV_FF;
    gain_ev.code  = FF_GAIN;
    gain_ev.value = (int32_t)DIJUN_CS40L26_FF_GAIN_FULL_PCT;
    int gerr = 0;
    ssize_t gwr = fod_haptic_write_retry_eintr(ops, ctx->fd, &gain_ev, sizeof(gain_ev), &gerr);
    if (gwr != (ssize_t)sizeof(gain_ev)) {
        if (gerr != EAGAIN && gerr != EINTR) {
            dijun_fod_haptic_release_with_ops(ctx, ops);
        }
        return -gerr;
    }

    struct input_event play;
    memset(&play, 0, sizeof(play));
    play.type  = EV_FF;
    play.code  = (uint16_t)ctx->effect_id;
    play.value = 1;
    int werr = 0;
    ssize_t wr = fod_haptic_write_retry_eintr(ops, ctx->fd, &play, sizeof(play), &werr);
    if (wr != (ssize_t)sizeof(play)) {
        if (werr != EAGAIN && werr != EINTR) {
            dijun_fod_haptic_release_with_ops(ctx, ops);
        }
        return -werr;
    }
    if (out_res) {
        out_res->owt_ok          = (ctx->uploaded_ms == want_pwle_sig &&
                                    haptic_profile != DIJUN_FOD_HAPTIC_PROFILE_RAM7);
        out_res->fallback_ram5   = (ctx->uploaded_ms == want_ram5_sig);
        out_res->ff_gain_applied = true;
        out_res->ff_gain_val     = (uint16_t)DIJUN_CS40L26_FF_GAIN_FULL_PCT;
    }
    return 0;
}

int dijun_fod_haptic_trigger_with_ops_v2(struct dijun_fod_haptic_ctx *ctx,
                                         const struct dijun_fod_haptic_ops *ops,
                                         int32_t duration_ms, const char *profile_path,
                                         const char *overlay_path,
                                         struct dijun_fod_haptic_result *out_res)
{
    return dijun_fod_haptic_trigger_with_ops_v3(ctx, ops, duration_ms, profile_path, overlay_path,
                                                DIJUN_FOD_HAPTIC_PROFILE_CRISP, out_res);
}

int dijun_fod_haptic_trigger_with_ops_ex(struct dijun_fod_haptic_ctx *ctx,
                                         const struct dijun_fod_haptic_ops *ops,
                                         int32_t duration_ms,
                                         const char *profile_path,
                                         const char *overlay_path)
{
    return dijun_fod_haptic_trigger_with_ops_v2(ctx, ops, duration_ms,
                                                profile_path, overlay_path, NULL);
}

int dijun_fod_haptic_trigger_with_ops(struct dijun_fod_haptic_ctx *ctx,
                                      const struct dijun_fod_haptic_ops *ops,
                                      int32_t duration_ms)
{
    return dijun_fod_haptic_trigger_with_ops_ex(ctx, ops, duration_ms,
                                                DIJUN_FOD_HAPTICS_PROFILE_DEFAULT,
                                                DIJUN_FOD_HAPTICS_OVERLAY_DEFAULT);
}

static bool fod_is_strict_event_name(const char *name)
{
    if (!name || strncmp(name, "event", 5) != 0) return false;
    if (name[5] < '0' || name[5] > '9') return false;
    for (size_t i = 6u; name[i] != '\0'; ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

static bool fod_has_prefixed_digits(const char *s, const char *prefix)
{
    if (!s || !prefix) return false;
    size_t plen = strlen(prefix);
    if (strncmp(s, prefix, plen) != 0) return false;
    if (s[plen] < '0' || s[plen] > '9') return false;
    for (size_t i = plen + 1u; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

static unsigned char fod_ascii_lower(unsigned char c)
{
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
               ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool fod_starts_with_icase(const char *s, const char *prefix)
{
    if (!s || !prefix) return false;
    while (*prefix) {
        if (fod_ascii_lower((unsigned char)*s) != fod_ascii_lower((unsigned char)*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static bool fod_ends_with_icase(const char *s, const char *suffix)
{
    if (!s || !suffix) return false;
    size_t sl = strlen(s);
    size_t xl = strlen(suffix);
    if (sl < xl) return false;
    return fod_starts_with_icase(s + (sl - xl), suffix);
}

bool dijun_fod_evdev_id_allowed(const struct input_id *id, const char *name)
{
    if (!id || !name || !name[0]) return false;
    if (id->bustype == BUS_VIRTUAL) return false;
    if ((id->vendor == 0x2717u && (id->product == 0xD14Au || id->product == 0x5F0Du ||
                                   id->product == 0x5B7Au || id->product == 0x4904u)) ||
        (id->vendor == 0x18D1u && id->product == 0x4E45u)) {
        return false;
    }
    if (fod_starts_with_icase(name, "uinput") ||
        fod_starts_with_icase(name, "dijun_") ||
        fod_starts_with_icase(name, "dijun-") ||
        fod_ends_with_icase(name, "_bridge") ||
        fod_ends_with_icase(name, "-bridge") ||
        contains_icase(name, "uinput")) {
        return false;
    }
    return true;
}

static bool fod_path_has_segment(const char *path, const char *seg)
{
    if (!path || !seg || !seg[0]) return false;
    size_t slen = strlen(seg);
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        if ((size_t)(p - start) == slen && memcmp(start, seg, slen) == 0) {
            return true;
        }
    }
    return false;
}

static bool fod_target_is_virtual_input(const char *t)
{
    if (!t || !t[0]) return false;
    return (strstr(t, "devices/virtual/input/") != NULL ||
            strstr(t, "/virtual/input/") != NULL ||
            strstr(t, "devices/virtual/misc/uinput") != NULL ||
            fod_path_has_segment(t, "uinput"));
}

bool dijun_fod_sysfs_evdev_allowed_at(const char *sysfs_root,
                                      const char *ev_name,
                                      const struct input_id *id,
                                      const char *name,
                                      const char *phys,
                                      bool allow_xm_touch_wrapper)
{
    if (!sysfs_root || !sysfs_root[0] || !ev_name || !ev_name[0] || !id || !name) return false;
    char p_ev[256], l_ev[384];
    bool is_virt = false;
    bool has_dev = false;

    int pn = snprintf(p_ev, sizeof(p_ev), "%s/class/input/%s", sysfs_root, ev_name);
    if (pn <= 0 || (size_t)pn >= sizeof(p_ev)) return false;
    ssize_t rl = readlink(p_ev, l_ev, sizeof(l_ev) - 1u);
    if (rl >= (ssize_t)(sizeof(l_ev) - 1u)) return false; /* truncated -> Fail-Closed */
    if (rl > 0) {
        l_ev[rl] = '\0';
        if (fod_target_is_virtual_input(l_ev)) is_virt = true;
        if (strstr(l_ev, "devices/") != NULL) has_dev = true;
    }

    char p_dev[288], l_dev[384];
    pn = snprintf(p_dev, sizeof(p_dev), "%s/class/input/%s/device", sysfs_root, ev_name);
    if (pn <= 0 || (size_t)pn >= sizeof(p_dev)) return false;
    ssize_t rl_dev = readlink(p_dev, l_dev, sizeof(l_dev) - 1u);
    if (rl_dev >= (ssize_t)(sizeof(l_dev) - 1u)) return false; /* truncated -> Fail-Closed */
    if (rl_dev > 0) {
        l_dev[rl_dev] = '\0';
        if (fod_target_is_virtual_input(l_dev)) is_virt = true;
        if (strstr(l_dev, "devices/") != NULL) has_dev = true;
        const char *sl = strrchr(l_dev, '/');
        const char *leaf = sl ? (sl + 1) : l_dev;
        if (!is_virt && fod_has_prefixed_digits(leaf, "input")) {
            char p_inp[288], l_inp[384];
            int in = snprintf(p_inp, sizeof(p_inp), "%s/class/input/%s", sysfs_root, leaf);
            if (in > 0 && (size_t)in < sizeof(p_inp)) {
                ssize_t rl_inp = readlink(p_inp, l_inp, sizeof(l_inp) - 1u);
                if (rl_inp >= (ssize_t)(sizeof(l_inp) - 1u)) return false;
                if (rl_inp > 0) {
                    l_inp[rl_inp] = '\0';
                    if (fod_target_is_virtual_input(l_inp)) is_virt = true;
                    if (strstr(l_inp, "devices/") != NULL) has_dev = true;
                }
            }
        }
    }

    if (!is_virt) {
        return has_dev;
    }
    if (!allow_xm_touch_wrapper) {
        return false;
    }
    /* Real Xiaomi 15S Pro xiaomi_touch_dijun.ko wrapper lives at /devices/virtual/input/input3 */
    if (id->bustype != 0x0000u || id->vendor != 0x06C2u || id->product != 0x0040u ||
        id->version != 0x0000u ||
        !fod_has_prefixed_digits(name, "Xiaomi_Touch_Input_")) {
        return false;
    }
    return (phys && fod_has_prefixed_digits(phys, "Xiaomi_Touch_Device_") &&
            strcmp(name + 19, phys + 20) == 0);
}

static bool fod_sysfs_evdev_is_physical_or_xm_touch(const char *ev_name,
                                                    const struct input_id *id,
                                                    const char *name,
                                                    int fd,
                                                    bool allow_xm_touch_wrapper)
{
    if (!ev_name || !ev_name[0] || !id || !name) return false;
    char phys[128];
    const char *phys_ptr = NULL;
    if (allow_xm_touch_wrapper && id->bustype == 0x0000u &&
        id->vendor == 0x06C2u && id->product == 0x0040u &&
        id->version == 0x0000u &&
        fod_has_prefixed_digits(name, "Xiaomi_Touch_Input_")) {
        unsigned char prop_bits[(INPUT_PROP_MAX + 7) / 8];
        unsigned char abs_bits[(ABS_MAX + 7) / 8];
        memset(prop_bits, 0, sizeof(prop_bits));
        memset(abs_bits, 0, sizeof(abs_bits));
        bool direct_ok = (ioctl(fd, EVIOCGPROP(sizeof(prop_bits)), prop_bits) >= 0) &&
                         ((prop_bits[INPUT_PROP_DIRECT / 8] & (1u << (INPUT_PROP_DIRECT % 8))) != 0u);
        bool mt_xy_ok = (ioctl(fd, EVIOCGBIT(EV_ABS, sizeof(abs_bits)), abs_bits) >= 0) &&
                        ((abs_bits[ABS_MT_POSITION_X / 8] & (1u << (ABS_MT_POSITION_X % 8))) != 0u) &&
                        ((abs_bits[ABS_MT_POSITION_Y / 8] & (1u << (ABS_MT_POSITION_Y % 8))) != 0u);
        if (direct_ok && mt_xy_ok) {
            memset(phys, 0, sizeof(phys));
            if (ioctl(fd, EVIOCGPHYS(sizeof(phys) - 1u), phys) >= 0) {
                phys[sizeof(phys) - 1u] = '\0';
                phys_ptr = phys;
            }
        }
    }
    return dijun_fod_sysfs_evdev_allowed_at("/sys", ev_name, id, name, phys_ptr, allow_xm_touch_wrapper);
}

bool dijun_fod_wakeup_rate_allow(struct dijun_fod_wake_limiter *lim, uint64_t now_ms)
{
    if (!lim) return false;
    if (lim->lockout_until_ms > 0ULL) {
        if (now_ms < lim->lockout_until_ms) {
            lim->drops++;
            return false;
        }
        lim->lockout_until_ms = 0ULL;
    }
    if (lim->has_last) {
        if (now_ms < lim->last_ms || (now_ms - lim->last_ms) < DIJUN_FOD_WAKE_COOLDOWN_MS) {
            lim->drops++;
            return false;
        }
    }
    uint8_t kept = 0u;
    uint8_t cur = (lim->window_count <= DIJUN_FOD_WAKE_MAX_WINDOW)
                      ? lim->window_count : DIJUN_FOD_WAKE_MAX_WINDOW;
    for (uint8_t i = 0u; i < cur; ++i) {
        uint64_t ts = lim->window_ts[i];
        if (now_ms < ts || (now_ms - ts) < DIJUN_FOD_WAKE_WINDOW_MS) {
            lim->window_ts[kept++] = ts;
        }
    }
    lim->window_count = kept;
    if (kept >= DIJUN_FOD_WAKE_MAX_WINDOW) {
        lim->lockout_until_ms = (UINT64_MAX - now_ms < DIJUN_FOD_WAKE_LOCKOUT_MS)
                                    ? UINT64_MAX : (now_ms + DIJUN_FOD_WAKE_LOCKOUT_MS);
        lim->fuse_trips++;
        lim->drops++;
        return false;
    }
    lim->window_ts[lim->window_count++] = now_ms;
    lim->last_ms = now_ms;
    lim->has_last = true;
    return true;
}

static bool fod_sysfs_evdev_name_is_cs40l26(const char *sysfs_root, const char *ev_name)
{
    if (!sysfs_root || !sysfs_root[0] || !ev_name || !ev_name[0]) return false;
    char p_name[288];
    int pn = snprintf(p_name, sizeof(p_name), "%s/class/input/%s/device/name", sysfs_root, ev_name);
    if (pn <= 0 || (size_t)pn >= sizeof(p_name)) return false;
    int fd = open(p_name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    char nbuf[128];
    ssize_t n = read(fd, nbuf, sizeof(nbuf) - 1u);
    close(fd);
    if (n <= 0) return false;
    nbuf[n] = '\0';
    return contains_icase(nbuf, "cs40l26");
}

int dijun_fod_scan_cs40l26_evdev(const char *dev_input_dir,
                                 const char *sysfs_root,
                                 uint32_t *out_eacces_cnt)
{
    if (out_eacces_cnt) *out_eacces_cnt = 0u;
    const char *idir = (dev_input_dir && dev_input_dir[0]) ? dev_input_dir : "/dev/input";
    const char *sroot = (sysfs_root && sysfs_root[0]) ? sysfs_root : "/sys";
    DIR *d = opendir(idir);
    if (!d) {
        return -1;
    }
    int fd = -1;
    uint32_t eacces_cnt = 0u;
    bool saw_cs40l26_eacces = false;
    int first_perm_err = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!fod_is_strict_event_name(de->d_name)) continue;
        char path[256];
        int pn = snprintf(path, sizeof(path), "%s/%s", idir, de->d_name);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) continue;
        errno = 0;
        int cfd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (cfd < 0) {
            int oerr = errno;
            if (oerr == EACCES || oerr == EPERM) {
                eacces_cnt++;
                if (fod_sysfs_evdev_name_is_cs40l26(sroot, de->d_name)) {
                    saw_cs40l26_eacces = true;
                } else if (first_perm_err == 0) {
                    first_perm_err = oerr;
                }
            }
            continue;
        }
        struct stat fst;
        struct input_id id;
        memset(&id, 0, sizeof(id));
        char name[128];
        memset(name, 0, sizeof(name));
        if (fstat(cfd, &fst) == 0 && S_ISCHR(fst.st_mode) &&
            ioctl(cfd, EVIOCGID, &id) == 0 &&
            ioctl(cfd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
            dijun_fod_evdev_id_allowed(&id, name) &&
            dijun_fod_sysfs_evdev_allowed_at(sroot, de->d_name, &id, name, NULL, false) &&
            contains_icase(name, "cs40l26")) {
            fd = cfd;
            break;
        }
        close(cfd);
    }
    closedir(d);
    if (out_eacces_cnt) *out_eacces_cnt = eacces_cnt;
    if (fd < 0) {
        /* Never mask DAC permission denial as ENODEV! */
        if (saw_cs40l26_eacces) {
            errno = EACCES;
        } else if (first_perm_err != 0) {
            errno = first_perm_err;
        } else {
            errno = ENODEV;
        }
    }
    return fd;
}

static int sys_haptic_open(void *user_ctx)
{
    const struct fod_bridge_cfg *cfg = (const struct fod_bridge_cfg *)user_ctx;
    if (cfg && cfg->haptics_evdev_override && cfg->haptics_evdev_override[0]) {
        return open(cfg->haptics_evdev_override, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    }
    const char *sroot = (cfg && cfg->sysfs_root && cfg->sysfs_root[0]) ? cfg->sysfs_root : "/sys";
    return dijun_fod_scan_cs40l26_evdev("/dev/input", sroot, NULL);
}

static int sys_haptic_ioctl_sff(void *user_ctx, int fd, struct ff_effect *eff)
{
    (void)user_ctx;
    return ioctl(fd, EVIOCSFF, eff);
}

static int sys_haptic_ioctl_rmff(void *user_ctx, int fd, int16_t effect_id)
{
    (void)user_ctx;
    return ioctl(fd, EVIOCRMFF, (unsigned long)(int)effect_id);
}

static ssize_t sys_haptic_write(void *user_ctx, int fd, const struct input_event *ev, size_t len)
{
    (void)user_ctx;
    return write(fd, ev, len);
}

static int sys_haptic_close(void *user_ctx, int fd)
{
    (void)user_ctx;
    return close(fd);
}

static struct dijun_fod_haptic_ops make_sys_haptic_ops(const struct fod_bridge_cfg *cfg)
{
    struct dijun_fod_haptic_ops ops;
    ops.user_ctx      = (void *)(uintptr_t)cfg;
    ops.open_fn       = sys_haptic_open;
    ops.ioctl_sff_fn  = sys_haptic_ioctl_sff;
    ops.ioctl_rmff_fn = sys_haptic_ioctl_rmff;
    ops.write_fn      = sys_haptic_write;
    ops.close_fn      = sys_haptic_close;
    return ops;
}

static void release_safe_cs40l26_haptic(struct fod_bridge_state *st)
{
    if (!st) return;
    struct dijun_fod_haptic_ops ops = make_sys_haptic_ops(&st->cfg);
    dijun_fod_haptic_release_with_ops(&st->haptic, &ops);
}

static void trigger_safe_cs40l26_haptic(struct fod_bridge_state *st, int32_t duration_ms, uint64_t now_ms)
{
    if (!st || duration_ms <= 0) {
        return;
    }
    int32_t haptic_enable = dijun_fod_parse_haptic_enable(st->cfg.fp_mode_conf_path);
    int32_t hprof = dijun_fod_parse_haptic_profile(st->cfg.fp_mode_conf_path);
    if (!haptic_enable || hprof == DIJUN_FOD_HAPTIC_PROFILE_OFF) {
        return;
    }
    struct dijun_fod_haptic_ops ops = make_sys_haptic_ops(&st->cfg);
    struct dijun_fod_haptic_result hres;
    memset(&hres, 0, sizeof(hres));
    int rc = dijun_fod_haptic_trigger_with_ops_v3(&st->haptic, &ops, duration_ms,
                                                  st->cfg.haptics_profile_conf_path,
                                                  st->cfg.haptics_overlay_conf_path,
                                                  hprof, &hres);
    if (!hres.muted) {
        dijun_fod_haptic_guard_record_fired(&st->haptic_guard, now_ms, st->haptic_guard.cur_op_gen);
    }
    fod_diag_log(&st->cfg,
                 "fod_haptic owt_ok=%d fallback_ram5=%d muted=%d peak_pct=%u ff_gain=%u op_gen=%llu suppressed_reentry=%u suppressed_cooldown=%u ghost_drop=%u rc=%d",
                 hres.owt_ok ? 1 : 0, hres.fallback_ram5 ? 1 : 0, hres.muted ? 1 : 0,
                 hres.peak_pct, (unsigned)hres.ff_gain_val,
                 (unsigned long long)st->haptic_guard.cur_op_gen,
                 st->haptic_guard.suppressed_reentry_cnt,
                 st->haptic_guard.suppressed_cooldown_cnt,
                 st->ghost_drop_cnt, rc);
    if (rc == -EACCES || rc == -EPERM) {
        st->haptic_eacces_cnt++;
        fod_diag_log(&st->cfg, "cs40l26_haptic_eacces dur=%d rc=%d eacces_cnt=%u",
                     duration_ms, rc, st->haptic_eacces_cnt);
    } else if (rc != 0 && rc != -ENODEV) {
        fod_diag_log(&st->cfg, "cs40l26_haptic_err dur=%d rc=%d eacces_cnt=%u",
                     duration_ms, rc, st->haptic_eacces_cnt);
    }
}

void dijun_fod_normalize_to_phys_sensor(int32_t fod_cx, int32_t fod_cy,
                                        int32_t fod_ui_cy, int32_t fod_radius,
                                        int32_t screen_h,
                                        int32_t in_x, int32_t in_y,
                                        int32_t *out_x, int32_t *out_y)
{
    if (out_x) *out_x = in_x;
    if (out_y) *out_y = in_y;
    if (dijun_fod_point_in_calibrated_zone(in_x, in_y, fod_cx, fod_cy, fod_radius)) {
        return;
    }
    if (fod_ui_cy > 0 && out_y) {
        int64_t delta_ui = (int64_t)in_y - (int64_t)fod_ui_cy;
        int64_t mapped = (int64_t)fod_cy + delta_ui;
        int64_t max_y = (screen_h > 0) ? (int64_t)(screen_h - 1) : (int64_t)(DIJUN_FOD_SCREEN_H - 1);
        if (mapped < 0) mapped = 0;
        if (mapped > max_y) mapped = max_y;
        *out_y = (int32_t)mapped;
    }
}

static bool point_in_fod_zone(const struct fod_bridge_cfg *cfg, int32_t x, int32_t y)
{
    if (dijun_fod_point_in_calibrated_zone(x, y, cfg->fod_cx, cfg->fod_cy, cfg->fod_radius)) {
        return true;
    }
    if (cfg->fod_ui_cy > 0 && cfg->fod_radius >= 0) {
        return dijun_fod_point_in_calibrated_zone(x, y, cfg->fod_cx, cfg->fod_ui_cy, cfg->fod_radius);
    }
    return false;
}

static void normalize_to_phys_sensor(const struct fod_bridge_cfg *cfg,
                                     int32_t in_x, int32_t in_y,
                                     int32_t *out_x, int32_t *out_y)
{
    dijun_fod_normalize_to_phys_sensor(cfg->fod_cx, cfg->fod_cy, cfg->fod_ui_cy,
                                       cfg->fod_radius, cfg->screen_h,
                                       in_x, in_y, out_x, out_y);
}

static int connect_fp_sock(const struct fod_bridge_cfg *cfg)
{
    const char *sname = (cfg->sock_name && cfg->sock_name[0]) ? cfg->sock_name : DIJUN_FP_SOCK_NAME;
    if (cfg->sock_dir_override && cfg->sock_dir_override[0]) {
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        int plen = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", cfg->sock_dir_override, sname);
        if (plen <= 0 || (size_t)plen >= sizeof(addr.sun_path)) {
            return -ENAMETOOLONG;
        }
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
        return fd;
    }
    return dijun_fp_sock_connect(sname);
}

static bool query_fp_hw_state(const struct fod_bridge_cfg *cfg,
                              uint32_t *out_enrolled,
                              bool *out_active_op,
                              bool *out_enroll_op)
{
    if (out_enrolled) *out_enrolled = 0u;
    if (out_active_op) *out_active_op = false;
    if (out_enroll_op) *out_enroll_op = false;

    int fd = connect_fp_sock(cfg);
    if (fd < 0) {
        return false;
    }
    bool ok = false;
    if (dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                           DIJUN_FP_OP_GET_HW_STATUS, 2u, NULL, 0u) == 0) {
        struct dijun_sc_hdr rhdr;
        memset(&rhdr, 0, sizeof(rhdr));
        struct dijun_fp_hw_status_resp st;
        memset(&st, 0, sizeof(st));
        if (dijun_fp_sock_recv(fd, &rhdr, (uint8_t *)&st, (uint32_t)sizeof(st), 200) == 0 &&
            rhdr.msg_type == DIJUN_MSG_RESP && rhdr.status == 0 &&
            rhdr.payload_len >= offsetof(struct dijun_fp_hw_status_resp, netlink_irq_count)) {
            if (out_enrolled) *out_enrolled = st.enrolled_count;
            if (rhdr.payload_len >= offsetof(struct dijun_fp_hw_status_resp, build_tag)) {
                if (out_active_op) *out_active_op = ((st.fw_info_byte & DIJUN_FP_FW_FLAG_ACTIVE_OP) != 0u);
                if (out_enroll_op) *out_enroll_op = ((st.fw_info_byte & DIJUN_FP_FW_FLAG_ENROLL_OP) != 0u);
            }
            ok = true;
        }
    }
    close(fd);
    return ok;
}

int dijun_fod_apply_xiaomi_touch_enable(const char *xm_touch_path, bool enable)
{
    const char *path = (xm_touch_path && xm_touch_path[0]) ? xm_touch_path : DIJUN_XM_TOUCH_DEV_DEFAULT;
    struct stat sb;
    if (stat(path, &sb) == 0 && S_ISREG(sb.st_mode)) {
        int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            return -errno;
        }
        char line[48];
        int n = snprintf(line, sizeof(line), "Touch_Fod_Enable=%d\n", enable ? 1 : 0);
        ssize_t wr = (n > 0) ? write(fd, line, (size_t)n) : -1;
        close(fd);
        return (wr == (ssize_t)n) ? 0 : -EIO;
    }

    int fd = open(path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    struct dijun_xm_touch_pkt pkt;
    (void)dijun_fod_build_xiaomi_touch_pkt(enable, &pkt);
    (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_SELECT, 0UL);
    int rc = (ioctl(fd, DIJUN_XM_TOUCH_IOC_COMMON, &pkt) == 0) ? 0 : -errno;
    close(fd);
    return rc;
}

int dijun_fod_apply_xiaomi_fod_press(const char *xm_touch_path, bool down,
                                     int32_t x, int32_t y, int32_t minor, int32_t major)
{
    const char *path = (xm_touch_path && xm_touch_path[0]) ? xm_touch_path : DIJUN_XM_TOUCH_DEV_DEFAULT;
    struct dijun_xm_touch_pkt pkt;
    int brc = dijun_fod_build_xiaomi_fod_press_pkt(down, x, y, minor, major, &pkt);
    if (brc != 0) {
        return brc;
    }
    struct stat sb;
    if (lstat(path, &sb) == 0) {
        if (S_ISLNK(sb.st_mode)) {
            return -ELOOP;
        }
        if (S_ISREG(sb.st_mode)) {
            int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (fd < 0) {
                return -errno;
            }
            struct stat fst;
            int wrc = -EINVAL;
            if (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode)) {
                char line[96];
                int n = down
                        ? snprintf(line, sizeof(line), "Fod_Press=0x80 x=%d y=%d mi=%d ma=%d\n",
                                   pkt.data_buf[1], pkt.data_buf[2], pkt.data_buf[3], pkt.data_buf[4])
                        : snprintf(line, sizeof(line), "Fod_Press=0x81\n");
                if (n > 0) {
                    ssize_t wr = write(fd, line, (size_t)n);
                    wrc = (wr == (ssize_t)n) ? 0 : -EIO;
                }
            }
            close(fd);
            return wrc;
        }
    }

    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_SELECT, 0UL);
    if (down) {
        struct dijun_xm_touch_pkt en_pkt;
        (void)dijun_fod_build_xiaomi_touch_pkt(true, &en_pkt);
        (void)ioctl(fd, DIJUN_XM_TOUCH_IOC_COMMON, &en_pkt);
    }
    int rc = (ioctl(fd, DIJUN_XM_TOUCH_IOC_COMMON, &pkt) == 0) ? 0 : -errno;
    close(fd);
    return rc;
}

static int read_fod_press_status_char(const struct fod_bridge_cfg *cfg)
{
    const char *spath = (cfg && cfg->fod_press_sysfs_override && cfg->fod_press_sysfs_override[0])
                        ? cfg->fod_press_sysfs_override
                        : DIJUN_FOD_PRESS_SYSFS_DEFAULT;
    int fd = open(spath, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -errno;
    }
    char buf[8];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        return -EIO;
    }
    return (unsigned char)buf[0];
}

static int send_touch_event_to_fp_ex(const struct fod_bridge_cfg *cfg,
                                     bool is_down, int32_t raw_x, int32_t raw_y,
                                     bool from_lpwg);
static void complete_fod_finger_up(struct fod_bridge_state *st,
                                   bool any_normal_slot_active,
                                   bool screen_is_on,
                                   bool was_from_lpwg,
                                   int32_t up_x,
                                   int32_t up_y);
static void flush_pending_up_glitch(struct fod_bridge_state *st,
                                    bool force_flush,
                                    bool screen_is_on,
                                    const char *reason);

static bool fod_has_active_normal_slot(const struct fod_bridge_state *st)
{
    if (!st) {
        return false;
    }
    for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
        if (!dijun_fod_is_synthetic_echo_slot(i) && st->slots[i].active) {
            return true;
        }
    }
    return false;
}

static bool fod_all_phys_slots_clear(const struct fod_bridge_state *st)
{
    if (!st) {
        return true;
    }
    for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
        if (st->slots[i].active) {
            return false;
        }
    }
    if (st->fod_btn_info_down || st->single_touch_down) {
        return false;
    }
    return true;
}

static bool fod_can_read_press_sysfs(const struct fod_bridge_cfg *cfg)
{
    if (!cfg) {
        return false;
    }
    return (!cfg->read_stream_until_eof ||
            (cfg->fod_press_sysfs_override && cfg->fod_press_sysfs_override[0]));
}

/* R3.5.5-F2 Fix 1d (binary-verified on synaptics_tcm2.ko::syna_tcm_set_fod_value):
 * Emitting DATA_MODE_32 (0x20) + 0x81 calls syna_touch_fod_up_event(tcm) inside the kernel
 * (idempotent no-op when tcm->fod_finger == 0), sending ABS_MT_SLOT=9, ABS_MT_TRACKING_ID=-1,
 * BTN_TOUCH=0, BTN_TOOL_FINGER=0, SYN_REPORT and clearing tcm->fod_finger & fod_press_status.
 * Multi-touch invariant: because syna_touch_fod_up_event also sends BTN_TOUCH=0, never emit
 * 0x81 while any normal slot 0..8 is active; defer via pending_kernel_fod_up until all normal
 * contacts lift so normal single/multi-touch gestures are never interrupted. */
static void release_kernel_fod_slot9_if_safe(struct fod_bridge_state *st,
                                             bool any_normal_slot_active,
                                             bool force_bypass_cooldown,
                                             bool screen_is_on,
                                             const char *reason)
{
    if (!st) {
        return;
    }
    if (any_normal_slot_active) {
        if (!st->pending_kernel_fod_up) {
            st->pending_kernel_fod_up = true;
            fod_diag_log(&st->cfg,
                         "xiaomi_touch fod_slot9_up_deferred_normal_active=1 reason=%s slot9=%d armed=%d",
                         reason ? reason : "unknown",
                         st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active ? 1 : 0,
                         st->host_fod_press_armed ? 1 : 0);
        }
        return;
    }
    uint64_t now = fod_mono_ms();
    if (!force_bypass_cooldown && st->last_kernel_fod_up_ms != 0ULL &&
        now >= st->last_kernel_fod_up_ms && (now - st->last_kernel_fod_up_ms) < 150ULL) {
        return;
    }
    int urc = dijun_fod_apply_xiaomi_fod_press(st->cfg.xiaomi_touch_override,
                                               false, 0, 0, 0, 0);
    st->last_kernel_fod_up_ms = now;
    if (urc == 0) {
        st->host_fod_press_armed = false;
        st->pending_kernel_fod_up = false;
        st->lpwg_op_end_defer_ms = 0ULL;
        st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active = false;
        st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].tracking_id = -1;
        st->kernel_fod_ups_sent++;
        /* Never clear wait_lift_before_rearm while screen is OFF/AOD or while BTN_INFO /
         * single-touch / normal slots remain held; only clear on screen-ON empty touch state
         * when post-op_end lift hold is no longer active. */
        if (st->haptic_guard.await_finger_lift_after_op_end) {
            uint64_t lift_now = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                    ? st->cur_ev_ms
                                    : now;
            (void)dijun_fod_haptic_guard_update_lift(&st->haptic_guard,
                                                     fod_all_phys_slots_clear(st),
                                                     lift_now);
        }
        if (screen_is_on && !st->fod_btn_info_down && !st->single_touch_down &&
            !st->haptic_guard.await_finger_lift_after_op_end) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
    } else {
        /* Transient ioctl failure: retain pending_kernel_fod_up & slot9 state for retry after cooldown. */
        st->pending_kernel_fod_up = true;
    }
    fod_diag_log(&st->cfg,
                 "xiaomi_touch fod_press_fallback down=0 slot9_release=1 reason=%s rc=%d",
                 reason ? reason : "unknown", urc);
}

static void sync_xiaomi_touch_fod_lpwg(struct fod_bridge_state *st, bool force, const char *force_reason)
{
    uint64_t now = fod_mono_ms();
    uint64_t min_gap_ms = (st->fod_pressed || st->last_active_op ||
                           st->pending_kernel_fod_up ||
                           st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active)
                              ? 100ULL
                              : 500ULL;
    if (!force && st->last_xm_sync_ms != 0ULL && now >= st->last_xm_sync_ms &&
        (now - st->last_xm_sync_ms) < min_gap_ms) {
        return;
    }
    st->last_xm_sync_ms = now;

    int32_t prev_screen_on = st->last_screen_on;
    bool prev_active_op = st->last_active_op;
    int64_t prev_resets = st->last_touch_raw_resets;

    int32_t bri = -1;
    bool drm_on = false;
    int disp_pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st->cfg),
                                                    st->cfg.backlight_path, &bri, &drm_on);
    int32_t cur_screen_on = (disp_pwr == DIJUN_FOD_DISP_ON)
                                ? 1
                                : ((disp_pwr == DIJUN_FOD_DISP_OFF || disp_pwr == DIJUN_FOD_DISP_DOZE) ? 0 : -1);

    if (st->up_glitch.pending) {
        bool flush_for_screen_on = (cur_screen_on == 1);
        flush_pending_up_glitch(st, flush_for_screen_on, cur_screen_on == 1,
                                flush_for_screen_on ? "sync_screen_on" : "sync_timeout");
    }

    int64_t cur_resets = -1;
    if (st->cfg.touch_aod_state_path && st->cfg.touch_aod_state_path[0]) {
        if (dijun_fod_parse_touch_raw_resets(st->cfg.touch_aod_state_path, &cur_resets) != 0) {
            cur_resets = -1;
        }
    }

    bool allow_blind = dijun_fod_should_dispatch_touch(0, st->cfg.fp_mode_conf_path,
                                                       st->cfg.battery_cap_path, NULL);
    uint32_t enrolled = st->last_enrolled_cnt;
    bool active_op = st->last_active_op;
    bool enroll_op = st->last_enroll_op;
    if (query_fp_hw_state(&st->cfg, &enrolled, &active_op, &enroll_op)) {
        st->last_enrolled_cnt = enrolled;
        st->last_active_op    = active_op;
        st->last_enroll_op    = enroll_op;
    }

    /* R3.1-E1 Fix 1 + R3.5.5-F2 Fix 1d + R10-FOD-Display: When active_op transitions 1 -> 0
     * (auth/enroll ended), immediately emit paired UP to fp bridge if pressed, arm the
     * await_finger_lift_after_op_end lock (>=50 ms continuous all-slots physical lift or
     * screen-ON new session required before re-arming down=1 & haptic), and release kernel
     * slot 9 via 0x81 (with LPWG/multi-touch deferral). */
    if (prev_active_op && !st->last_active_op) {
        bool was_fod_pressed = st->fod_pressed;
        bool was_from_lpwg = st->fod_pressed_from_lpwg_slot;
        st->up_glitch.pending       = false;
        st->up_glitch.since_ms      = 0ULL;
        st->up_glitch.due_ms        = 0ULL;
        st->up_glitch.was_from_lpwg = false;
        st->up_glitch_redeliver_on_merge = false;
        if (was_fod_pressed) {
            st->fod_pressed = false;
            st->fod_pressed_from_lpwg_slot = false;
            st->lpwg_screen_on_since_ms = 0ULL;
            st->wait_lift_before_rearm = true;
            st->wait_lift_slot = st->active_press_slot;
            st->wait_lift_tid  = st->active_press_tid;
            st->debounce.pending = false;
            st->debounce.since_ms = 0ULL;
            st->debounce_slot = -1;
            st->debounce_tid  = -1;
            dijun_fod_haptic_guard_on_op_end(&st->haptic_guard);
            if (send_touch_event_to_fp_ex(&st->cfg, false, st->last_fod_x, st->last_fod_y,
                                          was_from_lpwg) == 0) {
                st->sent_ups++;
            }
            fod_diag_log(&st->cfg,
                         "fod_paired_up_on_op_end xy=(%d,%d) lpwg=%d await_lift=1 op_gen=%llu",
                         st->last_fod_x, st->last_fod_y, was_from_lpwg ? 1 : 0,
                         (unsigned long long)st->haptic_guard.cur_op_gen);
        } else if (!fod_all_phys_slots_clear(st)) {
            dijun_fod_haptic_guard_on_op_end(&st->haptic_guard);
        }
        bool slot9_act = st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
        bool sysfs_hi = fod_can_read_press_sysfs(&st->cfg) &&
                        (read_fod_press_status_char(&st->cfg) == '1');
        uint64_t defer_now = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                 ? st->cur_ev_ms
                                 : now;
        if (slot9_act && !st->host_fod_press_armed) {
            /* b000040 Q2: Finger is still resting on hardware LPWG slot 9 at op_end.
             * DO NOT eagerly emit 0x81 (which causes synaptics_tcm2.ko to re-fire a ghost
             * FOD DOWN 5-6ms later). Wait for genuine slot 9 lift (TRACKING_ID=-1), or
             * bounded >=500ms screen-on orphan recovery if syna_dev_resume dropped the lift. */
            st->pending_kernel_fod_up = true;
            if (st->lpwg_op_end_defer_ms == 0ULL) {
                st->lpwg_op_end_defer_ms = (defer_now != 0ULL) ? defer_now : 1ULL;
            }
            fod_diag_log(&st->cfg,
                         "fod_slot9_up_deferred_lpwg_held=1 reason=op_end slot9=1 sysfs_hi=%d scr_on=%d",
                         sysfs_hi ? 1 : 0, cur_screen_on);
        } else if (dijun_fod_should_release_kernel_slot9(true, false, cur_screen_on == 1,
                                                         st->last_active_op, st->last_enroll_op,
                                                         was_fod_pressed, false,
                                                         st->host_fod_press_armed, slot9_act,
                                                         sysfs_hi, st->pending_kernel_fod_up)) {
            release_kernel_fod_slot9_if_safe(st, fod_has_active_normal_slot(st), true,
                                             cur_screen_on == 1, "op_end");
        }
    }

    /* R3.3-A 1B Held-Finger Blind-Unlock Handover: If the user pressed FOD while screen was OFF/AOD
     * and is STILL holding their finger down when OHOS lockscreen wakes and starts Authenticate
     * (active_op 0 -> 1), re-deliver TOUCH_EVENT(down=1) so Sidecar triggers onPointerDown without
     * requiring the user to lift and press a second time! */
    if (!prev_active_op && st->last_active_op) {
        dijun_fod_haptic_guard_on_op_start(&st->haptic_guard, cur_screen_on == 1);
        if (cur_screen_on == 1) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
        if (st->lpwg_op_end_defer_ms != 0ULL) {
            if (!st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active) {
                st->lpwg_op_end_defer_ms = 0ULL;
                st->pending_kernel_fod_up = false;
            } else if (st->fod_pressed && !st->host_fod_press_armed) {
                /* Held-finger handover re-acquired slot 9 without emitting 0x81. */
                st->lpwg_op_end_defer_ms = 0ULL;
                st->pending_kernel_fod_up = false;
            } else if (!st->host_fod_press_armed) {
                /* b000040 R2 P0-2: Hardware LPWG slot 9 is still physically held after
                 * op_end (fod_pressed==false). Keep lpwg_op_end_defer_ms and
                 * pending_kernel_fod_up intact so restarting auth emits ZERO 0x81; real
                 * lift or screen-on >=500ms lpwg_orphan_timeout will still reclaim slot 9. */
            } else {
                st->lpwg_op_end_defer_ms = 0ULL;
            }
        }
        if (st->fod_pressed) {
            if (st->up_glitch.pending) {
                /* R11: Finger is currently off-sensor inside the 30 ms lpwg=0->1 glitch window.
                 * NEVER redeliver a phantom down=1 to a newly started auth op for a genuine lift;
                 * defer redelivery until a real lpwg=1 glitch merge confirms the finger is held. */
                st->up_glitch_redeliver_on_merge = true;
                fod_diag_log(&st->cfg,
                             "fod_held_finger_redeliver_deferred_up_glitch xy=(%d,%d)",
                             st->last_fod_x, st->last_fod_y);
            } else {
                bool redel_lpwg = st->fod_pressed_from_lpwg_slot;
                int rrc = send_touch_event_to_fp_ex(&st->cfg, true, st->last_fod_x, st->last_fod_y,
                                                    redel_lpwg);
                if (rrc == 0) {
                    st->sent_downs++;
                    bool check_fb = (!st->host_fod_press_armed) &&
                                    (!st->cfg.read_stream_until_eof ||
                                     (st->cfg.fod_press_sysfs_override && st->cfg.fod_press_sysfs_override[0]));
                    if (check_fb && read_fod_press_status_char(&st->cfg) == '0') {
                        int32_t pos_x = st->last_fod_x, pos_y = st->last_fod_y;
                        normalize_to_phys_sensor(&st->cfg, st->last_fod_x, st->last_fod_y, &pos_x, &pos_y);
                        int frc = dijun_fod_apply_xiaomi_fod_press(st->cfg.xiaomi_touch_override,
                                                                   true, pos_x, pos_y, 64, 64);
                        if (frc == 0) {
                            st->host_fod_press_armed = true;
                        }
                        fod_diag_log(&st->cfg, "xiaomi_touch fod_press_fallback down=1 held_on_op_start=1 xy=(%d,%d) rc=%d",
                                     pos_x, pos_y, frc);
                    }
                }
                fod_diag_log(&st->cfg, "fod_held_finger_redeliver_on_op_start xy=(%d,%d) lpwg=%d rc=%d",
                             st->last_fod_x, st->last_fod_y, redel_lpwg ? 1 : 0, rrc);
            }
        }
    }

    /* R3.5.5-F2 Fix 1d + b000040 Q2 periodic sweep: flush deferred kernel slot 9 UP or recover
     * screen-on orphan slot 9 / fod_press_status=='1' once LPWG finger lifts or >=500ms orphan
     * grace period elapses after screen turns ON. */
    if (!((st->last_active_op || st->last_enroll_op) && st->fod_pressed)) {
        bool any_norm = fod_has_active_normal_slot(st);
        bool slot9_act = st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
        uint64_t sweep_now = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                 ? st->cur_ev_ms
                                 : now;
        bool lpwg_held_defer = (st->lpwg_op_end_defer_ms != 0ULL) &&
                               dijun_fod_should_defer_lpwg_op_end(slot9_act,
                                                                  st->host_fod_press_armed,
                                                                  cur_screen_on == 1,
                                                                  st->lpwg_op_end_defer_ms,
                                                                  sweep_now);
        if (st->pending_kernel_fod_up && !any_norm && !st->fod_pressed && !lpwg_held_defer) {
            const char *flush_reason = (st->lpwg_op_end_defer_ms != 0ULL && slot9_act)
                                           ? "lpwg_orphan_timeout"
                                           : "poll_pending_flush";
            release_kernel_fod_slot9_if_safe(st, false, false, cur_screen_on == 1, flush_reason);
        } else if (cur_screen_on == 1 && !st->last_active_op && !st->last_enroll_op &&
                   !st->fod_pressed && !st->debounce.pending && !lpwg_held_defer) {
            bool sysfs_hi = (!slot9_act && !st->host_fod_press_armed && fod_can_read_press_sysfs(&st->cfg))
                                ? (read_fod_press_status_char(&st->cfg) == '1')
                                : false;
            if (dijun_fod_should_release_kernel_slot9(false, false, true, false, false,
                                                      false, false, st->host_fod_press_armed,
                                                      slot9_act, sysfs_hi,
                                                      st->pending_kernel_fod_up)) {
                release_kernel_fod_slot9_if_safe(st, any_norm, false, true, "poll_orphan_screen_on");
            }
        }
    }

    bool transition_force = dijun_fod_should_force_fod_enable_refresh(
        prev_screen_on, cur_screen_on, prev_active_op, st->last_active_op,
        prev_resets, cur_resets, false);
    const char *reason = force_reason ? force_reason : "poll";
    if (!force && transition_force) {
        if (prev_resets >= 0 && cur_resets > prev_resets) {
            reason = "touch_raw_resets";
        } else if (prev_screen_on == 0 && cur_screen_on == 1) {
            reason = "screen_on";
        } else if (!prev_active_op && st->last_active_op) {
            reason = "active_op_start";
        }
    }

    if (st->haptic_guard.await_finger_lift_after_op_end) {
        uint64_t lift_now = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                ? st->cur_ev_ms
                                : now;
        if (!dijun_fod_haptic_guard_update_lift(&st->haptic_guard,
                                                fod_all_phys_slots_clear(st),
                                                lift_now)) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
    }

    /* R10-FOD-Display: Screen ON -> OFF lock transition starts a fresh blind-unlock cycle
     * when no active biometric op is running (single +1 increment, zero duplicate bump). */
    if (prev_screen_on == 1 && cur_screen_on == 0 && !st->last_active_op) {
        st->haptic_guard.cur_op_gen++;
        if (st->haptic_guard.cur_op_gen == 0ULL) {
            st->haptic_guard.cur_op_gen = 1ULL;
        }
    }

    if (cur_screen_on >= 0) {
        st->last_screen_on = cur_screen_on;
    }
    if (cur_resets >= 0) {
        st->last_touch_raw_resets = cur_resets;
    }

    /* Enable Touch_Fod_Enable=1 when either screen-off blind unlock has enrolled templates
     * OR an active biometric session (e.g., first-time Enroll with enrolled==0) is running. */
    int32_t want_en = ((allow_blind && st->last_enrolled_cnt > 0u) || st->last_active_op) ? 1 : 0;
    bool resets_inc = (prev_resets >= 0 && cur_resets > prev_resets);
    bool evdev_reatt = (force && force_reason && strcmp(force_reason, "evdev_reattach") == 0);
    bool finger_active = (st->fod_pressed || st->debounce.pending || st->up_glitch.pending ||
                          st->fod_btn_info_down || st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active);
    bool eff_force = force || transition_force || st->pending_fod_enable_refresh;
    if (!force && !transition_force && st->pending_fod_enable_refresh) reason = "deferred_post_lift";
    if (!eff_force && st->last_xm_fod_en == want_en) {
        return;
    }
    if (dijun_fod_should_defer_fod_enable_refresh(st->last_xm_fod_en, want_en,
                                                  finger_active, resets_inc, evdev_reatt)) {
        st->pending_fod_enable_refresh = true;
        fod_diag_log(&st->cfg, "xiaomi_touch Touch_Fod_Enable=1 deferred_active_press=1 reason=%s", reason);
        return;
    }
    int rc = dijun_fod_apply_xiaomi_touch_enable(st->cfg.xiaomi_touch_override, want_en != 0);
    if (rc == 0) {
        st->last_xm_fod_en = want_en;
        st->pending_fod_enable_refresh = false;
        fod_diag_log(&st->cfg,
                     "xiaomi_touch Touch_Fod_Enable=%d enrolled=%u active_op=%d enroll_op=%d force=%d reason=%s resets=%lld rc=0",
                     want_en, st->last_enrolled_cnt, st->last_active_op ? 1 : 0,
                     st->last_enroll_op ? 1 : 0, eff_force ? 1 : 0, reason,
                     (long long)st->last_touch_raw_resets);
    }
}

static int ensure_fod_uinput(struct fod_bridge_state *st)
{
    if (st->uinput_fd >= 0) {
        return st->uinput_fd;
    }
    const char *upath = (st->cfg.uinput_override && st->cfg.uinput_override[0])
                        ? st->cfg.uinput_override
                        : "/dev/uinput";
    bool is_mock_file = (st->cfg.uinput_override && st->cfg.uinput_override[0] &&
                         strcmp(st->cfg.uinput_override, "/dev/uinput") != 0);
    int fd = is_mock_file
             ? open(upath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600)
             : open(upath, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (!is_mock_file) {
        bool ok = (ioctl(fd, UI_SET_EVBIT, EV_KEY) == 0) &&
                  (ioctl(fd, UI_SET_EVBIT, EV_SYN) == 0) &&
                  (ioctl(fd, UI_SET_KEYBIT, KEY_POWER) == 0);
        if (ok) {
            struct uinput_setup us;
            memset(&us, 0, sizeof(us));
            us.id.bustype = BUS_VIRTUAL;
            us.id.vendor  = 0x2717u;
            us.id.product = 0x5F0Du;
            us.id.version = 1u;
            snprintf(us.name, sizeof(us.name), "dijun-fod-wakeup");
            ok = (ioctl(fd, UI_DEV_SETUP, &us) == 0) &&
                 (ioctl(fd, UI_DEV_CREATE) == 0);
        }
        if (!ok) {
            close(fd);
            return -1;
        }
#ifdef UI_GET_SYSNAME
        char sysname[64];
        memset(sysname, 0, sizeof(sysname));
        if (ioctl(fd, UI_GET_SYSNAME(sizeof(sysname)), sysname) >= 0 && sysname[0] != '\0') {
            char devnode[96];
            snprintf(devnode, sizeof(devnode), "/dev/input/%s", sysname);
            (void)chown(devnode, 6696u, 6696u);
            (void)chmod(devnode, 0660);
        }
#endif
        st->uinput_is_real = true;
    } else {
        st->uinput_is_real = false;
    }
    st->uinput_fd = fd;
    return fd;
}

static void close_fod_uinput(struct fod_bridge_state *st)
{
    if (st->uinput_fd >= 0) {
        if (st->uinput_is_real) {
            (void)ioctl(st->uinput_fd, UI_DEV_DESTROY);
        }
        close(st->uinput_fd);
        st->uinput_fd = -1;
        st->uinput_is_real = false;
    }
}

static int emit_screen_off_wakeup_key(struct fod_bridge_state *st)
{
    /* R3.3-A + R2-K3 Fail-Closed: OHOS MMI drops KEY_WAKEUP(143) as Unknown key code;
     * emit KEY_POWER(116) ONLY when display power is positively OFF or DOZE (checking DRM
     * dpms/enabled + mi_display + backlight) AND outside the 1500ms physical power-key guard
     * window. Any panel-ON indicator (e.g. dpms=On with bri=0 during wake ramp) or unreadable
     * sysfs strictly suppresses KEY_POWER so we can NEVER toggle a waking/lit screen OFF! */
    int32_t cur_bri = -1;
    bool drm_on = false;
    int pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st->cfg),
                                               st->cfg.backlight_path, &cur_bri, &drm_on);
    if (drm_on || (pwr != DIJUN_FOD_DISP_OFF && pwr != DIJUN_FOD_DISP_DOZE)) {
        fod_diag_log(&st->cfg, "fod_blind_wakeup_suppressed_screen_on pwr=%d bri=%d drm_on=%d",
                     pwr, cur_bri, drm_on ? 1 : 0);
        return 0;
    }
    uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                          ? st->cur_ev_ms
                          : fod_mono_ms();
    if (dijun_fod_in_phys_pwrkey_window(st->has_phys_pwrkey, st->last_phys_pwrkey_ms, now_ms)) {
        st->phys_pwrkey_guard_drops++;
        fod_diag_log(&st->cfg, "fod_blind_wakeup_suppressed_phys_pwrkey age_ms=%llu drops=%u",
                     (unsigned long long)((now_ms >= st->last_phys_pwrkey_ms)
                                              ? (now_ms - st->last_phys_pwrkey_ms)
                                              : 0ULL),
                     st->phys_pwrkey_guard_drops);
        return 0;
    }
    if (!dijun_fod_wakeup_rate_allow(&st->wake_limiter, now_ms)) {
        fod_diag_log(&st->cfg, "fod_blind_wakeup_throttled drops=%u trips=%u",
                     st->wake_limiter.drops, st->wake_limiter.fuse_trips);
        return -EAGAIN;
    }
    int fd = ensure_fod_uinput(st);
    if (fd < 0) {
        fod_diag_log(&st->cfg, "fod_blind_wakeup_uinput_open_fail errno=%d", errno);
        return -ENOENT;
    }
    struct input_event evs[4];
    memset(evs, 0, sizeof(evs));
    evs[0].type = EV_KEY; evs[0].code = KEY_POWER; evs[0].value = 1;
    evs[1].type = EV_SYN; evs[1].code = SYN_REPORT; evs[1].value = 0;
    evs[2].type = EV_KEY; evs[2].code = KEY_POWER; evs[2].value = 0;
    evs[3].type = EV_SYN; evs[3].code = SYN_REPORT; evs[3].value = 0;
    ssize_t wr = write(fd, evs, sizeof(evs));
    if (wr == (ssize_t)sizeof(evs)) {
        st->wakeups_sent++;
        fod_diag_log(&st->cfg, "fod_blind_wakeup KEY_POWER sent=%u", st->wakeups_sent);
        return 0;
    }
    fod_diag_log(&st->cfg, "fod_blind_wakeup_write_fail wr=%zd errno=%d", wr, errno);
    return -EIO;
}

static void flush_pending_wakeup(struct fod_bridge_state *st)
{
    if (!st || !st->pending_wakeup) {
        return;
    }
    uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                          ? st->cur_ev_ms
                          : fod_mono_ms();
    if (st->last_enroll_op) {
        st->pending_wakeup = false;
        fod_diag_log(&st->cfg, "fod_blind_wakeup_deferred_cancel reason=enroll_op");
        return;
    }
    int32_t cur_bri = -1;
    bool drm_on = false;
    int pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st->cfg),
                                               st->cfg.backlight_path, &cur_bri, &drm_on);
    if (drm_on || (pwr != DIJUN_FOD_DISP_OFF && pwr != DIJUN_FOD_DISP_DOZE)) {
        uint64_t waited = (now_ms >= st->pending_wakeup_armed_ms)
                              ? (now_ms - st->pending_wakeup_armed_ms)
                              : 0ULL;
        st->pending_wakeup = false;
        st->wakeups_canceled_screen_on++;
        fod_diag_log(&st->cfg,
                     "fod_blind_wakeup_deferred_cancel reason=%s pwr=%d bri=%d drm_on=%d waited_ms=%llu",
                     (pwr == DIJUN_FOD_DISP_UNKNOWN) ? "disp_unknown" : "screen_on",
                     pwr, cur_bri, drm_on ? 1 : 0, (unsigned long long)waited);
        return;
    }
    if (dijun_fod_in_phys_pwrkey_window(st->has_phys_pwrkey, st->last_phys_pwrkey_ms, now_ms)) {
        st->pending_wakeup = false;
        st->wakeups_canceled_phys_pwrkey++;
        fod_diag_log(&st->cfg,
                     "fod_blind_wakeup_deferred_cancel reason=phys_pwrkey age_ms=%llu",
                     (unsigned long long)((now_ms >= st->last_phys_pwrkey_ms)
                                              ? (now_ms - st->last_phys_pwrkey_ms)
                                              : 0ULL));
        return;
    }
    if (now_ms < st->pending_wakeup_due_ms) {
        return;
    }
    uint64_t waited = (now_ms >= st->pending_wakeup_armed_ms)
                          ? (now_ms - st->pending_wakeup_armed_ms)
                          : 0ULL;
    st->pending_wakeup = false;
    uint32_t before_sent = st->wakeups_sent;
    int wrc = emit_screen_off_wakeup_key(st);
    if (wrc == 0 && st->wakeups_sent > before_sent) {
        st->wakeups_fallback_fired++;
    }
    fod_diag_log(&st->cfg,
                 "fod_blind_wakeup_deferred_fire waited_ms=%llu delay_ms=%d rc=%d sent=%d fired=%u",
                 (unsigned long long)waited, st->pending_wakeup_delay_ms,
                 wrc, (st->wakeups_sent > before_sent) ? 1 : 0,
                 st->wakeups_fallback_fired);
}

static int send_touch_event_to_fp_ex(const struct fod_bridge_cfg *cfg,
                                     bool is_down, int32_t raw_x, int32_t raw_y,
                                     bool from_lpwg)
{
    int32_t pos_x = raw_x;
    int32_t pos_y = raw_y;
    normalize_to_phys_sensor(cfg, raw_x, raw_y, &pos_x, &pos_y);

    struct dijun_fp_touch_req req;
    memset(&req, 0, sizeof(req));
    req.is_down          = is_down ? 1u : 0u;
    req.reserved         = from_lpwg ? DIJUN_FP_TOUCH_FLAG_FROM_LPWG : 0u;
    req.event_mono_ms    = 0ULL; /* Bridge uses CLOCK_MONOTONIC */
    /* W43 SECURITY INVARIANT: Touch notifications carry ZERO biometric sample data.
     * DIJUN_FP_SAMPLE_TOUCH_ONLY (0ULL) is strictly rejected as a match key and only
     * notifies the real Goodix ultrasonic HAL of finger pointer down/up coordinates. */
    req.finger_sample_id = DIJUN_FP_SAMPLE_TOUCH_ONLY;
    req.pos_x            = pos_x;
    req.pos_y            = pos_y;
    req.minor_axis       = 64u;
    req.major_axis       = 64u;

    struct dijun_fp_touch_resp resp;
    memset(&resp, 0, sizeof(resp));
    uint32_t rlen = 0u;

    int fd = connect_fp_sock(cfg);
    if (fd < 0) {
        fod_diag_log(cfg, "fod_touch_connect_fail down=%u lpwg=%u rc=%d",
                     req.is_down, from_lpwg ? 1u : 0u, fd);
        return fd;
    }

    int rc = dijun_fp_sock_send(fd, DIJUN_SUBSYS_FP, DIJUN_MSG_REQ,
                                DIJUN_FP_OP_TOUCH_EVENT, 1u, &req, (uint32_t)sizeof(req));
    if (rc == 0) {
        struct dijun_sc_hdr rhdr;
        memset(&rhdr, 0, sizeof(rhdr));
        uint8_t rx[256];
        for (int iter = 0; iter < 8; ++iter) {
            rc = dijun_fp_sock_recv(fd, &rhdr, rx, (uint32_t)sizeof(rx), 1000);
            if (rc != 0) {
                break;
            }
            if (rhdr.msg_type == DIJUN_MSG_RESP) {
                rlen = rhdr.payload_len < (uint32_t)sizeof(resp) ? rhdr.payload_len : (uint32_t)sizeof(resp);
                if (rlen > 0u) {
                    memcpy(&resp, rx, rlen);
                }
                rc = rhdr.status;
                break;
            }
        }
    }
    close(fd);
    fod_diag_log(cfg, "fod_touch down=%u lpwg=%u raw=(%d,%d) hal=(%d,%d) rc=%d completed=%u matched=%llu hbm=%u",
                 req.is_down, from_lpwg ? 1u : 0u, raw_x, raw_y, pos_x, pos_y, rc, resp.active_op_completed,
                 (unsigned long long)resp.matched_template_id, resp.oled_hbm_spot);
    return rc;
}

static void commit_fod_finger_down(struct fod_bridge_state *st, int32_t hit_x, int32_t hit_y,
                                   const struct dijun_fod_mode_conf *mc, bool from_lpwg_slot,
                                   int32_t wakeup_delay_ms)
{
    int32_t raw_bri = -1;
    bool drm_on = false;
    int disp_pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st->cfg),
                                                    st->cfg.backlight_path, &raw_bri, &drm_on);
    bool is_screen_off_or_doze = (disp_pwr == DIJUN_FOD_DISP_OFF || disp_pwr == DIJUN_FOD_DISP_DOZE);
    int32_t bri = is_screen_off_or_doze
                      ? 0
                      : ((raw_bri > 0) ? raw_bri : ((disp_pwr == DIJUN_FOD_DISP_ON) ? 1 : -1));
    int32_t cur_screen_on = (disp_pwr == DIJUN_FOD_DISP_ON)
                                ? 1
                                : (is_screen_off_or_doze ? 0 : -1);
    if (!mode_conf_allows_dispatch(bri, mc, st->cfg.battery_cap_path)) {
        fod_diag_log(&st->cfg, "fod_suppressed_powersave bri=%d xy=(%d,%d)", bri, hit_x, hit_y);
        return;
    }
    if (st->haptic_guard.await_finger_lift_after_op_end && cur_screen_on != 1) {
        st->haptic_guard.suppressed_reentry_cnt++;
        fod_diag_log(&st->cfg,
                     "fod_down_suppressed_reentry await_lift=1 bri=%d xy=(%d,%d) op_gen=%llu suppressed_reentry=%u suppressed_cooldown=%u ghost_drop=%u",
                     bri, hit_x, hit_y, (unsigned long long)st->haptic_guard.cur_op_gen,
                     st->haptic_guard.suppressed_reentry_cnt,
                     st->haptic_guard.suppressed_cooldown_cnt,
                     st->ghost_drop_cnt);
        return;
    }
    if (st->wait_lift_before_rearm && !st->haptic_guard.await_finger_lift_after_op_end) {
        return;
    }
    int32_t prev_screen_on = st->last_screen_on;
    bool prev_active_op = st->last_active_op;
    int64_t prev_resets = st->last_touch_raw_resets;
    int64_t cur_resets = -1;
    if (st->cfg.touch_aod_state_path && st->cfg.touch_aod_state_path[0]) {
        if (dijun_fod_parse_touch_raw_resets(st->cfg.touch_aod_state_path, &cur_resets) != 0) {
            cur_resets = -1;
        }
    }
    /* Always refresh enrolled/active_op/enroll_op on a debounced FOD down (both screen-on
     * and screen-off) so rapid transitions (<500ms) into/out of enrollment, authentication,
     * or template deletion never rely on stale cached state. */
    {
        uint32_t enrolled = 0u;
        bool active_op = false;
        bool enroll_op = false;
        if (query_fp_hw_state(&st->cfg, &enrolled, &active_op, &enroll_op)) {
            st->last_enrolled_cnt = enrolled;
            st->last_active_op    = active_op;
            st->last_enroll_op    = enroll_op;
        } else if (bri != 0) {
            st->last_active_op = false;
            st->last_enroll_op = false;
        }
    }
    if (!prev_active_op && st->last_active_op) {
        dijun_fod_haptic_guard_on_op_start(&st->haptic_guard, cur_screen_on == 1);
        if (cur_screen_on == 1) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
    } else if (prev_active_op && !st->last_active_op) {
        dijun_fod_haptic_guard_on_op_end(&st->haptic_guard);
    } else if (prev_screen_on == 1 && cur_screen_on == 0 && !st->last_active_op) {
        st->haptic_guard.cur_op_gen++;
        if (st->haptic_guard.cur_op_gen == 0ULL) {
            st->haptic_guard.cur_op_gen = 1ULL;
        }
    }
    bool need_force_refresh = dijun_fod_should_force_fod_enable_refresh(
        prev_screen_on, cur_screen_on, prev_active_op, st->last_active_op,
        prev_resets, cur_resets, false);
    /* Companion Fix 2: Silently drop touches when no templates are enrolled and no biometric
     * operation is active (eliminates idle screen-on redundant RPCs and log/wakeup spam).
     * Do NOT advance last_screen_on/last_touch_raw_resets before returning so periodic
     * sync_xiaomi_touch_fod_lpwg() still observes any pending transition and refreshes! */
    if (dijun_fod_is_idle_no_session(st->last_enrolled_cnt, st->last_active_op, st->last_enroll_op)) {
        return;
    }
    /* R3.1-E1 Fix 1: When screen is ON and no biometric session is active, skip sending
     * DIJUN_FP_OP_TOUCH_EVENT altogether (even when enrolled > 0) so idle touches never flood
     * bridge or mfp-daemon ISession and never falsely inflate suppressed_reentry counters. */
    if (dijun_fod_should_skip_screen_on_idle(bri, st->last_active_op, st->last_enroll_op)) {
        return;
    }
    if (st->haptic_guard.await_finger_lift_after_op_end) {
        st->haptic_guard.suppressed_reentry_cnt++;
        fod_diag_log(&st->cfg,
                     "fod_down_suppressed_reentry await_lift=1 bri=%d xy=(%d,%d) op_gen=%llu suppressed_reentry=%u suppressed_cooldown=%u ghost_drop=%u",
                     bri, hit_x, hit_y, (unsigned long long)st->haptic_guard.cur_op_gen,
                     st->haptic_guard.suppressed_reentry_cnt,
                     st->haptic_guard.suppressed_cooldown_cnt,
                     st->ghost_drop_cnt);
        return;
    }
    if (st->wait_lift_before_rearm) {
        return;
    }
    /* R3.1-E1 Fix 2: Immediately arm/re-arm Touch_Fod_Enable=1 before press #1 whenever uncached
     * OR after SCREEN_OFF->SCREEN_ON, active_op 0->1, or touch_raw_resets increment (covering
     * both active biometric sessions and screen-off blind-unlock presses). */
    bool want_fod_en_now = (st->last_active_op || st->last_enroll_op) ||
                           (bri == 0 && st->last_enrolled_cnt > 0u);
    bool resets_inc = (prev_resets >= 0 && cur_resets > prev_resets);
    if (want_fod_en_now && (st->last_xm_fod_en != 1 || need_force_refresh)) {
        if (dijun_fod_should_defer_fod_enable_refresh(st->last_xm_fod_en, 1, true, resets_inc, false)) {
            st->pending_fod_enable_refresh = true;
            if (cur_screen_on >= 0) st->last_screen_on = cur_screen_on;
            if (cur_resets >= 0) st->last_touch_raw_resets = cur_resets;
            fod_diag_log(&st->cfg, "xiaomi_touch Touch_Fod_Enable=1 deferred_active_press=1 immediate=0");
        } else if (dijun_fod_apply_xiaomi_touch_enable(st->cfg.xiaomi_touch_override, true) == 0) {
            st->last_xm_fod_en = 1;
            st->pending_fod_enable_refresh = false;
            if (cur_screen_on >= 0) {
                st->last_screen_on = cur_screen_on;
            }
            if (cur_resets >= 0) {
                st->last_touch_raw_resets = cur_resets;
            }
            fod_diag_log(&st->cfg,
                         "xiaomi_touch Touch_Fod_Enable=1 enrolled=%u active_op=%d enroll_op=%d force=%d immediate=1 resets=%lld rc=0",
                         st->last_enrolled_cnt, st->last_active_op ? 1 : 0,
                         st->last_enroll_op ? 1 : 0, need_force_refresh ? 1 : 0,
                         (long long)st->last_touch_raw_resets);
        }
    } else {
        if (cur_screen_on >= 0) {
            st->last_screen_on = cur_screen_on;
        }
        if (cur_resets >= 0) {
            st->last_touch_raw_resets = cur_resets;
        }
    }
    uint64_t now_h = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                         ? st->cur_ev_ms
                         : fod_mono_ms();
    int32_t haptic_enable = dijun_fod_parse_haptic_enable(st->cfg.fp_mode_conf_path);
    int32_t hprof = dijun_fod_parse_haptic_profile(st->cfg.fp_mode_conf_path);
    int32_t haptic_deny = DIJUN_FOD_HAPTIC_ALLOW;
    int32_t eff_hms = (!haptic_enable || hprof == DIJUN_FOD_HAPTIC_PROFILE_OFF || mc->haptic_ms <= 0)
                          ? 0
                          : dijun_fod_should_trigger_haptic_guarded(&st->haptic_guard,
                                                                    bri, st->last_active_op, st->last_enroll_op,
                                                                    mc->haptic_ms, mc->haptic_on_enroll_touch,
                                                                    now_h, st->haptic_guard.cur_op_gen,
                                                                    &haptic_deny);
    if (eff_hms > 0) {
        trigger_safe_cs40l26_haptic(st, eff_hms, now_h);
    } else if (haptic_deny == DIJUN_FOD_HAPTIC_DENY_COOLDOWN ||
               haptic_deny == DIJUN_FOD_HAPTIC_DENY_OP_GEN_REENTRY ||
               haptic_deny == DIJUN_FOD_HAPTIC_DENY_AWAIT_LIFT) {
        const char *rname = (haptic_deny == DIJUN_FOD_HAPTIC_DENY_COOLDOWN)
                                ? "cooldown"
                                : ((haptic_deny == DIJUN_FOD_HAPTIC_DENY_OP_GEN_REENTRY)
                                       ? "op_gen_reentry"
                                       : "await_lift");
        fod_diag_log(&st->cfg,
                     "fod_haptic_suppressed reason=%s op_gen=%llu fired_gen=%llu suppressed_reentry=%u suppressed_cooldown=%u ghost_drop=%u",
                     rname, (unsigned long long)st->haptic_guard.cur_op_gen,
                     (unsigned long long)st->haptic_guard.haptic_fired_op_gen,
                     st->haptic_guard.suppressed_reentry_cnt,
                     st->haptic_guard.suppressed_cooldown_cnt,
                     st->ghost_drop_cnt);
    } else if (haptic_enable && hprof != DIJUN_FOD_HAPTIC_PROFILE_OFF &&
               bri != 0 && st->last_active_op && st->last_enroll_op &&
               mc->haptic_ms > 0 && mc->haptic_on_enroll_touch == 0) {
        fod_diag_log(&st->cfg, "fod_haptic_dedup enroll_op=1 haptic_on_enroll_touch=0");
    }
    st->fod_pressed = true;
    st->fod_pressed_from_lpwg_slot = from_lpwg_slot;
    st->up_glitch.pending       = false;
    st->up_glitch.since_ms      = 0ULL;
    st->up_glitch.due_ms        = 0ULL;
    st->up_glitch.was_from_lpwg = false;
    st->up_glitch_redeliver_on_merge = false;
    st->pending_kernel_fod_up = false;
    st->lpwg_op_end_defer_ms = 0ULL;
    st->lpwg_screen_on_since_ms = 0ULL;
    st->last_fod_x = hit_x;
    st->last_fod_y = hit_y;
    int touch_rc = send_touch_event_to_fp_ex(&st->cfg, true, hit_x, hit_y, from_lpwg_slot);
    if (touch_rc == 0) {
        st->sent_downs++;
        /* Host fallback: if an active biometric op is running and Sidecar has not flipped
         * fod_press_status to '1' (e.g., hotbind before Sidecar /dev/xiaomi-touch remount),
         * emit OS4 cmd=7 mode=0x20 0x80 directly on host /dev/xiaomi-touch to wake mfp-daemon. */
        bool check_fallback = (st->last_active_op || st->last_enroll_op) &&
                              (!st->cfg.read_stream_until_eof ||
                               (st->cfg.fod_press_sysfs_override && st->cfg.fod_press_sysfs_override[0]));
        if (check_fallback) {
            int fch = read_fod_press_status_char(&st->cfg);
            if (!st->cfg.read_stream_until_eof) {
                /* Wait up to 40ms (short-circuiting on first 2ms tick once '1') so Sidecar's
                 * deferred xmfx_ext_cmd + /dev/xiaomi-touch ioctl finishes first without racing
                 * xiaomi_touch_dijun.ko's unlocked .bss+0x7684 static command buffer. */
                for (int w = 0; w < 20 && fch == '0'; ++w) {
                    struct timespec ts = { 0, 2000000L }; /* 2ms */
                    nanosleep(&ts, NULL);
                    fch = read_fod_press_status_char(&st->cfg);
                }
            }
            if (fch == '0') {
                int32_t pos_x = hit_x, pos_y = hit_y;
                normalize_to_phys_sensor(&st->cfg, hit_x, hit_y, &pos_x, &pos_y);
                int frc = dijun_fod_apply_xiaomi_fod_press(st->cfg.xiaomi_touch_override,
                                                           true, pos_x, pos_y, 64, 64);
                if (frc == 0) {
                    st->host_fod_press_armed = true;
                }
                fod_diag_log(&st->cfg, "xiaomi_touch fod_press_fallback down=1 xy=(%d,%d) rc=%d",
                             pos_x, pos_y, frc);
            }
        }
    }
    if (is_screen_off_or_doze && !drm_on && !st->last_enroll_op) {
        if (touch_rc == 0 &&
            dijun_fod_should_defer_wakeup(st->last_active_op, st->last_enroll_op, wakeup_delay_ms)) {
            uint64_t now_w = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                 ? st->cur_ev_ms
                                 : fod_mono_ms();
            if (dijun_fod_in_phys_pwrkey_window(st->has_phys_pwrkey, st->last_phys_pwrkey_ms, now_w)) {
                if (st->pending_wakeup) {
                    st->pending_wakeup = false;
                    st->wakeups_canceled_phys_pwrkey++;
                }
                st->phys_pwrkey_guard_drops++;
                fod_diag_log(&st->cfg, "fod_blind_wakeup_suppressed_phys_pwrkey age_ms=%llu drops=%u",
                             (unsigned long long)((now_w >= st->last_phys_pwrkey_ms)
                                                      ? (now_w - st->last_phys_pwrkey_ms)
                                                      : 0ULL),
                             st->phys_pwrkey_guard_drops);
            } else {
                uint64_t add_w = (uint64_t)wakeup_delay_ms;
                uint64_t due_w = (now_w > UINT64_MAX - add_w) ? UINT64_MAX : (now_w + add_w);
                if (!st->pending_wakeup) {
                    st->pending_wakeup = true;
                    st->pending_wakeup_armed_ms = now_w;
                    st->pending_wakeup_due_ms = due_w;
                    st->pending_wakeup_delay_ms = wakeup_delay_ms;
                    st->wakeups_deferred++;
                    fod_diag_log(&st->cfg,
                                 "fod_blind_wakeup_deferred delay_ms=%d pwr=%d bri=%d active_op=1 deferred=%u",
                                 wakeup_delay_ms, disp_pwr, raw_bri, st->wakeups_deferred);
                } else if (due_w < st->pending_wakeup_due_ms) {
                    st->pending_wakeup_due_ms = due_w;
                    st->pending_wakeup_delay_ms = wakeup_delay_ms;
                }
            }
        } else {
            st->pending_wakeup = false;
            (void)emit_screen_off_wakeup_key(st);
        }
    } else if (st->pending_wakeup) {
        st->pending_wakeup = false;
        if (st->last_enroll_op) {
            fod_diag_log(&st->cfg, "fod_blind_wakeup_deferred_cancel reason=enroll_op");
        } else {
            st->wakeups_canceled_screen_on++;
            fod_diag_log(&st->cfg,
                         "fod_blind_wakeup_deferred_cancel reason=%s pwr=%d drm_on=%d",
                         (disp_pwr == DIJUN_FOD_DISP_UNKNOWN) ? "disp_unknown_at_down" : "screen_on_at_down",
                         disp_pwr, drm_on ? 1 : 0);
        }
    }
}

static void flush_pending_fod_down(struct fod_bridge_state *st)
{
    if (!st || st->fod_pressed || !st->debounce.pending) {
        return;
    }
    struct dijun_fod_mode_conf mc;
    int32_t wakeup_delay_ms = DIJUN_FP_WAKEUP_FALLBACK_DELAY_DEFAULT_MS;
    (void)fod_parse_mode_conf_ex(st->cfg.fp_mode_conf_path, &mc, &wakeup_delay_ms);
    st->last_delay_ms = mc.fingerdown_delay_ms;
    uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                      ? st->cur_ev_ms
                      : fod_mono_ms();
    int32_t cx = st->debounce.x;
    int32_t cy = st->debounce.y;
    int32_t cslot = st->debounce_slot;
    int32_t ctid  = st->debounce_tid;
    bool from_lpwg = (cslot == DIJUN_FOD_SYNTH_ECHO_SLOT);
    if (dijun_fod_debounce_step(&st->debounce, true, cx, cy, now_ms, mc.fingerdown_delay_ms, &cx, &cy)) {
        st->debounce_slot = -1;
        st->debounce_tid  = -1;
        st->active_press_slot = cslot;
        st->active_press_tid  = ctid;
        commit_fod_finger_down(st, cx, cy, &mc, from_lpwg, wakeup_delay_ms);
    }
}

static void complete_fod_finger_up(struct fod_bridge_state *st,
                                   bool any_normal_slot_active,
                                   bool screen_is_on,
                                   bool was_from_lpwg,
                                   int32_t up_x,
                                   int32_t up_y)
{
    if (!st) {
        return;
    }
    st->fod_pressed = false;
    st->fod_pressed_from_lpwg_slot = false;
    st->lpwg_screen_on_since_ms = 0ULL;
    if (send_touch_event_to_fp_ex(&st->cfg, false, up_x, up_y, was_from_lpwg) == 0) {
        st->sent_ups++;
    }
    bool was_host_armed = st->host_fod_press_armed;
    bool slot9_act = st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
    bool can_sysfs = fod_can_read_press_sysfs(&st->cfg);
    bool sysfs_hi = false;
    bool sysfs_confirmed_clear = false;
    if (can_sysfs) {
        int uch = read_fod_press_status_char(&st->cfg);
        if (!st->cfg.read_stream_until_eof) {
            for (int w = 0; w < 5 && uch == '1'; ++w) {
                struct timespec ts = { 0, 2000000L }; /* 2ms */
                nanosleep(&ts, NULL);
                uch = read_fod_press_status_char(&st->cfg);
            }
        }
        if (uch == '1') {
            sysfs_hi = true;
        } else if (uch == '0') {
            sysfs_confirmed_clear = true;
        }
    }
    if (was_host_armed && sysfs_confirmed_clear && !slot9_act && !was_from_lpwg) {
        st->host_fod_press_armed = false;
        fod_diag_log(&st->cfg, "xiaomi_touch fod_press_fallback down=0 skipped_already_clear=1");
    } else {
        bool eff_armed = was_host_armed && !sysfs_confirmed_clear;
        if (dijun_fod_should_release_kernel_slot9(false, true, screen_is_on,
                                                  st->last_active_op, st->last_enroll_op,
                                                  false, was_from_lpwg, eff_armed,
                                                  slot9_act, sysfs_hi,
                                                  st->pending_kernel_fod_up)) {
            release_kernel_fod_slot9_if_safe(st, any_normal_slot_active, true,
                                             screen_is_on, "finger_lift");
        }
    }
    if (st->pending_fod_enable_refresh && !st->fod_pressed && !st->debounce.pending &&
        !st->up_glitch.pending && fod_all_phys_slots_clear(st)) {
        sync_xiaomi_touch_fod_lpwg(st, true, "deferred_post_lift");
    }
}

static void flush_pending_up_glitch(struct fod_bridge_state *st,
                                    bool force_flush,
                                    bool screen_is_on,
                                    const char *reason)
{
    if (!st || !st->up_glitch.pending) {
        return;
    }
    uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                          ? st->cur_ev_ms
                          : fod_mono_ms();
    if (!force_flush && !dijun_fod_up_glitch_expired(&st->up_glitch, now_ms)) {
        return;
    }
    uint64_t waited = (now_ms >= st->up_glitch.since_ms) ? (now_ms - st->up_glitch.since_ms) : 0ULL;
    int32_t up_x = st->up_glitch.last_x;
    int32_t up_y = st->up_glitch.last_y;
    bool was_lpwg = st->up_glitch.was_from_lpwg;
    st->up_glitch.pending       = false;
    st->up_glitch.since_ms      = 0ULL;
    st->up_glitch.due_ms        = 0ULL;
    st->up_glitch.was_from_lpwg = false;
    st->up_glitch_redeliver_on_merge = false;
    st->up_glitch.flushed_cnt++;
    if (st->fod_pressed) {
        fod_diag_log(&st->cfg,
                     "fod_lpwg_glitch_up_flushed reason=%s waited_ms=%llu flushed_cnt=%u merged_cnt=%u",
                     reason ? reason : "timeout",
                     (unsigned long long)waited,
                     st->up_glitch.flushed_cnt,
                     st->up_glitch.merged_cnt);
        complete_fod_finger_up(st, fod_has_active_normal_slot(st), screen_is_on,
                               was_lpwg, up_x, up_y);
    }
}

static void evaluate_fod_frame(struct fod_bridge_state *st)
{
    bool any_in_fod = false;
    int32_t hit_x = st->last_fod_x;
    int32_t hit_y = st->last_fod_y;
    int32_t hit_slot = -1;
    int32_t hit_tid = -1;

    bool any_normal_slot_active = false;
    for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
        if (!dijun_fod_is_synthetic_echo_slot(i) && st->slots[i].active) {
            any_normal_slot_active = true;
            break;
        }
    }

    bool screen_is_on = true;
    bool lpwg_latched = false;
    if (st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active || st->up_glitch.pending ||
        (st->fod_pressed && !st->fod_pressed_from_lpwg_slot)) {
        int32_t q_bri = -1;
        bool q_drm = false;
        int q_pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st->cfg),
                                                     st->cfg.backlight_path, &q_bri, &q_drm);
        screen_is_on = !(q_pwr == DIJUN_FOD_DISP_OFF || q_pwr == DIJUN_FOD_DISP_DOZE);
        if (st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active) {
            bool lpwg_active = (st->fod_pressed && st->fod_pressed_from_lpwg_slot) ||
                               (st->debounce.pending && st->debounce_slot == DIJUN_FOD_SYNTH_ECHO_SLOT);
            if (lpwg_active) {
                if (!screen_is_on) {
                    st->lpwg_screen_on_since_ms = 0ULL;
                    lpwg_latched = true;
                } else {
                    uint64_t now_h = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                         ? st->cur_ev_ms
                                         : fod_mono_ms();
                    if (st->lpwg_screen_on_since_ms == 0ULL) {
                        st->lpwg_screen_on_since_ms = now_h;
                    }
                    if (now_h >= st->lpwg_screen_on_since_ms &&
                        (now_h - st->lpwg_screen_on_since_ms) <= DIJUN_FOD_LPWG_HANDOFF_GRACE_MS) {
                        lpwg_latched = true;
                    }
                }
            }
        }
    }

    /* R11: If a deferred lpwg=0->1 UP confirmation window has already expired (or screen
     * turned ON) before this frame arrived, flush the genuine UP BEFORE evaluating the new
     * frame so consecutive genuine presses never stick together. */
    if (st->up_glitch.pending) {
        flush_pending_up_glitch(st, screen_is_on, screen_is_on,
                                screen_is_on ? "screen_on_before_frame" : "timeout_before_frame");
    }

    if (st->debounce.pending && st->debounce_slot >= 0 && st->debounce_slot < DIJUN_FOD_MAX_SLOTS &&
        st->slots[st->debounce_slot].active &&
        dijun_fod_should_accept_slot(st->debounce_slot, screen_is_on, st->host_fod_press_armed,
                                     any_normal_slot_active, lpwg_latched)) {
        int32_t sx = scale_coord(st->slots[st->debounce_slot].raw_x, st->abs_x_min, st->abs_x_max, st->cfg.screen_w);
        int32_t sy = scale_coord(st->slots[st->debounce_slot].raw_y, st->abs_y_min, st->abs_y_max, st->cfg.screen_h);
        if (point_in_fod_zone(&st->cfg, sx, sy)) {
            any_in_fod = true;
            hit_x = sx;
            hit_y = sy;
            hit_slot = st->debounce_slot;
            hit_tid = st->slots[st->debounce_slot].tracking_id;
        }
    }

    for (int i = 0; !any_in_fod && i < DIJUN_FOD_MAX_SLOTS; ++i) {
        if (!st->slots[i].active ||
            !dijun_fod_should_accept_slot(i, screen_is_on, st->host_fod_press_armed,
                                          any_normal_slot_active, lpwg_latched)) {
            continue;
        }
        int32_t sx = scale_coord(st->slots[i].raw_x, st->abs_x_min, st->abs_x_max, st->cfg.screen_w);
        int32_t sy = scale_coord(st->slots[i].raw_y, st->abs_y_min, st->abs_y_max, st->cfg.screen_h);
        if (point_in_fod_zone(&st->cfg, sx, sy)) {
            any_in_fod = true;
            hit_x = sx;
            hit_y = sy;
            hit_slot = i;
            hit_tid = st->slots[i].tracking_id;
            break;
        }
    }

    if (any_in_fod && hit_slot >= 0 && !dijun_fod_is_synthetic_echo_slot(hit_slot) &&
        st->fod_pressed_from_lpwg_slot) {
        st->fod_pressed_from_lpwg_slot = false;
        st->lpwg_screen_on_since_ms = 0ULL;
    }

    if (!any_in_fod && !st->seen_mt_protocol && st->single_touch_down) {
        int32_t sx = scale_coord(st->single_raw_x, st->abs_x_min, st->abs_x_max, st->cfg.screen_w);
        int32_t sy = scale_coord(st->single_raw_y, st->abs_y_min, st->abs_y_max, st->cfg.screen_h);
        if (point_in_fod_zone(&st->cfg, sx, sy)) {
            any_in_fod = true;
            hit_x = sx;
            hit_y = sy;
        }
    }

    if (!any_in_fod && st->fod_btn_info_down) {
        any_in_fod = true;
        hit_x = st->cfg.fod_cx;
        hit_y = st->cfg.fod_cy;
    }

    /* R11: If a screen-off lpwg=0 synthetic UP was deferred and the finger re-appears within
     * the 30 ms window (typically slot 9 lpwg=1 or BTN_INFO=1 from syna_dev_enter_lowpwr_sensing),
     * merge seamlessly into the ongoing press: ZERO premature UP, ZERO duplicate DOWN, ZERO
     * second buzz, and ZERO disruption to fod_blind_wakeup. */
    if (any_in_fod && st->fod_pressed && st->up_glitch.pending) {
        uint64_t merge_now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                    ? st->cur_ev_ms
                                    : fod_mono_ms();
        uint64_t gap_ms = (merge_now_ms >= st->up_glitch.since_ms)
                              ? (merge_now_ms - st->up_glitch.since_ms)
                              : 0ULL;
        if (dijun_fod_up_glitch_try_merge(&st->up_glitch, merge_now_ms)) {
            bool hit_is_lpwg = (hit_slot == DIJUN_FOD_SYNTH_ECHO_SLOT) ||
                               (!any_normal_slot_active && st->fod_btn_info_down);
            st->active_press_slot = hit_slot;
            st->active_press_tid  = hit_tid;
            st->last_fod_x        = hit_x;
            st->last_fod_y        = hit_y;
            if (hit_is_lpwg) {
                st->fod_pressed_from_lpwg_slot = true;
                st->lpwg_screen_on_since_ms    = 0ULL;
            }
            fod_diag_log(&st->cfg,
                         "fod_lpwg_glitch_up_merged gap_ms=%llu new_slot=%d new_lpwg=%d merged_cnt=%u",
                         (unsigned long long)gap_ms, hit_slot, hit_is_lpwg ? 1 : 0,
                         st->up_glitch.merged_cnt);
            if (st->up_glitch_redeliver_on_merge) {
                st->up_glitch_redeliver_on_merge = false;
                if (st->last_active_op) {
                    int rrc = send_touch_event_to_fp_ex(&st->cfg, true, hit_x, hit_y, hit_is_lpwg);
                    if (rrc == 0) {
                        st->sent_downs++;
                    }
                    fod_diag_log(&st->cfg,
                                 "fod_held_finger_redeliver_after_glitch_merge xy=(%d,%d) lpwg=%d rc=%d",
                                 hit_x, hit_y, hit_is_lpwg ? 1 : 0, rrc);
                }
            }
        } else {
            flush_pending_up_glitch(st, true, screen_is_on, "expired_at_merge");
        }
    }

    if (any_in_fod && !st->fod_pressed) {
        /* If a genuinely distinct normal contact (slot 0..8, different slot or tracking_id,
         * with neither BTN_INFO nor single-touch held) arrives after a previous op_end on another
         * contact (e.g. LPWG slot 9 released via 0x81), unlock rearm cleanly ONLY when the
         * post-op_end >=50ms physical lift lock is NOT active (prevents Class-B slot-switch
         * re-entry buzz while finger rests on screen-off FOD). */
        if (st->wait_lift_before_rearm && !st->haptic_guard.await_finger_lift_after_op_end &&
            !st->fod_btn_info_down && !st->single_touch_down &&
            hit_slot >= 0 && !dijun_fod_is_synthetic_echo_slot(hit_slot) &&
            (st->wait_lift_slot != hit_slot ||
             (hit_tid >= 0 && st->wait_lift_tid >= 0 && hit_tid != st->wait_lift_tid))) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
        struct dijun_fod_mode_conf mc;
        int32_t wakeup_delay_ms = DIJUN_FP_WAKEUP_FALLBACK_DELAY_DEFAULT_MS;
        (void)fod_parse_mode_conf_ex(st->cfg.fp_mode_conf_path, &mc, &wakeup_delay_ms);
        st->last_delay_ms = mc.fingerdown_delay_ms;
        int32_t eff_delay = (st->cfg.read_stream_until_eof && !st->ev_stream_has_ts)
                            ? 0
                            : mc.fingerdown_delay_ms;
        uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                          ? st->cur_ev_ms
                          : fod_mono_ms();
        /* Re-anchor debounce when a distinct MT contact replaces a lifted one in the same frame */
        if (st->debounce.pending && hit_tid >= 0 && st->debounce_tid >= 0 && hit_tid != st->debounce_tid) {
            st->debounce.pending = false;
            st->debounce.since_ms = 0ULL;
        }
        int32_t commit_x = hit_x;
        int32_t commit_y = hit_y;
        if (dijun_fod_debounce_step(&st->debounce, true, hit_x, hit_y, now_ms, eff_delay,
                                    &commit_x, &commit_y)) {
            st->debounce_slot = -1;
            st->debounce_tid  = -1;
            st->active_press_slot = hit_slot;
            st->active_press_tid  = hit_tid;
            commit_fod_finger_down(st, commit_x, commit_y, &mc,
                                   (hit_slot == DIJUN_FOD_SYNTH_ECHO_SLOT), wakeup_delay_ms);
        } else if (st->debounce.pending) {
            st->debounce_slot = hit_slot;
            st->debounce_tid  = hit_tid;
        }
    } else if (!any_in_fod) {
        uint64_t lift_now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                   ? st->cur_ev_ms
                                   : fod_mono_ms();
        if (!dijun_fod_haptic_guard_update_lift(&st->haptic_guard,
                                                fod_all_phys_slots_clear(st),
                                                lift_now_ms)) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
        if (st->debounce.pending) {
            bool mono_ok = (lift_now_ms >= st->debounce.since_ms);
            uint64_t held_ms = mono_ok ? (lift_now_ms - st->debounce.since_ms) : 0ULL;
            int32_t armed_delay = (st->last_delay_ms > 0) ? st->last_delay_ms : 0;
            (void)dijun_fod_debounce_step(&st->debounce, false, 0, 0, lift_now_ms, 0, NULL, NULL);
            st->debounce_slot = -1;
            st->debounce_tid  = -1;
            if (!st->fod_pressed && !st->haptic_guard.await_finger_lift_after_op_end &&
                mono_ok && held_ms >= (uint64_t)armed_delay) {
                /* R10-FOD-Display: Finger has ALREADY left FOD (!any_in_fod).
                 * NEVER emit ghost down=1 or haptic on lift/slot-clear! Only clear debounce
                 * state and log ghost_drop for forensic observability. */
                st->ghost_drop_cnt++;
                fod_diag_log(&st->cfg,
                             "fod_debounce_ghost_drop ghost_drop=%u held_ms=%llu delay_ms=%d suppressed_reentry=%u suppressed_cooldown=%u",
                             st->ghost_drop_cnt, (unsigned long long)held_ms, armed_delay,
                             st->haptic_guard.suppressed_reentry_cnt,
                             st->haptic_guard.suppressed_cooldown_cnt);
            } else if (!st->haptic_guard.await_finger_lift_after_op_end) {
                int32_t cur_bri = -1;
                if (st->cfg.backlight_path && st->cfg.backlight_path[0]) {
                    (void)fod_read_int_file(st->cfg.backlight_path, &cur_bri);
                }
                if (!dijun_fod_is_idle_no_session(st->last_enrolled_cnt,
                                                  st->last_active_op,
                                                  st->last_enroll_op) &&
                    !dijun_fod_should_skip_screen_on_idle(cur_bri,
                                                          st->last_active_op,
                                                          st->last_enroll_op)) {
                    fod_diag_log(&st->cfg, "fod_debounce_suppressed held_ms=%llu delay_ms=%d",
                                 (unsigned long long)held_ms, armed_delay);
                }
            }
        }
        bool was_from_lpwg = st->fod_pressed_from_lpwg_slot;
        if (st->fod_pressed) {
            bool can_defer_glitch = (!st->cfg.read_stream_until_eof || st->ev_stream_has_ts);
            if (dijun_fod_should_defer_lpwg_glitch_up(st->fod_pressed, was_from_lpwg,
                                                      screen_is_on, can_defer_glitch)) {
                if (!st->up_glitch.pending) {
                    dijun_fod_up_glitch_arm(&st->up_glitch, lift_now_ms,
                                            st->last_fod_x, st->last_fod_y, was_from_lpwg);
                    fod_diag_log(&st->cfg,
                                 "fod_lpwg_glitch_up_deferred window_ms=%llu xy=(%d,%d)",
                                 (unsigned long long)DIJUN_FOD_LPWG_GLITCH_UP_WINDOW_MS,
                                 st->last_fod_x, st->last_fod_y);
                }
            } else {
                st->up_glitch.pending       = false;
                st->up_glitch.since_ms      = 0ULL;
                st->up_glitch.due_ms        = 0ULL;
                st->up_glitch.was_from_lpwg = false;
                st->up_glitch_redeliver_on_merge = false;
                complete_fod_finger_up(st, any_normal_slot_active, screen_is_on,
                                       was_from_lpwg, st->last_fod_x, st->last_fod_y);
            }
        } else {
            st->fod_pressed_from_lpwg_slot = false;
            st->lpwg_screen_on_since_ms = 0ULL;
        }
    }

    /* R3.5.5-F2 Fix 1d + b000040 Q2 per-frame guard: flush deferred kernel slot 9 release as
     * soon as all normal slots 0..8 and held LPWG slot 9 lift, and self-heal orphan screen-on
     * slot 9 contacts once the >=500ms LPWG deferral grace period expires. */
    uint64_t frame_now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                                ? st->cur_ev_ms
                                : fod_mono_ms();
    if (st->haptic_guard.await_finger_lift_after_op_end) {
        if (!dijun_fod_haptic_guard_update_lift(&st->haptic_guard,
                                                fod_all_phys_slots_clear(st),
                                                frame_now_ms)) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
    }
    bool slot9_now = st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
    bool lpwg_frame_defer = (st->lpwg_op_end_defer_ms != 0ULL) &&
                            dijun_fod_should_defer_lpwg_op_end(slot9_now,
                                                               st->host_fod_press_armed,
                                                               screen_is_on,
                                                               st->lpwg_op_end_defer_ms,
                                                               frame_now_ms);
    if ((st->last_active_op || st->last_enroll_op) && st->fod_pressed) {
        st->pending_kernel_fod_up = false;
        st->lpwg_op_end_defer_ms = 0ULL;
    } else if (st->pending_kernel_fod_up && !any_normal_slot_active && !st->fod_pressed &&
               !lpwg_frame_defer) {
        const char *f_reason = (st->lpwg_op_end_defer_ms != 0ULL && slot9_now)
                                   ? "lpwg_orphan_timeout"
                                   : "pending_after_lift";
        release_kernel_fod_slot9_if_safe(st, false, true, screen_is_on, f_reason);
    } else if (slot9_now && !lpwg_frame_defer &&
               dijun_fod_should_release_kernel_slot9(false, false, screen_is_on,
                                                     st->last_active_op, st->last_enroll_op,
                                                     st->fod_pressed, lpwg_latched,
                                                     st->host_fod_press_armed, true, false,
                                                     st->pending_kernel_fod_up)) {
        release_kernel_fod_slot9_if_safe(st, any_normal_slot_active, false,
                                         screen_is_on, "orphan_slot9_screen_on");
    }
}

static uint64_t input_event_time_ms(const struct input_event *ev, bool *out_nonzero)
{
#if defined(input_event_sec) && defined(input_event_usec)
    int64_t sec  = (int64_t)ev->input_event_sec;
    int64_t usec = (int64_t)ev->input_event_usec;
#else
    int64_t sec  = (int64_t)ev->time.tv_sec;
    int64_t usec = (int64_t)ev->time.tv_usec;
#endif
    if (sec > 0 || (sec == 0 && usec > 0)) {
        if (out_nonzero) *out_nonzero = true;
        uint64_t sec_u = (uint64_t)sec;
        uint64_t add_ms = (usec > 0) ? ((uint64_t)usec / 1000ULL) : 0ULL;
        if (sec_u > (UINT64_MAX - add_ms) / 1000ULL) {
            return UINT64_MAX;
        }
        return sec_u * 1000ULL + add_ms;
    }
    if (out_nonzero) *out_nonzero = false;
    return 0ULL;
}

static void handle_input_event(struct fod_bridge_state *st, const struct input_event *ev)
{
    bool ts_nz = false;
    uint64_t ev_ms = input_event_time_ms(ev, &ts_nz);
    if (ts_nz) {
        st->ev_stream_has_ts = true;
        st->cur_ev_ms = ev_ms;
    }
    if (st->haptic_guard.await_finger_lift_after_op_end &&
        st->haptic_guard.lift_clear_tracking &&
        fod_all_phys_slots_clear(st)) {
        uint64_t pre_now = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                               ? st->cur_ev_ms
                               : fod_mono_ms();
        if (!dijun_fod_haptic_guard_update_lift(&st->haptic_guard, true, pre_now)) {
            st->wait_lift_before_rearm = false;
            st->wait_lift_slot = -1;
            st->wait_lift_tid  = -1;
        }
    }
    if (ev->type == EV_ABS) {
        if (ev->code == ABS_MT_SLOT) {
            st->seen_mt_protocol = true;
            if (ev->value >= 0 && ev->value < DIJUN_FOD_MAX_SLOTS) {
                st->cur_slot = ev->value;
                st->cur_slot_ignored = false;
            } else {
                st->cur_slot_ignored = true;
            }
        } else if (ev->code == ABS_MT_TRACKING_ID) {
            st->seen_mt_protocol = true;
            if (!st->cur_slot_ignored && st->cur_slot >= 0 && st->cur_slot < DIJUN_FOD_MAX_SLOTS) {
                struct fod_slot *sl = &st->slots[st->cur_slot];
                sl->tracking_id = ev->value;
                sl->active = (ev->value >= 0);
            }
        } else if (ev->code == ABS_MT_POSITION_X) {
            if (!st->cur_slot_ignored && st->cur_slot >= 0 && st->cur_slot < DIJUN_FOD_MAX_SLOTS) {
                st->slots[st->cur_slot].raw_x = ev->value;
                if (!dijun_fod_is_synthetic_echo_slot(st->cur_slot)) {
                    st->single_raw_x = ev->value;
                }
            }
        } else if (ev->code == ABS_MT_POSITION_Y) {
            if (!st->cur_slot_ignored && st->cur_slot >= 0 && st->cur_slot < DIJUN_FOD_MAX_SLOTS) {
                st->slots[st->cur_slot].raw_y = ev->value;
                if (!dijun_fod_is_synthetic_echo_slot(st->cur_slot)) {
                    st->single_raw_y = ev->value;
                }
            }
        } else if (ev->code == ABS_X) {
            st->single_raw_x = ev->value;
        } else if (ev->code == ABS_Y) {
            st->single_raw_y = ev->value;
        }
    } else if (ev->type == EV_KEY && ev->code == BTN_TOUCH) {
        if (!st->cur_slot_ignored && st->cur_slot >= 0 && st->cur_slot < DIJUN_FOD_MAX_SLOTS) {
            if (dijun_fod_is_synthetic_echo_slot(st->cur_slot)) {
                /* Do not let synthetic slot 9 BTN_TOUCH=0 wipe active normal slots 0..8 */
                if (ev->value == 0) {
                    st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active = false;
                    st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].tracking_id = -1;
                }
            } else {
                st->single_touch_down = (ev->value != 0);
                if (!st->single_touch_down) {
                    for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
                        st->slots[i].active = false;
                        st->slots[i].tracking_id = -1;
                    }
                }
            }
        }
    } else if (ev->type == EV_KEY && ev->code == DIJUN_XM_TOUCH_BTN_INFO) {
        st->fod_btn_info_down = (ev->value != 0);
    } else if (ev->type == EV_SYN && ev->code == SYN_REPORT) {
        evaluate_fod_frame(st);
        flush_pending_wakeup(st);
    }
}

static bool contains_icase(const char *haystack, const char *needle)
{
    if (!haystack || !needle || !needle[0]) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0') {
            unsigned char a = (unsigned char)p[i];
            unsigned char b = (unsigned char)needle[i];
            if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
            if (a != b) break;
            ++i;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static int touchscreen_name_priority(const char *name)
{
    if (!name || !name[0]) {
        return 0;
    }
    if (contains_icase(name, "synaptics")) {
        return 4;
    }
    if (contains_icase(name, "Xiaomi_Touch")) {
        return 3;
    }
    if (contains_icase(name, "Legacy THP")) {
        return 2;
    }
    if (contains_icase(name, "Touchscreen") ||
        contains_icase(name, "fts_ts") ||
        contains_icase(name, "goodix") ||
        contains_icase(name, "xiaomi_ts")) {
        return 1;
    }
    return 0;
}

static void probe_abs_ranges(int fd, struct fod_bridge_state *st)
{
    st->abs_x_min = 0;
    st->abs_x_max = st->cfg.screen_w - 1;
    st->abs_y_min = 0;
    st->abs_y_max = st->cfg.screen_h - 1;

    struct input_absinfo ai;
    memset(&ai, 0, sizeof(ai));
    if (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_x_min = ai.minimum;
        st->abs_x_max = ai.maximum;
    } else if (ioctl(fd, EVIOCGABS(ABS_X), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_x_min = ai.minimum;
        st->abs_x_max = ai.maximum;
    }

    memset(&ai, 0, sizeof(ai));
    if (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_Y), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_y_min = ai.minimum;
        st->abs_y_max = ai.maximum;
    } else if (ioctl(fd, EVIOCGABS(ABS_Y), &ai) == 0 && ai.maximum > ai.minimum) {
        st->abs_y_min = ai.minimum;
        st->abs_y_max = ai.maximum;
    }
}

static int open_touch_evdev(struct fod_bridge_state *st, char *chosen_path, size_t chosen_cap)
{
    if (st->cfg.evdev_override && st->cfg.evdev_override[0]) {
        int flags = O_RDONLY | O_CLOEXEC;
        if (!st->cfg.read_stream_until_eof) {
            flags |= O_NONBLOCK;
        }
        int fd = open(st->cfg.evdev_override, flags);
        if (fd >= 0) {
            snprintf(chosen_path, chosen_cap, "%s", st->cfg.evdev_override);
            probe_abs_ranges(fd, st);
        }
        return fd;
    }

    DIR *d = opendir("/dev/input");
    if (!d) {
        return -1;
    }
    int best_fd = -1;
    int best_prio = 0;
    char best_path[128];
    best_path[0] = '\0';

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!fod_is_strict_event_name(de->d_name)) {
            continue;
        }
        char path[128];
        int pn = snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) {
            continue;
        }
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            continue;
        }
        struct stat fst;
        struct input_id id;
        memset(&id, 0, sizeof(id));
        char name[128];
        memset(name, 0, sizeof(name));
        int prio = 0;
        if (fstat(fd, &fst) == 0 && S_ISCHR(fst.st_mode) &&
            ioctl(fd, EVIOCGID, &id) == 0 &&
            ioctl(fd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
            dijun_fod_evdev_id_allowed(&id, name) &&
            fod_sysfs_evdev_is_physical_or_xm_touch(de->d_name, &id, name, fd, true)) {
            prio = touchscreen_name_priority(name);
            if (prio > 0) {
                struct input_absinfo ai;
                memset(&ai, 0, sizeof(ai));
                bool has_abs = (ioctl(fd, EVIOCGABS(ABS_MT_POSITION_X), &ai) == 0 && ai.maximum > ai.minimum) ||
                               (ioctl(fd, EVIOCGABS(ABS_X), &ai) == 0 && ai.maximum > ai.minimum);
                if (!has_abs) {
                    prio = 0;
                }
            }
        }
        if (prio > best_prio) {
            if (best_fd >= 0) {
                close(best_fd);
            }
            best_fd = fd;
            best_prio = prio;
            snprintf(best_path, sizeof(best_path), "%s", path);
        } else {
            close(fd);
        }
    }
    closedir(d);

    if (best_fd >= 0) {
        snprintf(chosen_path, chosen_cap, "%s", best_path);
        probe_abs_ranges(best_fd, st);
    }
    return best_fd;
}

static void close_phys_pwrkey_evdevs(struct fod_bridge_state *st)
{
    if (!st) return;
    for (int i = 0; i < DIJUN_FOD_MAX_PWRKEY_FDS; ++i) {
        if (st->pwrkey_fds[i] >= 0) {
            close(st->pwrkey_fds[i]);
            st->pwrkey_fds[i] = -1;
        }
    }
    st->pwrkey_cnt = 0;
}

static void open_phys_pwrkey_evdevs(struct fod_bridge_state *st)
{
    if (!st) return;
    close_phys_pwrkey_evdevs(st);

    if (st->cfg.pwrkey_evdev_override && st->cfg.pwrkey_evdev_override[0]) {
        int flags = O_RDONLY | O_CLOEXEC;
        if (!st->cfg.read_stream_until_eof) {
            flags |= O_NONBLOCK;
        }
        int fd = open(st->cfg.pwrkey_evdev_override, flags);
        if (fd >= 0) {
            st->pwrkey_fds[0] = fd;
            st->pwrkey_cnt = 1;
        }
        return;
    }
    if (st->cfg.read_stream_until_eof) {
        return;
    }
    DIR *d = opendir("/dev/input");
    if (!d) {
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL && st->pwrkey_cnt < DIJUN_FOD_MAX_PWRKEY_FDS) {
        if (!fod_is_strict_event_name(de->d_name)) {
            continue;
        }
        char path[128];
        int pn = snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) {
            continue;
        }
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            continue;
        }
        struct stat fst;
        struct input_id id;
        memset(&id, 0, sizeof(id));
        char name[128];
        memset(name, 0, sizeof(name));
        unsigned char key_bits[(KEY_MAX + 7) / 8];
        memset(key_bits, 0, sizeof(key_bits));
        bool ok = (fstat(fd, &fst) == 0 && S_ISCHR(fst.st_mode) &&
                   ioctl(fd, EVIOCGID, &id) == 0 &&
                   ioctl(fd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
                   touchscreen_name_priority(name) == 0 &&
                   dijun_fod_evdev_id_allowed(&id, name) &&
                   fod_sysfs_evdev_is_physical_or_xm_touch(de->d_name, &id, name, fd, false) &&
                   ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(key_bits)), key_bits) >= 0 &&
                   ((key_bits[KEY_POWER / 8] & (1u << (KEY_POWER % 8))) != 0u));
        if (ok) {
            st->pwrkey_fds[st->pwrkey_cnt++] = fd;
            fod_diag_log(&st->cfg, "attached_phys_pwrkey evdev=%s name=%s", path, name);
        } else {
            close(fd);
        }
    }
    closedir(d);
}

static void drain_phys_pwrkey_fd(struct fod_bridge_state *st, int fd, bool read_until_eof)
{
    if (!st || fd < 0) return;
    struct input_event evs[16];
    for (;;) {
        ssize_t r = read(fd, evs, sizeof(evs));
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) {
            break;
        }
        size_t cnt = (size_t)r / sizeof(struct input_event);
        for (size_t i = 0; i < cnt; ++i) {
            if (evs[i].type == EV_KEY && evs[i].code == KEY_POWER &&
                (evs[i].value == 0 || evs[i].value == 1)) {
                bool ts_nz = false;
                uint64_t ev_ms = input_event_time_ms(&evs[i], &ts_nz);
                uint64_t now_ms = (read_until_eof && ts_nz) ? ev_ms : fod_mono_ms();
                st->has_phys_pwrkey = true;
                st->last_phys_pwrkey_ms = now_ms;
            }
        }
        if (!read_until_eof) {
            break;
        }
    }
}

#ifndef DIJUN_FOD_BRIDGE_HOST_LIB
static void sleep_ms_capped_for_wakeup(const struct fod_bridge_state *st, int default_ms)
{
    int ms = default_ms;
    if (st && st->pending_wakeup && !st->cfg.read_stream_until_eof) {
        uint64_t now_s = fod_mono_ms();
        if (now_s >= st->pending_wakeup_due_ms) {
            ms = 1;
        } else {
            uint64_t rem = st->pending_wakeup_due_ms - now_s;
            int cap = (rem < 50ULL) ? (int)rem : 50;
            if (cap < 1) cap = 1;
            if (cap < ms) ms = cap;
        }
    }
    if (ms < 1) ms = 1;
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv)
{
    struct fod_bridge_state st;
    memset(&st, 0, sizeof(st));
    st.uinput_fd             = -1;
    for (int pi = 0; pi < DIJUN_FOD_MAX_PWRKEY_FDS; ++pi) {
        st.pwrkey_fds[pi] = -1;
    }
    st.last_xm_fod_en        = -1;
    st.last_screen_on        = -1;
    st.last_touch_raw_resets = -1;
    st.debounce_slot         = -1;
    st.debounce_tid          = -1;
    st.wait_lift_slot        = -1;
    st.wait_lift_tid         = -1;
    st.active_press_slot     = -1;
    st.active_press_tid      = -1;
    st.last_delay_ms         = DIJUN_FP_FINGERDOWN_DELAY_DEFAULT_MS;
    dijun_fod_haptic_init(&st.haptic);
    dijun_fod_haptic_guard_init(&st.haptic_guard);
    st.cfg.sock_name         = DIJUN_FP_SOCK_NAME;
    st.cfg.diag_path         = DIJUN_FOD_DIAG_LOG;
    st.cfg.fp_mode_conf_path = DIJUN_FP_MODE_CONF_DEFAULT;
    st.cfg.haptics_profile_conf_path = DIJUN_FOD_HAPTICS_PROFILE_DEFAULT;
    st.cfg.haptics_overlay_conf_path = DIJUN_FOD_HAPTICS_OVERLAY_DEFAULT;
    st.cfg.battery_cap_path  = DIJUN_FP_BAT_CAPACITY_DEFAULT;
    st.cfg.backlight_path    = DIJUN_FOD_BACKLIGHT_DEFAULT;
    st.cfg.touch_aod_state_path = DIJUN_FOD_TOUCH_AOD_STATE_DEF;
    st.cfg.lock_file_path    = DIJUN_FOD_LOCK_FILE_DEFAULT;
    st.cfg.fod_cx            = DIJUN_FOD_DEFAULT_CX;
    st.cfg.fod_cy            = DIJUN_FOD_DEFAULT_CY;
    st.cfg.fod_ui_cy         = DIJUN_FOD_DEFAULT_UI_CY;
    st.cfg.fod_radius        = DIJUN_FOD_DEFAULT_RADIUS;
    st.cfg.screen_w          = DIJUN_FOD_SCREEN_W;
    st.cfg.screen_h          = DIJUN_FOD_SCREEN_H;

    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "--evdev=", 8) == 0) {
            st.cfg.evdev_override = argv[i] + 8;
        } else if (strncmp(argv[i], "--haptics-evdev=", 16) == 0) {
            st.cfg.haptics_evdev_override = argv[i] + 16;
        } else if (strncmp(argv[i], "--xiaomi-touch=", 15) == 0) {
            st.cfg.xiaomi_touch_override = argv[i] + 15;
        } else if (strncmp(argv[i], "--fod-press-sysfs=", 18) == 0) {
            st.cfg.fod_press_sysfs_override = argv[i] + 18;
        } else if (strncmp(argv[i], "--uinput=", 9) == 0) {
            st.cfg.uinput_override = argv[i] + 9;
        } else if (strncmp(argv[i], "--fp-mode-conf=", 15) == 0) {
            st.cfg.fp_mode_conf_path = argv[i] + 15;
        } else if (strncmp(argv[i], "--haptics-profile-conf=", 23) == 0) {
            st.cfg.haptics_profile_conf_path = argv[i] + 23;
        } else if (strncmp(argv[i], "--haptics-overlay-conf=", 23) == 0) {
            st.cfg.haptics_overlay_conf_path = argv[i] + 23;
        } else if (strncmp(argv[i], "--battery-cap=", 14) == 0) {
            st.cfg.battery_cap_path = argv[i] + 14;
        } else if (strncmp(argv[i], "--backlight=", 12) == 0) {
            st.cfg.backlight_path = argv[i] + 12;
        } else if (strncmp(argv[i], "--sysfs-root=", 13) == 0) {
            st.cfg.sysfs_root = argv[i] + 13;
        } else if (strncmp(argv[i], "--pwrkey-evdev=", 15) == 0) {
            st.cfg.pwrkey_evdev_override = argv[i] + 15;
        } else if (strncmp(argv[i], "--touch-aod-state=", 18) == 0) {
            st.cfg.touch_aod_state_path = argv[i] + 18;
        } else if (strncmp(argv[i], "--sock-dir=", 11) == 0) {
            st.cfg.sock_dir_override = argv[i] + 11;
        } else if (strncmp(argv[i], "--sock-name=", 12) == 0) {
            st.cfg.sock_name = argv[i] + 12;
        } else if (strncmp(argv[i], "--diag=", 7) == 0) {
            st.cfg.diag_path = argv[i] + 7;
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            st.cfg.ready_file_path = argv[i] + 13;
        } else if (strncmp(argv[i], "--lock-file=", 12) == 0) {
            st.cfg.lock_file_path = argv[i] + 12;
        } else if (strncmp(argv[i], "--cx=", 5) == 0) {
            st.cfg.fod_cx = atoi(argv[i] + 5);
        } else if (strncmp(argv[i], "--cy=", 5) == 0) {
            st.cfg.fod_cy = atoi(argv[i] + 5);
        } else if (strncmp(argv[i], "--ui-cy=", 8) == 0) {
            st.cfg.fod_ui_cy = atoi(argv[i] + 8);
        } else if (strncmp(argv[i], "--radius=", 9) == 0) {
            st.cfg.fod_radius = atoi(argv[i] + 9);
        } else if (strcmp(argv[i], "--once-eof") == 0) {
            st.cfg.read_stream_until_eof = true;
        } else if (strncmp(argv[i], "--self-test-match=", 18) == 0) {
            const char *cand = argv[i] + 18;
            int p = touchscreen_name_priority(cand);
            int32_t sx = scale_coord(72000, 0, 143999, DIJUN_FOD_SCREEN_W);
            int32_t sy = scale_coord(250200, 0, 319999, DIJUN_FOD_SCREEN_H);
            bool in_zone = point_in_fod_zone(&st.cfg, sx, sy);
            printf("match_prio=%d subpx=(%d,%d) in_fod=%d\n", p, sx, sy, in_zone ? 1 : 0);
            return (p > 0 && in_zone) ? 0 : 1;
        }
    }

    signal(SIGINT, on_term_signal);
    signal(SIGTERM, on_term_signal);
    signal(SIGPIPE, SIG_IGN);

    int lock_fd = -1;
    if (!st.cfg.read_stream_until_eof && st.cfg.lock_file_path && st.cfg.lock_file_path[0]) {
        lock_fd = open(st.cfg.lock_file_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
        if (lock_fd >= 0) {
            struct stat lst;
            if (fstat(lock_fd, &lst) != 0 || !S_ISREG(lst.st_mode)) {
                close(lock_fd);
                lock_fd = -1;
            }
        }
        if (lock_fd >= 0) {
            if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
                int lerr = errno;
                fod_diag_log(&st.cfg, "duplicate_instance_suppressed lock=%s errno=%d",
                             st.cfg.lock_file_path, lerr);
                close(lock_fd);
                return 0;
            }
            char pid_line[32];
            int pn = snprintf(pid_line, sizeof(pid_line), "%ld\n", (long)getpid());
            if (pn > 0) {
                (void)ftruncate(lock_fd, 0);
                ssize_t pwr = write(lock_fd, pid_line, (size_t)pn);
                (void)pwr;
            }
        }
    }

    fod_diag_log(&st.cfg, "startup cx=%d phys_cy=%d ui_cy=%d r=%d w=%d h=%d",
                 st.cfg.fod_cx, st.cfg.fod_cy, st.cfg.fod_ui_cy, st.cfg.fod_radius,
                 st.cfg.screen_w, st.cfg.screen_h);
    (void)ensure_fod_uinput(&st);
    open_phys_pwrkey_evdevs(&st);
    if (st.cfg.read_stream_until_eof && st.pwrkey_cnt > 0 && st.pwrkey_fds[0] >= 0) {
        drain_phys_pwrkey_fd(&st, st.pwrkey_fds[0], true);
        close_phys_pwrkey_evdevs(&st);
    }
    sync_xiaomi_touch_fod_lpwg(&st, true, "startup");
    if (st.cfg.ready_file_path && st.cfg.ready_file_path[0]) {
        int rfd = open(st.cfg.ready_file_path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
        if (rfd >= 0) {
            struct stat rst;
            if (fstat(rfd, &rst) == 0 && S_ISREG(rst.st_mode)) {
                (void)ftruncate(rfd, 0);
                static const char kReadyMsg[] = "ready=1\n";
                ssize_t wr = write(rfd, kReadyMsg, sizeof(kReadyMsg) - 1u);
                (void)wr;
            }
            close(rfd);
        }
    }

    while (!g_stop_req) {
        char dev_path[128];
        dev_path[0] = '\0';
        int fd = open_touch_evdev(&st, dev_path, sizeof(dev_path));
        if (fd < 0) {
            if (st.cfg.read_stream_until_eof) {
                release_safe_cs40l26_haptic(&st);
                close_phys_pwrkey_evdevs(&st);
                close_fod_uinput(&st);
                if (lock_fd >= 0) close(lock_fd);
                return 1;
            }
            sync_xiaomi_touch_fod_lpwg(&st, false, NULL);
            flush_pending_wakeup(&st);
            sleep_ms_capped_for_wakeup(&st, 250);
            continue;
        }
        bool is_reattach = (st.evdev_attach_cnt > 0u);
        st.evdev_attach_cnt++;
        fod_diag_log(&st.cfg, "attached evdev=%s x=[%d..%d] y=[%d..%d] reattach=%d",
                     dev_path, st.abs_x_min, st.abs_x_max, st.abs_y_min, st.abs_y_max,
                     is_reattach ? 1 : 0);
        if (is_reattach) {
            sync_xiaomi_touch_fod_lpwg(&st, true, "evdev_reattach");
        }

        while (!g_stop_req) {
            if (!st.cfg.read_stream_until_eof && st.haptic_guard.await_finger_lift_after_op_end) {
                if (!dijun_fod_haptic_guard_update_lift(&st.haptic_guard,
                                                        fod_all_phys_slots_clear(&st),
                                                        fod_mono_ms())) {
                    st.wait_lift_before_rearm = false;
                    st.wait_lift_slot = -1;
                    st.wait_lift_tid  = -1;
                }
            }
            if (!st.cfg.read_stream_until_eof && st.up_glitch.pending) {
                int32_t u_bri = -1;
                bool u_drm = false;
                int u_pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st.cfg),
                                                             st.cfg.backlight_path, &u_bri, &u_drm);
                bool u_scr_on = !(u_pwr == DIJUN_FOD_DISP_OFF || u_pwr == DIJUN_FOD_DISP_DOZE);
                flush_pending_up_glitch(&st, u_scr_on, u_scr_on,
                                        u_scr_on ? "poll_screen_on" : "poll_timeout");
            }
            flush_pending_fod_down(&st);
            sync_xiaomi_touch_fod_lpwg(&st, false, NULL);
            flush_pending_wakeup(&st);
            if (!st.cfg.read_stream_until_eof) {
                int poll_ms = 250;
                uint64_t now_p = fod_mono_ms();
                if (st.up_glitch.pending) {
                    if (now_p >= st.up_glitch.due_ms || now_p < st.up_glitch.since_ms) {
                        poll_ms = 1;
                    } else {
                        uint64_t rem_ug = st.up_glitch.due_ms - now_p;
                        if (rem_ug < (uint64_t)poll_ms) poll_ms = (int)rem_ug;
                        if (poll_ms < 1) poll_ms = 1;
                    }
                }
                if (st.haptic_guard.await_finger_lift_after_op_end &&
                    st.haptic_guard.lift_clear_tracking) {
                    uint64_t elapsed_l = (now_p >= st.haptic_guard.lift_clear_since_ms)
                                             ? (now_p - st.haptic_guard.lift_clear_since_ms)
                                             : 0ULL;
                    if (elapsed_l >= DIJUN_FOD_OP_END_LIFT_HOLD_MS) {
                        poll_ms = 1;
                    } else {
                        uint64_t rem_l = DIJUN_FOD_OP_END_LIFT_HOLD_MS - elapsed_l;
                        if (rem_l < (uint64_t)poll_ms) poll_ms = (int)rem_l;
                        if (poll_ms < 1) poll_ms = 1;
                    }
                }
                if (st.debounce.pending && st.last_delay_ms > 0) {
                    uint64_t elapsed_p = (now_p >= st.debounce.since_ms) ? (now_p - st.debounce.since_ms) : 0ULL;
                    if (elapsed_p >= (uint64_t)st.last_delay_ms) {
                        poll_ms = 1;
                    } else {
                        uint64_t rem_p = (uint64_t)st.last_delay_ms - elapsed_p;
                        if (rem_p < (uint64_t)poll_ms) poll_ms = (int)rem_p;
                        if (poll_ms < 1) poll_ms = 1;
                    }
                }
                if (st.pending_wakeup) {
                    if (now_p >= st.pending_wakeup_due_ms) {
                        poll_ms = 1;
                    } else {
                        uint64_t rem_w = st.pending_wakeup_due_ms - now_p;
                        int cap_w = (rem_w < 50ULL) ? (int)rem_w : 50;
                        if (cap_w < 1) cap_w = 1;
                        if (cap_w < poll_ms) poll_ms = cap_w;
                    }
                }
                if (st.lpwg_op_end_defer_ms != 0ULL && st.last_screen_on == 1) {
                    if (poll_ms > 100) poll_ms = 100;
                }
                int pfd_src_idx[1 + DIJUN_FOD_MAX_PWRKEY_FDS];
                struct pollfd pfds[1 + DIJUN_FOD_MAX_PWRKEY_FDS];
                nfds_t npfds = 1;
                pfds[0].fd = fd;
                pfds[0].events = POLLIN;
                pfds[0].revents = 0;
                pfd_src_idx[0] = -1;
                for (int pi = 0; pi < st.pwrkey_cnt && pi < DIJUN_FOD_MAX_PWRKEY_FDS; ++pi) {
                    if (st.pwrkey_fds[pi] >= 0) {
                        pfds[npfds].fd = st.pwrkey_fds[pi];
                        pfds[npfds].events = POLLIN;
                        pfds[npfds].revents = 0;
                        pfd_src_idx[npfds] = pi;
                        npfds++;
                    }
                }
                int prc = poll(pfds, npfds, poll_ms);
                if (prc == 0) {
                    continue;
                }
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                for (nfds_t pk = 1; pk < npfds; ++pk) {
                    if ((pfds[pk].revents & POLLIN) != 0) {
                        drain_phys_pwrkey_fd(&st, pfds[pk].fd, false);
                        flush_pending_wakeup(&st);
                    }
                    if ((pfds[pk].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                        int src_i = pfd_src_idx[pk];
                        if (src_i >= 0 && src_i < DIJUN_FOD_MAX_PWRKEY_FDS && st.pwrkey_fds[src_i] >= 0) {
                            close(st.pwrkey_fds[src_i]);
                            st.pwrkey_fds[src_i] = -1;
                        }
                    }
                }
                if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    break;
                }
                if ((pfds[0].revents & POLLIN) == 0) {
                    continue;
                }
            }

            struct input_event evs[32];
            ssize_t r = read(fd, evs, sizeof(evs));
            if (r < 0) {
                if (errno == EINTR || errno == EAGAIN) {
                    continue;
                }
                break;
            }
            if (r == 0) {
                if (st.cfg.read_stream_until_eof) {
                    flush_pending_up_glitch(&st, true, false, "eof");
                    flush_pending_fod_down(&st);
                    flush_pending_wakeup(&st);
                    if (st.host_fod_press_armed || st.pending_kernel_fod_up) {
                        release_kernel_fod_slot9_if_safe(&st, false, true, false, "eof_cleanup");
                    }
                    close(fd);
                    release_safe_cs40l26_haptic(&st);
                    close_phys_pwrkey_evdevs(&st);
                    close_fod_uinput(&st);
                    if (lock_fd >= 0) close(lock_fd);
                    return 0;
                }
                break;
            }
            size_t cnt = (size_t)r / sizeof(struct input_event);
            for (size_t i = 0; i < cnt; ++i) {
                handle_input_event(&st, &evs[i]);
            }
        }
        close(fd);
        if (st.cfg.read_stream_until_eof) {
            break;
        }
        /* Reset transient touch state on evdev disconnect so FOD never latches down */
        bool had_slot9_active = st.slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
        for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
            st.slots[i].active = false;
            st.slots[i].tracking_id = -1;
        }
        st.cur_slot = 0;
        st.cur_slot_ignored = false;
        st.seen_mt_protocol = false;
        st.single_touch_down = false;
        st.fod_btn_info_down = false;
        st.debounce.pending = false;
        st.debounce.since_ms = 0ULL;
        st.debounce_slot = -1;
        st.debounce_tid = -1;
        st.wait_lift_before_rearm = false;
        st.wait_lift_slot = -1;
        st.wait_lift_tid = -1;
        st.haptic_guard.await_finger_lift_after_op_end = false;
        st.haptic_guard.lift_clear_tracking = false;
        st.haptic_guard.lift_clear_since_ms = 0ULL;
        st.active_press_slot = -1;
        st.active_press_tid = -1;
        bool had_from_lpwg = st.fod_pressed_from_lpwg_slot;
        st.up_glitch.pending       = false;
        st.up_glitch.since_ms      = 0ULL;
        st.up_glitch.due_ms        = 0ULL;
        st.up_glitch.was_from_lpwg = false;
        st.up_glitch_redeliver_on_merge = false;
        st.fod_pressed_from_lpwg_slot = false;
        st.lpwg_screen_on_since_ms = 0ULL;
        st.lpwg_op_end_defer_ms = 0ULL;
        if (st.fod_pressed) {
            st.fod_pressed = false;
            if (send_touch_event_to_fp_ex(&st.cfg, false, st.last_fod_x, st.last_fod_y,
                                          had_from_lpwg) == 0) {
                st.sent_ups++;
            }
        }
        if (st.host_fod_press_armed || st.pending_kernel_fod_up || had_slot9_active) {
            release_kernel_fod_slot9_if_safe(&st, false, true, false, "evdev_disconnect");
        }
        flush_pending_wakeup(&st);
        sleep_ms_capped_for_wakeup(&st, 250);
    }
    flush_pending_up_glitch(&st, true, false, "daemon_exit");
    if (st.host_fod_press_armed || st.pending_kernel_fod_up) {
        release_kernel_fod_slot9_if_safe(&st, false, true, false, "daemon_exit");
    }
    release_safe_cs40l26_haptic(&st);
    close_phys_pwrkey_evdevs(&st);
    close_fod_uinput(&st);
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    return 0;
}
#endif
