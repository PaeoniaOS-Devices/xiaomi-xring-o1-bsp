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
 *       * blind_unlock=1 && SOC >= 15%: BRI=0 press triggers safe 12ms CS40L26A Bank-0
 *         RAM[5] micro-vibration (FF_PERIODIC + FF_CUSTOM only, gain <= 64%) and dispatches
 *         ultrasonic capture.
 *       * blind_unlock=0 || SOC < 15%: BRI=0 touch completely suppressed (zero scan power).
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
#define DIJUN_CS40L26_GAIN_CAP        0x4000u /* <= 64% VBST safety ceiling */
#define DIJUN_CS40L26_BANK0_RAM_CLICK 5       /* RAM[5]: 13ms crisp active-braked click (28% VBST) */
#define DIJUN_FOD_WAKE_COOLDOWN_MS    400ULL
#define DIJUN_FOD_WAKE_WINDOW_MS      10000ULL
#define DIJUN_FOD_WAKE_MAX_WINDOW     8u
#define DIJUN_FOD_WAKE_LOCKOUT_MS     15000ULL
#define DIJUN_FOD_PHYS_PWRKEY_GUARD_MS  1500ULL
#define DIJUN_FOD_LPWG_HANDOFF_GRACE_MS 2000ULL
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
    bool    ev_stream_has_ts;
    uint64_t cur_ev_ms;
    int32_t last_delay_ms;
    int32_t last_xm_fod_en;
    int32_t last_screen_on;
    int64_t last_touch_raw_resets;
    uint32_t evdev_attach_cnt;
    uint64_t last_xm_sync_ms;
    uint32_t last_enrolled_cnt;
    bool    last_active_op;
    bool    last_enroll_op;
    struct dijun_fod_haptic_ctx haptic;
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

static int fod_diag_write_v(const char *diag_path, const char *fmt, va_list ap)
{
    if (!diag_path || !diag_path[0] || !fmt) {
        return -EINVAL;
    }
    int fd = open(diag_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    /* Ensure world-readable 0644 for non-privileged shell diagnostics (self-heals legacy 0640
     * or umask-restricted files without following symlinks and without calling fchmod). */
    if ((st.st_mode & 0777) != 0644) {
        struct stat lst;
        if (lstat(diag_path, &lst) == 0 && S_ISREG(lst.st_mode) &&
            lst.st_dev == st.st_dev && lst.st_ino == st.st_ino) {
            (void)chmod(diag_path, 0644);
        }
    }
    if (st.st_size >= 256 * 1024) {
        close(fd);
        return -EFBIG;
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
                if (v >= 1 && v <= 80) out_conf->low_bat_cutoff_pct = v;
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
        return haptic_ms;
    }
    if (!active_op) {
        return 0;
    }
    if (enroll_op && haptic_on_enroll_touch == 0) {
        /* Suppress bridge touch haptic during screen-on enroll so framework vibrator_agent
         * (triggered by OnTip 10002/10003/10005) produces a single crisp vibration. */
        return 0;
    }
    return haptic_ms;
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
    /* Screen OFF (BRI == 0): gate by blind_unlock=1 AND SOC >= low_bat_cutoff_pct */
    if (!mc || !mc->blind_unlock) {
        return false;
    }
    int32_t soc = -1;
    if (bat_cap_path && bat_cap_path[0] && fod_read_int_file(bat_cap_path, &soc) == 0) {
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

int dijun_fod_build_safe_cs40l26_effect(int32_t duration_ms,
                                        struct ff_effect *out_eff,
                                        int16_t custom_data[2])
{
    if (!out_eff || !custom_data) {
        return -EINVAL;
    }
    int32_t dur = duration_ms;
    if (dur <= 0) dur = DIJUN_FP_HAPTIC_DEFAULT_MS;
    if (dur < 5)  dur = 5;
    if (dur > 30) dur = 30;

    memset(out_eff, 0, sizeof(*out_eff));
    custom_data[0] = 0x0000; /* Bank-0 RAM bank */
    custom_data[1] = DIJUN_CS40L26_BANK0_RAM_CLICK; /* RAM[5]: 13ms crisp active-braked click */

    out_eff->type                   = FF_PERIODIC;
    out_eff->id                     = -1;
    out_eff->replay.length          = (uint16_t)dur;
    out_eff->replay.delay           = 0u;
    out_eff->u.periodic.waveform    = FF_CUSTOM;
    out_eff->u.periodic.magnitude   = (int16_t)DIJUN_CS40L26_GAIN_CAP;
    out_eff->u.periodic.custom_len  = 2u;
    out_eff->u.periodic.custom_data = custom_data;
    return 0;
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

int dijun_fod_haptic_trigger_with_ops(struct dijun_fod_haptic_ctx *ctx,
                                      const struct dijun_fod_haptic_ops *ops,
                                      int32_t duration_ms)
{
    if (!ctx || !ops || !ops->open_fn || !ops->ioctl_sff_fn || !ops->write_fn) {
        return -EINVAL;
    }
    if (duration_ms <= 0) {
        return 0;
    }
    struct ff_effect eff;
    int16_t custom_data[2];
    int brc = dijun_fod_build_safe_cs40l26_effect(duration_ms, &eff, custom_data);
    if (brc != 0) {
        return brc;
    }
    const int32_t clamped_ms = (int32_t)eff.replay.length;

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

    if (!ctx->uploaded || ctx->uploaded_ms != clamped_ms) {
        if (ctx->uploaded && ctx->effect_id >= 0) {
            eff.id = ctx->effect_id;
            errno = 0;
            if (ops->ioctl_sff_fn(ops->user_ctx, ctx->fd, &eff) == 0 && eff.id >= 0) {
                ctx->effect_id   = eff.id;
                ctx->uploaded_ms = clamped_ms;
                ctx->uploaded    = true;
            } else {
                int uerr = (errno != 0) ? errno : EIO;
                if (uerr != EBADF && ops->ioctl_rmff_fn) {
                    (void)ops->ioctl_rmff_fn(ops->user_ctx, ctx->fd, ctx->effect_id);
                }
                ctx->effect_id   = -1;
                ctx->uploaded    = false;
                ctx->uploaded_ms = 0;
                if (uerr == EBADF) {
                    ctx->fd = -1;
                    return -uerr;
                }
                if (uerr == ENODEV || uerr == EIO || uerr == ENXIO) {
                    dijun_fod_haptic_release_with_ops(ctx, ops);
                    return -uerr;
                }
            }
        }
        if (!ctx->uploaded) {
            (void)dijun_fod_build_safe_cs40l26_effect(duration_ms, &eff, custom_data);
            eff.id = -1;
            errno = 0;
            if (ops->ioctl_sff_fn(ops->user_ctx, ctx->fd, &eff) != 0 || eff.id < 0) {
                int serr = (errno != 0) ? errno : EIO;
                if (serr == EBADF) {
                    dijun_fod_haptic_init(ctx);
                } else if (serr == ENODEV || serr == EIO || serr == ENXIO) {
                    dijun_fod_haptic_release_with_ops(ctx, ops);
                }
                return -serr;
            }
            ctx->effect_id   = eff.id;
            ctx->uploaded_ms = clamped_ms;
            ctx->uploaded    = true;
        }
    }

    /* Persist Bank-0 RAM effect across presses: NEVER remove effect right after write(EV_FF). */
    struct input_event play;
    memset(&play, 0, sizeof(play));
    play.type  = EV_FF;
    play.code  = (uint16_t)ctx->effect_id;
    play.value = 1;
    errno = 0;
    ssize_t wr = ops->write_fn(ops->user_ctx, ctx->fd, &play, sizeof(play));
    if (wr != (ssize_t)sizeof(play)) {
        int werr = (errno != 0) ? errno : EIO;
        if (werr != EAGAIN && werr != EINTR) {
            dijun_fod_haptic_release_with_ops(ctx, ops);
        }
        return -werr;
    }
    return 0;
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

static int sys_haptic_open(void *user_ctx)
{
    const struct fod_bridge_cfg *cfg = (const struct fod_bridge_cfg *)user_ctx;
    if (cfg && cfg->haptics_evdev_override && cfg->haptics_evdev_override[0]) {
        return open(cfg->haptics_evdev_override, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    }
    DIR *d = opendir("/dev/input");
    if (!d) {
        return -1;
    }
    int fd = -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!fod_is_strict_event_name(de->d_name)) continue;
        char path[128];
        int pn = snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) continue;
        int cfd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (cfd < 0) continue;
        struct stat fst;
        struct input_id id;
        memset(&id, 0, sizeof(id));
        char name[128];
        memset(name, 0, sizeof(name));
        if (fstat(cfd, &fst) == 0 && S_ISCHR(fst.st_mode) &&
            ioctl(cfd, EVIOCGID, &id) == 0 &&
            ioctl(cfd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
            dijun_fod_evdev_id_allowed(&id, name) &&
            fod_sysfs_evdev_is_physical_or_xm_touch(de->d_name, &id, name, cfd, false) &&
            contains_icase(name, "cs40l26")) {
            fd = cfd;
            break;
        }
        close(cfd);
    }
    closedir(d);
    if (fd < 0) {
        errno = ENODEV;
    }
    return fd;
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

static void trigger_safe_cs40l26_haptic(struct fod_bridge_state *st, int32_t duration_ms)
{
    if (!st || duration_ms <= 0) {
        return;
    }
    struct dijun_fod_haptic_ops ops = make_sys_haptic_ops(&st->cfg);
    int rc = dijun_fod_haptic_trigger_with_ops(&st->haptic, &ops, duration_ms);
    if (rc != 0 && rc != -ENODEV) {
        fod_diag_log(&st->cfg, "cs40l26_haptic_err dur=%d rc=%d", duration_ms, rc);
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

static int send_touch_event_to_fp(const struct fod_bridge_cfg *cfg,
                                  bool is_down, int32_t raw_x, int32_t raw_y);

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
        st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active = false;
        st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].tracking_id = -1;
        st->kernel_fod_ups_sent++;
        /* Never clear wait_lift_before_rearm while screen is OFF/AOD or while BTN_INFO /
         * single-touch / normal slots remain held; only clear on screen-ON empty touch state. */
        if (screen_is_on && !st->fod_btn_info_down && !st->single_touch_down) {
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

    /* R3.1-E1 Fix 1 + R3.5.5-F2 Fix 1d: When active_op transitions 1 -> 0 (auth/enroll ended),
     * immediately emit paired UP to fp bridge if pressed, and ALWAYS release kernel slot 9 via
     * 0x81 (with multi-touch deferral if normal slots 0..8 are still down) even when the FOD
     * press originated from hardware LPWG slot 9 or Sidecar 0x80 (host_fod_press_armed == false). */
    if (prev_active_op && !st->last_active_op) {
        bool was_fod_pressed = st->fod_pressed;
        if (was_fod_pressed) {
            st->fod_pressed = false;
            st->fod_pressed_from_lpwg_slot = false;
            st->lpwg_screen_on_since_ms = 0ULL;
            st->wait_lift_before_rearm = true;
            st->wait_lift_slot = st->active_press_slot;
            st->wait_lift_tid  = st->active_press_tid;
            if (send_touch_event_to_fp(&st->cfg, false, st->last_fod_x, st->last_fod_y) == 0) {
                st->sent_ups++;
            }
            fod_diag_log(&st->cfg, "fod_paired_up_on_op_end xy=(%d,%d)", st->last_fod_x, st->last_fod_y);
        }
        bool slot9_act = st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
        bool sysfs_hi = fod_can_read_press_sysfs(&st->cfg) &&
                        (read_fod_press_status_char(&st->cfg) == '1');
        if (dijun_fod_should_release_kernel_slot9(true, false, cur_screen_on == 1,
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
    if (!prev_active_op && st->last_active_op && st->fod_pressed) {
        int rrc = send_touch_event_to_fp(&st->cfg, true, st->last_fod_x, st->last_fod_y);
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
        fod_diag_log(&st->cfg, "fod_held_finger_redeliver_on_op_start xy=(%d,%d) rc=%d",
                     st->last_fod_x, st->last_fod_y, rrc);
    }

    /* R3.5.5-F2 Fix 1d periodic sweep: flush deferred kernel slot 9 UP or recover screen-on
     * orphan slot 9 / fod_press_status=='1' even when no further evdev frames arrive. */
    if (!((st->last_active_op || st->last_enroll_op) && st->fod_pressed)) {
        bool any_norm = fod_has_active_normal_slot(st);
        if (st->pending_kernel_fod_up && !any_norm && !st->fod_pressed) {
            release_kernel_fod_slot9_if_safe(st, false, false, cur_screen_on == 1, "poll_pending_flush");
        } else if (cur_screen_on == 1 && !st->last_active_op && !st->last_enroll_op &&
                   !st->fod_pressed && !st->debounce.pending) {
            bool slot9_act = st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active;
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

    if (cur_screen_on >= 0) {
        st->last_screen_on = cur_screen_on;
    }
    if (cur_resets >= 0) {
        st->last_touch_raw_resets = cur_resets;
    }

    /* Enable Touch_Fod_Enable=1 when either screen-off blind unlock has enrolled templates
     * OR an active biometric session (e.g., first-time Enroll with enrolled==0) is running. */
    int32_t want_en = ((allow_blind && st->last_enrolled_cnt > 0u) || st->last_active_op) ? 1 : 0;
    bool eff_force = force || transition_force;
    if (!eff_force && st->last_xm_fod_en == want_en) {
        return;
    }
    int rc = dijun_fod_apply_xiaomi_touch_enable(st->cfg.xiaomi_touch_override, want_en != 0);
    if (rc == 0) {
        st->last_xm_fod_en = want_en;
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

static int send_touch_event_to_fp(const struct fod_bridge_cfg *cfg,
                                  bool is_down, int32_t raw_x, int32_t raw_y)
{
    int32_t pos_x = raw_x;
    int32_t pos_y = raw_y;
    normalize_to_phys_sensor(cfg, raw_x, raw_y, &pos_x, &pos_y);

    struct dijun_fp_touch_req req;
    memset(&req, 0, sizeof(req));
    req.is_down          = is_down ? 1u : 0u;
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
        fod_diag_log(cfg, "fod_touch_connect_fail down=%u rc=%d", req.is_down, fd);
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
    fod_diag_log(cfg, "fod_touch down=%u raw=(%d,%d) hal=(%d,%d) rc=%d completed=%u matched=%llu hbm=%u",
                 req.is_down, raw_x, raw_y, pos_x, pos_y, rc, resp.active_op_completed,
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
    if (st->wait_lift_before_rearm) {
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
     * bridge or mfp-daemon ISession. Keep last_screen_on/last_touch_raw_resets unconsumed. */
    if (dijun_fod_should_skip_screen_on_idle(bri, st->last_active_op, st->last_enroll_op)) {
        return;
    }
    /* R3.1-E1 Fix 2: Immediately arm/re-arm Touch_Fod_Enable=1 before press #1 whenever uncached
     * OR after SCREEN_OFF->SCREEN_ON, active_op 0->1, or touch_raw_resets increment (covering
     * both active biometric sessions and screen-off blind-unlock presses). */
    bool want_fod_en_now = (st->last_active_op || st->last_enroll_op) ||
                           (bri == 0 && st->last_enrolled_cnt > 0u);
    if (want_fod_en_now && (st->last_xm_fod_en != 1 || need_force_refresh)) {
        if (dijun_fod_apply_xiaomi_touch_enable(st->cfg.xiaomi_touch_override, true) == 0) {
            st->last_xm_fod_en = 1;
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
    int32_t eff_hms = dijun_fod_should_trigger_haptic(bri, st->last_active_op, st->last_enroll_op,
                                                      mc->haptic_ms, mc->haptic_on_enroll_touch);
    if (eff_hms > 0) {
        trigger_safe_cs40l26_haptic(st, eff_hms);
    } else if (bri != 0 && st->last_active_op && st->last_enroll_op &&
               mc->haptic_ms > 0 && mc->haptic_on_enroll_touch == 0) {
        fod_diag_log(&st->cfg, "fod_haptic_dedup enroll_op=1 haptic_on_enroll_touch=0");
    }
    st->fod_pressed = true;
    st->fod_pressed_from_lpwg_slot = from_lpwg_slot;
    st->pending_kernel_fod_up = false;
    st->lpwg_screen_on_since_ms = 0ULL;
    st->last_fod_x = hit_x;
    st->last_fod_y = hit_y;
    int touch_rc = send_touch_event_to_fp(&st->cfg, true, hit_x, hit_y);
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
    if (st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active) {
        int32_t q_bri = -1;
        bool q_drm = false;
        int q_pwr = dijun_fod_query_display_power_at(fod_effective_sysfs_root(&st->cfg),
                                                     st->cfg.backlight_path, &q_bri, &q_drm);
        screen_is_on = !(q_pwr == DIJUN_FOD_DISP_OFF || q_pwr == DIJUN_FOD_DISP_DOZE);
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

    if (any_in_fod && !st->fod_pressed) {
        /* If a genuinely distinct normal contact (slot 0..8, different slot or tracking_id,
         * with neither BTN_INFO nor single-touch held) arrives after a previous op_end on another
         * contact (e.g. LPWG slot 9 released via 0x81), unlock rearm cleanly while keeping
         * screen-off held-finger BTN_INFO / LPWG slot 9 suppressed until real lift! */
        if (st->wait_lift_before_rearm &&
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
        st->wait_lift_before_rearm = false;
        st->wait_lift_slot = -1;
        st->wait_lift_tid  = -1;
        if (st->debounce.pending) {
            uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                              ? st->cur_ev_ms
                              : fod_mono_ms();
            bool mono_ok = (now_ms >= st->debounce.since_ms);
            uint64_t held_ms = mono_ok ? (now_ms - st->debounce.since_ms) : 0ULL;
            int32_t armed_delay = (st->last_delay_ms > 0) ? st->last_delay_ms : 0;
            int32_t pend_x = st->debounce.x;
            int32_t pend_y = st->debounce.y;
            int32_t pend_slot = st->debounce_slot;
            int32_t pend_tid  = st->debounce_tid;
            bool pend_from_lpwg = (pend_slot == DIJUN_FOD_SYNTH_ECHO_SLOT);
            (void)dijun_fod_debounce_step(&st->debounce, false, 0, 0, now_ms, 0, NULL, NULL);
            st->debounce_slot = -1;
            st->debounce_tid  = -1;
            if (!st->fod_pressed && mono_ok && held_ms >= (uint64_t)armed_delay) {
                /* Stationary hold (or BTN_INFO press) lasted >= delay_ms before lift:
                 * commit paired DOWN now so the UP below completes a valid press. */
                struct dijun_fod_mode_conf mc;
                int32_t wakeup_delay_ms = DIJUN_FP_WAKEUP_FALLBACK_DELAY_DEFAULT_MS;
                (void)fod_parse_mode_conf_ex(st->cfg.fp_mode_conf_path, &mc, &wakeup_delay_ms);
                st->active_press_slot = pend_slot;
                st->active_press_tid  = pend_tid;
                commit_fod_finger_down(st, pend_x, pend_y, &mc, pend_from_lpwg, wakeup_delay_ms);
            } else {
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
        st->fod_pressed_from_lpwg_slot = false;
        st->lpwg_screen_on_since_ms = 0ULL;
        if (st->fod_pressed) {
            st->fod_pressed = false;
            if (send_touch_event_to_fp(&st->cfg, false, st->last_fod_x, st->last_fod_y) == 0) {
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
        }
    }

    /* R3.5.5-F2 Fix 1d per-frame guard: flush deferred kernel slot 9 release as soon as all
     * normal slots 0..8 lift, and self-heal orphan screen-on slot 9 contacts. */
    if ((st->last_active_op || st->last_enroll_op) && st->fod_pressed) {
        st->pending_kernel_fod_up = false;
    } else if (st->pending_kernel_fod_up && !any_normal_slot_active && !st->fod_pressed) {
        release_kernel_fod_slot9_if_safe(st, false, true, screen_is_on, "pending_after_lift");
    } else if (st->slots[DIJUN_FOD_SYNTH_ECHO_SLOT].active &&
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
    st.cfg.sock_name         = DIJUN_FP_SOCK_NAME;
    st.cfg.diag_path         = DIJUN_FOD_DIAG_LOG;
    st.cfg.fp_mode_conf_path = DIJUN_FP_MODE_CONF_DEFAULT;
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
            flush_pending_fod_down(&st);
            sync_xiaomi_touch_fod_lpwg(&st, false, NULL);
            flush_pending_wakeup(&st);
            if (!st.cfg.read_stream_until_eof) {
                int poll_ms = 250;
                uint64_t now_p = fod_mono_ms();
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
        st.active_press_slot = -1;
        st.active_press_tid = -1;
        st.fod_pressed_from_lpwg_slot = false;
        st.lpwg_screen_on_since_ms = 0ULL;
        if (st.fod_pressed) {
            st.fod_pressed = false;
            if (send_touch_event_to_fp(&st.cfg, false, st.last_fod_x, st.last_fod_y) == 0) {
                st.sent_ups++;
            }
        }
        if (st.host_fod_press_armed || st.pending_kernel_fod_up || had_slot9_active) {
            release_kernel_fod_slot9_if_safe(&st, false, true, false, "evdev_disconnect");
        }
        flush_pending_wakeup(&st);
        sleep_ms_capped_for_wakeup(&st, 250);
    }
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
