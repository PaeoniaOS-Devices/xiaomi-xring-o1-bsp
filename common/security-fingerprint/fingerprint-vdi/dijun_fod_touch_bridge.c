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

#define DIJUN_FOD_BRIDGE_TAG          "mod08-wsa-fod-touch-bridge-20261205"
#define DIJUN_FOD_LOCK_FILE_DEFAULT   "/data/vendor/dijun/fod_touch_bridge.lock"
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
#define DIJUN_FOD_DIAG_LOG            "/data/vendor/fingerprint_vdi_diag.log"
#define DIJUN_FOD_BACKLIGHT_DEFAULT   "/sys/class/backlight/panel0-backlight/brightness"
#define DIJUN_XM_TOUCH_DEV_DEFAULT    "/dev/xiaomi-touch"
#define DIJUN_XM_TOUCH_CMD_SET_CUR    0u
#define DIJUN_XM_TOUCH_MODE_FOD_EN    10u /* Xiaomi Touch_Fod_Enable = 10 (mode 6 unsupported in ko) */
#define DIJUN_XM_TOUCH_BTN_INFO       0x152 /* 338: THP screen-off FOD gesture key */
#define DIJUN_CS40L26_GAIN_CAP        0x4000u /* <= 64% VBST safety ceiling */
#define DIJUN_CS40L26_BANK0_RAM_CLICK 5       /* RAM[5]: 13ms crisp active-braked click (28% VBST) */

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
    const char *uinput_override;
    const char *sock_dir_override;
    const char *sock_name;
    const char *diag_path;
    const char *fp_mode_conf_path;
    const char *battery_cap_path;
    const char *backlight_path;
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
    struct fod_slot slots[DIJUN_FOD_MAX_SLOTS];
    bool    single_touch_down;
    bool    fod_btn_info_down;
    int32_t single_raw_x;
    int32_t single_raw_y;
    bool    fod_pressed;
    int32_t last_fod_x;
    int32_t last_fod_y;
    struct dijun_fod_debounce_state debounce;
    int32_t debounce_slot;
    int32_t debounce_tid;
    bool    ev_stream_has_ts;
    uint64_t cur_ev_ms;
    int32_t last_delay_ms;
    int32_t last_xm_fod_en;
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
    int fd = open(diag_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0640);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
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

int dijun_fod_parse_mode_conf(const char *conf_path, struct dijun_fod_mode_conf *out_conf)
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
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return 0;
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
        if (strncmp(de->d_name, "event", 5) != 0) continue;
        char path[128];
        int pn = snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
        if (pn <= 0 || (size_t)pn >= sizeof(path)) continue;
        int cfd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (cfd < 0) continue;
        char name[128];
        memset(name, 0, sizeof(name));
        if (ioctl(cfd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0 &&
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

static void sync_xiaomi_touch_fod_lpwg(struct fod_bridge_state *st, bool force)
{
    uint64_t now = fod_mono_ms();
    if (!force && st->last_xm_sync_ms != 0ULL && now >= st->last_xm_sync_ms &&
        (now - st->last_xm_sync_ms) < 500ULL) {
        return;
    }
    st->last_xm_sync_ms = now;

    bool allow_blind = dijun_fod_should_dispatch_touch(0, st->cfg.fp_mode_conf_path,
                                                       st->cfg.battery_cap_path, NULL);
    uint32_t enrolled = 0u;
    bool active_op = false;
    bool enroll_op = false;
    if (query_fp_hw_state(&st->cfg, &enrolled, &active_op, &enroll_op)) {
        st->last_enrolled_cnt = enrolled;
        st->last_active_op    = active_op;
        st->last_enroll_op    = enroll_op;
    }
    /* Enable Touch_Fod_Enable=1 when either screen-off blind unlock has enrolled templates
     * OR an active biometric session (e.g., first-time Enroll with enrolled==0) is running. */
    int32_t want_en = ((allow_blind && enrolled > 0u) || active_op) ? 1 : 0;
    if (!force && st->last_xm_fod_en == want_en) {
        return;
    }
    int rc = dijun_fod_apply_xiaomi_touch_enable(st->cfg.xiaomi_touch_override, want_en != 0);
    if (rc == 0) {
        st->last_xm_fod_en = want_en;
        fod_diag_log(&st->cfg, "xiaomi_touch Touch_Fod_Enable=%d enrolled=%u active_op=%d enroll_op=%d rc=0",
                     want_en, enrolled, active_op ? 1 : 0, enroll_op ? 1 : 0);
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
                  (ioctl(fd, UI_SET_KEYBIT, KEY_WAKEUP) == 0);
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
    int fd = ensure_fod_uinput(st);
    if (fd < 0) {
        return -ENOENT;
    }
    struct input_event evs[4];
    memset(evs, 0, sizeof(evs));
    evs[0].type = EV_KEY; evs[0].code = KEY_WAKEUP; evs[0].value = 1;
    evs[1].type = EV_SYN; evs[1].code = SYN_REPORT; evs[1].value = 0;
    evs[2].type = EV_KEY; evs[2].code = KEY_WAKEUP; evs[2].value = 0;
    evs[3].type = EV_SYN; evs[3].code = SYN_REPORT; evs[3].value = 0;
    ssize_t wr = write(fd, evs, sizeof(evs));
    if (wr == (ssize_t)sizeof(evs)) {
        st->wakeups_sent++;
        fod_diag_log(&st->cfg, "fod_blind_wakeup KEY_WAKEUP sent=%u", st->wakeups_sent);
        return 0;
    }
    return -EIO;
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
                                   const struct dijun_fod_mode_conf *mc)
{
    int32_t bri = -1;
    if (st->cfg.backlight_path && st->cfg.backlight_path[0]) {
        (void)fod_read_int_file(st->cfg.backlight_path, &bri);
    }
    if (!mode_conf_allows_dispatch(bri, mc, st->cfg.battery_cap_path)) {
        fod_diag_log(&st->cfg, "fod_suppressed_powersave bri=%d xy=(%d,%d)", bri, hit_x, hit_y);
        return;
    }
    if (bri != 0) {
        /* Always refresh active_op/enroll_op on a debounced screen-on FOD down so rapid
         * transitions (<250ms) into or out of enrollment never trigger stale/double haptics. */
        uint32_t enrolled = 0u;
        bool active_op = false;
        bool enroll_op = false;
        if (query_fp_hw_state(&st->cfg, &enrolled, &active_op, &enroll_op)) {
            st->last_enrolled_cnt = enrolled;
            st->last_active_op    = active_op;
            st->last_enroll_op    = enroll_op;
        } else {
            st->last_active_op = false;
            st->last_enroll_op = false;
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
    st->last_fod_x = hit_x;
    st->last_fod_y = hit_y;
    if (send_touch_event_to_fp(&st->cfg, true, hit_x, hit_y) == 0) {
        st->sent_downs++;
    }
    if (bri == 0) {
        (void)emit_screen_off_wakeup_key(st);
    }
}

static void flush_pending_fod_down(struct fod_bridge_state *st)
{
    if (!st || st->fod_pressed || !st->debounce.pending) {
        return;
    }
    struct dijun_fod_mode_conf mc;
    (void)dijun_fod_parse_mode_conf(st->cfg.fp_mode_conf_path, &mc);
    st->last_delay_ms = mc.fingerdown_delay_ms;
    uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                      ? st->cur_ev_ms
                      : fod_mono_ms();
    int32_t cx = st->debounce.x;
    int32_t cy = st->debounce.y;
    if (dijun_fod_debounce_step(&st->debounce, true, cx, cy, now_ms, mc.fingerdown_delay_ms, &cx, &cy)) {
        st->debounce_slot = -1;
        st->debounce_tid  = -1;
        commit_fod_finger_down(st, cx, cy, &mc);
    }
}

static void evaluate_fod_frame(struct fod_bridge_state *st)
{
    bool any_in_fod = false;
    int32_t hit_x = st->last_fod_x;
    int32_t hit_y = st->last_fod_y;
    int32_t hit_slot = -1;
    int32_t hit_tid = -1;

    if (st->debounce.pending && st->debounce_slot >= 0 && st->debounce_slot < DIJUN_FOD_MAX_SLOTS &&
        st->slots[st->debounce_slot].active) {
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
        if (!st->slots[i].active) {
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

    if (!any_in_fod && st->single_touch_down) {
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
        struct dijun_fod_mode_conf mc;
        (void)dijun_fod_parse_mode_conf(st->cfg.fp_mode_conf_path, &mc);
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
            commit_fod_finger_down(st, commit_x, commit_y, &mc);
        } else if (st->debounce.pending) {
            st->debounce_slot = hit_slot;
            st->debounce_tid  = hit_tid;
        }
    } else if (!any_in_fod) {
        if (st->debounce.pending) {
            uint64_t now_ms = (st->cfg.read_stream_until_eof && st->ev_stream_has_ts)
                              ? st->cur_ev_ms
                              : fod_mono_ms();
            bool mono_ok = (now_ms >= st->debounce.since_ms);
            uint64_t held_ms = mono_ok ? (now_ms - st->debounce.since_ms) : 0ULL;
            int32_t armed_delay = (st->last_delay_ms > 0) ? st->last_delay_ms : 0;
            int32_t pend_x = st->debounce.x;
            int32_t pend_y = st->debounce.y;
            (void)dijun_fod_debounce_step(&st->debounce, false, 0, 0, now_ms, 0, NULL, NULL);
            st->debounce_slot = -1;
            st->debounce_tid  = -1;
            if (!st->fod_pressed && mono_ok && held_ms >= (uint64_t)armed_delay) {
                /* Stationary hold (or BTN_INFO press) lasted >= delay_ms before lift:
                 * commit paired DOWN now so the UP below completes a valid press. */
                struct dijun_fod_mode_conf mc;
                (void)dijun_fod_parse_mode_conf(st->cfg.fp_mode_conf_path, &mc);
                commit_fod_finger_down(st, pend_x, pend_y, &mc);
            } else {
                fod_diag_log(&st->cfg, "fod_debounce_suppressed held_ms=%llu delay_ms=%d",
                             (unsigned long long)held_ms, armed_delay);
            }
        }
        if (st->fod_pressed) {
            st->fod_pressed = false;
            if (send_touch_event_to_fp(&st->cfg, false, st->last_fod_x, st->last_fod_y) == 0) {
                st->sent_ups++;
            }
        }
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
            if (ev->value >= 0 && ev->value < DIJUN_FOD_MAX_SLOTS) {
                st->cur_slot = ev->value;
            }
        } else if (ev->code == ABS_MT_TRACKING_ID) {
            struct fod_slot *sl = &st->slots[st->cur_slot];
            sl->tracking_id = ev->value;
            sl->active = (ev->value >= 0);
        } else if (ev->code == ABS_MT_POSITION_X) {
            st->slots[st->cur_slot].raw_x = ev->value;
            st->single_raw_x = ev->value;
        } else if (ev->code == ABS_MT_POSITION_Y) {
            st->slots[st->cur_slot].raw_y = ev->value;
            st->single_raw_y = ev->value;
        } else if (ev->code == ABS_X) {
            st->single_raw_x = ev->value;
        } else if (ev->code == ABS_Y) {
            st->single_raw_y = ev->value;
        }
    } else if (ev->type == EV_KEY && ev->code == BTN_TOUCH) {
        st->single_touch_down = (ev->value != 0);
        if (!st->single_touch_down) {
            for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
                st->slots[i].active = false;
                st->slots[i].tracking_id = -1;
            }
        }
    } else if (ev->type == EV_KEY && ev->code == DIJUN_XM_TOUCH_BTN_INFO) {
        st->fod_btn_info_down = (ev->value != 0);
    } else if (ev->type == EV_SYN && ev->code == SYN_REPORT) {
        evaluate_fod_frame(st);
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
        if (strncmp(de->d_name, "event", 5) != 0) {
            continue;
        }
        char path[128];
        snprintf(path, sizeof(path), "/dev/input/%s", de->d_name);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        char name[128];
        memset(name, 0, sizeof(name));
        int prio = 0;
        if (ioctl(fd, EVIOCGNAME(sizeof(name) - 1u), name) >= 0) {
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

#ifndef DIJUN_FOD_BRIDGE_HOST_LIB
int main(int argc, char **argv)
{
    struct fod_bridge_state st;
    memset(&st, 0, sizeof(st));
    st.uinput_fd             = -1;
    st.last_xm_fod_en        = -1;
    st.debounce_slot         = -1;
    st.debounce_tid          = -1;
    st.last_delay_ms         = DIJUN_FP_FINGERDOWN_DELAY_DEFAULT_MS;
    dijun_fod_haptic_init(&st.haptic);
    st.cfg.sock_name         = DIJUN_FP_SOCK_NAME;
    st.cfg.diag_path         = DIJUN_FOD_DIAG_LOG;
    st.cfg.fp_mode_conf_path = DIJUN_FP_MODE_CONF_DEFAULT;
    st.cfg.battery_cap_path  = DIJUN_FP_BAT_CAPACITY_DEFAULT;
    st.cfg.backlight_path    = DIJUN_FOD_BACKLIGHT_DEFAULT;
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
        } else if (strncmp(argv[i], "--uinput=", 9) == 0) {
            st.cfg.uinput_override = argv[i] + 9;
        } else if (strncmp(argv[i], "--fp-mode-conf=", 15) == 0) {
            st.cfg.fp_mode_conf_path = argv[i] + 15;
        } else if (strncmp(argv[i], "--battery-cap=", 14) == 0) {
            st.cfg.battery_cap_path = argv[i] + 14;
        } else if (strncmp(argv[i], "--backlight=", 12) == 0) {
            st.cfg.backlight_path = argv[i] + 12;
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
    sync_xiaomi_touch_fod_lpwg(&st, true);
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
                close_fod_uinput(&st);
                if (lock_fd >= 0) close(lock_fd);
                return 1;
            }
            sync_xiaomi_touch_fod_lpwg(&st, false);
            struct timespec req_ts = { 0, 250000000L };
            nanosleep(&req_ts, NULL);
            continue;
        }
        fod_diag_log(&st.cfg, "attached evdev=%s x=[%d..%d] y=[%d..%d]",
                     dev_path, st.abs_x_min, st.abs_x_max, st.abs_y_min, st.abs_y_max);

        while (!g_stop_req) {
            flush_pending_fod_down(&st);
            sync_xiaomi_touch_fod_lpwg(&st, false);
            if (!st.cfg.read_stream_until_eof) {
                int poll_ms = 250;
                if (st.debounce.pending && st.last_delay_ms > 0) {
                    uint64_t now_p = fod_mono_ms();
                    uint64_t elapsed_p = (now_p >= st.debounce.since_ms) ? (now_p - st.debounce.since_ms) : 0ULL;
                    if (elapsed_p >= (uint64_t)st.last_delay_ms) {
                        poll_ms = 1;
                    } else {
                        uint64_t rem_p = (uint64_t)st.last_delay_ms - elapsed_p;
                        poll_ms = (rem_p < 250ULL) ? (int)rem_p : 250;
                        if (poll_ms < 1) poll_ms = 1;
                    }
                }
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, poll_ms);
                if (prc == 0) {
                    flush_pending_fod_down(&st);
                    continue;
                }
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    break;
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
                    close(fd);
                    release_safe_cs40l26_haptic(&st);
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
        for (int i = 0; i < DIJUN_FOD_MAX_SLOTS; ++i) {
            st.slots[i].active = false;
            st.slots[i].tracking_id = -1;
        }
        st.single_touch_down = false;
        st.fod_btn_info_down = false;
        st.debounce.pending = false;
        st.debounce.since_ms = 0ULL;
        st.debounce_slot = -1;
        st.debounce_tid = -1;
        if (st.fod_pressed) {
            st.fod_pressed = false;
            if (send_touch_event_to_fp(&st.cfg, false, st.last_fod_x, st.last_fod_y) == 0) {
                st.sent_ups++;
            }
        }
        struct timespec retry_ts = { 0, 250000000L };
        nanosleep(&retry_ts, NULL);
    }
    release_safe_cs40l26_haptic(&st);
    close_fod_uinput(&st);
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    return 0;
}
#endif
