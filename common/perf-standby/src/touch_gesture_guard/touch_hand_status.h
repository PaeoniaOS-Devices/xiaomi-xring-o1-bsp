/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_TOUCH_HAND_STATUS_H
#define DIJUN_TOUCH_HAND_STATUS_H

#include <linux/input.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Exact HarmonyOS .130 MMI / libinput-third-mmi hand_status_dev contract:
 *   - Virtual uinput device name: "hand_status_dev"
 *   - Event axis: EV_ABS code 0x27 (39) -> libinput_event_get_hand_feature() -> PointerEvent::handOption_
 *   - Value bitmask (verified in libmotion_service.z.so @ 0x22f80..0x22f94):
 *       0 = UNKNOWN / NONE
 *       1 = LEFT_HAND_OPERATED  (bit 0)
 *       2 = RIGHT_HAND_OPERATED (bit 1)
 */
#define TOUCH_HAND_DEV_NAME               "hand_status_dev"
#define TOUCH_HAND_UINPUT_VENDOR_ID       0x18D1U
#define TOUCH_HAND_UINPUT_PRODUCT_ID      0x5D27U
#define TOUCH_HAND_ABS_CODE               0x27U   /* 39: OHOS hand feature EV_ABS axis */

#define TOUCH_HAND_STATUS_UNKNOWN         0
#define TOUCH_HAND_STATUS_LEFT            1
#define TOUCH_HAND_STATUS_RIGHT           2

#define TOUCH_HAND_DEFAULT_WIDTH          1440
#define TOUCH_HAND_DEFAULT_HEIGHT         3200
#define TOUCH_HAND_MAX_SLOTS              10u
#define TOUCH_HAND_FLIP_DWELL_MS          300ULL

typedef struct touch_hand_uinput_ops {
    int (*open_fn)(const char *path, int flags, void *user);
    int (*ioctl_ulong_fn)(int fd, unsigned long req, unsigned long arg, void *user);
    int (*ioctl_ptr_fn)(int fd, unsigned long req, void *arg, void *user);
    ssize_t (*write_fn)(int fd, const void *buf, size_t len, void *user);
    int (*close_fn)(int fd, void *user);
    void *user;
} touch_hand_uinput_ops_t;

typedef struct touch_hand_slot {
    bool active;
    int32_t tracking_id;
    int32_t start_x;
    int32_t start_y;
    int32_t cur_x;
    int32_t cur_y;
    int32_t max_major;
    int32_t max_minor;
    uint32_t move_samples;
} touch_hand_slot_t;

typedef struct touch_hand_ctx {
    int32_t panel_w;
    int32_t panel_h;
    bool screen_on;
    bool allow_uinput;
    bool uinput_is_real;
    int ufd;
    char sysname[64];
    touch_hand_uinput_ops_t ops;
    bool has_custom_ops;

    uint32_t cur_slot;
    touch_hand_slot_t slots[TOUCH_HAND_MAX_SLOTS];
    bool stroke_multitouch;
    bool stroke_active;
    int32_t stroke_primary_slot;

    int32_t pending_hand;
    uint32_t pending_votes;
    int32_t committed_hand;
    uint64_t last_commit_ms;

    uint64_t events_emitted;
    uint64_t screen_off_drops;
} touch_hand_ctx_t;

void touch_hand_ctx_init(
    touch_hand_ctx_t *hctx,
    int32_t panel_w,
    int32_t panel_h,
    bool allow_uinput,
    const touch_hand_uinput_ops_t *ops
);

void touch_hand_ctx_destroy(touch_hand_ctx_t *hctx);

/* Transition display power state: when screen_on becomes false, resets in-flight stroke,
 * clears committed_hand (so next wake cleanly re-establishes uinput state), and tears down
 * on-demand "hand_status_dev" uinput fd immediately (zero wakeups/FDs). */
void touch_hand_set_screen_on(touch_hand_ctx_t *hctx, bool screen_on);

/* Clear any in-flight multi-touch slot tracking (e.g. if a physical touch evdev fd drops). */
void touch_hand_reset_active_strokes(touch_hand_ctx_t *hctx);

/* Feed one normal S3910P evdev event (strictly standard MT-B; zero 0xc0 raw frames).
 * Returns true iff a debounced EV_ABS(0x27) state transition was emitted. */
bool touch_hand_feed_evdev(
    touch_hand_ctx_t *hctx,
    const struct input_event *ev,
    uint64_t now_ms,
    int32_t *out_hand
);

int32_t touch_hand_get_committed(const touch_hand_ctx_t *hctx);
bool touch_hand_is_uinput_open(const touch_hand_ctx_t *hctx);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_TOUCH_HAND_STATUS_H */
