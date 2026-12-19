/* SPDX-License-Identifier: Apache-2.0
 * touch_hand_status.c - On-demand "hand_status_dev" EV_ABS(0x27) operating-hand channel
 *
 * Uses ONLY standard S3910P MT-B evdev coordinates (X, Y, MAJOR, MINOR) while screen is ON.
 * Strictly NEVER enables Synaptics S3910P 0xc0 raw capacitance frames.
 * Pure event-driven (zero background threads, zero extra poll timeouts); tears down uinput
 * immediately when display leaves TOUCH_DISP_PWR_ON.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "touch_hand_status.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/uinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifndef BUS_VIRTUAL
#define BUS_VIRTUAL 0x06
#endif
#ifndef INPUT_PROP_DIRECT
#define INPUT_PROP_DIRECT 0x01
#endif

static int hand_uinput_ioctl_ulong(const touch_hand_ctx_t *h, int fd,
                                   unsigned long req, unsigned long arg) {
    if (h && h->has_custom_ops && h->ops.ioctl_ulong_fn) {
        return h->ops.ioctl_ulong_fn(fd, req, arg, h->ops.user);
    }
#if defined(__GLIBC__)
    return ioctl(fd, req, arg);
#else
    return ioctl(fd, (int)(uint32_t)req, arg);
#endif
}

static int hand_uinput_ioctl_ptr(const touch_hand_ctx_t *h, int fd,
                                 unsigned long req, void *arg) {
    if (h && h->has_custom_ops && h->ops.ioctl_ptr_fn) {
        return h->ops.ioctl_ptr_fn(fd, req, arg, h->ops.user);
    }
#if defined(__GLIBC__)
    return ioctl(fd, req, arg);
#else
    return ioctl(fd, (int)(uint32_t)req, arg);
#endif
}

static int hand_uinput_write_all(const touch_hand_ctx_t *h, int fd,
                                 const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = (h && h->has_custom_ops && h->ops.write_fn)
                        ? h->ops.write_fn(fd, p + off, len - off, h->ops.user)
                        : write(fd, p + off, len - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static void hand_uinput_close(touch_hand_ctx_t *h) {
    if (!h || h->ufd < 0) return;
    if (h->uinput_is_real) {
        (void)hand_uinput_ioctl_ulong(h, h->ufd, (unsigned long)UI_DEV_DESTROY, 0UL);
    }
    if (h->has_custom_ops && h->ops.close_fn) {
        (void)h->ops.close_fn(h->ufd, h->ops.user);
    } else {
        close(h->ufd);
    }
    h->ufd = -1;
    h->uinput_is_real = false;
    h->sysname[0] = '\0';
}

static bool hand_uinput_ensure_open(touch_hand_ctx_t *h) {
    if (!h || !h->allow_uinput || !h->screen_on) return false;
    if (h->ufd >= 0) return true;

    int open_flags = O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
    int fd = (h->has_custom_ops && h->ops.open_fn)
                 ? h->ops.open_fn("/dev/uinput", open_flags, h->ops.user)
                 : open("/dev/uinput", open_flags);
    if (fd < 0) return false;

    /* Minimal uinput setup using existing + R4-A5 5-ioctl allowx set:
     *   0x5564 UI_SET_EVBIT, 0x5567 UI_SET_ABSBIT, 0x556e UI_SET_PROPBIT,
     *   0x5504 UI_ABS_SETUP, 0x5503 UI_DEV_SETUP, 0x5501 UI_DEV_CREATE, 0x552c UI_GET_SYSNAME */
    if (hand_uinput_ioctl_ulong(h, fd, (unsigned long)UI_SET_EVBIT, (unsigned long)EV_SYN) != 0 ||
        hand_uinput_ioctl_ulong(h, fd, (unsigned long)UI_SET_EVBIT, (unsigned long)EV_ABS) != 0 ||
        hand_uinput_ioctl_ulong(h, fd, (unsigned long)UI_SET_ABSBIT, (unsigned long)TOUCH_HAND_ABS_CODE) != 0 ||
        hand_uinput_ioctl_ulong(h, fd, (unsigned long)UI_SET_PROPBIT, (unsigned long)INPUT_PROP_DIRECT) != 0) {
        if (h->has_custom_ops && h->ops.close_fn) (void)h->ops.close_fn(fd, h->ops.user);
        else close(fd);
        return false;
    }

    struct uinput_abs_setup abs_cfg;
    memset(&abs_cfg, 0, sizeof(abs_cfg));
    abs_cfg.code = (uint16_t)TOUCH_HAND_ABS_CODE;
    abs_cfg.absinfo.value = 0;
    abs_cfg.absinfo.minimum = 0;
    abs_cfg.absinfo.maximum = 3;
    abs_cfg.absinfo.fuzz = 0;
    abs_cfg.absinfo.flat = 0;
    abs_cfg.absinfo.resolution = 1;

    struct uinput_setup us;
    memset(&us, 0, sizeof(us));
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor = TOUCH_HAND_UINPUT_VENDOR_ID;
    us.id.product = TOUCH_HAND_UINPUT_PRODUCT_ID;
    us.id.version = 1;
    snprintf(us.name, sizeof(us.name), "%s", TOUCH_HAND_DEV_NAME);

    if (hand_uinput_ioctl_ptr(h, fd, (unsigned long)UI_ABS_SETUP, &abs_cfg) != 0 ||
        hand_uinput_ioctl_ptr(h, fd, (unsigned long)UI_DEV_SETUP, &us) != 0 ||
        hand_uinput_ioctl_ulong(h, fd, (unsigned long)UI_DEV_CREATE, 0UL) != 0) {
        if (h->has_custom_ops && h->ops.close_fn) (void)h->ops.close_fn(fd, h->ops.user);
        else close(fd);
        return false;
    }

#ifdef UI_GET_SYSNAME
    memset(h->sysname, 0, sizeof(h->sysname));
    int grc = hand_uinput_ioctl_ptr(h, fd, (unsigned long)UI_GET_SYSNAME(sizeof(h->sysname) - 1u),
                                    h->sysname);
    if (grc < 0) {
        h->sysname[0] = '\0';
    } else {
        h->sysname[sizeof(h->sysname) - 1u] = '\0';
    }
#endif
    h->ufd = fd;
    h->uinput_is_real = true;
    return true;
}

static void hand_reset_strokes(touch_hand_ctx_t *h) {
    if (!h) return;
    memset(h->slots, 0, sizeof(h->slots));
    for (uint32_t i = 0u; i < TOUCH_HAND_MAX_SLOTS; ++i) {
        h->slots[i].tracking_id = -1;
    }
    h->cur_slot = 0u;
    h->stroke_multitouch = false;
    h->stroke_active = false;
    h->stroke_primary_slot = -1;
}

void touch_hand_ctx_init(
    touch_hand_ctx_t *hctx,
    int32_t panel_w,
    int32_t panel_h,
    bool allow_uinput,
    const touch_hand_uinput_ops_t *ops
) {
    if (!hctx) return;
    memset(hctx, 0, sizeof(*hctx));
    hctx->panel_w = (panel_w >= 240 && panel_w <= 8192) ? panel_w : TOUCH_HAND_DEFAULT_WIDTH;
    hctx->panel_h = (panel_h >= 240 && panel_h <= 8192) ? panel_h : TOUCH_HAND_DEFAULT_HEIGHT;
    hctx->allow_uinput = allow_uinput;
    hctx->ufd = -1;
    hctx->committed_hand = TOUCH_HAND_STATUS_UNKNOWN;
    hctx->pending_hand = TOUCH_HAND_STATUS_UNKNOWN;
    if (ops) {
        hctx->ops = *ops;
        hctx->has_custom_ops = true;
    }
    hand_reset_strokes(hctx);
}

void touch_hand_ctx_destroy(touch_hand_ctx_t *hctx) {
    if (!hctx) return;
    hand_uinput_close(hctx);
    hand_reset_strokes(hctx);
}

void touch_hand_reset_active_strokes(touch_hand_ctx_t *hctx) {
    hand_reset_strokes(hctx);
}

void touch_hand_set_screen_on(touch_hand_ctx_t *hctx, bool screen_on) {
    if (!hctx) return;
    if (hctx->screen_on == screen_on) return;
    hctx->screen_on = screen_on;
    if (!screen_on) {
        hand_reset_strokes(hctx);
        hctx->pending_hand = TOUCH_HAND_STATUS_UNKNOWN;
        hctx->pending_votes = 0u;
        hctx->committed_hand = TOUCH_HAND_STATUS_UNKNOWN;
        hctx->last_commit_ms = 0ULL;
        hand_uinput_close(hctx);
    }
}

/* Classify completed single-finger stroke into operating hand (1=LEFT, 2=RIGHT, 0=UNKNOWN)
 * with confidence weight (2=strong thumb arc/edge, 1=moderate zone preference, 0=ambiguous). */
static int32_t classify_thumb_stroke(const touch_hand_ctx_t *h, const touch_hand_slot_t *s,
                                     uint32_t *weight_out) {
    if (weight_out) *weight_out = 0u;
    if (!h || !s) return TOUCH_HAND_STATUS_UNKNOWN;
    if (s->start_x < 0 || s->start_x > h->panel_w ||
        s->start_y < 0 || s->start_y > h->panel_h) {
        return TOUCH_HAND_STATUS_UNKNOWN;
    }
    /* Ignore top status-bar drags (top 18% of display is ambiguous for handedness) */
    int32_t min_y = (h->panel_h * 18) / 100;
    if (s->start_y < min_y) {
        return TOUCH_HAND_STATUS_UNKNOWN;
    }

    int32_t dx = s->cur_x - s->start_x;
    int32_t dy = s->cur_y - s->start_y;
    int32_t left_strong_x = (h->panel_w * 24) / 100;
    int32_t left_zone_x = (h->panel_w * 38) / 100;
    int32_t right_zone_x = (h->panel_w * 62) / 100;
    int32_t right_strong_x = (h->panel_w * 76) / 100;
    int32_t arc_min_dx = (h->panel_w * 4) / 100; /* ~57 px on 1440w */
    bool has_thumb_ellipse = (s->max_major > 0 && s->max_minor > 0 && s->max_major >= s->max_minor);

    /* Strong left-thumb arc: starts in left zone and sweeps rightward */
    if (s->start_x <= left_zone_x && dx >= arc_min_dx) {
        if (weight_out) *weight_out = (has_thumb_ellipse || abs(dy) >= arc_min_dx / 2) ? 2u : 1u;
        return TOUCH_HAND_STATUS_LEFT;
    }
    /* Strong right-thumb arc: starts in right zone and sweeps leftward */
    if (s->start_x >= right_zone_x && dx <= -arc_min_dx) {
        if (weight_out) *weight_out = (has_thumb_ellipse || abs(dy) >= arc_min_dx / 2) ? 2u : 1u;
        return TOUCH_HAND_STATUS_RIGHT;
    }
    /* Far-edge single tap (e.g. edge keyboard / back / thumb tap) */
    if (s->start_x <= left_strong_x && abs(dx) < arc_min_dx) {
        if (weight_out) *weight_out = has_thumb_ellipse ? 2u : 1u;
        return TOUCH_HAND_STATUS_LEFT;
    }
    if (s->start_x >= right_strong_x && abs(dx) < arc_min_dx) {
        if (weight_out) *weight_out = has_thumb_ellipse ? 2u : 1u;
        return TOUCH_HAND_STATUS_RIGHT;
    }
    return TOUCH_HAND_STATUS_UNKNOWN;
}

static bool commit_and_emit_hand(touch_hand_ctx_t *h, int32_t cand, uint32_t weight,
                                 uint64_t now_ms, int32_t *out_hand) {
    if (!h || !h->screen_on || (cand != TOUCH_HAND_STATUS_LEFT && cand != TOUCH_HAND_STATUS_RIGHT) ||
        weight == 0u) {
        return false;
    }

    if (cand == h->committed_hand) {
        h->pending_hand = TOUCH_HAND_STATUS_UNKNOWN;
        h->pending_votes = 0u;
        return false; /* Suppress redundant unchanged emissions */
    }

    if (cand != h->pending_hand) {
        h->pending_hand = cand;
        h->pending_votes = weight;
    } else {
        h->pending_votes += weight;
    }

    /* Initial commit needs weight >= 2 (one strong thumb arc or two edge taps).
     * Switching LEFT <-> RIGHT needs >= 2 votes AND >= 300ms dwell debounce. */
    bool is_flip = (h->committed_hand != TOUCH_HAND_STATUS_UNKNOWN);
    uint32_t need_votes = is_flip ? 2u : 2u;
    bool dwell_ok = !is_flip ||
                    (now_ms >= h->last_commit_ms && (now_ms - h->last_commit_ms) >= TOUCH_HAND_FLIP_DWELL_MS);

    if (h->pending_votes < need_votes || !dwell_ok) {
        return false;
    }

    /* Emit exact 2-event frame: EV_ABS(0x27, cand) + EV_SYN(SYN_REPORT, 0) */
    if (h->allow_uinput) {
        if (!hand_uinput_ensure_open(h)) {
            return false;
        }
        struct input_event frame[2];
        memset(frame, 0, sizeof(frame));
        frame[0].type = EV_ABS;
        frame[0].code = (uint16_t)TOUCH_HAND_ABS_CODE;
        frame[0].value = cand;
        frame[1].type = EV_SYN;
        frame[1].code = SYN_REPORT;
        frame[1].value = 0;
        if (hand_uinput_write_all(h, h->ufd, frame, sizeof(frame)) != 0) {
            hand_uinput_close(h);
            return false;
        }
    }

    h->committed_hand = cand;
    h->last_commit_ms = now_ms;
    h->pending_hand = TOUCH_HAND_STATUS_UNKNOWN;
    h->pending_votes = 0u;
    h->events_emitted++;
    if (out_hand) *out_hand = cand;
    return true;
}

bool touch_hand_feed_evdev(
    touch_hand_ctx_t *hctx,
    const struct input_event *ev,
    uint64_t now_ms,
    int32_t *out_hand
) {
    if (!hctx || !ev) return false;
    if (!hctx->screen_on) {
        hctx->screen_off_drops++;
        return false;
    }

    if (ev->type == EV_ABS) {
        if (ev->code == ABS_MT_SLOT) {
            if (ev->value >= 0 && (uint32_t)ev->value < TOUCH_HAND_MAX_SLOTS) {
                hctx->cur_slot = (uint32_t)ev->value;
            }
            return false;
        }

        uint32_t sidx = hctx->cur_slot;
        if (sidx >= TOUCH_HAND_MAX_SLOTS) return false;
        touch_hand_slot_t *s = &hctx->slots[sidx];

        if (ev->code == ABS_MT_TRACKING_ID) {
            if (ev->value >= 0) {
                /* Pre-open on-demand "hand_status_dev" on first finger DOWN (while screen is ON)
                 * so ueventd + mmi_service have full stroke lead time (~100-300ms) to open the
                 * new evdev node BEFORE the first EV_ABS(0x27) frame fires on finger UP. */
                if (hctx->allow_uinput && hctx->ufd < 0) {
                    (void)hand_uinput_ensure_open(hctx);
                }
                memset(s, 0, sizeof(*s));
                s->active = true;
                s->tracking_id = ev->value;
                s->start_x = -1;
                s->start_y = -1;
                s->cur_x = -1;
                s->cur_y = -1;

                uint32_t active_cnt = 0u;
                for (uint32_t i = 0u; i < TOUCH_HAND_MAX_SLOTS; ++i) {
                    if (hctx->slots[i].active) active_cnt++;
                }
                if (!hctx->stroke_active) {
                    hctx->stroke_active = true;
                    hctx->stroke_multitouch = (active_cnt > 1u);
                    hctx->stroke_primary_slot = (int32_t)sidx;
                } else if (active_cnt > 1u) {
                    hctx->stroke_multitouch = true;
                }
            } else {
                /* Finger lifted */
                if (s->active) {
                    s->active = false;
                    s->tracking_id = -1;
                }
            }
            return false;
        }

        if (!s->active) return false;

        if (ev->code == ABS_MT_POSITION_X) {
            if (s->start_x < 0) s->start_x = ev->value;
            s->cur_x = ev->value;
            s->move_samples++;
        } else if (ev->code == ABS_MT_POSITION_Y) {
            if (s->start_y < 0) s->start_y = ev->value;
            s->cur_y = ev->value;
            s->move_samples++;
        } else if (ev->code == ABS_MT_TOUCH_MAJOR) {
            if (ev->value > s->max_major) s->max_major = ev->value;
        } else if (ev->code == ABS_MT_TOUCH_MINOR) {
            if (ev->value > s->max_minor) s->max_minor = ev->value;
        }
        return false;
    }

    if (ev->type == EV_SYN && ev->code == SYN_REPORT) {
        if (!hctx->stroke_active) return false;
        uint32_t active_cnt = 0u;
        for (uint32_t i = 0u; i < TOUCH_HAND_MAX_SLOTS; ++i) {
            if (hctx->slots[i].active) active_cnt++;
        }
        if (active_cnt == 0u) {
            /* All fingers lifted: evaluate completed single-finger stroke */
            bool emitted = false;
            if (!hctx->stroke_multitouch &&
                hctx->stroke_primary_slot >= 0 &&
                (uint32_t)hctx->stroke_primary_slot < TOUCH_HAND_MAX_SLOTS) {
                const touch_hand_slot_t *ps = &hctx->slots[hctx->stroke_primary_slot];
                uint32_t weight = 0u;
                int32_t cand = classify_thumb_stroke(hctx, ps, &weight);
                if (cand != TOUCH_HAND_STATUS_UNKNOWN) {
                    emitted = commit_and_emit_hand(hctx, cand, weight, now_ms, out_hand);
                }
            }
            hctx->stroke_active = false;
            hctx->stroke_multitouch = false;
            hctx->stroke_primary_slot = -1;
            return emitted;
        }
    }
    return false;
}

int32_t touch_hand_get_committed(const touch_hand_ctx_t *hctx) {
    return hctx ? hctx->committed_hand : TOUCH_HAND_STATUS_UNKNOWN;
}

bool touch_hand_is_uinput_open(const touch_hand_ctx_t *hctx) {
    return (hctx != NULL) && (hctx->ufd >= 0);
}
