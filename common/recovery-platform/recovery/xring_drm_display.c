/* SPDX-License-Identifier: Apache-2.0
 * xring_drm_fb.c - `xring-drm.ko` KMS Dumb Double-Buffer + Secondary CRTC
 * Silencer + `panel0-backlight` Safe Guard + 24-bit BMP Exporter.
 *
 * Self-contained DRM UAPI subset: zero libdrm dependency, zero `card0` literal.
 */
#define _GNU_SOURCE
#include "xring_drm_fb.h"
#include "rec_crypto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DRM_IOCTL_BASE_CH              'd'
#define XR_DRM_IOWR(nr, type)          _IOWR(DRM_IOCTL_BASE_CH, nr, type)
#define XR_DRM_IOW(nr, type)           _IOW(DRM_IOCTL_BASE_CH, nr, type)
#define XR_DRM_IO(nr)                  _IO(DRM_IOCTL_BASE_CH, nr)

#define XR_DRM_CLIENT_CAP_UNIVERSAL    2ULL
#define XR_DRM_CLIENT_CAP_ATOMIC       3ULL
#define XR_DRM_FORMAT_XRGB8888         0x34325258U
#define XR_DRM_FORMAT_XBGR8888         0x34324258U
#define XR_DRM_MODE_CONNECTED          1U
#define XR_DRM_MODE_CONNECTOR_DSI      16U
#define XR_DRM_MODE_CONNECTOR_WB       18U
#define XR_DRM_MODE_ATOMIC_ALLOW_MS    0x0400U
#define XR_DRM_OBJ_CRTC                0xCCCCCCCCU
#define XR_DRM_OBJ_CONNECTOR           0xC0C0C0C0U
#define XR_DRM_OBJ_PLANE               0xEEEEEEEEU
#define XR_DRM_PLANE_TYPE_PRIMARY      1ULL
#define XR_DPU_POWER_ON                0U
#define XR_DPU_POWER_OFF               3U
#define XR_DPU_RCH_G_0                 0U

struct xr_drm_set_client_cap {
    uint64_t capability;
    uint64_t value;
};

struct xr_drm_mode_card_res {
    uint64_t fb_id_ptr, crtc_id_ptr, connector_id_ptr, encoder_id_ptr;
    uint32_t count_fbs, count_crtcs, count_connectors, count_encoders;
    uint32_t min_width, max_width, min_height, max_height;
};

struct xr_drm_mode_get_encoder {
    uint32_t encoder_id, encoder_type, crtc_id, possible_crtcs, possible_clones;
};

struct xr_drm_mode_get_connector {
    uint64_t encoders_ptr, modes_ptr, props_ptr, prop_values_ptr;
    uint32_t count_modes, count_props, count_encoders;
    uint32_t encoder_id, connector_id, connector_type, connector_type_id;
    uint32_t connection, mm_width, mm_height, subpixel, pad;
};

struct xr_drm_mode_get_plane_res {
    uint64_t plane_id_ptr;
    uint32_t count_planes;
};

struct xr_drm_mode_get_plane {
    uint32_t plane_id, crtc_id, fb_id, possible_crtcs, gamma_size, count_format_types;
    uint64_t format_type_ptr;
};

struct xr_drm_mode_obj_get_props {
    uint64_t props_ptr, prop_values_ptr;
    uint32_t count_props, obj_id, obj_type;
};

struct xr_drm_mode_get_prop {
    uint64_t values_ptr, enum_blob_ptr;
    uint32_t prop_id, flags;
    char name[32];
    uint32_t count_values, count_enum_blobs;
};

struct xr_drm_mode_create_dumb {
    uint32_t height, width, bpp, flags, handle, pitch;
    uint64_t size;
};

struct xr_drm_mode_map_dumb {
    uint32_t handle, pad;
    uint64_t offset;
};

struct xr_drm_mode_destroy_dumb {
    uint32_t handle;
};

struct xr_drm_mode_fb_cmd2 {
    uint32_t fb_id, width, height, pixel_format, flags;
    uint32_t handles[4], pitches[4], offsets[4];
    uint64_t modifier[4];
};

struct xr_drm_mode_create_blob {
    uint64_t data;
    uint32_t length, blob_id;
};

struct xr_drm_mode_destroy_blob {
    uint32_t blob_id;
};

struct xr_drm_mode_atomic {
    uint32_t flags, count_objs;
    uint64_t objs_ptr, count_props_ptr, props_ptr, prop_values_ptr, reserved, user_data;
};

/* Calibrated OS4 6.18 xring-drm.ko userspace-pointer UAPI structures (16B, 72B, 10B) */
struct xr_plane_ext_618 {
    uint32_t layer_side;
    uint32_t extender_mode;
    uint16_t axi_id;
    uint16_t reserved_0a;
    uint16_t stripe_count;
    uint8_t source_split_en;
    uint8_t protected_en;
};

struct xr_crtc_ext_618 {
    uint64_t bg_color;
    uint16_t pu_x, pu_y, pu_w, pu_h;
    int32_t wb_id;
    uint16_t wb_w, wb_h;
    uint64_t expect_present_time;
    uint32_t mixer_type;
    uint32_t keep_power_on;
    uint16_t lm_width;
    uint16_t lm_height;
    uint8_t reserved_2c[28];
};

struct xr_dpu_sram_param {
    uint16_t total_sram_size;
    uint16_t left_sram_size;
    uint16_t right_sram_size;
    uint16_t sram_base_addr;
    uint16_t sram_mem_map;
};

_Static_assert(sizeof(struct xr_plane_ext_618) == 16U, "plane_ext must be 16B");
_Static_assert(sizeof(struct xr_crtc_ext_618) == 72U, "crtc_ext must be 72B");
_Static_assert(sizeof(struct xr_dpu_sram_param) == 10U, "sram_param must be 10B");

#define IOCTL_SET_CLIENT_CAP  XR_DRM_IOW(0x0d, struct xr_drm_set_client_cap)
#define IOCTL_SET_MASTER      XR_DRM_IO(0x1e)
#define IOCTL_DROP_MASTER     XR_DRM_IO(0x1f)
#define IOCTL_DPU_BANDWIDTH   XR_DRM_IOW(0x42, uint32_t)
#define IOCTL_GET_RESOURCES   XR_DRM_IOWR(0xA0, struct xr_drm_mode_card_res)
#define IOCTL_GET_ENCODER     XR_DRM_IOWR(0xA6, struct xr_drm_mode_get_encoder)
#define IOCTL_GET_CONNECTOR   XR_DRM_IOWR(0xA7, struct xr_drm_mode_get_connector)
#define IOCTL_GET_PROP        XR_DRM_IOWR(0xAA, struct xr_drm_mode_get_prop)
#define IOCTL_RMFB            XR_DRM_IOWR(0xAF, uint32_t)
#define IOCTL_CREATE_DUMB     XR_DRM_IOWR(0xB2, struct xr_drm_mode_create_dumb)
#define IOCTL_MAP_DUMB        XR_DRM_IOWR(0xB3, struct xr_drm_mode_map_dumb)
#define IOCTL_DESTROY_DUMB    XR_DRM_IOWR(0xB4, struct xr_drm_mode_destroy_dumb)
#define IOCTL_GET_PLANERES    XR_DRM_IOWR(0xB5, struct xr_drm_mode_get_plane_res)
#define IOCTL_GET_PLANE       XR_DRM_IOWR(0xB6, struct xr_drm_mode_get_plane)
#define IOCTL_ADDFB2          XR_DRM_IOWR(0xB8, struct xr_drm_mode_fb_cmd2)
#define IOCTL_OBJ_GETPROPS    XR_DRM_IOWR(0xB9, struct xr_drm_mode_obj_get_props)
#define IOCTL_ATOMIC          XR_DRM_IOWR(0xBC, struct xr_drm_mode_atomic)
#define IOCTL_CREATE_BLOB     XR_DRM_IOWR(0xBD, struct xr_drm_mode_create_blob)
#define IOCTL_DESTROY_BLOB    XR_DRM_IOWR(0xBE, struct xr_drm_mode_destroy_blob)

static int drm_ioctl_retry(int fd, unsigned long req, void *arg) {
    int rc;
    do {
        rc = ioctl(fd, req, arg);
    } while (rc != 0 && errno == EINTR);
    return rc;
}

static void sleep_ms_short(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

static void vote_dpu_bandwidth(xring_drm_ctx_t *ctx, int enable) {
    if (!ctx || ctx->drm_fd < 0) return;
    uint32_t bw_mbs = 0U;
    if (enable) {
        uint32_t hz = ctx->chosen_vrefresh > 0U ? ctx->chosen_vrefresh : XRING_FB_TARGET_FPS;
        uint64_t raw = (uint64_t)XRING_FB_WIDTH * (uint64_t)XRING_FB_HEIGHT *
                       4ULL * (uint64_t)hz * 2ULL;
        raw = ((raw * 5ULL) / 4ULL) / 1000000ULL;
        if (raw < 1200ULL) raw = 1200ULL;
        if (raw > 16384ULL) raw = 16384ULL;
        bw_mbs = (uint32_t)raw;
    }
    (void)drm_ioctl_retry(ctx->drm_fd, IOCTL_DPU_BANDWIDTH, &bw_mbs);
}

static uint32_t read_u32_sysfs(const char *path, uint32_t fallback) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return fallback;
    char buf[32] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return fallback;
    unsigned long v = strtoul(buf, NULL, 10);
    return (v > 0 && v <= 65535UL) ? (uint32_t)v : fallback;
}

static int write_u32_sysfs(const char *path, uint32_t val) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%u\n", val);
    ssize_t wr = (n > 0) ? write(fd, buf, (size_t)n) : -1;
    close(fd);
    return (wr > 0) ? 0 : -1;
}

static int set_backlight_level(xring_drm_ctx_t *ctx, uint32_t val) {
    char p[320];
    snprintf(p, sizeof(p), "%s/brightness", ctx->backlight_dir);
    ctx->current_brightness = val;
    return write_u32_sysfs(p, val);
}

static uint32_t find_drm_prop_id(int fd, uint32_t obj_id, uint32_t obj_type,
                                 const char *want, uint64_t *out_cur_val) {
    if (out_cur_val) *out_cur_val = 0;
    struct xr_drm_mode_obj_get_props gp;
    memset(&gp, 0, sizeof(gp));
    gp.obj_id = obj_id;
    gp.obj_type = obj_type;
    if (ioctl(fd, IOCTL_OBJ_GETPROPS, &gp) != 0 || gp.count_props == 0 || gp.count_props > 128U) {
        return 0;
    }
    uint32_t pids[128];
    uint64_t pvals[128];
    gp.props_ptr = (uint64_t)(uintptr_t)pids;
    gp.prop_values_ptr = (uint64_t)(uintptr_t)pvals;
    if (ioctl(fd, IOCTL_OBJ_GETPROPS, &gp) != 0) return 0;

    for (uint32_t i = 0; i < gp.count_props; ++i) {
        struct xr_drm_mode_get_prop pr;
        memset(&pr, 0, sizeof(pr));
        pr.prop_id = pids[i];
        if (ioctl(fd, IOCTL_GET_PROP, &pr) == 0 && strcmp(pr.name, want) == 0) {
            if (out_cur_val) *out_cur_val = pvals[i];
            return pids[i];
        }
    }
    return 0;
}

/* XRing DPU Display Contract: disable any active secondary CRTCs before modeset */
static void disable_non_main_crtcs(xring_drm_ctx_t *ctx) {
    if (!ctx || ctx->drm_fd < 0 || ctx->count_crtcs <= 1U) return;
    for (uint32_t i = 0; i < ctx->count_crtcs; ++i) {
        uint32_t cid = ctx->all_crtcs[i];
        if (cid == 0 || cid == ctx->crtc_id) continue;
        uint64_t cur_act = 0ULL;
        uint32_t p_act = find_drm_prop_id(ctx->drm_fd, cid, XR_DRM_OBJ_CRTC, "ACTIVE", &cur_act);
        uint32_t p_mod = find_drm_prop_id(ctx->drm_fd, cid, XR_DRM_OBJ_CRTC, "MODE_ID", NULL);
        if (!p_act || cur_act == 0ULL) continue;

        uint32_t objs[1] = { cid };
        uint32_t pcnt[1] = { 0 };
        uint32_t props[2] = { 0 };
        uint64_t vals[2] = { 0 };
        props[pcnt[0]] = p_act;
        vals[pcnt[0]++] = 0ULL;
        if (p_mod) {
            props[pcnt[0]] = p_mod;
            vals[pcnt[0]++] = 0ULL;
        }
        struct xr_drm_mode_atomic at;
        memset(&at, 0, sizeof(at));
        at.flags = XR_DRM_MODE_ATOMIC_ALLOW_MS;
        at.count_objs = 1U;
        at.objs_ptr = (uint64_t)(uintptr_t)objs;
        at.count_props_ptr = (uint64_t)(uintptr_t)pcnt;
        at.props_ptr = (uint64_t)(uintptr_t)props;
        at.prop_values_ptr = (uint64_t)(uintptr_t)vals;
        (void)ioctl(ctx->drm_fd, IOCTL_ATOMIC, &at);
    }
}

static uint32_t select_primary_plane(int fd, uint32_t main_crtc_mask) {
    struct xr_drm_mode_get_plane_res pres;
    memset(&pres, 0, sizeof(pres));
    if (ioctl(fd, IOCTL_GET_PLANERES, &pres) != 0 ||
        pres.count_planes == 0 || pres.count_planes > 64U) {
        return 0;
    }
    uint32_t pids[64] = {0};
    pres.plane_id_ptr = (uint64_t)(uintptr_t)pids;
    if (ioctl(fd, IOCTL_GET_PLANERES, &pres) != 0) return 0;

    uint32_t fallback = pids[0];
    for (uint32_t i = 0; i < pres.count_planes; ++i) {
        struct xr_drm_mode_get_plane gp;
        memset(&gp, 0, sizeof(gp));
        gp.plane_id = pids[i];
        if (ioctl(fd, IOCTL_GET_PLANE, &gp) == 0) {
            if (gp.possible_crtcs != 0 && (gp.possible_crtcs & main_crtc_mask) == 0) {
                continue;
            }
            if (fallback == 0) fallback = pids[i];
            uint64_t ptype = 0;
            if (find_drm_prop_id(fd, pids[i], XR_DRM_OBJ_PLANE, "type", &ptype) != 0 &&
                ptype == XR_DRM_PLANE_TYPE_PRIMARY) {
                return pids[i];
            }
        }
    }
    return fallback;
}

uint32_t xring_drm_mode_effective_fps(const struct xr_drm_mode_modeinfo *m) {
    if (!m) return 0U;
    if (m->vrefresh > 0U) return m->vrefresh;
    uint64_t denom = (uint64_t)m->htotal * (uint64_t)m->vtotal;
    if (denom == 0ULL || m->clock == 0U) return 60U;
    return (uint32_t)(((uint64_t)m->clock * 1000ULL + denom / 2ULL) / denom);
}

uint32_t xring_drm_pick_preferred_mode(const struct xr_drm_mode_modeinfo *modes,
                                       uint32_t count) {
    if (!modes || count == 0U) return 0U;

    /* Pass 1: Exact `1440x3200 @ 120fps` full-resolution high-refresh match */
    for (uint32_t i = 0U; i < count; ++i) {
        uint32_t fps = xring_drm_mode_effective_fps(&modes[i]);
        if (modes[i].hdisplay == XRING_FB_WIDTH &&
            modes[i].vdisplay == XRING_FB_HEIGHT &&
            fps == XRING_FB_TARGET_FPS) {
            return i;
        }
    }

    /* Pass 2: Highest refresh `1440x3200` mode */
    int found_res = 0;
    uint32_t best_idx = 0U;
    uint32_t best_fps = 0U;
    for (uint32_t i = 0U; i < count; ++i) {
        if (modes[i].hdisplay == XRING_FB_WIDTH && modes[i].vdisplay == XRING_FB_HEIGHT) {
            uint32_t fps = xring_drm_mode_effective_fps(&modes[i]);
            if (!found_res || fps > best_fps) {
                found_res = 1;
                best_idx = i;
                best_fps = fps;
            }
        }
    }
    return found_res ? best_idx : 0U;
}

static void cache_drm_props(xring_drm_ctx_t *ctx) {
    int fd = ctx->drm_fd;
    uint32_t cid = ctx->conn_id;
    uint32_t crtc = ctx->crtc_id;
    uint32_t pl = ctx->primary_plane_id;

    ctx->prop_conn_crtc_id = find_drm_prop_id(fd, cid, XR_DRM_OBJ_CONNECTOR, "CRTC_ID", NULL);
    ctx->prop_conn_power_mode = find_drm_prop_id(fd, cid, XR_DRM_OBJ_CONNECTOR, "power_mode", NULL);
    if (!ctx->prop_conn_power_mode) {
        ctx->prop_conn_power_mode = find_drm_prop_id(fd, cid, XR_DRM_OBJ_CONNECTOR, "dpu_drm_pm_mode", NULL);
    }

    ctx->prop_crtc_active = find_drm_prop_id(fd, crtc, XR_DRM_OBJ_CRTC, "ACTIVE", NULL);
    ctx->prop_crtc_mode_id = find_drm_prop_id(fd, crtc, XR_DRM_OBJ_CRTC, "MODE_ID", NULL);
    ctx->prop_crtc_update_en = find_drm_prop_id(fd, crtc, XR_DRM_OBJ_CRTC, "update_en", NULL);
    ctx->prop_crtc_ext_state = find_drm_prop_id(fd, crtc, XR_DRM_OBJ_CRTC, "crtc_ext_state", NULL);
    if (!ctx->prop_crtc_ext_state) {
        ctx->prop_crtc_ext_state = find_drm_prop_id(fd, crtc, XR_DRM_OBJ_CRTC, "ext_state", NULL);
    }
    ctx->prop_crtc_frame_no = find_drm_prop_id(fd, crtc, XR_DRM_OBJ_CRTC, "DPU_CRTC_FRAME_NUMBER", NULL);

    ctx->prop_plane_fb_id = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "FB_ID", NULL);
    ctx->prop_plane_crtc_id = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "CRTC_ID", NULL);
    ctx->prop_plane_src_x = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "SRC_X", NULL);
    ctx->prop_plane_src_y = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "SRC_Y", NULL);
    ctx->prop_plane_src_w = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "SRC_W", NULL);
    ctx->prop_plane_src_h = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "SRC_H", NULL);
    ctx->prop_plane_crtc_x = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "CRTC_X", NULL);
    ctx->prop_plane_crtc_y = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "CRTC_Y", NULL);
    ctx->prop_plane_crtc_w = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "CRTC_W", NULL);
    ctx->prop_plane_crtc_h = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "CRTC_H", NULL);
    ctx->prop_plane_ext_state = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "plane_ext_state", NULL);
    if (!ctx->prop_plane_ext_state) {
        ctx->prop_plane_ext_state = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "ext_state", NULL);
    }
    ctx->prop_plane_sharefd = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "sharefd", NULL);
    ctx->prop_plane_sram = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "sram", NULL);
    ctx->prop_plane_cmdlist = find_drm_prop_id(fd, pl, XR_DRM_OBJ_PLANE, "cmdlist_node_id", NULL);
}

static int commit_kms_active(xring_drm_ctx_t *ctx, int buf_idx, int allow_modeset) {
    if (!ctx || ctx->drm_fd < 0 || ctx->primary_plane_id == 0 || ctx->crtc_id == 0) return -1;

    struct xr_crtc_ext_618 cext;
    memset(&cext, 0, sizeof(cext));
    /* OS4 dpu_res_get_crtc_type_default maps DSI-1(0) to PRIMARY(1) when mixer_type==0 */
    cext.mixer_type = 0U;
    cext.lm_width = (uint16_t)XRING_FB_WIDTH;
    cext.lm_height = (uint16_t)XRING_FB_HEIGHT;

    struct xr_plane_ext_618 pext;
    memset(&pext, 0, sizeof(pext));
    pext.axi_id = 0U;

    struct xr_dpu_sram_param sram;
    sram.total_sram_size = 4096U;
    sram.left_sram_size = 4096U;
    sram.right_sram_size = 0U;
    sram.sram_base_addr = 0U;
    sram.sram_mem_map = 1U;

    uint32_t objs[3];
    uint32_t obj_pcounts[3];
    uint32_t props[32];
    uint64_t vals[32];
    uint32_t n_objs = 0U;
    uint32_t n_props = 0U;

    /* 1. CRTC properties */
    uint32_t cr_start = n_props;
    if (ctx->prop_crtc_active) { props[n_props] = ctx->prop_crtc_active; vals[n_props++] = 1ULL; }
    if (ctx->prop_crtc_mode_id && ctx->mode_blob_id) {
        props[n_props] = ctx->prop_crtc_mode_id;
        vals[n_props++] = (uint64_t)ctx->mode_blob_id;
    }
    if (ctx->prop_crtc_update_en) { props[n_props] = ctx->prop_crtc_update_en; vals[n_props++] = 1ULL; }
    if (ctx->prop_crtc_ext_state) {
        props[n_props] = ctx->prop_crtc_ext_state;
        vals[n_props++] = (uint64_t)(uintptr_t)&cext;
    }
    if (ctx->prop_crtc_frame_no) {
        ctx->xring_frame_no++;
        props[n_props] = ctx->prop_crtc_frame_no;
        vals[n_props++] = ctx->xring_frame_no;
    }
    if (n_props > cr_start) {
        objs[n_objs] = ctx->crtc_id;
        obj_pcounts[n_objs++] = n_props - cr_start;
    }

    /* 2. Connector properties */
    uint32_t c_start = n_props;
    if (ctx->prop_conn_crtc_id) {
        props[n_props] = ctx->prop_conn_crtc_id;
        vals[n_props++] = (uint64_t)ctx->crtc_id;
    }
    if (allow_modeset && ctx->prop_conn_power_mode) {
        props[n_props] = ctx->prop_conn_power_mode;
        vals[n_props++] = (uint64_t)XR_DPU_POWER_ON;
    }
    if (n_props > c_start) {
        objs[n_objs] = ctx->conn_id;
        obj_pcounts[n_objs++] = n_props - c_start;
    }

    /* 3. Primary Plane properties */
    uint32_t pl_start = n_props;
    if (ctx->prop_plane_fb_id) { props[n_props] = ctx->prop_plane_fb_id; vals[n_props++] = ctx->fb_id[buf_idx]; }
    if (ctx->prop_plane_crtc_id) { props[n_props] = ctx->prop_plane_crtc_id; vals[n_props++] = ctx->crtc_id; }
    if (ctx->prop_plane_src_x) { props[n_props] = ctx->prop_plane_src_x; vals[n_props++] = 0ULL; }
    if (ctx->prop_plane_src_y) { props[n_props] = ctx->prop_plane_src_y; vals[n_props++] = 0ULL; }
    if (ctx->prop_plane_src_w) { props[n_props] = ctx->prop_plane_src_w; vals[n_props++] = ((uint64_t)XRING_FB_WIDTH) << 16; }
    if (ctx->prop_plane_src_h) { props[n_props] = ctx->prop_plane_src_h; vals[n_props++] = ((uint64_t)XRING_FB_HEIGHT) << 16; }
    if (ctx->prop_plane_crtc_x) { props[n_props] = ctx->prop_plane_crtc_x; vals[n_props++] = 0ULL; }
    if (ctx->prop_plane_crtc_y) { props[n_props] = ctx->prop_plane_crtc_y; vals[n_props++] = 0ULL; }
    if (ctx->prop_plane_crtc_w) { props[n_props] = ctx->prop_plane_crtc_w; vals[n_props++] = XRING_FB_WIDTH; }
    if (ctx->prop_plane_crtc_h) { props[n_props] = ctx->prop_plane_crtc_h; vals[n_props++] = XRING_FB_HEIGHT; }
    if (ctx->prop_plane_ext_state) {
        props[n_props] = ctx->prop_plane_ext_state;
        vals[n_props++] = (uint64_t)(uintptr_t)&pext;
    }
    if (ctx->prop_plane_cmdlist) {
        props[n_props] = ctx->prop_plane_cmdlist;
        vals[n_props++] = ((uint64_t)XR_DPU_RCH_G_0) << 32;
    }
    if (ctx->prop_plane_sharefd) {
        props[n_props] = ctx->prop_plane_sharefd;
        vals[n_props++] = (uint64_t)(int64_t)-1;
    }
    if (ctx->prop_plane_sram) {
        props[n_props] = ctx->prop_plane_sram;
        vals[n_props++] = (uint64_t)(uintptr_t)&sram;
    }
    if (n_props > pl_start) {
        objs[n_objs] = ctx->primary_plane_id;
        obj_pcounts[n_objs++] = n_props - pl_start;
    }

    if (n_objs == 0U) return -1;
    struct xr_drm_mode_atomic at;
    memset(&at, 0, sizeof(at));
    at.flags = allow_modeset ? XR_DRM_MODE_ATOMIC_ALLOW_MS : 0U;
    at.count_objs = n_objs;
    at.objs_ptr = (uint64_t)(uintptr_t)objs;
    at.count_props_ptr = (uint64_t)(uintptr_t)obj_pcounts;
    at.props_ptr = (uint64_t)(uintptr_t)props;
    at.prop_values_ptr = (uint64_t)(uintptr_t)vals;

    int rc = drm_ioctl_retry(ctx->drm_fd, IOCTL_ATOMIC, &at);
    if (rc != 0 && !allow_modeset && errno == EINVAL) {
        at.flags = XR_DRM_MODE_ATOMIC_ALLOW_MS;
        rc = drm_ioctl_retry(ctx->drm_fd, IOCTL_ATOMIC, &at);
    }
    ctx->last_commit_rc = rc;
    ctx->last_commit_errno = (rc == 0) ? 0 : errno;
    if (rc == 0) {
        ctx->commit_ok_count++;
        ctx->powered_on = 1;
    } else {
        ctx->commit_fail_count++;
    }
    return rc;
}

static int commit_kms_power_off(xring_drm_ctx_t *ctx) {
    if (!ctx || ctx->drm_fd < 0 || ctx->crtc_id == 0) return -1;

    uint32_t objs[3];
    uint32_t obj_pcounts[3];
    uint32_t props[16];
    uint64_t vals[16];
    uint32_t n_objs = 0U;
    uint32_t n_props = 0U;

    uint32_t pl_start = n_props;
    if (ctx->primary_plane_id && ctx->prop_plane_fb_id) {
        props[n_props] = ctx->prop_plane_fb_id;
        vals[n_props++] = 0ULL;
    }
    if (ctx->primary_plane_id && ctx->prop_plane_crtc_id) {
        props[n_props] = ctx->prop_plane_crtc_id;
        vals[n_props++] = 0ULL;
    }
    if (n_props > pl_start) {
        objs[n_objs] = ctx->primary_plane_id;
        obj_pcounts[n_objs++] = n_props - pl_start;
    }

    uint32_t c_start = n_props;
    if (ctx->prop_conn_power_mode) {
        props[n_props] = ctx->prop_conn_power_mode;
        vals[n_props++] = (uint64_t)XR_DPU_POWER_OFF;
    }
    if (ctx->prop_conn_crtc_id) {
        props[n_props] = ctx->prop_conn_crtc_id;
        vals[n_props++] = 0ULL;
    }
    if (n_props > c_start) {
        objs[n_objs] = ctx->conn_id;
        obj_pcounts[n_objs++] = n_props - c_start;
    }

    uint32_t cr_start = n_props;
    if (ctx->prop_crtc_active) { props[n_props] = ctx->prop_crtc_active; vals[n_props++] = 0ULL; }
    if (ctx->prop_crtc_mode_id) { props[n_props] = ctx->prop_crtc_mode_id; vals[n_props++] = 0ULL; }
    if (ctx->prop_crtc_update_en) { props[n_props] = ctx->prop_crtc_update_en; vals[n_props++] = 0ULL; }
    if (ctx->prop_crtc_frame_no) {
        ctx->xring_frame_no++;
        props[n_props] = ctx->prop_crtc_frame_no;
        vals[n_props++] = ctx->xring_frame_no;
    }
    if (n_props > cr_start) {
        objs[n_objs] = ctx->crtc_id;
        obj_pcounts[n_objs++] = n_props - cr_start;
    }

    if (n_objs == 0U) return -1;
    struct xr_drm_mode_atomic at;
    memset(&at, 0, sizeof(at));
    at.flags = XR_DRM_MODE_ATOMIC_ALLOW_MS;
    at.count_objs = n_objs;
    at.objs_ptr = (uint64_t)(uintptr_t)objs;
    at.count_props_ptr = (uint64_t)(uintptr_t)obj_pcounts;
    at.props_ptr = (uint64_t)(uintptr_t)props;
    at.prop_values_ptr = (uint64_t)(uintptr_t)vals;

    int rc = drm_ioctl_retry(ctx->drm_fd, IOCTL_ATOMIC, &at);
    ctx->last_commit_rc = rc;
    ctx->last_commit_errno = (rc == 0) ? 0 : errno;
    if (rc == 0) {
        ctx->powered_on = 0;
        vote_dpu_bandwidth(ctx, 0);
    }
    return rc;
}

static void close_drm_device_only(xring_drm_ctx_t *ctx);

static int open_xring_drm_master(xring_drm_ctx_t *ctx) {
    char dri_dir[32];
    snprintf(dri_dir, sizeof(dri_dir), "/dev/%s", "dri");
    DIR *d = opendir(dri_dir);
    if (!d) {
        ctx->init_fail_stage = 1;
        ctx->init_fail_errno = errno;
        return -1;
    }

    struct dirent *de;
    int opened_fd = -1;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "card", 4) != 0) continue;
        char devp[128];
        snprintf(devp, sizeof(devp), "%s/%s", dri_dir, de->d_name);
        int fd = open(devp, O_RDWR | O_CLOEXEC);
        if (fd < 0) continue;

        struct xr_drm_set_client_cap cap_u = { XR_DRM_CLIENT_CAP_UNIVERSAL, 1ULL };
        struct xr_drm_set_client_cap cap_a = { XR_DRM_CLIENT_CAP_ATOMIC, 1ULL };
        (void)drm_ioctl_retry(fd, IOCTL_SET_CLIENT_CAP, &cap_u);
        if (drm_ioctl_retry(fd, IOCTL_SET_CLIENT_CAP, &cap_a) == 0) {
            (void)drm_ioctl_retry(fd, IOCTL_SET_MASTER, 0);
            struct xr_drm_mode_card_res res;
            memset(&res, 0, sizeof(res));
            if (drm_ioctl_retry(fd, IOCTL_GET_RESOURCES, &res) == 0 &&
                res.count_connectors > 0 && res.count_crtcs > 0) {
                opened_fd = fd;
                break;
            }
        }
        close(fd);
    }
    closedir(d);
    if (opened_fd < 0) {
        ctx->init_fail_stage = 1;
        ctx->init_fail_errno = ENODEV;
        return -1;
    }

    struct xr_drm_mode_card_res res;
    uint32_t fbs[64] = {0};
    uint32_t conns[64] = {0};
    uint32_t encs[64] = {0};
    memset(&res, 0, sizeof(res));
    if (drm_ioctl_retry(opened_fd, IOCTL_GET_RESOURCES, &res) != 0 ||
        res.count_connectors == 0U || res.count_crtcs == 0U) {
        ctx->init_fail_stage = 2;
        ctx->init_fail_errno = errno ? errno : ENODEV;
        close(opened_fd);
        return -2;
    }
    /* MUST supply valid buffers for ALL 4 arrays when counts > 0, else -EFAULT! */
    res.count_fbs = 64U;
    res.count_crtcs = 16U;
    res.count_connectors = 64U;
    res.count_encoders = 64U;
    res.fb_id_ptr = (uint64_t)(uintptr_t)fbs;
    res.crtc_id_ptr = (uint64_t)(uintptr_t)ctx->all_crtcs;
    res.connector_id_ptr = (uint64_t)(uintptr_t)conns;
    res.encoder_id_ptr = (uint64_t)(uintptr_t)encs;
    if (drm_ioctl_retry(opened_fd, IOCTL_GET_RESOURCES, &res) != 0 ||
        res.count_crtcs == 0U || res.count_connectors == 0U) {
        ctx->init_fail_stage = 2;
        ctx->init_fail_errno = errno ? errno : EFAULT;
        close(opened_fd);
        return -2;
    }
    if (res.count_crtcs > 16U) res.count_crtcs = 16U;
    if (res.count_connectors > 64U) res.count_connectors = 64U;
    ctx->count_crtcs = res.count_crtcs;
    ctx->crtc_id = ctx->all_crtcs[0];
    ctx->crtc_index = 0U;

    struct xr_drm_mode_modeinfo chosen_mode;
    memset(&chosen_mode, 0, sizeof(chosen_mode));
    uint32_t chosen_encoders[16] = {0};
    uint32_t chosen_enc_count = 0U;
    int got_mode = 0;
    int got_dsi = 0;

    for (uint32_t i = 0; i < res.count_connectors; ++i) {
        struct xr_drm_mode_get_connector gc;
        memset(&gc, 0, sizeof(gc));
        gc.connector_id = conns[i];
        if (drm_ioctl_retry(opened_fd, IOCTL_GET_CONNECTOR, &gc) != 0) continue;
        if (gc.connector_type == XR_DRM_MODE_CONNECTOR_WB || gc.count_modes == 0U) continue;
        int is_dsi = (gc.connector_type == XR_DRM_MODE_CONNECTOR_DSI);
        if (!is_dsi && gc.connection != XR_DRM_MODE_CONNECTED) continue;
        if (got_dsi && !is_dsi) continue;

        struct xr_drm_mode_modeinfo modes[32];
        uint32_t cprops[64];
        uint64_t cpvals[64];
        uint32_t cencs[16];
        memset(modes, 0, sizeof(modes));
        memset(cprops, 0, sizeof(cprops));
        memset(cpvals, 0, sizeof(cpvals));
        memset(cencs, 0, sizeof(cencs));

        uint32_t nmodes = gc.count_modes > 32U ? 32U : gc.count_modes;
        uint32_t nprops = gc.count_props > 64U ? 64U : gc.count_props;
        uint32_t nencs = gc.count_encoders > 16U ? 16U : gc.count_encoders;

        memset(&gc, 0, sizeof(gc));
        gc.connector_id = conns[i];
        gc.count_modes = nmodes;
        gc.modes_ptr = (uint64_t)(uintptr_t)modes;
        gc.count_props = nprops;
        gc.props_ptr = (uint64_t)(uintptr_t)cprops;
        gc.prop_values_ptr = (uint64_t)(uintptr_t)cpvals;
        gc.count_encoders = nencs;
        gc.encoders_ptr = (uint64_t)(uintptr_t)cencs;
        if (drm_ioctl_retry(opened_fd, IOCTL_GET_CONNECTOR, &gc) == 0 && gc.count_modes > 0U) {
            uint32_t actual_modes = gc.count_modes > nmodes ? nmodes : gc.count_modes;
            uint32_t pick = xring_drm_pick_preferred_mode(modes, actual_modes);
            ctx->conn_id = conns[i];
            chosen_mode = modes[pick];
            ctx->chosen_vrefresh = xring_drm_mode_effective_fps(&chosen_mode);
            if (ctx->chosen_vrefresh == 0U) ctx->chosen_vrefresh = XRING_FB_TARGET_FPS;
            snprintf(ctx->chosen_mode_name, sizeof(ctx->chosen_mode_name), "%s",
                     chosen_mode.name[0] ? chosen_mode.name : "1440x3200");
            chosen_enc_count = gc.count_encoders > nencs ? nencs : gc.count_encoders;
            if (chosen_enc_count > 16U) chosen_enc_count = 16U;
            if (chosen_enc_count > 0U) {
                memcpy(chosen_encoders, cencs, chosen_enc_count * sizeof(uint32_t));
            }
            got_mode = 1;
            if (is_dsi) {
                got_dsi = 1;
                break;
            }
        }
    }
    if (!got_mode) {
        ctx->init_fail_stage = 3;
        ctx->init_fail_errno = ENODEV;
        close(opened_fd);
        return -3;
    }

    /* Bind matching CRTC from connector's encoder possible_crtcs mask */
    for (uint32_t e = 0; e < chosen_enc_count; ++e) {
        struct xr_drm_mode_get_encoder ge;
        memset(&ge, 0, sizeof(ge));
        ge.encoder_id = chosen_encoders[e];
        if (drm_ioctl_retry(opened_fd, IOCTL_GET_ENCODER, &ge) == 0) {
            int matched = 0;
            for (uint32_t k = 0; k < ctx->count_crtcs; ++k) {
                if ((ge.possible_crtcs & (1U << k)) != 0U) {
                    ctx->crtc_id = ctx->all_crtcs[k];
                    ctx->crtc_index = k;
                    matched = 1;
                    break;
                }
            }
            if (matched) break;
        }
    }

    ctx->drm_fd = opened_fd;
    disable_non_main_crtcs(ctx);
    ctx->primary_plane_id = select_primary_plane(opened_fd, 1U << ctx->crtc_index);
    if (ctx->primary_plane_id == 0U) {
        ctx->init_fail_stage = 35;
        ctx->init_fail_errno = ENODEV;
        ctx->drm_fd = -1;
        close(opened_fd);
        return -3;
    }
    ctx->chosen_fourcc = XR_DRM_FORMAT_XRGB8888;

    for (int i = 0; i < 2; ++i) {
        struct xr_drm_mode_create_dumb cd;
        memset(&cd, 0, sizeof(cd));
        cd.width = XRING_FB_WIDTH;
        cd.height = XRING_FB_HEIGHT;
        cd.bpp = XRING_FB_BPP;
        if (drm_ioctl_retry(opened_fd, IOCTL_CREATE_DUMB, &cd) != 0) {
            ctx->init_fail_stage = 4;
            ctx->init_fail_errno = errno;
            ctx->drm_fd = -1;
            close(opened_fd);
            return -4;
        }
        struct xr_drm_mode_fb_cmd2 fb2;
        memset(&fb2, 0, sizeof(fb2));
        fb2.width = XRING_FB_WIDTH;
        fb2.height = XRING_FB_HEIGHT;
        fb2.pixel_format = XR_DRM_FORMAT_XRGB8888;
        fb2.handles[0] = cd.handle;
        fb2.pitches[0] = cd.pitch;
        if (drm_ioctl_retry(opened_fd, IOCTL_ADDFB2, &fb2) != 0) {
            fb2.pixel_format = XR_DRM_FORMAT_XBGR8888;
            if (drm_ioctl_retry(opened_fd, IOCTL_ADDFB2, &fb2) != 0) {
                ctx->init_fail_stage = 5;
                ctx->init_fail_errno = errno;
                ctx->drm_fd = -1;
                close(opened_fd);
                return -5;
            }
            ctx->chosen_fourcc = XR_DRM_FORMAT_XBGR8888;
        }
        struct xr_drm_mode_map_dumb md;
        memset(&md, 0, sizeof(md));
        md.handle = cd.handle;
        if (drm_ioctl_retry(opened_fd, IOCTL_MAP_DUMB, &md) != 0) {
            ctx->init_fail_stage = 6;
            ctx->init_fail_errno = errno;
            ctx->drm_fd = -1;
            close(opened_fd);
            return -6;
        }
        void *mp = mmap(NULL, (size_t)cd.size, PROT_READ | PROT_WRITE, MAP_SHARED,
                        opened_fd, (off_t)md.offset);
        if (mp == MAP_FAILED) {
            ctx->init_fail_stage = 7;
            ctx->init_fail_errno = errno;
            ctx->drm_fd = -1;
            close(opened_fd);
            return -7;
        }
        ctx->dumb_handle[i] = cd.handle;
        ctx->fb_id[i] = fb2.fb_id;
        ctx->dumb_pitch[i] = cd.pitch;
        ctx->dumb_size[i] = cd.size;
        ctx->map_ptr[i] = (uint32_t *)mp;
        memset(mp, 0, (size_t)cd.size);
    }

    struct xr_drm_mode_create_blob mb = {
        (uint64_t)(uintptr_t)&chosen_mode, sizeof(chosen_mode), 0
    };
    if (drm_ioctl_retry(opened_fd, IOCTL_CREATE_BLOB, &mb) == 0) {
        ctx->mode_blob_id = mb.blob_id;
    }

    cache_drm_props(ctx);
    vote_dpu_bandwidth(ctx, 1);

    /* Activate DSI-1 panel & complete 4-frame UEFI cont-display release on black FBs
     * BEFORE backlight is turned up or 120fps intro animation begins! */
    if (commit_kms_active(ctx, 0, 1) != 0) {
        ctx->init_fail_stage = 8;
        ctx->init_fail_errno = ctx->last_commit_errno;
        close_drm_device_only(ctx);
        return -8;
    }
    ctx->front_idx = 0;
    for (int seq = 2; seq <= 4; ++seq) {
        int next_idx = (seq - 1) & 1;
        sleep_ms_short(10U);
        if (commit_kms_active(ctx, next_idx, 0) == 0) {
            ctx->front_idx = next_idx;
        }
    }

    return 0;
}

static void commit_kms_buffer(xring_drm_ctx_t *ctx, int buf_idx) {
    if (!ctx || ctx->drm_fd < 0) return;
    if (ctx->screen_blanked) {
        (void)commit_kms_power_off(ctx);
        return;
    }
    int need_ms = (!ctx->powered_on) ? 1 : 0;
    if (need_ms) {
        vote_dpu_bandwidth(ctx, 1);
    }
    (void)commit_kms_active(ctx, buf_idx, need_ms);
}

int xring_drm_init(xring_drm_ctx_t *ctx, int headless,
                   const char *backlight_sysfs_dir, uint64_t now_ms) {
    if (!ctx) return -1;
    memset(ctx, 0, sizeof(*ctx));
    ctx->drm_fd = -1;
    ctx->headless_mode = headless ? 1 : 0;
    ctx->last_activity_ms = now_ms;
    ctx->chosen_vrefresh = XRING_FB_TARGET_FPS;
    snprintf(ctx->chosen_mode_name, sizeof(ctx->chosen_mode_name), "1440x3200@120");
    snprintf(ctx->backlight_dir, sizeof(ctx->backlight_dir), "%s",
             (backlight_sysfs_dir && backlight_sysfs_dir[0])
                 ? backlight_sysfs_dir
                 : "/sys/class/backlight/panel0-backlight");

    ctx->shadow_fb = (uint32_t *)calloc(XRING_FB_WIDTH * XRING_FB_HEIGHT, sizeof(uint32_t));
    if (!ctx->shadow_fb) return -2;

    char max_p[320];
    snprintf(max_p, sizeof(max_p), "%s/max_brightness", ctx->backlight_dir);
    ctx->max_brightness = read_u32_sysfs(max_p, XRING_PANEL_MAX_BRI_DEF);
    ctx->auto_brightness = 1; /* Default ON when ALS is present */
    ctx->smoothed_lux = -1.0f;
    ctx->als_valid = 0;
    if (ctx->max_brightness >= XRING_PANEL_MAX_BRI_DEF) {
        ctx->safe_brightness_val = XRING_PANEL_SAFE_BRI_DEF; /* 4096 / 16383 (25%) */
        ctx->brightness_pct = 25U;
    } else {
        ctx->safe_brightness_val = (ctx->max_brightness * 25U) / 100U;
        if (ctx->safe_brightness_val == 0) ctx->safe_brightness_val = 1U;
        ctx->brightness_pct = 25U;
    }

    if (!ctx->headless_mode) {
        if (open_xring_drm_master(ctx) != 0) {
            ctx->headless_mode = 1;
        }
    }

    (void)set_backlight_level(ctx, ctx->safe_brightness_val);
    return 0;
}

void xring_drm_present_rect(xring_drm_ctx_t *ctx,
                            int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                            const uint8_t *px_map, int is_last_part) {
    if (!ctx || !ctx->shadow_fb || !px_map) return;
    if (x1 < 0) x1 = 0;
    if (y1 < 0) y1 = 0;
    if (x2 >= (int32_t)XRING_FB_WIDTH) x2 = (int32_t)XRING_FB_WIDTH - 1;
    if (y2 >= (int32_t)XRING_FB_HEIGHT) y2 = (int32_t)XRING_FB_HEIGHT - 1;
    if (x1 > x2 || y1 > y2) return;

    uint32_t copy_w = (uint32_t)(x2 - x1 + 1);
    const uint32_t *src = (const uint32_t *)(const void *)px_map;
    for (int32_t y = y1; y <= y2; ++y) {
        uint32_t *dst_row = ctx->shadow_fb + (size_t)y * XRING_FB_WIDTH + (size_t)x1;
        memcpy(dst_row, src, (size_t)copy_w * sizeof(uint32_t));
        src += copy_w;
    }

    if (is_last_part) {
        if (!ctx->headless_mode && ctx->drm_fd >= 0 && !ctx->screen_blanked) {
            int back = 1 - ctx->front_idx;
            uint32_t *dst_map = ctx->map_ptr[back];
            uint32_t pitch_px = ctx->dumb_pitch[back] / 4U;
            if (dst_map) {
                if (ctx->chosen_fourcc == XR_DRM_FORMAT_XBGR8888) {
                    for (uint32_t ry = 0; ry < XRING_FB_HEIGHT; ++ry) {
                        const uint32_t *srow = ctx->shadow_fb + (size_t)ry * XRING_FB_WIDTH;
                        uint32_t *drow = dst_map + (size_t)ry * pitch_px;
                        for (uint32_t rx = 0; rx < XRING_FB_WIDTH; ++rx) {
                            uint32_t p = srow[rx];
                            drow[rx] = (p & 0xFF00FF00U) | ((p >> 16) & 0xFFU) | ((p & 0xFFU) << 16);
                        }
                    }
                } else {
                    for (uint32_t ry = 0; ry < XRING_FB_HEIGHT; ++ry) {
                        memcpy(dst_map + (size_t)ry * pitch_px,
                               ctx->shadow_fb + (size_t)ry * XRING_FB_WIDTH,
                               XRING_FB_STRIDE);
                    }
                }
                commit_kms_buffer(ctx, back);
                ctx->front_idx = back;
            }
        }
        ctx->flip_count++;
    }
}

void xring_drm_clear_all_buffers(xring_drm_ctx_t *ctx) {
    if (!ctx) return;
    if (ctx->shadow_fb) {
        memset(ctx->shadow_fb, 0, XRING_FB_SIZE_BYTES);
    }
    if (!ctx->headless_mode && ctx->drm_fd >= 0) {
        for (int i = 0; i < 2; ++i) {
            if (ctx->map_ptr[i] && ctx->dumb_size[i] > 0ULL) {
                memset(ctx->map_ptr[i], 0, (size_t)ctx->dumb_size[i]);
            }
        }
    }
}

void xring_drm_present_shadow_band(xring_drm_ctx_t *ctx, int32_t y0, int32_t y1) {
    if (!ctx || !ctx->shadow_fb) return;
    if (y0 < 0) y0 = 0;
    if (y1 >= (int32_t)XRING_FB_HEIGHT) y1 = (int32_t)XRING_FB_HEIGHT - 1;

    if (!ctx->headless_mode && ctx->drm_fd >= 0 && !ctx->screen_blanked) {
        int back = 1 - ctx->front_idx;
        uint32_t *dst_map = ctx->map_ptr[back];
        uint32_t pitch_px = ctx->dumb_pitch[back] / 4U;
        if (dst_map) {
            if (y0 <= y1) {
                if (ctx->chosen_fourcc == XR_DRM_FORMAT_XBGR8888) {
                    for (int32_t ry = y0; ry <= y1; ++ry) {
                        const uint32_t *srow = ctx->shadow_fb + (size_t)ry * XRING_FB_WIDTH;
                        uint32_t *drow = dst_map + (size_t)ry * pitch_px;
                        for (uint32_t rx = 0; rx < XRING_FB_WIDTH; ++rx) {
                            uint32_t p = srow[rx];
                            drow[rx] = (p & 0xFF00FF00U) | ((p >> 16) & 0xFFU) | ((p & 0xFFU) << 16);
                        }
                    }
                } else if (pitch_px == XRING_FB_WIDTH) {
                    size_t row_off = (size_t)y0 * XRING_FB_WIDTH;
                    size_t copy_bytes = (size_t)(y1 - y0 + 1) * XRING_FB_STRIDE;
                    memcpy(dst_map + row_off, ctx->shadow_fb + row_off, copy_bytes);
                } else {
                    for (int32_t ry = y0; ry <= y1; ++ry) {
                        memcpy(dst_map + (size_t)ry * pitch_px,
                               ctx->shadow_fb + (size_t)ry * XRING_FB_WIDTH,
                               XRING_FB_STRIDE);
                    }
                }
            }
            commit_kms_buffer(ctx, back);
            ctx->front_idx = back;
        }
    }
    ctx->flip_count++;
}

int xring_drm_set_brightness_pct(xring_drm_ctx_t *ctx, uint8_t pct) {
    if (!ctx) return -1;
    if (pct < 5U) pct = 5U;
    if (pct > 100U) pct = 100U;

    ctx->brightness_pct = pct;
    uint32_t val = ((uint32_t)ctx->max_brightness * (uint32_t)pct + 50U) / 100U;
    if (pct == 25U && ctx->max_brightness == XRING_PANEL_MAX_BRI_DEF) {
        val = XRING_PANEL_SAFE_BRI_DEF;
    }
    if (val == 0U) val = 1U;
    ctx->safe_brightness_val = val;
    if (!ctx->screen_blanked) {
        return set_backlight_level(ctx, val);
    }
    return 0;
}

void xring_drm_set_auto_brightness(xring_drm_ctx_t *ctx, int enabled) {
    if (!ctx) return;
    ctx->auto_brightness = enabled ? 1 : 0;
    if (!ctx->auto_brightness) {
        ctx->als_valid = 0;
        ctx->smoothed_lux = -1.0f;
    }
}

static uint8_t map_lux_to_bri_pct(float lux) {
    if (lux <= 5.0f)    return 18U;
    if (lux <= 50.0f)   return (uint8_t)(18.0f + (lux - 5.0f) * (14.0f / 45.0f));     /* 18..32% */
    if (lux <= 300.0f)  return (uint8_t)(32.0f + (lux - 50.0f) * (20.0f / 250.0f));   /* 32..52% */
    if (lux <= 1500.0f) return (uint8_t)(52.0f + (lux - 300.0f) * (26.0f / 1200.0f)); /* 52..78% */
    if (lux <= 6000.0f) return (uint8_t)(78.0f + (lux - 1500.0f) * (17.0f / 4500.0f));/* 78..95% */
    return 95U;
}

int xring_drm_poll_als_auto_brightness(xring_drm_ctx_t *ctx,
                                       const char *sys_root,
                                       const char *vendor_dir) {
    if (!ctx || !ctx->auto_brightness || ctx->screen_blanked) return 0;
    const char *sr = (sys_root && sys_root[0]) ? sys_root : "/sys";

    float lux = -1.0f;
    char iio_dir[320];
    snprintf(iio_dir, sizeof(iio_dir), "%s/bus/iio/devices", sr);
    DIR *d = opendir(iio_dir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strncmp(de->d_name, "iio:device", 10) != 0) continue;
            static const char *const kAttrs[2] = { "in_illuminance_input", "in_illuminance_raw" };
            for (int k = 0; k < 2; ++k) {
                char ap[448], tbuf[64];
                snprintf(ap, sizeof(ap), "%s/%s/%s", iio_dir, de->d_name, kAttrs[k]);
                int fd = open(ap, O_RDONLY | O_CLOEXEC);
                if (fd >= 0) {
                    ssize_t r = read(fd, tbuf, sizeof(tbuf) - 1U);
                    close(fd);
                    if (r > 0) {
                        tbuf[r] = '\0';
                        char *ep = NULL;
                        float v = strtof(tbuf, &ep);
                        if (ep != tbuf && v >= 0.0f) {
                            lux = (k == 1 && v > 100.0f) ? (v * 0.085f) : v;
                            break;
                        }
                    }
                }
            }
            if (lux >= 0.0f) break;
        }
        closedir(d);
    }

    if (lux < 0.0f && vendor_dir && vendor_dir[0]) {
        char sp[384], sbuf[256];
        snprintf(sp, sizeof(sp), "%s/sensor_als_prox.state", vendor_dir);
        int fd = open(sp, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t r = read(fd, sbuf, sizeof(sbuf) - 1U);
            close(fd);
            if (r > 0) {
                sbuf[r] = '\0';
                const char *lp = strstr(sbuf, "ambient_lux=");
                if (!lp) lp = strstr(sbuf, "lux=");
                if (lp) {
                    const char *eq = strchr(lp, '=');
                    if (eq) {
                        char *ep = NULL;
                        float v = strtof(eq + 1, &ep);
                        if (ep != eq + 1 && v >= 0.0f) lux = v;
                    }
                }
            }
        }
    }

    if (lux < 0.0f) {
        /* No ALS reading -> comfortable fallback brightness (45%) */
        ctx->als_valid = 0;
        if (ctx->smoothed_lux < 0.0f) {
            ctx->smoothed_lux = 180.0f;
            (void)xring_drm_set_brightness_pct(ctx, 45U);
        }
        return 0;
    }

    ctx->als_valid = 1;
    if (ctx->smoothed_lux < 0.0f) {
        ctx->smoothed_lux = lux;
    } else {
        ctx->smoothed_lux = ctx->smoothed_lux * 0.72f + lux * 0.28f;
    }
    uint8_t target_pct = map_lux_to_bri_pct(ctx->smoothed_lux);
    if (target_pct != ctx->brightness_pct) {
        (void)xring_drm_set_brightness_pct(ctx, target_pct);
        return 1;
    }
    return 0;
}

int xring_drm_set_blanked(xring_drm_ctx_t *ctx, int blanked) {
    if (!ctx) return -1;
    int want = blanked ? 1 : 0;
    if (ctx->screen_blanked == want) {
        return 0;
    }
    ctx->screen_blanked = want;
    if (want) {
        if (ctx->shadow_fb) {
            memset(ctx->shadow_fb, 0, XRING_FB_SIZE_BYTES);
        }
        /* Zero backlight FIRST while DSI panel is still initialized, then clear
         * BOTH scanout dumb buffers so waking never flashes the stale pre-sleep UI. */
        int rc = set_backlight_level(ctx, 0U);
        for (int i = 0; i < 2; ++i) {
            if (ctx->map_ptr[i] && ctx->dumb_size[i] > 0U) {
                memset(ctx->map_ptr[i], 0, (size_t)ctx->dumb_size[i]);
            }
        }
        if (!ctx->headless_mode && ctx->drm_fd >= 0) {
            (void)commit_kms_power_off(ctx);
        }
        return rc;
    }
    /* Wake: power ON panel via ALLOW_MODESET FIRST, then restore backlight */
    if (!ctx->headless_mode && ctx->drm_fd >= 0) {
        vote_dpu_bandwidth(ctx, 1);
        (void)commit_kms_active(ctx, ctx->front_idx, 1);
    }
    return set_backlight_level(ctx, ctx->safe_brightness_val);
}

int xring_drm_tick_idle_guard(xring_drm_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -1;
    if (!ctx->screen_blanked && now_ms >= ctx->last_activity_ms &&
        (now_ms - ctx->last_activity_ms) >= XRING_IDLE_BLANK_MS) {
        (void)xring_drm_set_blanked(ctx, 1);
        return 1;
    }
    return 0;
}

int xring_drm_notify_user_activity(xring_drm_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -1;
    ctx->last_activity_ms = now_ms;
    if (ctx->screen_blanked) {
        (void)xring_drm_set_blanked(ctx, 0);
        return 1;
    }
    return 0;
}

int xring_drm_force_bri0(xring_drm_ctx_t *ctx) {
    if (!ctx) return -1;
    ctx->screen_blanked = 1;
    return set_backlight_level(ctx, 0U);
}

static void put_le16_b(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32_b(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

int xring_drm_export_bmp(const xring_drm_ctx_t *ctx, const char *bmp_path) {
    if (!ctx || !ctx->shadow_fb || !bmp_path) return -1;
    const uint32_t row_bytes = XRING_FB_WIDTH * 3U;
    const uint32_t pixel_bytes = row_bytes * XRING_FB_HEIGHT;
    const uint32_t file_bytes = 54U + pixel_bytes;

    int fd = open(bmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -2;

    uint8_t hdr[54];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 'B';
    hdr[1] = 'M';
    put_le32_b(hdr + 2, file_bytes);
    put_le32_b(hdr + 10, 54U);
    put_le32_b(hdr + 14, 40U);
    put_le32_b(hdr + 18, XRING_FB_WIDTH);
    put_le32_b(hdr + 22, (uint32_t)(-(int32_t)XRING_FB_HEIGHT));
    put_le16_b(hdr + 26, 1U);
    put_le16_b(hdr + 28, 24U);
    put_le32_b(hdr + 34, pixel_bytes);
    put_le32_b(hdr + 38, 25197U);
    put_le32_b(hdr + 42, 25197U);

    if (write(fd, hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) {
        close(fd);
        return -3;
    }

    uint8_t *row = (uint8_t *)malloc(row_bytes);
    if (!row) {
        close(fd);
        return -4;
    }
    for (uint32_t y = 0; y < XRING_FB_HEIGHT; ++y) {
        const uint32_t *src = ctx->shadow_fb + (size_t)y * XRING_FB_WIDTH;
        for (uint32_t x = 0; x < XRING_FB_WIDTH; ++x) {
            uint32_t px = src[x];
            row[x * 3U + 0U] = (uint8_t)(px & 0xFFU);
            row[x * 3U + 1U] = (uint8_t)((px >> 8) & 0xFFU);
            row[x * 3U + 2U] = (uint8_t)((px >> 16) & 0xFFU);
        }
        size_t sent = 0;
        while (sent < row_bytes) {
            ssize_t w = write(fd, row + sent, row_bytes - sent);
            if (w <= 0) {
                free(row);
                close(fd);
                return -5;
            }
            sent += (size_t)w;
        }
    }
    free(row);
    close(fd);
    return 0;
}

void xring_drm_compute_stats(const xring_drm_ctx_t *ctx, uint32_t bg_rgb24,
                             xring_fb_stats_t *out_stats) {
    if (!out_stats) return;
    memset(out_stats, 0, sizeof(*out_stats));
    if (!ctx || !ctx->shadow_fb) return;

    uint64_t total = (uint64_t)XRING_FB_WIDTH * (uint64_t)XRING_FB_HEIGHT;
    out_stats->total_pixels = total;
    uint32_t bg = bg_rgb24 & 0x00FFFFFFU;
    int is_light_bg = (((bg >> 16) & 0xFFU) > 160U);

    for (uint64_t i = 0; i < total; ++i) {
        uint32_t rgb = ctx->shadow_fb[i] & 0x00FFFFFFU;
        if (rgb != bg) {
            out_stats->non_bg_pixels++;
        }
        uint8_t r = (uint8_t)((rgb >> 16) & 0xFFU);
        uint8_t g = (uint8_t)((rgb >> 8) & 0xFFU);
        uint8_t b = (uint8_t)(rgb & 0xFFU);

        /* Pure blue only (exclude lavender/iris purple icons #C084FC/#7E3AF2/#B088F9/#6D4AFF) */
        if (b > 180U && b > r + 40U && r < 110U && g >= r) {
            out_stats->accent_blue_pixels++;
        }
        if (g > 135U && g > r + 35U && b < 170U) {
            out_stats->ready_green_pixels++;
        }
        if (r > 190U && r > g + 60U && r > b + 60U) {
            out_stats->danger_red_pixels++;
        }
        if (is_light_bg) {
            /* Dark typography (`#1F171A` / `#6E6167`) on `#F6F3F4` / `#FFFFFF` */
            if (r < 95U && g < 110U && b < 125U) {
                out_stats->contrast_text_pixels++;
            }
        } else {
            /* Crisp light typography (`#FBF8F9`) on `#000000` / `#181518` */
            if (r > 200U && g > 200U && b > 200U) {
                out_stats->contrast_text_pixels++;
            }
        }
    }
    out_stats->frame_crc32 = rec_crc32_ieee((const uint8_t *)ctx->shadow_fb, XRING_FB_SIZE_BYTES);
}

static void close_drm_device_only(xring_drm_ctx_t *ctx) {
    if (!ctx) return;
    if (ctx->drm_fd >= 0) {
        if (ctx->mode_blob_id) {
            struct xr_drm_mode_destroy_blob db = { ctx->mode_blob_id };
            (void)ioctl(ctx->drm_fd, IOCTL_DESTROY_BLOB, &db);
            ctx->mode_blob_id = 0U;
        }
        if (ctx->crtc_ext_blob_id) {
            struct xr_drm_mode_destroy_blob db = { ctx->crtc_ext_blob_id };
            (void)ioctl(ctx->drm_fd, IOCTL_DESTROY_BLOB, &db);
            ctx->crtc_ext_blob_id = 0U;
        }
        if (ctx->plane_ext_blob_id) {
            struct xr_drm_mode_destroy_blob db = { ctx->plane_ext_blob_id };
            (void)ioctl(ctx->drm_fd, IOCTL_DESTROY_BLOB, &db);
            ctx->plane_ext_blob_id = 0U;
        }
        for (int i = 0; i < 2; ++i) {
            if (ctx->map_ptr[i]) {
                munmap(ctx->map_ptr[i], (size_t)ctx->dumb_size[i]);
                ctx->map_ptr[i] = NULL;
            }
            if (ctx->fb_id[i]) {
                uint32_t id = ctx->fb_id[i];
                (void)ioctl(ctx->drm_fd, IOCTL_RMFB, &id);
                ctx->fb_id[i] = 0U;
            }
            if (ctx->dumb_handle[i]) {
                struct xr_drm_mode_destroy_dumb dd = { ctx->dumb_handle[i] };
                (void)ioctl(ctx->drm_fd, IOCTL_DESTROY_DUMB, &dd);
                ctx->dumb_handle[i] = 0U;
            }
        }
        (void)ioctl(ctx->drm_fd, IOCTL_DROP_MASTER, 0);
        close(ctx->drm_fd);
        ctx->drm_fd = -1;
    }
    ctx->powered_on = 0;
}

void xring_drm_destroy(xring_drm_ctx_t *ctx) {
    if (!ctx) return;
    close_drm_device_only(ctx);
    free(ctx->shadow_fb);
    ctx->shadow_fb = NULL;
}
