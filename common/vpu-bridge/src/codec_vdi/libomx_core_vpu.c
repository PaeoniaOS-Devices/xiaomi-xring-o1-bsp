/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * libomx_core_vpu.c - Pure OHOS Musl OpenMAX IL 1.1.2 Core & VPU V2 Component
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Implements `libOMX_Core.z.so` (and embedded into `libdijun_vpu_codec_vdi.z.so`):
 *   - Advertises 13 components including `OMX.dijun.video.decoder.av1` &
 *     `OMX.xring.video.decoder.av1`, unlocked to 8K (`8192x4320`), 4K60, P010,
 *     `<=120 Mbps` bitrate clamp, and `<=2.75 MiB` encoded AU cap.
 *   - External `OH_NativeBuffer` DMA-BUF Zero-Copy Output Pool (`OP_REG_OUT_BUF`,
 *     `OP_RETURN_OUT_BUF`, 4-step `OP_UNREG_OUT_POOL`) with seamless HW repack
 *     fallback for non-64B portrait 8-bit SurfaceBuffers (`720x1280`, `480x852`).
 *   - SpatialDap Vision `NAL_UNSPEC62` RPU display-order side-channel (`dijun_vpu_omx_pop_rpu`).
 *   - Unconditional Anti-Gray Contract: ZERO `memset(128)` fake gray frames;
 *     disconnected bridge returns `0x80001000`, `hw_vdec=0` returns `0x80001009`.
 *   - Exports 4096B-aligned `__cfi_check`, zero `abort`/`assert`/`exit`/`fchmod`.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_codec_vdi.h"
#include "dijun_vpu_annexb_split.h"

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_OMX_BUFFERS   64u
#define MAX_RPU_OUT_FIFO  64u

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t CallSiteTypeId, void *TargetAddr, void *DiagData)
{
    (void)CallSiteTypeId;
    (void)TargetAddr;
    (void)DiagData;
}

struct omx_comp_desc {
    const char *name;
    const char *role;
    const char *mime;
    const char *alt_mime;
    uint32_t    codec_type;
    uint32_t    is_encoder;
};

__attribute__((used))
static const char g_dijun_omx_build_tag[] = "dijun-omx-core-r4p8-m1-r2-20261213";
__attribute__((used, retain))
static const char g_dijun_omx_r4p9_m1_next_tag[] = "dijun-omx-core-r4p9-m1-next-20261213";
__attribute__((used, retain))
static const char g_dijun_omx_r4p8_m1_tag[] = "dijun-omx-core-r4p8-m1-20261211";
__attribute__((used, retain))
static const char g_dijun_omx_w44_tag[] = "dijun-omx-core-w44-v2-20261127";
__attribute__((used, retain))
static const char g_dijun_omx_r7_tag[] = "dijun-omx-core-w44-v2-r7-20261127";
__attribute__((used, retain))
static const char g_dijun_omx_w48_tag[] = "dijun-omx-core-w48-p2-20261128";
__attribute__((used, retain))
static const char g_dijun_omx_w49b_tag[] = "dijun-omx-core-w49b-t2-20261129";
__attribute__((used, retain))
static const char g_dijun_omx_w49f_tag[] = "dijun-omx-core-w49f-t2-20261130";
__attribute__((used, retain))
static const char g_dijun_omx_mod03_tag[] = "dijun-omx-core-mod03-vpu-20261202";
__attribute__((used))
static const char g_dijun_omx_compat_tag[] = "dijun-omx-core-w43-20261126";

struct ohos_buffer_handle_prefix {
    int32_t fd;      /* +0x00 */
    int32_t width;   /* +0x04 */
    int32_t stride;  /* +0x08 */
    int32_t height;  /* +0x0c */
    int32_t size;    /* +0x10 */
    int32_t format;  /* +0x14 */
};

static pthread_mutex_t g_mode_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_mode_file_override[128];

void dijun_vpu_set_mode_file_override(const char *path)
{
    pthread_mutex_lock(&g_mode_mu);
    if (path && path[0]) {
        snprintf(g_mode_file_override, sizeof(g_mode_file_override), "%s", path);
    } else {
        g_mode_file_override[0] = '\0';
    }
    pthread_mutex_unlock(&g_mode_mu);
}

static int mode_has_token(const char *s, const char *tok)
{
    if (!s || !tok || !tok[0]) return 0;
    size_t tlen = strlen(tok);
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == ';') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != ',' && *p != ';') p++;
        if ((size_t)(p - start) == tlen && memcmp(start, tok, tlen) == 0) return 1;
    }
    return 0;
}

static void read_hwcodec_mode_str(char *buf, size_t cap)
{
    buf[0] = '\0';
    const char *env = getenv("DIJUN_HWCODEC_MODE");
    if (env && env[0]) {
        snprintf(buf, cap, "%s", env);
        return;
    }
    char path[128];
    int has_override = 0;
    pthread_mutex_lock(&g_mode_mu);
    if (g_mode_file_override[0]) {
        snprintf(path, sizeof(path), "%s", g_mode_file_override);
        has_override = 1;
    } else {
        path[0] = '\0';
    }
    pthread_mutex_unlock(&g_mode_mu);

    if (!has_override) {
        /* T6 (P0-5): Production service domains (e.g. av_codec_service OS_HCodecLoop) MUST NOT
         * probe /data/local/tmp (triggers data_local_tmp:dir search AVC under Enforcing=1).
         * Only root (uid 0) or shell/hdc (uid 2000) CLI probes consult DIJUN_HWCODEC_MODE_PATH. */
        uid_t euid = geteuid();
        if (euid != 0u && euid != 2000u) {
            return;
        }
        snprintf(path, sizeof(path), "%s", DIJUN_HWCODEC_MODE_PATH);
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    buf[(n > 0) ? (size_t)n : 0u] = '\0';
}

int dijun_vpu_hw_decode_enabled(void)
{
    char buf[64];
    read_hwcodec_mode_str(buf, sizeof(buf));
    if (!buf[0]) return 1;
    if (mode_has_token(buf, "sw") || mode_has_token(buf, "0") ||
        mode_has_token(buf, "off") || mode_has_token(buf, "all_sw")) {
        return 0;
    }
    return 1;
}

int dijun_vpu_hw_encode_enabled(void)
{
    char buf[64];
    read_hwcodec_mode_str(buf, sizeof(buf));
    if (!buf[0]) return 1;
    if (mode_has_token(buf, "sw_enc") || mode_has_token(buf, "0") ||
        mode_has_token(buf, "off") || mode_has_token(buf, "all_sw")) {
        return 0;
    }
    return 1;
}

#ifndef OHOS_PIXEL_FMT_RGB_565
#define OHOS_PIXEL_FMT_RGB_565               3
#endif
#ifndef OHOS_PIXEL_FMT_RGBX_8888
#define OHOS_PIXEL_FMT_RGBX_8888             11
#endif
#ifndef OHOS_PIXEL_FMT_BGRX_8888
#define OHOS_PIXEL_FMT_BGRX_8888             19
#endif
#ifndef OHOS_PIXEL_FMT_RGBA_1010102
#define OHOS_PIXEL_FMT_RGBA_1010102          34
#endif
#ifndef OHOS_PIXEL_FMT_YCBCR_420_P
#define OHOS_PIXEL_FMT_YCBCR_420_P           28
#endif
#ifndef OHOS_PIXEL_FMT_YCRCB_420_P
#define OHOS_PIXEL_FMT_YCRCB_420_P           29
#endif

static void omx_diag_reject_rl(const char *tag, uint64_t mod, int32_t fmt, int is_dyn)
{
    static pthread_mutex_t rl_mu = PTHREAD_MUTEX_INITIALIZER;
    static uint64_t last_ns = 0ULL;
    static uint32_t suppressed = 0u;
    struct timespec ts;
    uint64_t now_ns = 0ULL;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
    uint32_t sup_snap = 0u;
    int emit = 0;
    pthread_mutex_lock(&rl_mu);
    if (last_ns == 0ULL || now_ns < last_ns || (now_ns - last_ns) >= 1000000000ULL) {
        last_ns = now_ns ? now_ns : 1ULL;
        sup_snap = suppressed;
        suppressed = 0u;
        emit = 1;
    } else {
        suppressed++;
    }
    pthread_mutex_unlock(&rl_mu);
    if (emit) {
        char line[192];
        int n = snprintf(line, sizeof(line),
                         "[dijun_omx_vpu] reject reason=%s mod=0x%016llx fmt=%d dyn=%d suppressed=%u\n",
                         tag ? tag : "unknown", (unsigned long long)mod, fmt, is_dyn, sup_snap);
        if (n > 0) {
            size_t wn = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1u);
            ssize_t wr = write(STDERR_FILENO, line, wn);
            (void)wr;
        }
    }
}

static int is_ohos_rgbx_or_rgba(int32_t fmt)
{
    return (fmt == OHOS_PIXEL_FMT_RGBA_8888 || fmt == OHOS_PIXEL_FMT_RGBX_8888) ? 1 : 0;
}

static int is_ohos_bgrx_or_bgra(int32_t fmt)
{
    return (fmt == OHOS_PIXEL_FMT_BGRA_8888 || fmt == OHOS_PIXEL_FMT_BGRX_8888) ? 1 : 0;
}

static int is_ohos_rgb32_8bit(int32_t fmt)
{
    return (is_ohos_rgbx_or_rgba(fmt) || is_ohos_bgrx_or_bgra(fmt)) ? 1 : 0;
}

static int is_nv21_color(OMX_U32 fmt)
{
    return (fmt == OMX_COLOR_FormatYVU420SemiPlanar ||
            fmt == OMX_COLOR_FormatVendorNV21 ||
            fmt == (OMX_U32)OHOS_PIXEL_FMT_YCRCB_420_SP ||
            fmt == 3u) ? 1 : 0;
}

static int is_p010_vu_color(OMX_U32 fmt)
{
    return (fmt == (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010 ||
            fmt == 2002u) ? 1 : 0;
}

static int is_p010_color(OMX_U32 fmt)
{
    return (fmt == OMX_COLOR_FormatVendorP010 ||
            fmt == OMX_COLOR_FormatYUV420Planar10bit ||
            fmt == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010 ||
            fmt == (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010 ||
            fmt == 54u || fmt == 7u || fmt == 6u ||
            fmt == 2001u || fmt == 2002u) ? 1 : 0;
}

static uint32_t omx_to_dijun_fmt_ex(OMX_U32 fmt, int is_encoder)
{
    if (is_encoder && is_p010_vu_color(fmt)) return DIJUN_VPU_FMT_P010_VU;
    if (is_p010_color(fmt)) return DIJUN_VPU_FMT_P010;
    if (is_nv21_color(fmt)) return DIJUN_VPU_FMT_NV21;
    if (fmt == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_420_P ||
        fmt == (OMX_U32)OHOS_PIXEL_FMT_YCRCB_420_P) return DIJUN_VPU_FMT_I420;
    if (fmt == (OMX_U32)OHOS_PIXEL_FMT_RGBA_8888 ||
        fmt == (OMX_U32)OHOS_PIXEL_FMT_RGBX_8888) return DIJUN_VPU_FMT_RGBA8888;
    /* Note: 19 collides between OHOS PIXEL_FMT_BGRX_8888 (encoder) and OMX_COLOR_FormatYUV420Planar (decoder). */
    if (fmt == (OMX_U32)OHOS_PIXEL_FMT_BGRA_8888 ||
        (is_encoder && fmt == (OMX_U32)OHOS_PIXEL_FMT_BGRX_8888)) return DIJUN_VPU_FMT_BGRA8888;
    return DIJUN_VPU_FMT_NV12;
}

static uint32_t omx_to_dijun_fmt(OMX_U32 fmt)
{
    return omx_to_dijun_fmt_ex(fmt, 0);
}

static int32_t omx_or_graphic_to_ohos_pixfmt_ex(OMX_U32 fmt, int is_graphic_ns, int is_encoder)
{
    switch (fmt) {
    case (OMX_U32)OHOS_PIXEL_FMT_YCBCR_420_SP:
    case OMX_COLOR_FormatYUV420SemiPlanar:
    case OMX_COLOR_FormatVendorNV12:
        return OHOS_PIXEL_FMT_YCBCR_420_SP;
    case (OMX_U32)OHOS_PIXEL_FMT_BGRX_8888: /* 19 == OMX_COLOR_FormatYUV420Planar in legacy OMX namespace */
        return (is_graphic_ns || is_encoder)
                   ? OHOS_PIXEL_FMT_BGRX_8888
                   : OHOS_PIXEL_FMT_YCBCR_420_SP;
    case (OMX_U32)OHOS_PIXEL_FMT_YCRCB_420_SP:
    case OMX_COLOR_FormatYVU420SemiPlanar:
    case OMX_COLOR_FormatVendorNV21:
        return OHOS_PIXEL_FMT_YCRCB_420_SP;
    case (OMX_U32)OHOS_PIXEL_FMT_YCBCR_420_P:
        return OHOS_PIXEL_FMT_YCBCR_420_P;
    case (OMX_U32)OHOS_PIXEL_FMT_YCRCB_420_P:
        return OHOS_PIXEL_FMT_YCRCB_420_P;
    case 3u: /* Legacy OH_AV_PIXEL_FORMAT_NV21 vs OHOS GraphicPixelFormat PIXEL_FMT_RGB_565 */
        return is_graphic_ns ? OHOS_PIXEL_FMT_RGB_565 : OHOS_PIXEL_FMT_YCRCB_420_SP;
    case (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010:
    case OMX_COLOR_FormatYUV420Planar10bit:
    case OMX_COLOR_FormatVendorP010:
    case 7u:
    case 6u:
    case 2001u:
        return OHOS_PIXEL_FMT_YCBCR_P010;
    case (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010:
    case 2002u:
        return OHOS_PIXEL_FMT_YCRCB_P010;
    case (OMX_U32)OHOS_PIXEL_FMT_RGBX_8888:
        return OHOS_PIXEL_FMT_RGBX_8888;
    case (OMX_U32)OHOS_PIXEL_FMT_RGBA_8888:
        return OHOS_PIXEL_FMT_RGBA_8888;
    case (OMX_U32)OHOS_PIXEL_FMT_BGRA_8888:
        return OHOS_PIXEL_FMT_BGRA_8888;
    case (OMX_U32)OHOS_PIXEL_FMT_RGBA_1010102:
        return OHOS_PIXEL_FMT_RGBA_1010102;
    default:
        return OHOS_PIXEL_FMT_YCBCR_420_SP;
    }
}

static int32_t omx_or_graphic_to_ohos_pixfmt(OMX_U32 fmt)
{
    return omx_or_graphic_to_ohos_pixfmt_ex(fmt, 0, 0);
}

static void calc_surface_handle_layout(uint32_t raw_w, uint32_t raw_h, int32_t bh_fmt,
                                       uint32_t *out_w, uint32_t *out_h,
                                       uint32_t *out_stride, uint32_t *out_pixels,
                                       uint32_t *out_aligned_pixels, uint32_t *out_total_size)
{
    uint32_t w = (raw_w >= 16u) ? raw_w : 320u;
    uint32_t h = (raw_h >= 16u) ? raw_h : 240u;
    if (w > 16384u) w = 16384u;
    if (h > 16384u) h = 16384u;

    uint32_t stride = 0u;
    uint64_t pixels64 = 0u;
    if (is_ohos_rgb32_8bit(bh_fmt) || bh_fmt == OHOS_PIXEL_FMT_RGBA_1010102) {
        stride = (w * 4u + 63u) & ~63u;
        uint32_t bh_back = (h + 3u) & ~3u;
        pixels64 = (uint64_t)stride * (uint64_t)bh_back;
    } else if (bh_fmt == OHOS_PIXEL_FMT_YCBCR_P010 || bh_fmt == OHOS_PIXEL_FMT_YCRCB_P010) {
        w = (w + 1u) & ~1u;
        h = (h + 1u) & ~1u;
        stride = (w * 2u + 127u) & ~127u;
        uint32_t reserve_h = (h + 63u) & ~63u;
        pixels64 = (uint64_t)stride * (uint64_t)reserve_h + (uint64_t)stride * (uint64_t)(reserve_h / 2u);
    } else if (bh_fmt == OHOS_PIXEL_FMT_YCBCR_420_P || bh_fmt == OHOS_PIXEL_FMT_YCRCB_420_P) {
        w = (w + 1u) & ~1u;
        h = (h + 1u) & ~1u;
        stride = (w + 255u) & ~255u;
        uint32_t reserve_h = (h + 63u) & ~63u;
        pixels64 = (uint64_t)stride * (uint64_t)reserve_h + (uint64_t)stride * (uint64_t)(reserve_h / 2u);
    } else {
        w = (w + 1u) & ~1u;
        h = (h + 1u) & ~1u;
        stride = (w + 127u) & ~127u;
        uint32_t reserve_h = (h + 63u) & ~63u;
        pixels64 = (uint64_t)stride * (uint64_t)reserve_h + (uint64_t)stride * (uint64_t)(reserve_h / 2u);
    }

    uint64_t aligned64 = (pixels64 + 4095ULL) & ~4095ULL;
    uint64_t total64 = aligned64 + 4096ULL;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    if (out_stride) *out_stride = stride;
    if (out_pixels) *out_pixels = (uint32_t)pixels64;
    if (out_aligned_pixels) *out_aligned_pixels = (uint32_t)aligned64;
    if (out_total_size) *out_total_size = (uint32_t)total64;
}

#define DMTA_V4_MAGIC           0x444D5441u
#define DMTA_V4_VERSION         4u
#define DMTA_V4_MAX_KEYS        32u
#define DMTA_V4_ARENA_SIZE      3680u
#define DMTA_V4_MOD_TRAILER_SZ  64u
#define DMTA_V4_FLAG_CACHED_HEAP     (1u << 0) /* META_FLAG_CACHED_HEAP */
#define DMTA_V4_FLAG_HAS_MOD_TRAILER (1u << 1)
#define DMTA_V4_MAX_VAL_SIZE    2048u
#define DMTA_KEY_CS_INFO        1u
#define DMTA_KEY_CS_TYPE        2u
#define DMTA_KEY_HDR_META_TYPE  3u
#define DMTA_KEY_HDR_STATIC     4u
#define DMTA_KEY_HDR_DYNAMIC    5u
#define DMTA_KEY_DYN_HDR_RPU       6u
#define DMTA_KEY_CROP_RECT      7u
#define DMTA_KEY_DIJUN_SLICE_H  0x444A5348u /* "DJSH": 4B uint32_t output slice_height */
#define DMTA_KEY_DYN_HDR_ROUTE     0x444F5652u /* "DOVR": 8B {u32 profile, u32 route (1=DMTA, 2=CB1_GPU)} */

struct omx_dmta_v4_entry {
    uint32_t key;
    uint16_t offset;
    uint16_t length;
    uint32_t flags;
};

struct omx_dmta_v4_page {
    uint32_t magic;
    uint32_t version;
    uint32_t write_lock;
    uint32_t seq;
    uint32_t count;
    uint32_t arena_used;
    uint32_t reserved0;
    uint32_t reserved1;
    struct omx_dmta_v4_entry entries[DMTA_V4_MAX_KEYS];
    uint8_t  arena[DMTA_V4_ARENA_SIZE];
};

static inline uint32_t dmta_v4_effective_arena_size(const struct omx_dmta_v4_page *pg)
{
    uint32_t r0 = pg ? __atomic_load_n(&pg->reserved0, __ATOMIC_ACQUIRE) : 0u;
    return ((r0 & DMTA_V4_FLAG_HAS_MOD_TRAILER) != 0u)
        ? (DMTA_V4_ARENA_SIZE - DMTA_V4_MOD_TRAILER_SZ)
        : DMTA_V4_ARENA_SIZE;
}

static void dmta_v4_upsert_locked(struct omx_dmta_v4_page *pg, uint32_t key,
                                  const void *val, uint16_t len)
{
    if (!pg || !val || len == 0u || len > DMTA_V4_MAX_VAL_SIZE) return;
    const uint32_t arena_cap = dmta_v4_effective_arena_size(pg);
    if ((uint32_t)len > arena_cap) return;
    uint32_t c = __atomic_load_n(&pg->count, __ATOMIC_RELAXED);
    int count_corrupt = 0;
    if (c > DMTA_V4_MAX_KEYS) {
        c = 0u;
        count_corrupt = 1;
    }
    for (uint32_t i = 0u; i < c; i++) {
        if (pg->entries[i].flags == 1u && pg->entries[i].key == key &&
            pg->entries[i].length == len &&
            (uint32_t)pg->entries[i].offset <= arena_cap &&
            (uint32_t)len <= arena_cap - (uint32_t)pg->entries[i].offset) {
            memcpy(pg->arena + pg->entries[i].offset, val, len);
            for (uint32_t j = 0u; j < c; j++) {
                if (j != i && pg->entries[j].key == key && pg->entries[j].flags != 0u) {
                    pg->entries[j].flags = 0u;
                    pg->entries[j].length = 0u;
                }
            }
            return;
        }
    }
    uint32_t used = count_corrupt ? 0u : __atomic_load_n(&pg->arena_used, __ATOMIC_RELAXED);
    uint8_t scratch[DMTA_V4_ARENA_SIZE];
    struct omx_dmta_v4_entry new_entries[DMTA_V4_MAX_KEYS];
    int did_compact = 0;
    if (used > arena_cap || (uint32_t)len > arena_cap - used) {
        uint32_t nused = 0u;
        for (uint32_t i = 0u; i < c; i++) {
            new_entries[i] = pg->entries[i];
            if (new_entries[i].key == key) {
                new_entries[i].flags = 0u;
                new_entries[i].length = 0u;
                continue;
            }
            uint32_t eo = (uint32_t)new_entries[i].offset;
            uint32_t el = (uint32_t)new_entries[i].length;
            if (new_entries[i].flags == 1u && el > 0u &&
                eo <= arena_cap && el <= arena_cap - eo &&
                el <= arena_cap - nused) {
                memcpy(scratch + nused, pg->arena + eo, el);
                new_entries[i].offset = (uint16_t)nused;
                nused += el;
            } else {
                new_entries[i].flags = 0u;
                new_entries[i].length = 0u;
            }
        }
        if (nused > arena_cap || (uint32_t)len > arena_cap - nused) {
            return;
        }
        used = nused;
        did_compact = 1;
    }
    if (used > arena_cap || (uint32_t)len > arena_cap - used) return;
    if (!did_compact) {
        for (uint32_t i = 0u; i < c; i++) {
            new_entries[i] = pg->entries[i];
            if (new_entries[i].key == key) {
                new_entries[i].flags = 0u;
                new_entries[i].length = 0u;
            }
        }
    }
    uint32_t slot = c;
    for (uint32_t i = 0u; i < c; i++) {
        if (new_entries[i].flags == 0u) {
            slot = i;
            break;
        }
    }
    if (slot >= DMTA_V4_MAX_KEYS) return;
    if (c > 0u) {
        memcpy(pg->entries, new_entries, (size_t)c * sizeof(new_entries[0]));
    }
    if (did_compact && used > 0u) {
        memcpy(pg->arena, scratch, used);
    }
    if (slot == c) __atomic_store_n(&pg->count, c + 1u, __ATOMIC_RELAXED);
    memcpy(pg->arena + used, val, len);
    pg->entries[slot].key = key;
    pg->entries[slot].offset = (uint16_t)used;
    pg->entries[slot].length = len;
    pg->entries[slot].flags = 1u;
    __atomic_store_n(&pg->arena_used, used + len, __ATOMIC_RELAXED);
}

static void dmta_v4_clear_key_locked(struct omx_dmta_v4_page *pg, uint32_t key)
{
    if (!pg) return;
    uint32_t c = __atomic_load_n(&pg->count, __ATOMIC_RELAXED);
    if (c > DMTA_V4_MAX_KEYS) c = DMTA_V4_MAX_KEYS;
    for (uint32_t i = 0u; i < c; i++) {
        if (pg->entries[i].key == key && pg->entries[i].flags != 0u) {
            pg->entries[i].flags = 0u;
            pg->entries[i].length = 0u;
        }
    }
}

/* MOD11-W2 Zero-Dependency NAL_UNSPEC62 RPU Profile & Route Classifier:
 *   Profile 5 (IPT-PQ-C2) -> profile=5,  route=2 (CB1_GPU_RESHAPE; NEVER BT.2020 PQ direct!)
 *   Profile 7 FEL         -> profile=71, route=2 (CB1_GPU_RESHAPE)
 *   Profile 7 MEL         -> profile=70, route=1 (DMTA_DIRECT)
 *   Profile 8.1           -> profile=81, route=1 (DMTA_DIRECT)
 *   Profile 8.4 (HLG)     -> profile=84, route=1 (DMTA_DIRECT)
 *   Malformed/unknown     -> profile=0,  route=2 (Fail-closed GPU fallback) */
static uint32_t omx_rpu_get_bits(const uint8_t *bits, size_t total_bits, size_t *bp, unsigned n)
{
    if (n == 0u || *bp + n > total_bits) return 0u;
    uint32_t v = 0u;
    for (unsigned i = 0u; i < n; i++) {
        size_t p = (*bp)++;
        v = (v << 1) | ((bits[p >> 3] >> (7u - (p & 7u))) & 1u);
    }
    return v;
}

static uint32_t omx_rpu_get_ue(const uint8_t *bits, size_t total_bits, size_t *bp)
{
    unsigned z = 0u;
    while (*bp < total_bits && omx_rpu_get_bits(bits, total_bits, bp, 1u) == 0u) {
        z++;
        if (z > 24u) return 0u;
    }
    if (z == 0u) return 0u;
    return ((1u << z) - 1u) + omx_rpu_get_bits(bits, total_bits, bp, z);
}

static uint32_t omx_classify_dyn_hdr_rpu_nal62(const uint8_t *buf, size_t len, uint32_t *out_profile)
{
    if (out_profile) *out_profile = 0u;
    if (!buf || len < 7u) return 2u;

    size_t pos = 0u;
    if (len >= 4u && buf[0] == 0u && buf[1] == 0u && buf[2] == 0u && buf[3] == 1u) pos = 4u;
    else if (len >= 3u && buf[0] == 0u && buf[1] == 0u && buf[2] == 1u) pos = 3u;
    if (pos + 2u < len && (((buf[pos] >> 1) & 0x3Fu) == 62u)) pos += 2u;

    uint8_t rbsp[32];
    size_t rn = 0u;
    unsigned zeros = 0u;
    for (size_t i = pos; i < len && rn < sizeof(rbsp); i++) {
        uint8_t b = buf[i];
        if (zeros >= 2u && b == 0x03u) {
            zeros = 0u;
            continue;
        }
        rbsp[rn++] = b;
        zeros = (b == 0u) ? (zeros + 1u) : 0u;
    }
    if (rn < 5u || rbsp[0] != 0x19u) {
        return 2u;
    }

    const uint8_t *bits = rbsp + 1u;
    size_t total_bits = (rn - 1u) * 8u;
    size_t bp = 0u;
    uint32_t rpu_type = omx_rpu_get_bits(bits, total_bits, &bp, 6u);
    uint32_t rpu_fmt = omx_rpu_get_bits(bits, total_bits, &bp, 11u);
    if (rpu_type != 2u) {
        return 2u;
    }
    uint32_t vdr_prof = omx_rpu_get_bits(bits, total_bits, &bp, 4u);
    (void)omx_rpu_get_bits(bits, total_bits, &bp, 4u);
    uint32_t seq_pres = omx_rpu_get_bits(bits, total_bits, &bp, 1u);

    if (vdr_prof == 0u) {
        if (out_profile) *out_profile = 5u;
        return 2u;
    }

    uint32_t ext_map_04 = 0u;
    uint32_t disable_residual = (vdr_prof == 1u) ? 0u : 1u;
    if (seq_pres != 0u) {
        (void)omx_rpu_get_bits(bits, total_bits, &bp, 1u);
        uint32_t coef_type = omx_rpu_get_bits(bits, total_bits, &bp, 2u);
        if (coef_type == 0u) (void)omx_rpu_get_ue(bits, total_bits, &bp);
        (void)omx_rpu_get_bits(bits, total_bits, &bp, 2u);
        (void)omx_rpu_get_bits(bits, total_bits, &bp, 1u);
        if ((rpu_fmt & 0x700u) == 0u) {
            (void)omx_rpu_get_ue(bits, total_bits, &bp);
            uint32_t el_raw = omx_rpu_get_ue(bits, total_bits, &bp);
            (void)omx_rpu_get_ue(bits, total_bits, &bp);
            ext_map_04 = (el_raw >> 4u) & 0x1Fu;
            (void)omx_rpu_get_bits(bits, total_bits, &bp, 1u);
            (void)omx_rpu_get_bits(bits, total_bits, &bp, 3u);
            (void)omx_rpu_get_bits(bits, total_bits, &bp, 1u);
            disable_residual = omx_rpu_get_bits(bits, total_bits, &bp, 1u);
        }
    }

    if (vdr_prof == 1u) {
        if (disable_residual == 0u) {
            if (out_profile) *out_profile = 71u;
            return 2u;
        }
        if (out_profile) *out_profile = 70u;
        return 1u;
    }
    if (vdr_prof == 2u) {
        if (out_profile) *out_profile = (ext_map_04 == 4u) ? 84u : 81u;
        return 1u;
    }
    return 2u;
}

uint32_t dijun_vpu_omx_classify_rpu_route(const uint8_t *nal_buf,
                                          uint32_t nal_len,
                                          uint32_t *out_profile)
{
    return omx_classify_dyn_hdr_rpu_nal62(nal_buf, (size_t)nal_len, out_profile);
}

static int dmta_v4_read_cs_from_fd(int fd, uint32_t out_cs[4], uint32_t *out_hdr_type)
{
    if (fd <= 2) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 8192 || ((uint64_t)st.st_size & 4095ULL) != 0ULL) {
        return -1;
    }
    void *mp = mmap(NULL, 4096u, PROT_READ, MAP_SHARED, fd, st.st_size - 4096);
    if (mp == MAP_FAILED) return -1;
    const struct omx_dmta_v4_page *pg = (const struct omx_dmta_v4_page *)mp;
    int got_cs = 0;
    if (out_hdr_type) *out_hdr_type = 0u;
    if (__atomic_load_n(&pg->magic, __ATOMIC_ACQUIRE) == DMTA_V4_MAGIC &&
        __atomic_load_n(&pg->version, __ATOMIC_ACQUIRE) == DMTA_V4_VERSION) {
        const uint32_t arena_cap = dmta_v4_effective_arena_size(pg);
        for (int retry = 0; retry < 16; retry++) {
            uint32_t s1 = __atomic_load_n(&pg->seq, __ATOMIC_ACQUIRE);
            if (s1 & 1u) continue;
            uint32_t c = __atomic_load_n(&pg->count, __ATOMIC_RELAXED);
            if (c > DMTA_V4_MAX_KEYS) break;
            got_cs = 0;
            if (out_hdr_type) *out_hdr_type = 0u;
            for (uint32_t i = 0u; i < c; i++) {
                uint32_t ef = __atomic_load_n(&pg->entries[i].flags, __ATOMIC_RELAXED);
                uint32_t ek = __atomic_load_n(&pg->entries[i].key, __ATOMIC_RELAXED);
                uint16_t eo = __atomic_load_n(&pg->entries[i].offset, __ATOMIC_RELAXED);
                uint16_t el = __atomic_load_n(&pg->entries[i].length, __ATOMIC_RELAXED);
                if (ef != 1u || (uint32_t)eo > arena_cap || (uint32_t)el > arena_cap - (uint32_t)eo) continue;
                if (ek == DMTA_KEY_CS_INFO && el == 16u && out_cs) {
                    memcpy(out_cs, pg->arena + eo, 16u);
                    got_cs = 1;
                } else if (ek == DMTA_KEY_HDR_META_TYPE && el == 4u && out_hdr_type) {
                    memcpy(out_hdr_type, pg->arena + eo, 4u);
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&pg->seq, __ATOMIC_ACQUIRE) == s1) break;
        }
    }
    munmap(mp, 4096u);
    return got_cs ? 0 : -1;
}

static void write_dec_out_dmta_v4_page(struct omx_dmta_v4_page *pg,
                                       uint32_t bh_w, uint32_t bh_h,
                                       uint32_t bh_slice_h, int32_t bh_fmt,
                                       const struct dijun_vpu_process_resp_v2 *r,
                                       const uint8_t *meta_buf, uint32_t meta_len)
{
    if (!pg || !r) return;
    if (__atomic_load_n(&pg->magic, __ATOMIC_ACQUIRE) != DMTA_V4_MAGIC ||
        __atomic_load_n(&pg->version, __ATOMIC_ACQUIRE) != DMTA_V4_VERSION) {
        return;
    }

    int locked = 0;
    for (int i = 0; i < 512; i++) {
        uint32_t exp = 0u;
        if (__atomic_compare_exchange_n(&pg->write_lock, &exp, 1u, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            locked = 1;
            break;
        }
        if (i < 256) {
            sched_yield();
        } else {
            struct timespec ts = { 0, 50000L };
            nanosleep(&ts, NULL);
        }
    }
    if (!locked) return;

    uint32_t s = __atomic_load_n(&pg->seq, __ATOMIC_ACQUIRE);
    if ((s & 1u) != 0u) {
        /* Fail-closed: prior writer left odd seqlock; never fabricate an even seq. */
        __atomic_store_n(&pg->write_lock, 0u, __ATOMIC_RELEASE);
        return;
    }
    __atomic_store_n(&pg->seq, s + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_ACQ_REL);

    int full_r = ((r->out_flags & DIJUN_VPU_FLAG_FULL_RANGE) != 0u) ? 1 : 0;
    int is_10bit_out = (dijun_vpu_fmt_is_p010(r->out_color_format) != 0u ||
                        bh_fmt == OHOS_PIXEL_FMT_YCBCR_P010 ||
                        bh_fmt == OHOS_PIXEL_FMT_YCRCB_P010) ? 1 : 0;
    int is_bt2020 = ((r->out_flags & (DIJUN_VPU_FLAG_BT2020 | DIJUN_VPU_FLAG_HDR_HLG |
                                      DIJUN_VPU_FLAG_HDR_PQ | DIJUN_VPU_FLAG_HDR_VIVID)) != 0u ||
                     is_10bit_out) ? 1 : 0;
    int is_pq = ((r->out_flags & DIJUN_VPU_FLAG_HDR_PQ) != 0u) ? 1 : 0;
    int is_hlg = ((r->out_flags & DIJUN_VPU_FLAG_HDR_HLG) != 0u ||
                  (is_bt2020 && !is_pq)) ? 1 : 0;

    uint32_t dyn_hdr_prof = 0u;
    uint32_t dyn_hdr_route = 0u;
    const int has_rpu_flag = ((r->out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) != 0u) ? 1 : 0;
    if (has_rpu_flag) {
        if (meta_buf && meta_len > 0u) {
            dyn_hdr_route = omx_classify_dyn_hdr_rpu_nal62(meta_buf, (size_t)meta_len, &dyn_hdr_prof);
        } else {
            /* Fail-closed: RPU_ATTACHED with missing/empty payload routes to GPU reshape */
            dyn_hdr_route = 2u;
        }
    }

    uint32_t cs_info[4];
    cs_info[0] = is_bt2020 ? 4u : 1u; /* COLORPRIMARIES_BT2020(4) / BT709(1) */
    cs_info[1] = is_pq ? 4u : (is_hlg ? 5u : 1u); /* TRANSFUNC_PQ(4) / HLG(5) / BT709(1) */
    cs_info[2] = is_bt2020 ? 4u : 1u; /* MATRIX_BT2020(4) / BT709(1) */
    cs_info[3] = full_r ? 1u : 2u;    /* RANGE_FULL(1) / LIMITED(2) */
    if (dyn_hdr_prof == 5u) {
        /* Profile 5 is IPT-PQ-C2 full-range: never tag as BT.2020 PQ direct HDR10! */
        cs_info[3] = 1u;
    } else if (dyn_hdr_prof == 84u) {
        cs_info[0] = 4u;
        cs_info[1] = 5u;
        cs_info[2] = 4u;
    }
    uint32_t cs_type = cs_info[0] | (cs_info[1] << 8) | (cs_info[2] << 16) | (cs_info[3] << 21);
    uint32_t hdr_meta_type = 0u;
    if (dyn_hdr_prof == 5u || dyn_hdr_route == 2u) {
        hdr_meta_type = 0u;
    } else if ((r->out_flags & DIJUN_VPU_FLAG_HDR_VIVID) != 0u) {
        hdr_meta_type = 2u; /* CM_VIDEO_HDR_VIVID */
    } else if (dyn_hdr_prof == 84u) {
        hdr_meta_type = 1u; /* CM_VIDEO_HLG */
    } else if (is_pq || (r->out_flags & DIJUN_VPU_FLAG_HDR10_STATIC) != 0u) {
        hdr_meta_type = 3u; /* CM_VIDEO_HDR10 */
    } else if (is_hlg) {
        hdr_meta_type = 1u; /* CM_VIDEO_HLG */
    }

    dmta_v4_upsert_locked(pg, DMTA_KEY_CS_INFO, cs_info, sizeof(cs_info));
    dmta_v4_upsert_locked(pg, DMTA_KEY_CS_TYPE, &cs_type, sizeof(cs_type));
    dmta_v4_upsert_locked(pg, DMTA_KEY_HDR_META_TYPE, &hdr_meta_type, sizeof(hdr_meta_type));

    if (has_rpu_flag) {
        uint32_t route_rec[2] = { dyn_hdr_prof, dyn_hdr_route };
        dmta_v4_upsert_locked(pg, DMTA_KEY_DYN_HDR_ROUTE, route_rec, sizeof(route_rec));
        if (dyn_hdr_route == 1u && meta_buf && meta_len > 0u && meta_len <= DMTA_V4_MAX_VAL_SIZE) {
            dmta_v4_upsert_locked(pg, DMTA_KEY_DYN_HDR_RPU, meta_buf, (uint16_t)meta_len);
        } else {
            /* Profile 5 (IPT-PQ-C2) & Profile 7 FEL (and oversized/malformed RPU) MUST stay out of
             * single-layer DMTA direct path; raw RPU stays in dijun_vpu_omx_pop_rpu() FIFO. */
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_RPU);
        }
    } else if (meta_buf && meta_len > 0u && meta_len <= DMTA_V4_MAX_VAL_SIZE) {
        if ((r->out_flags & DIJUN_VPU_FLAG_HDR_VIVID) != 0u) {
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_ROUTE);
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_RPU);
            dmta_v4_upsert_locked(pg, DMTA_KEY_HDR_DYNAMIC, meta_buf, (uint16_t)meta_len);
        } else if ((r->out_flags & DIJUN_VPU_FLAG_HDR10_STATIC) != 0u) {
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_ROUTE);
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_RPU);
            dmta_v4_upsert_locked(pg, DMTA_KEY_HDR_STATIC, meta_buf, (uint16_t)meta_len);
        } else {
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_ROUTE);
            dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_RPU);
        }
    } else {
        dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_ROUTE);
        dmta_v4_clear_key_locked(pg, DMTA_KEY_DYN_HDR_RPU);
    }

    uint32_t cw = r->out_width ? r->out_width : bh_w;
    uint32_t ch = r->out_height ? r->out_height : bh_h;
    uint32_t cx = r->crop_x;
    uint32_t cy = r->crop_y;
    if (cw > 0u && ch > 0u && bh_w > 0u && bh_h > 0u &&
        (uint64_t)cx + cw <= bh_w && (uint64_t)cy + ch <= bh_h) {
        uint32_t rect[4] = { cx, cy, cw, ch };
        dmta_v4_upsert_locked(pg, DMTA_KEY_CROP_RECT, rect, sizeof(rect));
    }
    uint32_t slice_h = r->out_slice_height;
    if (slice_h < ch) {
        slice_h = (bh_slice_h >= ch) ? bh_slice_h : ((bh_h >= ch) ? bh_h : ch);
    }
    if (slice_h >= 16u) {
        dmta_v4_upsert_locked(pg, DMTA_KEY_DIJUN_SLICE_H, &slice_h, sizeof(slice_h));
    }

    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&pg->seq, s + 2u, __ATOMIC_RELEASE);
    __atomic_store_n(&pg->write_lock, 0u, __ATOMIC_RELEASE);
}

static void init_surface_dmta_v4_buffer(int fd, uint8_t *base, uint32_t aligned_pixels,
                                        uint32_t total_size, uint32_t stride,
                                        uint32_t height, uint32_t vis_w, uint32_t vis_h,
                                        int32_t bh_fmt, uint32_t heap_used)
{
    if (!base || total_size < aligned_pixels + 4096u) return;
    dijun_vpu_dmabuf_sync(fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
    memset(base, 0, total_size);
    if (bh_fmt == OHOS_PIXEL_FMT_YCBCR_420_SP || bh_fmt == OHOS_PIXEL_FMT_YCRCB_420_SP) {
        uint64_t y_sz = (uint64_t)stride * (uint64_t)height;
        uint64_t uv_sz = (uint64_t)stride * (uint64_t)(((uint64_t)height + 1ULL) / 2ULL);
        if (y_sz + uv_sz >= y_sz && y_sz + uv_sz <= (uint64_t)aligned_pixels) {
            memset(base, 16, (size_t)y_sz);
            memset(base + y_sz, 128, (size_t)uv_sz);
        }
    } else if (bh_fmt == OHOS_PIXEL_FMT_YCBCR_420_P || bh_fmt == OHOS_PIXEL_FMT_YCRCB_420_P) {
        uint64_t y_sz = (uint64_t)stride * (uint64_t)height;
        uint64_t uv_rows = ((uint64_t)height + 1ULL) / 2ULL;
        uint64_t uv_stride = (uint64_t)stride / 2ULL;
        uint64_t c_sz = uv_stride * uv_rows * 2ULL;
        if (y_sz + c_sz >= y_sz && y_sz + c_sz <= (uint64_t)aligned_pixels) {
            memset(base, 16, (size_t)y_sz);
            memset(base + y_sz, 128, (size_t)c_sz);
        }
    } else if (bh_fmt == OHOS_PIXEL_FMT_YCBCR_P010 || bh_fmt == OHOS_PIXEL_FMT_YCRCB_P010) {
        uint64_t y_sz = (uint64_t)stride * (uint64_t)height;
        uint64_t uv_sz = (uint64_t)stride * (uint64_t)(((uint64_t)height + 1ULL) / 2ULL);
        if (y_sz + uv_sz >= y_sz && y_sz + uv_sz <= (uint64_t)aligned_pixels) {
            uint16_t *yp = (uint16_t *)(void *)base;
            uint16_t *uvp = (uint16_t *)(void *)(base + y_sz);
            for (size_t i = 0u; i < (size_t)(y_sz / 2ULL); i++) yp[i] = (uint16_t)(64u << 6);
            for (size_t i = 0u; i < (size_t)(uv_sz / 2ULL); i++) uvp[i] = (uint16_t)(512u << 6);
        }
    }
    struct omx_dmta_v4_page *pg = (struct omx_dmta_v4_page *)(void *)(base + (total_size - 4096u));
    pg->version = DMTA_V4_VERSION;
    pg->write_lock = 0u;
    pg->seq = 2u;
    pg->count = 0u;
    pg->arena_used = 0u;
    /* P0-3-C: Only mark META_FLAG_CACHED_HEAP when backed by cached /dev/dma_heap/system,
     * memfd fallback, or unknown heap; keep 0u for system-uncached so dijun_drm.c skips
     * redundant per-frame mmap + poll + DMA_BUF_IOCTL_SYNC on uncached video frames. */
    pg->reserved0 = dijun_vpu_heap_is_cached(heap_used) ? DMTA_V4_FLAG_CACHED_HEAP : 0u;
    pg->reserved1 = 0u;
    int is_p010 = (bh_fmt == OHOS_PIXEL_FMT_YCBCR_P010 || bh_fmt == OHOS_PIXEL_FMT_YCRCB_P010) ? 1 : 0;
    uint32_t cs_info[4] = {
        is_p010 ? 4u : 1u,
        is_p010 ? 5u : 1u,
        is_p010 ? 4u : 1u,
        2u
    };
    uint32_t cs_type = cs_info[0] | (cs_info[1] << 8) | (cs_info[2] << 16) | (cs_info[3] << 21);
    uint32_t hdr_t = is_p010 ? 1u : 0u;
    dmta_v4_upsert_locked(pg, DMTA_KEY_CS_INFO, cs_info, sizeof(cs_info));
    dmta_v4_upsert_locked(pg, DMTA_KEY_CS_TYPE, &cs_type, sizeof(cs_type));
    dmta_v4_upsert_locked(pg, DMTA_KEY_HDR_META_TYPE, &hdr_t, sizeof(hdr_t));
    if (vis_w >= 16u && vis_h >= 16u && vis_h <= height) {
        uint32_t rect[4] = { 0u, 0u, vis_w, vis_h };
        dmta_v4_upsert_locked(pg, DMTA_KEY_CROP_RECT, rect, sizeof(rect));
    }
    if (height >= 16u) {
        uint32_t init_sh = height;
        dmta_v4_upsert_locked(pg, DMTA_KEY_DIJUN_SLICE_H, &init_sh, sizeof(init_sh));
    }
    __atomic_store_n(&pg->magic, DMTA_V4_MAGIC, __ATOMIC_RELEASE);
    dijun_vpu_dmabuf_sync(fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
}

static const struct omx_comp_desc g_omx_comps[] = {
    { "OMX.hisi.video.decoder.avc",         "video_decoder.avc",  "video/avc",  NULL,         DIJUN_VPU_CODEC_AVC,  0u },
    { "OMX.hisi.video.decoder.hevc",        "video_decoder.hevc", "video/hevc", NULL,         DIJUN_VPU_CODEC_HEVC, 0u },
    { "OMX.hisi.video.decoder.vp9",         "video_decoder.vp9",  "video/vp9",  NULL,         DIJUN_VPU_CODEC_VP9,  0u },
    { "OMX.hisi.video.decoder.av1",         "video_decoder.av1",  "video/av1",  "video/av01", DIJUN_VPU_CODEC_AV1,  0u },
    { "OMX.hisi.video.decoder.avc.secure",  "video_decoder.avc",  "video/avc",  NULL,         DIJUN_VPU_CODEC_AVC,  0u },
    { "OMX.hisi.video.decoder.hevc.secure", "video_decoder.hevc", "video/hevc", NULL,         DIJUN_VPU_CODEC_HEVC, 0u },
    { "OMX.hisi.video.encoder.avc",         "video_encoder.avc",  "video/avc",  NULL,         DIJUN_VPU_CODEC_AVC,  1u },
    { "OMX.hisi.video.encoder.hevc",        "video_encoder.hevc", "video/hevc", NULL,         DIJUN_VPU_CODEC_HEVC, 1u },
    { "OMX.xring.video.decoder.avc",        "video_decoder.avc",  "video/avc",  NULL,         DIJUN_VPU_CODEC_AVC,  0u },
    { "OMX.xring.video.decoder.hevc",       "video_decoder.hevc", "video/hevc", NULL,         DIJUN_VPU_CODEC_HEVC, 0u },
    { "OMX.xring.video.decoder.vp9",        "video_decoder.vp9",  "video/vp9",  NULL,         DIJUN_VPU_CODEC_VP9,  0u },
    { "OMX.xring.video.decoder.av1",        "video_decoder.av1",  "video/av1",  "video/av01", DIJUN_VPU_CODEC_AV1,  0u },
    { "OMX.dijun.video.decoder.av1",        "video_decoder.av1",  "video/av1",  "video/av01", DIJUN_VPU_CODEC_AV1,  0u },
    { "OMX.xring.video.encoder.avc",        "video_encoder.avc",  "video/avc",  NULL,         DIJUN_VPU_CODEC_AVC,  1u },
    { "OMX.xring.video.encoder.hevc",       "video_encoder.hevc", "video/hevc", NULL,         DIJUN_VPU_CODEC_HEVC, 1u },
    { "c2.xring.spatial_dap.encoder",             "video_encoder.spatial_dap-vision", "video/spatial_dap-vision", NULL, DIJUN_VPU_CODEC_HEVC, 1u },
};

static const size_t g_omx_comp_cnt = sizeof(g_omx_comps) / sizeof(g_omx_comps[0]);

static int comp_visible_now(const struct omx_comp_desc *d)
{
    if (!d) return 0;
    if (!d->is_encoder && !dijun_vpu_hw_decode_enabled()) return 0;
    if (d->is_encoder && !dijun_vpu_hw_encode_enabled()) return 0;
    return 1;
}

/* MOD04-R3B: Contiguous BufferHandle + 5-int reserve ('DJMD', mod_lo, mod_hi, 0, slice_h)
 * matching libbuffer_handle.z.so WriteBufferHandle (+0x38) & dijun_buffer_vdi ExtractHandleSliceHeight. */
struct omx_alloc_bh_storage {
    ohos_buffer_handle_full bh;
    int32_t reserve[5];
};
_Static_assert(sizeof(ohos_buffer_handle_full) == 56u, "ohos_buffer_handle_full must be 56B");
_Static_assert(offsetof(struct omx_alloc_bh_storage, reserve) == 56u,
               "BufferHandle reserve[] must immediately follow 56B header");

struct omx_buf_slot {
    OMX_BUFFERHEADERTYPE hdr;
    uint32_t slot_id; /* 1..MAX_OMX_BUFFERS */
    int      in_use;
    int      is_fd;
    int      owned_fd;
    int      fd_is_shadow;
    int      own_alloc;
    int      is_handle_buf;
    int      has_alloc_bh;
    struct omx_alloc_bh_storage alloc_bh_storage;
    uint32_t bh_width;
    uint32_t bh_height;
    uint32_t bh_slice_height;
    uint32_t bh_stride;
    uint32_t bh_size;
    int32_t  bh_format;
    uint64_t bh_usage;
    uint64_t bh_modifier;
    int      is_dyn_handle;
    uint32_t dyn_bytes;
    uint32_t dyn_width;
    uint32_t dyn_height;
    uint32_t dyn_stride;
    int32_t  dyn_format;
    uint64_t dyn_usage;
    uint64_t dyn_modifier;
    uint32_t port_idx;
    uint8_t *mapped;
    size_t   map_len;
    uint8_t *dmta_map;
    off_t    dmta_off;
    int      dmta_prot;
    /* R3-4A: Per-slot Layer B DMTA v4 static fingerprint to skip redundant 50MB DMA_BUF_IOCTL_SYNC */
    uint8_t  dmta_fp_valid;
    uint32_t dmta_fp_bh_w;
    uint32_t dmta_fp_bh_h;
    int32_t  dmta_fp_bh_fmt;
    uint32_t dmta_fp_out_w;
    uint32_t dmta_fp_out_h;
    uint32_t dmta_fp_crop_x;
    uint32_t dmta_fp_crop_y;
    uint32_t dmta_fp_slice_h;
    uint32_t dmta_fp_out_fmt;
    uint32_t dmta_fp_vui_hdr_flags;
    uint32_t dmta_fp_meta_len;

    /* V2 external zero-copy pool tracking */
    int      ext_registered;
    int      ext_borrowed;
    uint32_t ext_pool_gen;
    uint32_t ext_reg_stride;
    uint32_t ext_reg_slice_h;
    int      cb_inflight; /* Guarded by p->mu: prevents comp_free_buffer racing unlocked EBD/FBD */
};

struct omx_rpu_item {
    int64_t  pts;
    uint32_t len;
    uint8_t  data[DIJUN_VPU_MAX_RPU_BYTES];
};

enum omx_task_kind {
    TASK_NONE = 0,
    TASK_CMD_STATE = 1,
    TASK_CMD_FLUSH = 2,
    TASK_CMD_PORT_DIS = 3,
    TASK_CMD_PORT_EN = 4,
};

struct omx_cmd_item {
    enum omx_task_kind kind;
    OMX_U32 param1;
};

#define OMX_PRIV_MAGIC 0x444A4F58u /* "DJOX" */

struct omx_vpu_priv {
    OMX_COMPONENTTYPE comp;
    uint32_t priv_magic;
    struct omx_comp_desc desc;
    OMX_CALLBACKTYPE cbs;
    OMX_PTR app_data;
    OMX_U32 state;

    OMX_PARAM_PORTDEFINITIONTYPE port[2];
    int      out_buf_cnt_user_set;
    struct omx_buf_slot bufs[MAX_OMX_BUFFERS];

    struct omx_buf_slot *in_q[MAX_OMX_BUFFERS];
    size_t in_q_len;
    struct omx_buf_slot *out_q[MAX_OMX_BUFFERS];
    size_t out_q_len;

    struct omx_cmd_item cmd_q[32];
    size_t cmd_q_len;

    struct dijun_vpu_client cli;
    int      cli_connected;
    int      bridge_probed;
    int      bridge_v2_supported;
    int      bridge_supports_repack;
    int      bridge_hw_vdec;
    int      bridge_hw_venc;
    struct dijun_vpu_probe_resp_v2 bridge_caps;

    int      ext_pool_active;
    int      ext_pool_dirty_unreg;
    int      want_afbc_out;
    int      session_afbc_active;
    uint32_t cur_pool_gen;
    uint32_t last_frame_wire_flags;
    uint64_t sw_fallback_frames;
    uint32_t last_backend_used;
    int      colorspace_user_set;
    int      crop_valid;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t crop_w;
    uint32_t crop_h;
    int      crop_reported_valid;
    uint32_t crop_reported_x;
    uint32_t crop_reported_y;
    uint32_t crop_reported_w;
    uint32_t crop_reported_h;
    struct dijun_vpu_process_resp_v2 last_dec_resp;
    uint8_t  last_hdr_meta_buf[DIJUN_VPU_MAX_RPU_BYTES];
    uint32_t last_hdr_meta_len;

    OMX_U32  hw_fatal_err;
    int      hw_error_emitted;
    int      stage_dec_fd;
    uint8_t *stage_dec_map;
    size_t   stage_dec_cap;
    int      stage_in_fd;
    uint8_t *stage_in_map;
    size_t   stage_in_cap;
    uint32_t vpu_session_id;
    uint32_t sw_frame_idx;
    int      enc_codeccfg_emitted;
    uint8_t *enc_pending_buf;
    size_t   enc_pending_len;
    size_t   enc_pending_cap;
    int64_t  enc_pending_pts;
    uint32_t enc_pending_flags;
    int      enc_pending_valid;
    uint32_t target_bitrate;
    uint32_t target_fps;
    uint32_t control_rate;
    uint32_t sqr_factor;
    uint32_t sqr_max_bitrate;
    uint32_t sqr_target_bitrate;
    uint8_t  sqr_use_target_bitrate;
    int      bitrate_explicit_set;
    int      dec_budget_tracked;
    OMX_U32  port1_last_get_cnt;
    uint32_t operating_rate;
    uint32_t gop_frames;
    uint32_t force_idr_pending;
    uint32_t port_buf_type[2];
    int      port_alloc_handle_mode[2];
    int32_t  port_pix_fmt[2];
    uint64_t port_usage[2];
    OMX_VIDEO_PARAM_AVCTYPE avc_param;
    OMX_EXT_CODEC_PARAM_HEVC hevc_param;
    OMX_EXT_VIDEO_COLORSPACE colorspace;
    OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME hdr_mastering_display[2];
    int      hdr_mastering_display_set[2];
    OMX_EXT_HDR_CONTENT_LIGHT_LEVEL hdr_content_light[2];
    int      hdr_content_light_set[2];
    struct dijun_h264_sw_ctx local_sw_h264;
    int      local_sw_h264_init;
    struct dijun_vpu_sw_dec_ctx local_sw_dec;
    uint8_t  codec_cfg_buf[8192];
    size_t   codec_cfg_len;
    int      codec_cfg_pending;
    int      draining_eos;
    int      poll_more_out;
    int      ext_miss_wait;
    uint64_t ext_ret_seq;
    uint64_t ext_miss_ret_seq;
    uint32_t ext_dpb_floor;
    uint32_t ext_miss_hits;
    int      port1_reconfig_pending;
    int      port1_reconfig_priming;
    int      port_disabling[2];
    int      port_enabling[2];
    int64_t  eos_pending_ts;

    /* Display-order CB1 dynamic HDR RPU FIFO for libdijun_cb1_dyn_hdr.so */
    struct omx_rpu_item rpu_fifo[MAX_RPU_OUT_FIFO];
    uint32_t rpu_head;
    uint32_t rpu_count;

    /* Wave C2: c2.xring.spatial_dap.encoder / SpatialDap Vision P8.4/P8.1 encode routing state */
    uint8_t  dyn_hdr_enc_profile;
    uint8_t  dyn_hdr_rpu_verify_crc;
    uint8_t  dyn_hdr_rpu_pending;
    uint32_t dyn_hdr_rpu_len;
    uint8_t  dyn_hdr_rpu_buf[DIJUN_VPU_MAX_RPU_BYTES];

    pthread_mutex_t mu;
    pthread_mutex_t cli_mu; /* BUG-GFX-04: leaf Sidecar RPC socket lock (strictly mu -> cli_mu) */
    pthread_cond_t  cv;
    pthread_cond_t  free_cv;
    pthread_t       worker;
    int             worker_started;
    int             stop_worker;
    struct omx_vpu_priv *reg_next;
    int             deinit_started;
};

static void enc_clear_pending_locked(struct omx_vpu_priv *p, int free_buf)
{
    if (!p) return;
    p->enc_pending_valid = 0;
    p->enc_pending_len = 0u;
    p->enc_pending_pts = 0;
    p->enc_pending_flags = 0u;
    if (free_buf && p->enc_pending_buf) {
        free(p->enc_pending_buf);
        p->enc_pending_buf = NULL;
        p->enc_pending_cap = 0u;
    }
}

static void prepare_flushed_slots_locked(struct omx_buf_slot **fl_in, size_t ni,
                                         struct omx_buf_slot **fl_out, size_t no,
                                         int clear_off_flags)
{
    for (size_t i = 0u; i < ni; i++) {
        fl_in[i]->hdr.nFilledLen = 0u;
        if (clear_off_flags) {
            fl_in[i]->hdr.nOffset = 0u;
            fl_in[i]->hdr.nFlags = 0u;
        }
        fl_in[i]->cb_inflight++;
    }
    for (size_t i = 0u; i < no; i++) {
        fl_out[i]->hdr.nFilledLen = 0u;
        if (clear_off_flags) {
            fl_out[i]->hdr.nOffset = 0u;
            fl_out[i]->hdr.nFlags = 0u;
        }
        fl_out[i]->hdr.pAppPrivate = NULL;
        fl_out[i]->cb_inflight++;
    }
}

static void finish_flushed_slots_cb(struct omx_vpu_priv *p,
                                    struct omx_buf_slot **fl_in, size_t ni,
                                    struct omx_buf_slot **fl_out, size_t no)
{
    if (ni == 0u && no == 0u) return;
    pthread_mutex_lock(&p->mu);
    for (size_t i = 0u; i < ni; i++) {
        if (fl_in[i]->cb_inflight > 0) fl_in[i]->cb_inflight--;
    }
    for (size_t i = 0u; i < no; i++) {
        if (fl_out[i]->cb_inflight > 0) fl_out[i]->cb_inflight--;
    }
    pthread_cond_broadcast(&p->free_cv);
    pthread_mutex_unlock(&p->mu);
}

/* R8-r10 VPU-1: Pin popped buffer slots across unlocked worker processing and
 * EmptyBufferDone/FillBufferDone callbacks so concurrent FreeBuffer waits on
 * free_cv instead of unmapping/closing/clearing an active slot mid-flight. */
static inline void slot_inflight_begin_locked(struct omx_buf_slot *sl)
{
    if (sl) sl->cb_inflight++;
}

static inline void slot_inflight_end_locked(struct omx_vpu_priv *p, struct omx_buf_slot *sl)
{
    if (!sl) return;
    if (sl->cb_inflight > 0) sl->cb_inflight--;
    if (sl->cb_inflight == 0) pthread_cond_broadcast(&p->free_cv);
}

static void slot_inflight_end(struct omx_vpu_priv *p, struct omx_buf_slot *sl)
{
    if (!sl) return;
    pthread_mutex_lock(&p->mu);
    slot_inflight_end_locked(p, sl);
    pthread_mutex_unlock(&p->mu);
}

static pthread_mutex_t g_core_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_omx_init_ref = 0u;
static struct omx_vpu_priv *g_active_handles = NULL;

static OMX_U32 omx_get_hdr_colour_volume_locked(const struct omx_vpu_priv *p,
                                                OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME *out)
{
    if (!p || !out || out->nSize < sizeof(*out)) {
        return OMX_ErrorBadParameter;
    }
    if (out->nPortIndex >= 2u) {
        return OMX_ErrorBadPortIndex;
    }
    OMX_U32 orig_sz = out->nSize;
    OMX_U32 idx = out->nPortIndex;
    *out = p->hdr_mastering_display[idx];
    out->nSize = orig_sz;
    out->nPortIndex = idx;
    return OMX_ErrorNone;
}

static OMX_U32 omx_set_hdr_colour_volume_locked(struct omx_vpu_priv *p,
                                                const OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME *in)
{
    if (!p || !in || in->nSize < sizeof(*in)) {
        return OMX_ErrorBadParameter;
    }
    if (in->nPortIndex >= 2u) {
        return OMX_ErrorBadPortIndex;
    }
    OMX_U32 idx = in->nPortIndex;
    p->hdr_mastering_display[idx] = *in;
    p->hdr_mastering_display[idx].nSize = (OMX_U32)sizeof(*in);
    p->hdr_mastering_display[idx].nPortIndex = idx;
    p->hdr_mastering_display_set[idx] = 1;
    return OMX_ErrorNone;
}

static OMX_U32 omx_get_hdr_content_light_locked(const struct omx_vpu_priv *p,
                                              OMX_EXT_HDR_CONTENT_LIGHT_LEVEL *out)
{
    if (!p || !out || out->nSize < sizeof(*out)) {
        return OMX_ErrorBadParameter;
    }
    if (out->nPortIndex >= 2u) {
        return OMX_ErrorBadPortIndex;
    }
    OMX_U32 orig_sz = out->nSize;
    OMX_U32 idx = out->nPortIndex;
    *out = p->hdr_content_light[idx];
    out->nSize = orig_sz;
    out->nPortIndex = idx;
    return OMX_ErrorNone;
}

static OMX_U32 omx_set_hdr_content_light_locked(struct omx_vpu_priv *p,
                                              const OMX_EXT_HDR_CONTENT_LIGHT_LEVEL *in)
{
    if (!p || !in || in->nSize < sizeof(*in)) {
        return OMX_ErrorBadParameter;
    }
    if (in->nPortIndex >= 2u) {
        return OMX_ErrorBadPortIndex;
    }
    OMX_U32 idx = in->nPortIndex;
    p->hdr_content_light[idx] = *in;
    p->hdr_content_light[idx].nSize = (OMX_U32)sizeof(*in);
    p->hdr_content_light[idx].nPortIndex = idx;
    p->hdr_content_light_set[idx] = 1;
    return OMX_ErrorNone;
}

static void push_rpu_fifo_locked(struct omx_vpu_priv *p, int64_t pts,
                                 const uint8_t *rpu, uint32_t len)
{
    if (!p || !rpu || len == 0u) return;
    if (len > DIJUN_VPU_MAX_RPU_BYTES) len = DIJUN_VPU_MAX_RPU_BYTES;
    if (p->rpu_count >= MAX_RPU_OUT_FIFO) {
        p->rpu_head = (p->rpu_head + 1u) % MAX_RPU_OUT_FIFO;
        p->rpu_count--;
    }
    uint32_t idx = (p->rpu_head + p->rpu_count) % MAX_RPU_OUT_FIFO;
    p->rpu_fifo[idx].pts = pts;
    p->rpu_fifo[idx].len = len;
    memcpy(p->rpu_fifo[idx].data, rpu, len);
    p->rpu_count++;
}

uint32_t dijun_vpu_omx_pop_rpu(OMX_HANDLETYPE hComp, int64_t *out_pts,
                               uint8_t *out_rpu, uint32_t rpu_cap)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || p->priv_magic != OMX_PRIV_MAGIC) return 0u;

    pthread_mutex_lock(&p->mu);
    if (p->rpu_count == 0u) {
        pthread_mutex_unlock(&p->mu);
        return 0u;
    }
    struct omx_rpu_item *it = &p->rpu_fifo[p->rpu_head];
    uint32_t n = it->len;
    if (out_pts) *out_pts = it->pts;
    if (out_rpu && rpu_cap > 0u) {
        uint32_t cpy = (n <= rpu_cap) ? n : rpu_cap;
        memcpy(out_rpu, it->data, cpy);
        n = cpy;
    }
    p->rpu_head = (p->rpu_head + 1u) % MAX_RPU_OUT_FIFO;
    p->rpu_count--;
    pthread_mutex_unlock(&p->mu);
    return n;
}

static int is_dmabuf_or_memfd(int fd, uint32_t min_bytes)
{
    if (fd <= 2) return 0;
    if (fcntl(fd, F_GETFD) == -1) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0) return 0;
    if (S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode) ||
        S_ISSOCK(st.st_mode) || S_ISDIR(st.st_mode)) {
        return 0;
    }
    struct dijun_dma_buf_sync sync = { .flags = DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ };
    if (ioctl(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &sync) == 0) {
        struct dijun_dma_buf_sync end_s = { .flags = DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ };
        (void)ioctl(fd, DIJUN_DMA_BUF_IOCTL_SYNC, &end_s);
        return 1;
    }
    if (st.st_size >= (off_t)(min_bytes > 0u ? min_bytes : 1u)) return 1;
    return 0;
}

static OMX_U32 codec_to_omx_compression(uint32_t codec_type)
{
    switch (codec_type) {
    case DIJUN_VPU_CODEC_HEVC: return OMX_VIDEO_CodingHEVC;
    case DIJUN_VPU_CODEC_VP9:  return OMX_VIDEO_CodingVP9;
    case DIJUN_VPU_CODEC_AV1:  return OMX_VIDEO_CodingAV1;
    default:                   return OMX_VIDEO_CodingAVC;
    }
}

static void init_default_ports(struct omx_vpu_priv *p)
{
    uint32_t w = 1280u, h = 720u;
    uint32_t stride = dijun_vpu_aligned_stride_bytes(w, DIJUN_VPU_FMT_NV12);
    uint32_t yuv_sz = stride * h * 3u / 2u;
    uint32_t bs_sz = 1024u * 1024u;

    p->target_bitrate = 8000000u;
    p->target_fps = 30u;
    p->control_rate = 1u;
    p->sqr_factor = 28u;
    p->sqr_max_bitrate = 0u;
    p->sqr_target_bitrate = 0u;
    p->sqr_use_target_bitrate = 0u;
    p->bitrate_explicit_set = 0;
    p->port1_last_get_cnt = 0u;
    p->operating_rate = (30u << 16);
    p->gop_frames = 30u;
    p->force_idr_pending = 0u;
    memset(&p->avc_param, 0, sizeof(p->avc_param));
    p->avc_param.nSize = (OMX_U32)sizeof(p->avc_param);
    p->avc_param.nVersion = 0x01010002u;
    p->avc_param.nPortIndex = 1u;
    p->avc_param.nPFrames = 29u;
    p->avc_param.nRefFrames = 1u;
    p->avc_param.eProfile = 1u;
    p->avc_param.eLevel = 0x1000u;
    p->avc_param.bFrameMBsOnly = 1u;
    p->avc_param.nAllowedPictureTypes = 3u;

    memset(&p->hevc_param, 0, sizeof(p->hevc_param));
    p->hevc_param.nSize = (OMX_U32)sizeof(p->hevc_param);
    p->hevc_param.nVersion = 0x01010002u;
    p->hevc_param.nPortIndex = 1u;
    p->hevc_param.profile = 1u;
    p->hevc_param.level = 0x10000u;
    p->hevc_param.keyFrameInterval = 30u;

    memset(&p->colorspace, 0, sizeof(p->colorspace));
    p->colorspace.nSize = (OMX_U32)sizeof(p->colorspace);
    p->colorspace.nVersion = 0x01010002u;
    p->colorspace.nPortIndex = 1u;
    p->colorspace.isFullRange = 0u;
    p->colorspace.primary = 1u;
    p->colorspace.transfer = 1u;
    p->colorspace.matrix = 1u;
    p->colorspace_user_set = 0;
    for (OMX_U32 idx = 0u; idx < 2u; idx++) {
        memset(&p->hdr_mastering_display[idx], 0, sizeof(p->hdr_mastering_display[idx]));
        p->hdr_mastering_display[idx].nSize = (OMX_U32)sizeof(p->hdr_mastering_display[idx]);
        p->hdr_mastering_display[idx].nVersion = 0x01010002u;
        p->hdr_mastering_display[idx].nPortIndex = idx;
        p->hdr_mastering_display_set[idx] = 0;

        memset(&p->hdr_content_light[idx], 0, sizeof(p->hdr_content_light[idx]));
        p->hdr_content_light[idx].nSize = (OMX_U32)sizeof(p->hdr_content_light[idx]);
        p->hdr_content_light[idx].nVersion = 0x01010002u;
        p->hdr_content_light[idx].nPortIndex = idx;
        p->hdr_content_light_set[idx] = 0;
    }
    p->crop_valid = 0;
    p->crop_x = 0u;
    p->crop_y = 0u;
    p->crop_w = 0u;
    p->crop_h = 0u;
    p->crop_reported_valid = 0;
    p->crop_reported_x = 0u;
    p->crop_reported_y = 0u;
    p->crop_reported_w = 0u;
    p->crop_reported_h = 0u;

    p->port_buf_type[0] = 0u;
    p->port_buf_type[1] = 0u;
    p->port_alloc_handle_mode[0] = 0;
    p->port_alloc_handle_mode[1] = 0;
    p->port_pix_fmt[0] = OHOS_PIXEL_FMT_YCBCR_420_SP;
    p->port_pix_fmt[1] = OHOS_PIXEL_FMT_YCBCR_420_SP;
    p->port_usage[0] = 0x0BULL;
    p->port_usage[1] = p->desc.is_encoder ? 0x0BULL : 0x8408ULL;

    char mode_buf[64];
    read_hwcodec_mode_str(mode_buf, sizeof(mode_buf));
    if (mode_has_token(mode_buf, "afbc")) {
        p->want_afbc_out = 1;
    }

    memset(p->port, 0, sizeof(p->port));
    for (OMX_U32 idx = 0u; idx < 2u; idx++) {
        OMX_PARAM_PORTDEFINITIONTYPE *pd = &p->port[idx];
        pd->nSize = (OMX_U32)sizeof(*pd);
        pd->nVersion = 0x01010002u;
        pd->nPortIndex = idx;
        pd->eDir = idx;
        if (p->desc.is_encoder) {
            pd->nBufferCountActual = (idx == 0u) ? 8u : 6u;
            pd->nBufferCountMin = 2u;
        } else {
            pd->nBufferCountActual = (idx == 0u) ? 8u : 16u;
            pd->nBufferCountMin = (idx == 0u) ? 2u : 12u;
        }
        pd->bEnabled = 1u;
        pd->bPopulated = 0u;
        pd->eDomain = 1u;
        pd->nBufferAlignment = 4096u;
        pd->video.cMIMEType = (OMX_STRING)p->desc.mime;
        pd->video.nFrameWidth = w;
        pd->video.nFrameHeight = h;
        pd->video.nStride = (OMX_S32)stride;
        pd->video.nSliceHeight = h;
        pd->video.nBitrate = p->target_bitrate;
        pd->video.xFramerate = (p->target_fps << 16);

        int is_bitstream = (p->desc.is_encoder && idx == 1u) ||
                           (!p->desc.is_encoder && idx == 0u);
        pd->nBufferSize = is_bitstream ? bs_sz : yuv_sz;
        pd->video.eCompressionFormat = is_bitstream ? codec_to_omx_compression(p->desc.codec_type) : 0u;
        pd->video.eColorFormat = is_bitstream ? 0u : (OMX_U32)OHOS_PIXEL_FMT_YCBCR_420_SP;
    }
}

static int is_hevc_10bit_profile(OMX_U32 prof)
{
    return (prof == 2u || prof == 4u || prof == 5u || prof == 6u ||
            (prof & 0x3002u) == 0x2u || (prof & 0x3000u) != 0u) ? 1 : 0;
}

static void refresh_port_sizes(struct omx_vpu_priv *p)
{
    uint32_t w = p->port[0].video.nFrameWidth >= 16u ? p->port[0].video.nFrameWidth : 320u;
    uint32_t h = p->port[0].video.nFrameHeight >= 16u ? p->port[0].video.nFrameHeight : 240u;
    if (p->port[1].video.nFrameWidth >= 16u && !p->desc.is_encoder) {
        w = p->port[1].video.nFrameWidth;
    }
    if (p->port[1].video.nFrameHeight >= 16u && !p->desc.is_encoder) {
        h = p->port[1].video.nFrameHeight;
    }
    if (w > 8192u) w = 8192u;
    if (h > 8192u) h = 8192u;

    uint32_t raw_port_idx = p->desc.is_encoder ? 0u : 1u;
    uint32_t dij_fmt = omx_to_dijun_fmt_ex(p->port[raw_port_idx].video.eColorFormat,
                                           (int)p->desc.is_encoder);
    int is_rgb32 = (dij_fmt == DIJUN_VPU_FMT_RGBA8888 || dij_fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0;
    uint32_t stride = is_rgb32 ? ((w * 4u + 63u) & ~63u) : dijun_vpu_aligned_stride_bytes(w, dij_fmt);
    uint32_t backing_h = (p->desc.codec_type == DIJUN_VPU_CODEC_AVC)
                             ? ((h + 15u) & ~15u)
                             : ((h + 7u) & ~7u);
    /* MOD04-R4: Linear decoders enable VC9000D PPU0 compact crop (UV tightly packed at
     * visible even height for AVC/HEVC/VP9/AV1), so default nSliceHeight == vis_h while
     * nBufferSize still reserves full aligned backing_h for uncropped/interlaced fallback. */
    uint32_t slice_h = p->desc.is_encoder ? backing_h : ((h + 1u) & ~1u);
    uint64_t yuv_sz64 = is_rgb32
                            ? ((uint64_t)stride * (uint64_t)backing_h)
                            : ((uint64_t)stride * (uint64_t)backing_h * 3ULL / 2ULL);
    uint32_t yuv_sz = (yuv_sz64 > 0x7FFFFFFFULL) ? 0x7FFFFFFFu : (uint32_t)yuv_sz64;
    uint32_t max_bs = p->desc.is_encoder ? DIJUN_VPU_MAX_PKT_BYTES_V2 : DIJUN_VPU_MAX_DEC_BS_BYTES_8K;
    uint32_t bs_sz = p->desc.is_encoder
                         ? ((yuv_sz < 524288u) ? 524288u : ((yuv_sz > max_bs) ? max_bs : yuv_sz))
                         : dijun_vpu_dec_in_buf_bytes(w, h);

    for (OMX_U32 idx = 0u; idx < 2u; idx++) {
        p->port[idx].video.nFrameWidth = w;
        p->port[idx].video.nFrameHeight = h;
        p->port[idx].video.nStride = (OMX_S32)stride;
        p->port[idx].video.nSliceHeight = slice_h;
        int is_bs = (p->desc.is_encoder && idx == 1u) || (!p->desc.is_encoder && idx == 0u);
        uint32_t min_sz = is_bs ? bs_sz : yuv_sz;
        if (is_bs) {
            if (p->port[idx].nBufferSize < min_sz) p->port[idx].nBufferSize = min_sz;
            if (p->port[idx].nBufferSize > max_bs) p->port[idx].nBufferSize = max_bs;
        } else {
            if (p->port[idx].nBufferSize < min_sz) p->port[idx].nBufferSize = min_sz;
        }
    }
}

static void release_dyn_slot_fd_locked(struct omx_buf_slot *sl)
{
    if (!sl) return;
    if (sl->dmta_map) {
        munmap(sl->dmta_map, 4096u);
        sl->dmta_map = NULL;
        sl->dmta_off = 0;
        sl->dmta_prot = 0;
    }
    sl->dmta_fp_valid = 0u;
    if (sl->mapped) {
        munmap(sl->mapped, sl->map_len);
        sl->mapped = NULL;
        sl->map_len = 0u;
    }
    if (sl->owned_fd >= 0) {
        close(sl->owned_fd);
        sl->owned_fd = -1;
    }
    sl->is_fd = 0;
    sl->fd_is_shadow = 0;
    sl->dyn_bytes = 0u;
    sl->dyn_width = 0u;
    sl->dyn_height = 0u;
    sl->dyn_stride = 0u;
    sl->dyn_format = 0;
    sl->dyn_usage = 0ULL;
    sl->dyn_modifier = 0ULL;
}

static uint8_t *ensure_slot_dmta_map_locked(struct omx_buf_slot *sl, int prot)
{
    if (!sl || sl->owned_fd <= 2) return NULL;
    struct stat st;
    if (fstat(sl->owned_fd, &st) != 0 || st.st_size < 8192 ||
        ((uint64_t)st.st_size & 4095ULL) != 0ULL) {
        return NULL;
    }
    /* MOD11-W2: Verify tail DMTA page never overlaps decoded YUV/P010 pixel payload */
    if (sl->bh_stride > 0u && sl->bh_height > 0u) {
        uint32_t eff_h = (sl->bh_slice_height >= sl->bh_height) ? sl->bh_slice_height : sl->bh_height;
        uint64_t uv_h = ((uint64_t)eff_h + 1ULL) / 2ULL;
        uint64_t min_pixels = (uint64_t)sl->bh_stride * ((uint64_t)eff_h + uv_h);
        uint64_t min_total = ((min_pixels + 4095ULL) & ~4095ULL) + 4096ULL;
        if ((uint64_t)st.st_size < min_total) {
            return NULL;
        }
    }
    off_t want_off = st.st_size - 4096;
    if (sl->dmta_map && (sl->dmta_prot & prot) == prot && sl->dmta_off == want_off) {
        return sl->dmta_map;
    }
    if (sl->dmta_map) {
        munmap(sl->dmta_map, 4096u);
        sl->dmta_map = NULL;
        sl->dmta_off = 0;
        sl->dmta_prot = 0;
    }
    void *mp = mmap(NULL, 4096u, prot, MAP_SHARED, sl->owned_fd, want_off);
    if (mp == MAP_FAILED) return NULL;
    sl->dmta_map = (uint8_t *)mp;
    sl->dmta_off = want_off;
    sl->dmta_prot = prot;
    return sl->dmta_map;
}

static void write_dec_out_dmta_v4_slot_locked(struct omx_buf_slot *sl,
                                              const struct dijun_vpu_process_resp_v2 *r,
                                              const uint8_t *meta_buf, uint32_t meta_len)
{
    if (!sl || !sl->is_handle_buf || sl->owned_fd <= 2 || !r) return;
    const uint32_t k_dmta_flag_mask =
        DIJUN_VPU_FLAG_FULL_RANGE | DIJUN_VPU_FLAG_BT2020 |
        DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_PQ |
        DIJUN_VPU_FLAG_HDR_VIVID | DIJUN_VPU_FLAG_HDR10_STATIC |
        DIJUN_VPU_FLAG_RPU_ATTACHED;
    uint32_t vui_hdr_flags = r->out_flags & k_dmta_flag_mask;
    uint32_t eff_ch = r->out_height ? r->out_height : sl->bh_height;
    uint32_t base_sh = (sl->bh_slice_height >= eff_ch)
                           ? sl->bh_slice_height
                           : ((sl->bh_height >= eff_ch) ? sl->bh_height : eff_ch);
    uint32_t eff_sh = (r->out_slice_height >= eff_ch) ? r->out_slice_height : base_sh;
    if (sl->dmta_fp_valid &&
        meta_len == 0u &&
        sl->dmta_fp_meta_len == 0u &&
        sl->dmta_fp_bh_w == sl->bh_width &&
        sl->dmta_fp_bh_h == sl->bh_height &&
        sl->dmta_fp_bh_fmt == sl->bh_format &&
        sl->dmta_fp_out_w == r->out_width &&
        sl->dmta_fp_out_h == r->out_height &&
        sl->dmta_fp_crop_x == r->crop_x &&
        sl->dmta_fp_crop_y == r->crop_y &&
        sl->dmta_fp_slice_h == eff_sh &&
        sl->dmta_fp_out_fmt == r->out_color_format &&
        sl->dmta_fp_vui_hdr_flags == vui_hdr_flags) {
        return;
    }
    uint8_t *mp = ensure_slot_dmta_map_locked(sl, PROT_READ | PROT_WRITE);
    if (!mp) return;
    dijun_vpu_dmabuf_sync(sl->owned_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
    write_dec_out_dmta_v4_page((struct omx_dmta_v4_page *)(void *)mp,
                               sl->bh_width, sl->bh_height, sl->bh_slice_height, sl->bh_format,
                               r, meta_buf, meta_len);
    dijun_vpu_dmabuf_sync(sl->owned_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    sl->dmta_fp_valid = 1u;
    sl->dmta_fp_bh_w = sl->bh_width;
    sl->dmta_fp_bh_h = sl->bh_height;
    sl->dmta_fp_bh_fmt = sl->bh_format;
    sl->dmta_fp_out_w = r->out_width;
    sl->dmta_fp_out_h = r->out_height;
    sl->dmta_fp_crop_x = r->crop_x;
    sl->dmta_fp_crop_y = r->crop_y;
    sl->dmta_fp_slice_h = eff_sh;
    sl->dmta_fp_out_fmt = r->out_color_format;
    sl->dmta_fp_vui_hdr_flags = vui_hdr_flags;
    sl->dmta_fp_meta_len = meta_len;
}

static int map_slot_prot(struct omx_buf_slot *sl, size_t min_sz, int prot)
{
    if (sl->mapped && sl->map_len >= min_sz) return 0;
    if (sl->owned_fd < 0) return -EINVAL;
    struct stat st;
    if (fstat(sl->owned_fd, &st) != 0) return -errno;
    size_t sz = (st.st_size > 0) ? (size_t)st.st_size : sl->hdr.nAllocLen;
    if (sz < min_sz) sz = min_sz;
    if (sl->dmta_map) {
        munmap(sl->dmta_map, 4096u);
        sl->dmta_map = NULL;
    }
    if (sl->mapped) {
        munmap(sl->mapped, sl->map_len);
        sl->mapped = NULL;
        sl->map_len = 0u;
    }
    void *m = mmap(NULL, sz, prot, MAP_SHARED, sl->owned_fd, 0);
    if (m == MAP_FAILED) return -errno;
    sl->mapped = (uint8_t *)m;
    sl->map_len = sz;
    return 0;
}

static int map_slot_rw(struct omx_buf_slot *sl, size_t min_sz)
{
    return map_slot_prot(sl, min_sz, PROT_READ | PROT_WRITE);
}

static int vpu_rc_is_transport_err(int rc)
{
    return (rc == -ENOTCONN || rc == -ECONNREFUSED || rc == -ENOENT ||
            rc == -EPIPE || rc == -ECONNRESET || rc == -ETIMEDOUT ||
            rc == -EAGAIN || rc == -EWOULDBLOCK || rc == -ENOSPC) ? 1 : 0;
}

static uint32_t g_omx_active_dec_handles = 0u;

/* Adaptive decoder Port 1 default buffer count:
 *   - Single <=4K 8-bit: 16 slots (unchanged full headroom and test contract).
 *   - 8K (>4096): 12 slots (unchanged).
 *   - 4K+ 10-bit P010 (~24.88 MB/slot): 12 slots (saves 99.5 MB/session, 25% reduction,
 *     still leaves 8..10 consumer headroom slots for req_bufs=2..4; high-ref expands on hdrs_rdy).
 *   - Multi-instance concurrency (>=2 decoders): 4K (8/10-bit) and 1080p+ P010 converge to 12;
 *     >=3 decoders: 1080p+ 8-bit also converges to 12. */
static OMX_U32 omx_recommended_dec_out_bufs(uint32_t w, uint32_t h, OMX_U32 color_fmt,
                                            int prof_10bit)
{
    uint32_t conc = __atomic_load_n(&g_omx_active_dec_handles, __ATOMIC_ACQUIRE);
    uint64_t px = (uint64_t)w * (uint64_t)h;
    int is_8k = (w > 4096u || h > 4096u || px > 4096ULL * 2304ULL) ? 1 : 0;
    int is_4k = (w >= 3840u || h >= 3840u || px >= 3840ULL * 2160ULL) ? 1 : 0;
    int is_1080p = (px >= 1920ULL * 1080ULL) ? 1 : 0;
    int is_10bit = (is_p010_color(color_fmt) || prof_10bit) ? 1 : 0;

    if (is_8k) return 12u;
    if (is_4k && is_10bit) return 12u;
    if (conc >= 2u && (is_4k || (is_1080p && is_10bit))) return 12u;
    if (conc >= 3u && is_1080p) return 12u;
    return 16u;
}

static int omx_dec_profile_is_10bit_locked(const struct omx_vpu_priv *p)
{
    return (p && !p->desc.is_encoder &&
            p->desc.codec_type == DIJUN_VPU_CODEC_HEVC &&
            is_hevc_10bit_profile(p->hevc_param.profile)) ? 1 : 0;
}

static void omx_refresh_dec_out_buf_count_locked(struct omx_vpu_priv *p)
{
    if (!p || p->desc.is_encoder || p->out_buf_cnt_user_set) return;
    OMX_U32 rec = omx_recommended_dec_out_bufs(p->port[1].video.nFrameWidth,
                                               p->port[1].video.nFrameHeight,
                                               p->port[1].video.eColorFormat,
                                               omx_dec_profile_is_10bit_locked(p));
    if (rec < p->port[1].nBufferCountMin) rec = p->port[1].nBufferCountMin;
    if (rec > DIJUN_VPU_MAX_EXT_OUT_BUFS) rec = DIJUN_VPU_MAX_EXT_OUT_BUFS;
    p->port[1].nBufferCountActual = rec;
}

static uint32_t omx_effective_enc_bitrate_locked(const struct omx_vpu_priv *p, uint32_t eff_fps)
{
    if (!p) return 8000000u;
    uint32_t w = p->port[0].video.nFrameWidth;
    uint32_t h = p->port[0].video.nFrameHeight;
    uint32_t max_dim = (w >= h) ? w : h;
    uint32_t raw_br = p->target_bitrate ? p->target_bitrate : p->port[1].video.nBitrate;
    /* If an encoder session at >=4K never received an explicit bitrate parameter
     * (still at constructor placeholder 8 Mbps), use resolution/fps default instead of 8 Mbps. */
    if (p->desc.is_encoder && !p->bitrate_explicit_set &&
        raw_br == 8000000u && (max_dim >= 3840u || (uint64_t)w * (uint64_t)h >= 3840ULL * 2160ULL)) {
        return dijun_vpu_clamp_bitrate_ex(0u, max_dim, eff_fps);
    }
    return dijun_vpu_clamp_bitrate_ex(raw_br, max_dim ? max_dim : w, eff_fps);
}

static OMX_U32 fill_sqr_param_locked(const struct omx_vpu_priv *p, OMX_EXT_VIDEO_PARAM_SQR *sq)
{
    if (!p || !sq || sq->nSize < sizeof(*sq) || sq->nPortIndex >= 2u) {
        return OMX_ErrorBadParameter;
    }
    sq->sqrFactor = p->sqr_factor;
    sq->maxBitrate = p->sqr_max_bitrate;
    sq->targetBitrate = p->sqr_target_bitrate
                            ? p->sqr_target_bitrate
                            : (p->bitrate_explicit_set ? p->target_bitrate : 0u);
    sq->useTargetBitrate = p->sqr_use_target_bitrate ? 1u : 0u;
    sq->reserved[0] = 0u;
    sq->reserved[1] = 0u;
    sq->reserved[2] = 0u;
    return OMX_ErrorNone;
}

static OMX_U32 apply_sqr_param_locked(struct omx_vpu_priv *p, const OMX_EXT_VIDEO_PARAM_SQR *sq)
{
    if (!p || !sq || sq->nSize < sizeof(*sq) || sq->nPortIndex >= 2u) {
        return OMX_ErrorBadParameter;
    }
    uint8_t use_tgt = sq->useTargetBitrate ? 1u : 0u;
    uint32_t req_br = 0u;
    if (use_tgt != 0u) {
        req_br = (sq->targetBitrate > 0u) ? sq->targetBitrate : sq->maxBitrate;
    } else {
        req_br = (sq->maxBitrate > 0u) ? sq->maxBitrate : sq->targetBitrate;
    }
    p->sqr_factor = (sq->sqrFactor <= 51u) ? sq->sqrFactor : 51u;
    p->sqr_max_bitrate = sq->maxBitrate;
    p->sqr_target_bitrate = sq->targetBitrate;
    p->sqr_use_target_bitrate = use_tgt;
    p->control_rate = 1u; /* SQR maps to VBR (DIJUN_VPU_FLAG_ENC_VBR, hrd=0) */
    if (req_br > 0u) {
        uint32_t w = p->port[0].video.nFrameWidth;
        uint32_t h = p->port[0].video.nFrameHeight;
        uint32_t max_dim = (w >= h) ? w : h;
        OMX_U32 cbr = dijun_vpu_clamp_bitrate_ex(req_br, max_dim ? max_dim : w, p->target_fps);
        p->target_bitrate = cbr;
        p->port[0].video.nBitrate = cbr;
        p->port[1].video.nBitrate = cbr;
        p->bitrate_explicit_set = 1;
    }
    return OMX_ErrorNone;
}

static OMX_U32 map_vpu_rc_to_omx_err(int rc)
{
    if (rc == 0) return OMX_ErrorNone;
    if (rc == -EOPNOTSUPP) return OMX_ErrorUnsupportedSetting;
    if (rc == -EBUSY || rc == -ENOMEM) return OMX_ErrorInsufficientResources;
    if (vpu_rc_is_transport_err(rc)) return OMX_ErrorInsufficientResources;
    return OMX_ErrorHardware;
}

static int probe_resp_has_hw_vdec(const struct dijun_vpu_probe_resp *pr)
{
    if (!pr) return 0;
    if (strstr(pr->backend_desc, "hw_vdec=1") != NULL) return 1;
    if (strstr(pr->backend_desc, "hw_vdec=0") != NULL) return 0;
    return (pr->os4_vpusdk_ready != 0u && pr->backend_flags == DIJUN_VPU_BACKEND_OS4_HW) ? 1 : 0;
}

static int probe_resp_has_hw_venc(const struct dijun_vpu_probe_resp *pr)
{
    if (!pr) return 0;
    if (strstr(pr->backend_desc, "hw_venc=1") != NULL) return 1;
    if (strstr(pr->backend_desc, "hw_venc=0") != NULL) return 0;
    return (pr->os4_vpusdk_ready != 0u && pr->backend_flags == DIJUN_VPU_BACKEND_OS4_HW) ? 1 : 0;
}

static int omx_strict_hw_required(const struct omx_vpu_priv *p)
{
    if (!p) return 1;
    if (!p->desc.is_encoder) return 1;
    return dijun_vpu_strict_hw_enc_enabled();
}

static uint32_t min_ext_pool_bufs_for_codec(uint32_t codec_type)
{
    if (codec_type == DIJUN_VPU_CODEC_VP9 || codec_type == DIJUN_VPU_CODEC_AV1) {
        return 10u; /* VP9/AV1 hardware InputQueue requires 8 ref slots + 1 output + headroom */
    }
    return 12u; /* AVC/HEVC multi-reference DPB headroom (>= 12) to avoid 4-buf InputQueue -EIO */
}

static uint64_t extract_omx_bh_drm_modifier(const void *raw_bh)
{
    if (!raw_bh) return 0ULL;
    ohos_buffer_handle_full bh;
    memcpy(&bh, raw_bh, sizeof(bh));
    if (bh.reserveFds > 16u || bh.reserveInts < 3u || bh.reserveInts > 64u) {
        return 0ULL;
    }
    const uint8_t *tail = (const uint8_t *)raw_bh + sizeof(ohos_buffer_handle_full);
    const uint8_t *base = tail + (size_t)bh.reserveFds * sizeof(int32_t);
    uint32_t magic = 0u, lo = 0u, hi = 0u;
    memcpy(&magic, base + 0u, sizeof(magic));
    if (magic != 0x444A4D44u && magic != 0x444D4F44u) {
        return 0ULL;
    }
    memcpy(&lo, base + 4u, sizeof(lo));
    memcpy(&hi, base + 8u, sizeof(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static uint32_t extract_omx_bh_slice_height(const void *raw_bh, uint32_t fallback_h)
{
    if (!raw_bh) return fallback_h;
    ohos_buffer_handle_full bh;
    memcpy(&bh, raw_bh, sizeof(bh));
    if (bh.reserveFds > 16u || bh.reserveInts < 5u || bh.reserveInts > 64u) {
        return fallback_h;
    }
    const uint8_t *tail = (const uint8_t *)raw_bh + sizeof(ohos_buffer_handle_full);
    const uint8_t *base = tail + (size_t)bh.reserveFds * sizeof(int32_t);
    uint32_t magic = 0u, raw_sh = 0u;
    memcpy(&magic, base + 0u, sizeof(magic));
    if (magic != 0x444A4D44u && magic != 0x444D4F44u) {
        return fallback_h;
    }
    memcpy(&raw_sh, base + 16u, sizeof(raw_sh));
    if (raw_sh >= fallback_h && raw_sh <= fallback_h + 128u && raw_sh <= 16384u) {
        return raw_sh;
    }
    return fallback_h;
}

static int reconcile_port1_afbc_lockstep_locked(struct omx_vpu_priv *p)
{
    int has_handle = 0;
    int saw_linear = 0;
    int saw_afbc = 0;
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        const struct omx_buf_slot *sl = &p->bufs[i];
        if (!sl->in_use || sl->port_idx != 1u || !sl->is_handle_buf) continue;
        has_handle = 1;
        if ((sl->bh_modifier >> 52) == 0x080ULL) {
            saw_afbc = 1;
        } else if (sl->bh_modifier == 0ULL) {
            saw_linear = 1;
        } else {
            return -EINVAL;
        }
    }
    if (!has_handle) return 0;
    if (saw_afbc && saw_linear) return -EINVAL;
    if (saw_linear) {
        p->want_afbc_out = 0;
        return 0;
    }
    if (saw_afbc) {
        if (!p->bridge_v2_supported ||
            (p->bridge_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_PP0_AFBC) == 0u) {
            return -EOPNOTSUPP;
        }
        p->want_afbc_out = 1;
    }
    return 0;
}

static int port1_has_afbc_handle_locked(const struct omx_vpu_priv *p)
{
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        const struct omx_buf_slot *sl = &p->bufs[i];
        if (sl->in_use && sl->port_idx == 1u && sl->is_handle_buf &&
            (sl->bh_modifier >> 52) == 0x080ULL) {
            return 1;
        }
    }
    return 0;
}

static uint32_t ext_pool_height_align_for_codec(uint32_t codec_type)
{
    if (codec_type == DIJUN_VPU_CODEC_HEVC ||
        codec_type == DIJUN_VPU_CODEC_VP9  ||
        codec_type == DIJUN_VPU_CODEC_AV1) {
        return 64u; /* W48-P2: Match VC8000D 64x64 CTU / SuperBlock coded height */
    }
    return 16u; /* Preserve AVC 16x16 macroblock alignment semantics */
}

/* Determine whether port 1 output buffers satisfy VC8000D PP0 64-byte stride,
 * codec CTU/SuperBlock coded-height safety (64 rows for HEVC/VP9/AV1, 16 rows
 * for AVC), and minimum reference-pool count for direct external DMA-BUF
 * zero-copy (`DIJUN_VPU_FLAG_EXT_POOL_MODE`). */
static int can_use_ext_pool_for_ports(const struct omx_vpu_priv *p)
{
    if (p->desc.is_encoder || !p->bridge_v2_supported) return 0;
    char mode_buf[64];
    read_hwcodec_mode_str(mode_buf, sizeof(mode_buf));
    if (mode_has_token(mode_buf, "no_zc")) return 0;

    uint32_t w = p->port[1].video.nFrameWidth ? p->port[1].video.nFrameWidth : p->port[0].video.nFrameWidth;
    uint32_t h = p->port[1].video.nFrameHeight ? p->port[1].video.nFrameHeight : p->port[0].video.nFrameHeight;
    if (w < 16u || h < 16u) return 0;

    uint32_t min_bufs = min_ext_pool_bufs_for_codec(p->desc.codec_type);
    if (p->port[1].nBufferCountActual < min_bufs) {
        return 0;
    }

    uint32_t h_align = ext_pool_height_align_for_codec(p->desc.codec_type);
    uint32_t req_coded_h = (h + h_align - 1u) & ~(h_align - 1u);

    uint32_t alloc_out_cnt = 0u;
    uint32_t handle_out_cnt = 0u;
    int all_handles_cover_coded_h = 1;
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        const struct omx_buf_slot *sl = &p->bufs[i];
        if (!sl->in_use || sl->port_idx != 1u) continue;
        alloc_out_cnt++;
        if (sl->is_handle_buf) {
            handle_out_cnt++;
            if (sl->bh_modifier != 0ULL) {
                continue;
            }
            uint32_t bpp = (sl->bh_format == OHOS_PIXEL_FMT_YCBCR_P010 ||
                            sl->bh_format == OHOS_PIXEL_FMT_YCRCB_P010) ? 2u : 1u;
            if ((sl->bh_stride % 64u) != 0u || sl->bh_stride < w * bpp) {
                return 0;
            }
            uint64_t req_hw_bytes = (uint64_t)sl->bh_stride * (uint64_t)req_coded_h * 3ULL / 2ULL;
            if ((uint64_t)sl->hdr.nAllocLen < req_hw_bytes) {
                all_handles_cover_coded_h = 0;
            }
        }
    }
    if (alloc_out_cnt > 0u && alloc_out_cnt < min_bufs) {
        return 0;
    }

    if (p->want_afbc_out && (p->bridge_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_PP0_AFBC) != 0u &&
        (w & 7u) == 0u && (h & 7u) == 0u) {
        return 1;
    }

    /* BUG-GFX-07: When all populated Port 1 slots are OH_NativeBuffer handles with verified
     * 64B-aligned bh_stride (e.g. display_buffer_vdi 128B YUV_SP_ALIGNMENT: 720->768, 540->640,
     * 480->512), decide directly from actual handle backing without assuming (w+15)&~15! */
    if (alloc_out_cnt > 0u && handle_out_cnt == alloc_out_cnt) {
        return all_handles_cover_coded_h ? 1 : 0;
    }

    int32_t bh_fmt = (p->port_pix_fmt[1] != 0)
                         ? p->port_pix_fmt[1]
                         : omx_or_graphic_to_ohos_pixfmt(p->port[1].video.eColorFormat);
    uint32_t exp_stride = 0u;
    if (p->port_buf_type[1] == OHOS_CODEC_BUF_TYPE_HANDLE) {
        if (alloc_out_cnt > 0u) {
            return all_handles_cover_coded_h ? 1 : 0;
        }
        /* Pre-UseBuffer StateIdle: display_buffer_vdi UseBuffer handles provide 128B stride
         * and align(h,64) VIDEO_DECODER capacity (re-verified at StateExecuting once populated). */
        if (!p->port_alloc_handle_mode[1]) {
            return 1;
        }
        uint32_t exp_pixels = 0u;
        calc_surface_handle_layout(w, h, bh_fmt, NULL, NULL, &exp_stride, &exp_pixels, NULL, NULL);
        uint64_t req_hw_bytes = (uint64_t)exp_stride * (uint64_t)req_coded_h * 3ULL / 2ULL;
        if ((uint64_t)exp_pixels < req_hw_bytes) {
            return 0;
        }
    } else {
        /* VPU-BUG-03: Enforce h % h_align == 0 on ALL codecs (including AVC h_align=16)
         * for non-BufferHandle bare pools unless allocated buffers cover req_coded_h! */
        uint32_t dij_fmt = omx_to_dijun_fmt(p->port[1].video.eColorFormat);
        exp_stride = (p->port[1].video.nStride >= (OMX_S32)w)
                         ? (uint32_t)p->port[1].video.nStride
                         : dijun_vpu_aligned_stride_bytes(w, dij_fmt);
        if ((exp_stride % 64u) != 0u) {
            return 0;
        }
        if ((h % h_align) != 0u) {
            if (alloc_out_cnt == 0u) return 0;
            uint64_t req_hw_bytes = (uint64_t)exp_stride * (uint64_t)req_coded_h * 3ULL / 2ULL;
            for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
                const struct omx_buf_slot *sl = &p->bufs[i];
                if (sl->in_use && sl->port_idx == 1u &&
                    (uint64_t)sl->hdr.nAllocLen < req_hw_bytes) {
                    return 0;
                }
            }
        }
    }

    return ((exp_stride % 64u) == 0u) ? 1 : 0;
}

static void map_ohos_or_h273_cs_to_vui(uint32_t prim, uint32_t trc, uint32_t mat,
                                       uint32_t is_full_range, uint32_t hdr_meta_type,
                                       int default_p010_hdr,
                                       uint32_t *out_vui_packed, uint32_t *out_hdr_flags,
                                       int *out_is_10bit_hdr)
{
    int is_bt2020 = (prim == 4u || prim == 9u || mat == 4u || mat == 9u) ? 1 : 0;
    int is_hlg = (trc == 5u || trc == 18u || hdr_meta_type == 1u || hdr_meta_type == 2u) ? 1 : 0;
    int is_pq = (trc == 4u || trc == 16u || hdr_meta_type == 3u) ? 1 : 0;
    int is_p3 = (prim == 6u || prim == 12u) ? 1 : 0;

    if (!is_bt2020 && !is_hlg && !is_pq && default_p010_hdr) {
        is_bt2020 = 1;
        is_hlg = 1;
        if (hdr_meta_type == 0u) hdr_meta_type = 2u;
    }

    uint8_t h273_p = is_bt2020 ? 9u : (is_p3 ? 12u : 1u);
    uint8_t h273_t = is_pq ? 16u : (is_hlg ? 18u : 1u);
    uint8_t h273_m = is_bt2020 ? 9u : (is_p3 ? 6u : 1u);
    uint8_t full_r = is_full_range ? 1u : 0u;

    uint32_t fl = 0u;
    if (is_bt2020) fl |= DIJUN_VPU_FLAG_BT2020;
    if (is_pq) fl |= DIJUN_VPU_FLAG_HDR_PQ;
    if (is_hlg) fl |= DIJUN_VPU_FLAG_HDR_HLG;
    if (hdr_meta_type == 2u || (is_hlg && is_bt2020 && default_p010_hdr)) {
        fl |= DIJUN_VPU_FLAG_HDR_VIVID | DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_BT2020;
    } else if (hdr_meta_type == 3u) {
        fl |= DIJUN_VPU_FLAG_HDR10_STATIC;
    }
    if (full_r) fl |= DIJUN_VPU_FLAG_FULL_RANGE;

    uint8_t hdr_mode = (fl & DIJUN_VPU_FLAG_HDR_VIVID) ? 2u
                       : ((fl & (DIJUN_VPU_FLAG_HDR_PQ | DIJUN_VPU_FLAG_HDR10_STATIC)) ? 1u : 0u);
    if (out_vui_packed) *out_vui_packed = dijun_vpu_pack_vui_u32(h273_p, h273_t, h273_m, full_r, hdr_mode);
    if (out_hdr_flags) *out_hdr_flags = fl;
    if (out_is_10bit_hdr) *out_is_10bit_hdr = (is_hlg || is_pq || is_bt2020) ? 1 : 0;
}

static void extract_enc_vui_and_hdr_locked(const struct omx_vpu_priv *p, int in_fd,
                                           int is_p010_in,
                                           uint32_t *out_vui_packed, uint32_t *out_hdr_flags,
                                           int *out_is_10bit_hdr)
{
    uint32_t dmta_cs[4] = { 0u, 0u, 0u, 0u };
    uint32_t dmta_hdr_t = 0u;
    int got_dmta = 0;

    if (in_fd > 2 && dmta_v4_read_cs_from_fd(in_fd, dmta_cs, &dmta_hdr_t) == 0) {
        got_dmta = 1;
    } else {
        for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
            const struct omx_buf_slot *sl = &p->bufs[i];
            if (sl->in_use && sl->port_idx == 0u && sl->is_handle_buf && sl->owned_fd > 2) {
                if (dmta_v4_read_cs_from_fd(sl->owned_fd, dmta_cs, &dmta_hdr_t) == 0) {
                    got_dmta = 1;
                    break;
                }
            }
        }
    }

    if (p->colorspace_user_set) {
        uint32_t hdr_t = got_dmta ? dmta_hdr_t : 0u;
        map_ohos_or_h273_cs_to_vui(p->colorspace.primary, p->colorspace.transfer,
                                   p->colorspace.matrix, p->colorspace.isFullRange,
                                   hdr_t, is_p010_in,
                                   out_vui_packed, out_hdr_flags, out_is_10bit_hdr);
        return;
    }

    if (got_dmta) {
        uint32_t full_r = (dmta_cs[3] == 1u) ? 1u : 0u;
        /* Synthesized default BT709 on an uninitialized P010 handle should upgrade to BT.2020 HLG */
        int dmta_was_default_sdr = (dmta_cs[0] == 1u && dmta_cs[1] == 1u && dmta_hdr_t == 0u);
        map_ohos_or_h273_cs_to_vui(dmta_cs[0], dmta_cs[1], dmta_cs[2], full_r, dmta_hdr_t,
                                   (is_p010_in && dmta_was_default_sdr) ? 1 : 0,
                                   out_vui_packed, out_hdr_flags, out_is_10bit_hdr);
        return;
    }

    if (is_p010_in) {
        map_ohos_or_h273_cs_to_vui(4u, 5u, 4u, 0u, 2u, 1,
                                   out_vui_packed, out_hdr_flags, out_is_10bit_hdr);
    } else {
        if (out_vui_packed) *out_vui_packed = 0u;
        if (out_hdr_flags) *out_hdr_flags = 0u;
        if (out_is_10bit_hdr) *out_is_10bit_hdr = 0;
    }
}

static void reset_ext_pool_slot_flags_locked(struct omx_vpu_priv *p)
{
    p->ext_pool_dirty_unreg = 0;
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        if (p->bufs[i].port_idx == 1u) {
            p->bufs[i].ext_registered = 0;
            p->bufs[i].ext_borrowed = 0;
        }
    }
}

static inline void reset_ext_dpb_floor_locked(struct omx_vpu_priv *p)
{
    p->ext_dpb_floor = 0u;
    p->ext_miss_hits = 0u;
}

static void close_vpu_session_cli_locked(struct omx_vpu_priv *p);
static void close_vpu_session_locked(struct omx_vpu_priv *p);

static OMX_U32 ensure_vpu_session_locked(struct omx_vpu_priv *p)
{
    int strict_hw = omx_strict_hw_required(p);
    if (strict_hw && p->hw_fatal_err != OMX_ErrorNone) {
        return p->hw_fatal_err;
    }
    pthread_mutex_lock(&p->cli_mu);
    if (!p->cli_connected) {
        int crc = dijun_vpu_client_connect(&p->cli, NULL);
        if (crc == 0) {
            p->cli_connected = 1;
            p->bridge_probed = 0;
            p->bridge_v2_supported = 0;
            p->bridge_supports_repack = 0;
            p->bridge_hw_vdec = 0;
            p->bridge_hw_venc = 0;
        } else if (strict_hw) {
            pthread_mutex_unlock(&p->cli_mu);
            return OMX_ErrorInsufficientResources;
        }
    }
    if (p->cli_connected && !p->bridge_probed) {
        memset(&p->bridge_caps, 0, sizeof(p->bridge_caps));
        if (dijun_vpu_client_query_caps(&p->cli, &p->bridge_caps) == 0) {
            p->bridge_v2_supported = 1;
            p->bridge_supports_repack = (strstr(p->bridge_caps.base.backend_desc, "repack=1") != NULL) ? 1 : 0;
            p->bridge_hw_vdec = probe_resp_has_hw_vdec(&p->bridge_caps.base);
            p->bridge_hw_venc = probe_resp_has_hw_venc(&p->bridge_caps.base);
            p->bridge_probed = 1;
        } else {
            struct dijun_vpu_probe_resp pr_v1;
            memset(&pr_v1, 0, sizeof(pr_v1));
            if (dijun_vpu_client_probe(&p->cli, &pr_v1) == 0) {
                p->bridge_caps.base = pr_v1;
                p->bridge_v2_supported = 0;
                p->bridge_supports_repack = (strstr(pr_v1.backend_desc, "repack=1") != NULL) ? 1 : 0;
                p->bridge_hw_vdec = probe_resp_has_hw_vdec(&pr_v1);
                p->bridge_hw_venc = probe_resp_has_hw_venc(&pr_v1);
                p->bridge_probed = 1;
            } else {
                close_vpu_session_cli_locked(p);
                pthread_mutex_unlock(&p->cli_mu);
                if (strict_hw) return OMX_ErrorInsufficientResources;
                return OMX_ErrorNone;
            }
        }
    }
    if (!p->desc.is_encoder && !p->bridge_hw_vdec) {
        close_vpu_session_cli_locked(p);
        pthread_mutex_unlock(&p->cli_mu);
        return OMX_ErrorHardware;
    }
    if (p->desc.is_encoder && strict_hw && !p->bridge_hw_venc) {
        close_vpu_session_cli_locked(p);
        pthread_mutex_unlock(&p->cli_mu);
        return OMX_ErrorHardware;
    }
    if (!p->desc.is_encoder && p->desc.codec_type == DIJUN_VPU_CODEC_AV1 &&
        (!p->bridge_v2_supported || (p->bridge_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_AV1) == 0u)) {
        close_vpu_session_cli_locked(p);
        pthread_mutex_unlock(&p->cli_mu);
        return OMX_ErrorHardware;
    }

    if (p->cli_connected && p->vpu_session_id == 0u) {
        uint32_t eff_fps = p->target_fps;
        if (eff_fps == 0u && (p->port[0].video.xFramerate >> 16) > 0u) {
            eff_fps = p->port[0].video.xFramerate >> 16;
        }
        if (eff_fps < 1u || eff_fps > 240u) eff_fps = 30u;
        uint32_t eff_br = omx_effective_enc_bitrate_locked(p, eff_fps);
        uint32_t eff_gop = p->gop_frames ? p->gop_frames : eff_fps;
        if (eff_gop > 300u) eff_gop = 300u;
        uint32_t raw_port_idx = p->desc.is_encoder ? 0u : 1u;
        uint32_t dij_fmt = omx_to_dijun_fmt_ex(p->port[raw_port_idx].video.eColorFormat,
                                               (int)p->desc.is_encoder);

        if (reconcile_port1_afbc_lockstep_locked(p) != 0) {
            close_vpu_session_cli_locked(p);
            pthread_mutex_unlock(&p->cli_mu);
            return OMX_ErrorHardware;
        }
        if (p->bridge_v2_supported) {
            int want_zc = can_use_ext_pool_for_ports(p);
            uint32_t enc_vui_packed = 0u;
            uint32_t enc_hdr_flags = 0u;
            int enc_cs_10bit = 0;
            int hevc_prof_10bit = (p->desc.codec_type == DIJUN_VPU_CODEC_HEVC &&
                                   is_hevc_10bit_profile(p->hevc_param.profile)) ? 1 : 0;
            int is_p010_in = dijun_vpu_fmt_is_p010(dij_fmt) || hevc_prof_10bit;
            if (p->desc.is_encoder) {
                if (p->dyn_hdr_enc_profile != DIJUN_DYN_HDR_ENC_PROFILE_NONE) {
                    hevc_prof_10bit = 1;
                    is_p010_in = 1;
                }
                if (hevc_prof_10bit && !dijun_vpu_fmt_is_p010(dij_fmt)) {
                    dij_fmt = DIJUN_VPU_FMT_P010;
                }
                extract_enc_vui_and_hdr_locked(p, -1, is_p010_in,
                                               &enc_vui_packed, &enc_hdr_flags, &enc_cs_10bit);
                if ((is_p010_in || enc_cs_10bit) && p->desc.codec_type == DIJUN_VPU_CODEC_HEVC &&
                    !is_hevc_10bit_profile(p->hevc_param.profile)) {
                    p->hevc_param.profile = 2u; /* Auto-upgrade HEVC Main -> Main10 */
                }
                if (p->dyn_hdr_enc_profile != DIJUN_DYN_HDR_ENC_PROFILE_NONE) {
                    uint8_t dv_tc = (p->dyn_hdr_enc_profile == DIJUN_DYN_HDR_ENC_PROFILE_8_1) ? 16u : 18u;
                    uint32_t dv_hdr_bit = (p->dyn_hdr_enc_profile == DIJUN_DYN_HDR_ENC_PROFILE_8_1)
                                              ? DIJUN_VPU_FLAG_HDR_PQ
                                              : DIJUN_VPU_FLAG_HDR_HLG;
                    enc_hdr_flags |= DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_BT2020 | dv_hdr_bit;
                    enc_vui_packed = dijun_vpu_pack_vui_dyn_hdr_u32(
                        9u, dv_tc, 9u, 0u, 0u, p->dyn_hdr_enc_profile);
                }
            }
            uint32_t wire_prof = (p->desc.codec_type == DIJUN_VPU_CODEC_HEVC)
                                     ? (is_hevc_10bit_profile(p->hevc_param.profile) ? 2u : 1u)
                                     : p->avc_param.eProfile;
            struct dijun_vpu_create_req_v2 cr2;
            memset(&cr2, 0, sizeof(cr2));
            cr2.codec_type = p->desc.codec_type;
            cr2.is_encoder = p->desc.is_encoder;
            cr2.width = p->port[0].video.nFrameWidth;
            cr2.height = p->port[0].video.nFrameHeight;
            cr2.bitrate = eff_br;
            cr2.fps = eff_fps;
            cr2.color_format = dij_fmt;
            cr2.profile = ((eff_gop & 0xFFFFu) << 16) | (wire_prof & 0xFFFFu);
            cr2.bit_depth = (is_p010_in || (p->desc.is_encoder && enc_cs_10bit && dijun_vpu_fmt_is_p010(dij_fmt)))
                                ? 10u : 8u;
            cr2.flags = (want_zc ? DIJUN_VPU_FLAG_EXT_POOL_MODE : 0u) |
                        ((want_zc && !p->desc.is_encoder) ? DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE : 0u) |
                        ((want_zc && p->want_afbc_out) ? DIJUN_VPU_FLAG_AFBC_OUT : 0u) |
                        ((p->desc.is_encoder && p->control_rate == 1u) ? DIJUN_VPU_FLAG_ENC_VBR : 0u) |
                        enc_hdr_flags;
            cr2.reserved_v2 = enc_vui_packed;

            struct dijun_vpu_create_resp_v2 resp2;
            int src = dijun_vpu_client_create_session_v2(&p->cli, &cr2, &resp2);
            if (src == 0) {
                if (strict_hw && resp2.hw_session_active == 0u) {
                    (void)dijun_vpu_client_destroy_session(&p->cli, resp2.session_id);
                    close_vpu_session_cli_locked(p);
                    pthread_mutex_unlock(&p->cli_mu);
                    return OMX_ErrorHardware;
                }
                p->vpu_session_id = resp2.session_id;
                p->ext_pool_active = (resp2.active_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) ? 1 : 0;
                p->session_afbc_active = (resp2.active_flags & DIJUN_VPU_FLAG_AFBC_OUT) ? 1 : 0;
                p->cur_pool_gen = 0u;
                reset_ext_pool_slot_flags_locked(p);
                reset_ext_dpb_floor_locked(p);
            } else {
                if (vpu_rc_is_transport_err(src)) close_vpu_session_cli_locked(p);
                if (strict_hw) {
                    pthread_mutex_unlock(&p->cli_mu);
                    return map_vpu_rc_to_omx_err(src);
                }
            }
        } else {
            struct dijun_vpu_create_req cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = p->desc.codec_type;
            cr.is_encoder = p->desc.is_encoder;
            cr.width = p->port[0].video.nFrameWidth;
            cr.height = p->port[0].video.nFrameHeight;
            cr.bitrate = eff_br;
            cr.fps = eff_fps;
            cr.color_format = dij_fmt;
            cr.profile = ((eff_gop & 0xFFFFu) << 16) | (p->avc_param.eProfile & 0xFFFFu);
            struct dijun_vpu_create_resp resp;
            int src = dijun_vpu_client_create_session(&p->cli, &cr, &resp);
            if (src == 0) {
                if (strict_hw && resp.hw_session_active == 0u) {
                    (void)dijun_vpu_client_destroy_session(&p->cli, resp.session_id);
                    close_vpu_session_cli_locked(p);
                    pthread_mutex_unlock(&p->cli_mu);
                    return OMX_ErrorHardware;
                }
                p->vpu_session_id = resp.session_id;
                p->ext_pool_active = 0;
                reset_ext_dpb_floor_locked(p);
            } else {
                if (vpu_rc_is_transport_err(src)) close_vpu_session_cli_locked(p);
                if (strict_hw) {
                    pthread_mutex_unlock(&p->cli_mu);
                    return map_vpu_rc_to_omx_err(src);
                }
            }
        }
    }
    pthread_mutex_unlock(&p->cli_mu);
    if (strict_hw && (!p->cli_connected || p->vpu_session_id == 0u)) {
        return OMX_ErrorInsufficientResources;
    }
    return OMX_ErrorNone;
}

static void close_vpu_session_cli_locked(struct omx_vpu_priv *p)
{
    if (p->cli_connected && p->vpu_session_id != 0u) {
        if (p->ext_pool_active) {
            (void)dijun_vpu_client_unreg_out_pool(&p->cli, p->vpu_session_id, 0xFFFFFFFFu, NULL);
        }
        (void)dijun_vpu_client_destroy_session(&p->cli, p->vpu_session_id);
        p->vpu_session_id = 0u;
    }
    if (p->cli_connected) {
        dijun_vpu_client_close(&p->cli);
        p->cli_connected = 0;
    }
    p->ext_pool_active = 0;
    p->session_afbc_active = 0;
    reset_ext_pool_slot_flags_locked(p);
    reset_ext_dpb_floor_locked(p);
    p->bridge_probed = 0;
    p->bridge_v2_supported = 0;
    p->bridge_supports_repack = 0;
    p->bridge_hw_vdec = 0;
    p->bridge_hw_venc = 0;
}

static void close_vpu_session_locked(struct omx_vpu_priv *p)
{
    pthread_mutex_lock(&p->cli_mu);
    close_vpu_session_cli_locked(p);
    pthread_mutex_unlock(&p->cli_mu);
}

static int ensure_stage_in_locked(struct omx_vpu_priv *p, size_t need_bytes)
{
    size_t aligned = ((need_bytes < 4096u ? 4096u : need_bytes) + 4095u) & ~4095u;
    if (p->stage_in_fd >= 0 && p->stage_in_map && p->stage_in_cap >= aligned) {
        return 0;
    }
    if (p->stage_in_map) {
        munmap(p->stage_in_map, p->stage_in_cap);
        p->stage_in_map = NULL;
    }
    if (p->stage_in_fd >= 0) {
        close(p->stage_in_fd);
        p->stage_in_fd = -1;
    }
    p->stage_in_cap = 0u;

    int sfd = -1;
    if (p->cli_connected) {
        pthread_mutex_lock(&p->cli_mu);
        (void)dijun_vpu_client_alloc_dmabuf(&p->cli, (uint32_t)aligned, &sfd);
        pthread_mutex_unlock(&p->cli_mu);
    }
    if (sfd < 0) {
        (void)dijun_vpu_alloc_dmabuf_with_ops(NULL, (uint32_t)aligned, &sfd, NULL);
    }
    if (sfd < 0) return -ENOMEM;
    void *sm = mmap(NULL, aligned, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    if (sm == MAP_FAILED) {
        close(sfd);
        return -ENOMEM;
    }
    p->stage_in_fd = sfd;
    p->stage_in_map = (uint8_t *)sm;
    p->stage_in_cap = aligned;
    return 0;
}

static void release_stage_bufs_locked(struct omx_vpu_priv *p)
{
    if (p->stage_dec_map) {
        munmap(p->stage_dec_map, p->stage_dec_cap);
        p->stage_dec_map = NULL;
        p->stage_dec_cap = 0u;
    }
    if (p->stage_dec_fd >= 0) {
        close(p->stage_dec_fd);
        p->stage_dec_fd = -1;
    }
    if (p->stage_in_map) {
        munmap(p->stage_in_map, p->stage_in_cap);
        p->stage_in_map = NULL;
        p->stage_in_cap = 0u;
    }
    if (p->stage_in_fd >= 0) {
        close(p->stage_in_fd);
        p->stage_in_fd = -1;
    }
}

/* Register or return all queued output DMA-BUFs in `p->out_q` to Sidecar V2 pool */
static int sync_ext_out_pool_locked(struct omx_vpu_priv *p)
{
    if (!p->ext_pool_active || !p->cli_connected || p->vpu_session_id == 0u) return 0;
    int lrc = reconcile_port1_afbc_lockstep_locked(p);
    if (lrc != 0) return lrc;

    uint32_t w = p->port[1].video.nFrameWidth ? p->port[1].video.nFrameWidth : 320u;
    uint32_t h = p->port[1].video.nFrameHeight ? p->port[1].video.nFrameHeight : 240u;
    uint32_t port_dij_fmt = omx_to_dijun_fmt(p->port[1].video.eColorFormat);

    for (size_t i = 0u; i < p->out_q_len; i++) {
        struct omx_buf_slot *sl = p->out_q[i];
        uint32_t fmt = port_dij_fmt;
        uint32_t sb = 0u;
        uint32_t sh = h;
        uint32_t bsz = sl->hdr.nAllocLen;

        if (sl->is_handle_buf) {
            if (sl->bh_format == OHOS_PIXEL_FMT_YCBCR_420_SP) fmt = DIJUN_VPU_FMT_NV12;
            else if (sl->bh_format == OHOS_PIXEL_FMT_YCRCB_420_SP) fmt = DIJUN_VPU_FMT_NV21;
            else if (sl->bh_format == OHOS_PIXEL_FMT_YCBCR_P010 ||
                     sl->bh_format == OHOS_PIXEL_FMT_YCRCB_P010) fmt = DIJUN_VPU_FMT_P010;
            else if (sl->bh_format == OHOS_PIXEL_FMT_YCBCR_420_P ||
                     sl->bh_format == OHOS_PIXEL_FMT_YCRCB_420_P) fmt = DIJUN_VPU_FMT_I420;
            sb = dijun_vpu_aligned_stride_bytes(w, fmt);
            uint32_t min_rb = ((w + 1u) & ~1u) * (dijun_vpu_fmt_is_p010(fmt) ? 2u : 1u);
            if (sl->bh_stride >= min_rb) sb = sl->bh_stride;
            uint32_t base_sh = (sl->bh_slice_height >= 16u) ? sl->bh_slice_height : sl->bh_height;
            if (base_sh >= 16u) sh = base_sh;
            uint32_t hw_sh16 = (sh + 15u) & ~15u;
            if ((uint64_t)bsz >= (uint64_t)sb * (uint64_t)hw_sh16 * 3ULL / 2ULL && sh < hw_sh16) {
                sh = hw_sh16;
            }
            if (sb > (uint32_t)p->port[1].video.nStride && sb <= 32768u) {
                p->port[1].video.nStride = (OMX_S32)sb;
            }
            uint32_t eff_p1_sb = ((uint32_t)p->port[1].video.nStride >= sb)
                                     ? (uint32_t)p->port[1].video.nStride
                                     : sb;
            uint64_t need_p1 = (uint64_t)eff_p1_sb * (uint64_t)sh +
                               (uint64_t)eff_p1_sb * (uint64_t)((sh + 1u) / 2u);
            if (need_p1 <= 0x7FFFFFFFULL && (OMX_U32)need_p1 > p->port[1].nBufferSize) {
                p->port[1].nBufferSize = (OMX_U32)need_p1;
            }
        } else {
            sb = dijun_vpu_aligned_stride_bytes(w, fmt);
            sh = (h + 15u) & ~15u;
        }

        if (!sl->is_fd && sl->owned_fd < 0) {
            uint64_t h16 = ((uint64_t)h + 15ULL) & ~15ULL;
            uint64_t y_need = (uint64_t)sb * h16;
            uint64_t uv_need = (uint64_t)sb * ((h16 + 1ULL) / 2ULL);
            uint64_t min_need = y_need + uv_need;
            if (min_need < y_need || min_need > (128ULL * 1024ULL * 1024ULL) ||
                (uint64_t)bsz > (128ULL * 1024ULL * 1024ULL)) {
                return -ENOMEM;
            }
            uint32_t alloc_sz = ((uint64_t)bsz > min_need) ? bsz : (uint32_t)min_need;
            int sfd = -1;
            pthread_mutex_lock(&p->cli_mu);
            int arc = dijun_vpu_client_alloc_dmabuf(&p->cli, alloc_sz, &sfd);
            pthread_mutex_unlock(&p->cli_mu);
            if (arc != 0 || sfd < 0) {
                (void)dijun_vpu_alloc_dmabuf_with_ops(NULL, alloc_sz, &sfd, NULL);
            }
            if (sfd < 0) return -ENOMEM;
            sl->owned_fd = sfd;
            sl->fd_is_shadow = 1;
            bsz = (alloc_sz + 4095u) & ~4095u;
        }

        if (!sl->ext_registered || sl->ext_pool_gen != p->cur_pool_gen) {
            struct stat st;
            if (fstat(sl->owned_fd, &st) == 0 && st.st_size > 0) {
                uint32_t max_safe = sl->is_handle_buf ? sl->hdr.nAllocLen : (uint32_t)st.st_size;
                if (bsz == 0u || max_safe > bsz) bsz = max_safe;
            }
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.session_id = p->vpu_session_id;
            rr.pool_gen = p->cur_pool_gen;
            rr.buf_id = sl->slot_id;
            rr.size = bsz;
            rr.stride_bytes = sb;
            rr.chroma_stride = sb;
            rr.slice_height = sh;
            rr.color_format = fmt;
            rr.flags = (p->want_afbc_out ? DIJUN_VPU_FLAG_AFBC_OUT : 0u);

            pthread_mutex_lock(&p->cli_mu);
            int rrc = dijun_vpu_client_reg_out_buf(&p->cli, &rr, sl->owned_fd, NULL);
            pthread_mutex_unlock(&p->cli_mu);
            if (rrc != 0 && rrc != -EEXIST) {
                return rrc;
            }
            sl->ext_registered = 1;
            sl->ext_pool_gen = p->cur_pool_gen;
            sl->ext_borrowed = 0;
            sl->ext_reg_stride = sb;
            sl->ext_reg_slice_h = sh;
        } else if (sl->ext_borrowed) {
            pthread_mutex_lock(&p->cli_mu);
            int rrc = dijun_vpu_client_return_out_buf(&p->cli, p->vpu_session_id,
                                                      sl->ext_pool_gen, sl->slot_id);
            pthread_mutex_unlock(&p->cli_mu);
            if (rrc != 0 && rrc != -ENOENT) {
                return rrc;
            }
            sl->ext_borrowed = 0;
        }
    }
    return 0;
}

static struct omx_buf_slot *pop_ext_slot_from_out_q_locked(struct omx_vpu_priv *p, uint32_t buf_id)
{
    for (size_t i = 0u; i < p->out_q_len; i++) {
        if (p->out_q[i]->slot_id == buf_id) {
            struct omx_buf_slot *sl = p->out_q[i];
            memmove(&p->out_q[i], &p->out_q[i + 1u], (p->out_q_len - i - 1u) * sizeof(sl));
            p->out_q_len--;
            sl->ext_borrowed = 1;
            return sl;
        }
    }
    return NULL;
}

static uint32_t compute_ext_slot_filled_bytes(const struct omx_buf_slot *sl,
                                              const struct dijun_vpu_process_resp_v2 *r)
{
    if (r->out_flags & DIJUN_VPU_FLAG_AFBC_OUT) {
        int is_10 = dijun_vpu_fmt_is_p010(r->out_color_format) ? 1 : 0;
        uint64_t afbc_b = dijun_vpu_calc_afbc_min_bytes(r->out_width, r->out_height, is_10, NULL, NULL);
        return (afbc_b <= sl->hdr.nAllocLen) ? (uint32_t)afbc_b : sl->hdr.nAllocLen;
    }
    if ((r->out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u &&
        r->out_bytes_written > 0u && r->out_bytes_written <= sl->hdr.nAllocLen) {
        return r->out_bytes_written;
    }
    uint64_t bpp = dijun_vpu_fmt_is_p010(r->out_color_format) ? 2ULL : 1ULL;
    uint64_t sb = sl->ext_reg_stride
                      ? (uint64_t)sl->ext_reg_stride
                      : (r->out_stride_bytes ? (uint64_t)r->out_stride_bytes
                                             : (((uint64_t)r->out_width + 1ULL) & ~1ULL) * bpp);
    uint64_t vis_h = r->out_height ? (uint64_t)r->out_height : (uint64_t)sl->bh_height;
    uint64_t eff_sh = ((uint64_t)r->out_slice_height >= vis_h) ? (uint64_t)r->out_slice_height : vis_h;
    uint64_t uv_rows = (eff_sh + 1ULL) / 2ULL;
    uint64_t y_bytes = sb * eff_sh;
    uint64_t uv_bytes = (r->out_color_format == DIJUN_VPU_FMT_I420)
                            ? ((sb / 2ULL) * uv_rows * 2ULL)
                            : (sb * uv_rows);
    uint64_t lin = (sb > 0ULL && eff_sh > 0ULL && y_bytes / sb == eff_sh && y_bytes + uv_bytes >= y_bytes)
                       ? (y_bytes + uv_bytes)
                       : 0ULL;
    if (lin > 0ULL && lin <= (uint64_t)sl->hdr.nAllocLen) return (uint32_t)lin;
    return (r->out_bytes_written <= sl->hdr.nAllocLen) ? r->out_bytes_written : sl->hdr.nAllocLen;
}

static int omx_crop_fits_port_locked(const struct omx_vpu_priv *p, uint32_t pidx,
                                     uint32_t cx, uint32_t cy, uint32_t cw, uint32_t ch)
{
    if (!p || pidx >= 2u || cw < 16u || ch < 16u) return 0;
    uint32_t fw = p->port[pidx].video.nFrameWidth ? p->port[pidx].video.nFrameWidth : 1280u;
    uint32_t fh = p->port[pidx].video.nFrameHeight ? p->port[pidx].video.nFrameHeight : 720u;
    if (cw > fw || ch > fh) return 0;
    uint32_t bpp = is_p010_color(p->port[pidx].video.eColorFormat) ? 2u : 1u;
    uint32_t max_w = fw;
    if (p->port[pidx].video.nStride > 0) {
        uint32_t spx = (uint32_t)p->port[pidx].video.nStride / bpp;
        if (spx > max_w) max_w = spx;
    }
    uint32_t max_h = fh;
    if (p->port[pidx].video.nSliceHeight > max_h) {
        max_h = p->port[pidx].video.nSliceHeight;
    }
    if (cx >= max_w || cy >= max_h) return 0;
    if (cw > max_w - cx || ch > max_h - cy) return 0;
    return 1;
}

static void reset_reported_crop_locked(struct omx_vpu_priv *p)
{
    if (!p) return;
    p->crop_reported_valid = 0;
    p->crop_reported_x = 0u;
    p->crop_reported_y = 0u;
    p->crop_reported_w = 0u;
    p->crop_reported_h = 0u;
}

static int omx_record_sub16_crop_event_locked(struct omx_vpu_priv *p,
                                              const struct dijun_vpu_process_resp_v2 *r,
                                              uint32_t ow, uint32_t oh)
{
    if (!p || !r || p->desc.is_encoder) return 0;
    uint32_t cx = r->crop_x;
    uint32_t cy = r->crop_y;
    uint32_t cw = (r->crop_w >= 16u) ? r->crop_w : ow;
    uint32_t ch = (r->crop_h >= 16u) ? r->crop_h : oh;
    if (!omx_crop_fits_port_locked(p, 1u, cx, cy, cw, ch)) return 0;
    p->crop_x = cx;
    p->crop_y = cy;
    p->crop_w = cw;
    p->crop_h = ch;
    p->crop_valid = 1;
    if (p->crop_reported_valid &&
        p->crop_reported_x == cx && p->crop_reported_y == cy &&
        p->crop_reported_w == cw && p->crop_reported_h == ch) {
        return 0;
    }
    p->crop_reported_valid = 1;
    p->crop_reported_x = cx;
    p->crop_reported_y = cy;
    p->crop_reported_w = cw;
    p->crop_reported_h = ch;
    return 1;
}

static void sync_dec_port1_layout_locked(struct omx_vpu_priv *p,
                                         const struct dijun_vpu_process_resp_v2 *r,
                                         int allow_stride_update)
{
    if (!p || !r || p->desc.is_encoder) return;
    if (r->out_width < 16u || r->out_height < 16u) return;
    if ((r->out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u) return;
    uint32_t p1_fw = p->port[1].video.nFrameWidth;
    uint32_t p1_fh = p->port[1].video.nFrameHeight;
    if (p1_fw >= 16u && p1_fh >= 16u &&
        (r->out_width > p1_fw || r->out_height > p1_fh ||
         (p1_fw - r->out_width) >= 16u || (p1_fh - r->out_height) >= 16u)) {
        return;
    }
    if (r->out_bytes_written > 0u) {
        uint32_t cw = (r->crop_w >= 16u) ? r->crop_w : r->out_width;
        uint32_t ch = (r->crop_h >= 16u) ? r->crop_h : r->out_height;
        if (omx_crop_fits_port_locked(p, 1u, r->crop_x, r->crop_y, cw, ch)) {
            p->crop_x = r->crop_x;
            p->crop_y = r->crop_y;
            p->crop_w = cw;
            p->crop_h = ch;
            p->crop_valid = 1;
        }
    }
    if (r->out_slice_height >= r->out_height) {
        p->port[1].video.nSliceHeight = r->out_slice_height;
    }
    if (allow_stride_update) {
        int32_t cur_sb_s = p->port[1].video.nStride;
        uint32_t eff_sb = (cur_sb_s > 0) ? (uint32_t)cur_sb_s : 0u;
        if (r->out_stride_bytes >= 64u && r->out_stride_bytes <= 32768u &&
            r->out_stride_bytes > eff_sb) {
            p->port[1].video.nStride = (OMX_S32)r->out_stride_bytes;
            eff_sb = r->out_stride_bytes;
        }
        uint32_t eff_sh = (p->port[1].video.nSliceHeight >= r->out_height)
                              ? p->port[1].video.nSliceHeight
                              : r->out_height;
        uint64_t need_p1 = (uint64_t)eff_sb * (uint64_t)eff_sh +
                           (uint64_t)eff_sb * (((uint64_t)eff_sh + 1ULL) / 2ULL);
        if (need_p1 <= 0x7FFFFFFFULL && (OMX_U32)need_p1 > p->port[1].nBufferSize) {
            p->port[1].nBufferSize = (OMX_U32)need_p1;
        }
    }
}

static int bs_has_param_set(uint32_t codec_type, const uint8_t *bs, size_t bs_len)
{
    if (!bs || bs_len < 2u) return 0;
    if (codec_type == DIJUN_VPU_CODEC_AV1) {
        size_t pos = 0u;
        while (pos < bs_len) {
            uint8_t hdr = bs[pos];
            if ((hdr & 0x80u) != 0u) break;
            uint32_t t = (hdr >> 3) & 0x0fu;
            uint32_t ext = (hdr >> 2) & 0x01u;
            uint32_t has_sz = (hdr >> 1) & 0x01u;
            if (t == 1u) return 1;
            size_t hlen = 1u + (ext ? 1u : 0u);
            if (!has_sz || pos + hlen >= bs_len) break;
            uint64_t sz = 0u;
            size_t lb = 0u;
            for (; lb < 8u && pos + hlen + lb < bs_len; lb++) {
                uint8_t b = bs[pos + hlen + lb];
                sz |= ((uint64_t)(b & 0x7fu)) << (lb * 7u);
                if ((b & 0x80u) == 0u) { lb++; break; }
            }
            if (lb == 0u || sz > (uint64_t)(bs_len - (pos + hlen + lb))) break;
            pos += hlen + lb + (size_t)sz;
        }
        return 0;
    }
    if (bs_len < 4u || codec_type == DIJUN_VPU_CODEC_VP9) return 0;
    size_t i = 0u;
    while (i + 3u < bs_len) {
        if (!(bs[i] == 0x00u && bs[i + 1u] == 0x00u &&
              (bs[i + 2u] == 0x01u || (i + 4u < bs_len && bs[i + 2u] == 0x00u && bs[i + 3u] == 0x01u)))) {
            i++;
            continue;
        }
        size_t sc = (bs[i + 2u] == 0x01u) ? 3u : 4u;
        size_t ns = i + sc;
        if (ns < bs_len) {
            if (codec_type == DIJUN_VPU_CODEC_AVC) {
                uint8_t nt = bs[ns] & 0x1fu;
                if (nt == 7u || nt == 8u) return 1;
            } else if (codec_type == DIJUN_VPU_CODEC_HEVC) {
                uint8_t nt = (bs[ns] >> 1) & 0x3fu;
                if (nt == 32u || nt == 33u || nt == 34u) return 1;
            }
        }
        i = ns + 1u;
    }
    return 0;
}

static int bs_has_vcl_unit(uint32_t codec_type, const uint8_t *bs, size_t bs_len)
{
    if (!bs || bs_len < 2u) return 0;
    if (codec_type == DIJUN_VPU_CODEC_VP9) return (bs_len >= 4u) ? 1 : 0;
    if (codec_type == DIJUN_VPU_CODEC_AV1) {
        size_t pos = 0u;
        while (pos < bs_len) {
            uint8_t hdr = bs[pos];
            if ((hdr & 0x80u) != 0u) break;
            uint32_t t = (hdr >> 3) & 0x0fu;
            uint32_t ext = (hdr >> 2) & 0x01u;
            uint32_t has_sz = (hdr >> 1) & 0x01u;
            if (t == 6u || t == 3u || t == 7u) return 1;
            size_t hlen = 1u + (ext ? 1u : 0u);
            if (!has_sz || pos + hlen >= bs_len) break;
            uint64_t sz = 0u;
            size_t lb = 0u;
            for (; lb < 8u && pos + hlen + lb < bs_len; lb++) {
                uint8_t b = bs[pos + hlen + lb];
                sz |= ((uint64_t)(b & 0x7fu)) << (lb * 7u);
                if ((b & 0x80u) == 0u) { lb++; break; }
            }
            pos += hlen + lb + (size_t)sz;
        }
        return 0;
    }
    if (bs_len < 4u) return 0;
    size_t i = 0u;
    while (i + 3u < bs_len) {
        if (!(bs[i] == 0x00u && bs[i + 1u] == 0x00u &&
              (bs[i + 2u] == 0x01u || (i + 4u < bs_len && bs[i + 2u] == 0x00u && bs[i + 3u] == 0x01u)))) {
            i++;
            continue;
        }
        size_t sc = (bs[i + 2u] == 0x01u) ? 3u : 4u;
        size_t ns = i + sc;
        if (ns < bs_len) {
            if (codec_type == DIJUN_VPU_CODEC_AVC) {
                uint8_t nt = bs[ns] & 0x1fu;
                if (nt >= 1u && nt <= 5u) return 1;
            } else if (codec_type == DIJUN_VPU_CODEC_HEVC) {
                uint8_t nt = (bs[ns] >> 1) & 0x3fu;
                if (nt <= 21u) return 1;
            }
        }
        i = ns + 1u;
    }
    return 0;
}

static int omx_write_enc_slot_bytes(struct omx_buf_slot *out_sl, int out_fd,
                                    const uint8_t *buf, size_t len)
{
    if (!out_sl || !buf || len == 0u) return 0;
    if (len > (size_t)out_sl->hdr.nAllocLen) return -ENOMEM;
    if (!out_sl->is_fd && !out_sl->has_alloc_bh && out_sl->hdr.pBuffer) {
        if (out_sl->hdr.pBuffer != buf) {
            memcpy(out_sl->hdr.pBuffer, buf, len);
        }
        return 0;
    }
    if (out_fd >= 0 && map_slot_rw(out_sl, len) == 0 &&
        out_sl->mapped && len <= out_sl->map_len) {
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        if (out_sl->mapped != buf) {
            memcpy(out_sl->mapped, buf, len);
        }
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        return 0;
    }
    return -EINVAL;
}

static int omx_finalize_enc_output(struct omx_vpu_priv *p, struct omx_buf_slot *out_sl,
                                   int out_fd, int sidecar_ok, int is_sync,
                                   int sidecar_codeccfg_hint, int emit_eos,
                                   int64_t frame_pts, uint32_t *io_written,
                                   uint32_t *out_flags, int64_t *out_pts)
{
    uint32_t raw_len = io_written ? *io_written : 0u;
    if (!p->desc.is_encoder || !out_sl || raw_len == 0u) {
        if (out_pts) *out_pts = frame_pts;
        if (out_flags) {
            *out_flags = (is_sync ? OMX_BUFFERFLAG_SYNCFRAME : 0u) |
                         (emit_eos ? OMX_BUFFERFLAG_EOS : 0u);
        }
        return 0;
    }

    const uint8_t *raw_ptr = NULL;
    int synced_read = 0;
    if (sidecar_ok) {
        if (out_fd >= 0 && map_slot_rw(out_sl, raw_len) == 0 &&
            out_sl->mapped && raw_len <= out_sl->map_len) {
            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
            synced_read = 1;
            raw_ptr = out_sl->mapped;
        } else if (!out_sl->is_fd && !out_sl->has_alloc_bh && out_sl->hdr.pBuffer) {
            raw_ptr = out_sl->hdr.pBuffer;
        }
    } else {
        if (!out_sl->is_fd && !out_sl->has_alloc_bh && out_sl->hdr.pBuffer) {
            raw_ptr = out_sl->hdr.pBuffer;
        } else if (out_fd >= 0 && out_sl->mapped) {
            raw_ptr = out_sl->mapped;
        }
    }

    pthread_mutex_lock(&p->mu);
    int already_emitted = p->enc_codeccfg_emitted;
    pthread_mutex_unlock(&p->mu);

    int is_avc_hevc = (p->desc.codec_type == DIJUN_VPU_CODEC_AVC ||
                       p->desc.codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
    if (is_avc_hevc && (!already_emitted || sidecar_codeccfg_hint) && raw_ptr != NULL) {
        struct dijun_enc_annexb_split_info sinfo;
        int s_rc = dijun_vpu_split_enc_annexb_codeccfg(
            p->desc.codec_type, raw_ptr, (size_t)raw_len, NULL, 0u, NULL, 0u, &sinfo);
        if (s_rc == 0 && sinfo.has_csd && sinfo.csd_len > 0u &&
            (!already_emitted || !sinfo.has_vcl)) {
            if (sinfo.csd_len > (size_t)out_sl->hdr.nAllocLen ||
                sinfo.vcl_len > (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2) {
                if (synced_read) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                }
                return -ENOMEM;
            }
            uint8_t *csd_tmp = (uint8_t *)malloc(sinfo.csd_len);
            uint8_t *vcl_tmp = (sinfo.vcl_len > 0u) ? (uint8_t *)malloc(sinfo.vcl_len) : NULL;
            if (!csd_tmp || (sinfo.vcl_len > 0u && !vcl_tmp)) {
                free(csd_tmp);
                free(vcl_tmp);
                if (synced_read) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                }
                return -ENOMEM;
            }
            struct dijun_enc_annexb_split_info sinfo2;
            int s_rc2 = dijun_vpu_split_enc_annexb_codeccfg(
                p->desc.codec_type, raw_ptr, (size_t)raw_len,
                csd_tmp, sinfo.csd_len, vcl_tmp, sinfo.vcl_len, &sinfo2);
            if (synced_read) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                synced_read = 0;
            }
            if (s_rc2 != 0) {
                free(csd_tmp);
                free(vcl_tmp);
                return (s_rc2 == -ENOSPC) ? -ENOMEM : s_rc2;
            }
            int wrc = omx_write_enc_slot_bytes(out_sl, out_fd, csd_tmp, sinfo2.csd_len);
            free(csd_tmp);
            if (wrc != 0) {
                free(vcl_tmp);
                return wrc;
            }
            uint8_t *old_pend = NULL;
            pthread_mutex_lock(&p->mu);
            if (sinfo2.vcl_len > 0u || emit_eos) {
                old_pend = p->enc_pending_buf;
                p->enc_pending_buf = vcl_tmp;
                p->enc_pending_cap = vcl_tmp ? sinfo2.vcl_len : 0u;
                p->enc_pending_len = sinfo2.vcl_len;
                p->enc_pending_pts = frame_pts;
                p->enc_pending_flags = ((is_sync || sinfo2.has_idr) ? OMX_BUFFERFLAG_SYNCFRAME : 0u) |
                                       (emit_eos ? OMX_BUFFERFLAG_EOS : 0u);
                p->enc_pending_valid = 1;
                vcl_tmp = NULL;
            }
            if (sinfo2.has_pps || sinfo2.has_vcl) {
                p->enc_codeccfg_emitted = 1;
            }
            pthread_mutex_unlock(&p->mu);
            free(old_pend);
            free(vcl_tmp);

            *io_written = (uint32_t)sinfo2.csd_len;
            if (out_pts) *out_pts = 0;
            if (out_flags) *out_flags = OMX_BUFFERFLAG_CODECCONFIG;
            return 0;
        }
    }

    if (sidecar_ok && !p->ext_pool_active && !out_sl->is_fd && !out_sl->has_alloc_bh &&
        out_sl->hdr.pBuffer && out_fd >= 0 && out_sl->mapped != out_sl->hdr.pBuffer) {
        if (raw_ptr != NULL && raw_len <= out_sl->hdr.nAllocLen) {
            memcpy(out_sl->hdr.pBuffer, raw_ptr, raw_len);
        }
    }
    if (synced_read) {
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    }
    if (out_pts) *out_pts = frame_pts;
    if (out_flags) {
        *out_flags = (is_sync ? OMX_BUFFERFLAG_SYNCFRAME : 0u) |
                     (emit_eos ? OMX_BUFFERFLAG_EOS : 0u);
    }
    return 0;
}

static int process_pair_unlocked(struct omx_vpu_priv *p, struct omx_buf_slot *in_sl,
                                 struct omx_buf_slot *out_sl, uint32_t w, uint32_t h,
                                 int use_sidecar, uint32_t sess_id, uint32_t fidx,
                                 uint32_t cfg_fps, uint32_t cfg_br, uint32_t cfg_gop,
                                 int force_idr,
                                 uint32_t *out_written, uint32_t *out_flags,
                                 uint32_t *out_w, uint32_t *out_h,
                                 int64_t *out_pts,
                                 int *out_res_changed,
                                 int *out_need_more_input,
                                 int *out_more_output,
                                 int *out_ext_buf_miss,
                                 uint32_t *out_ext_buf_id)
{
    *out_written = 0u;
    *out_flags = 0u;
    *out_w = w;
    *out_h = h;
    if (out_pts) *out_pts = in_sl->hdr.nTimeStamp;
    if (out_res_changed) *out_res_changed = 0;
    if (out_need_more_input) *out_need_more_input = 0;
    if (out_more_output) *out_more_output = 0;
    if (out_ext_buf_miss) *out_ext_buf_miss = 0;
    if (out_ext_buf_id) *out_ext_buf_id = 0u;

    int is_eos = (in_sl->hdr.nFlags & OMX_BUFFERFLAG_EOS) ? 1 : 0;
    int in_fd = in_sl->owned_fd;
    int out_fd = out_sl ? out_sl->owned_fd : -1;

    int dyn_empty_eos = (in_sl->is_dyn_handle && (in_sl->owned_fd < 0 || in_sl->dyn_bytes == 0u));
    if (is_eos && (in_sl->hdr.nFilledLen == 0u || dyn_empty_eos)) {
        if (out_sl && !out_sl->is_fd && out_fd < 0) {
            uint32_t need = out_sl->hdr.nAllocLen ? out_sl->hdr.nAllocLen : 65536u;
            if (dijun_vpu_alloc_dmabuf_with_ops(NULL, need, &out_fd, NULL) == 0) {
                out_sl->owned_fd = out_fd;
                out_sl->fd_is_shadow = 1;
            }
        }
        if (use_sidecar && sess_id != 0u && (p->ext_pool_active || out_fd >= 0)) {
            uint32_t dij_fmt = omx_to_dijun_fmt_ex(
                p->port[p->desc.is_encoder ? 0u : 1u].video.eColorFormat,
                (int)p->desc.is_encoder);
            uint32_t hint_stride = dijun_vpu_aligned_stride_bytes(w, dij_fmt);
            if (!p->desc.is_encoder && out_sl && out_sl->is_handle_buf) {
                if (out_sl->bh_format == OHOS_PIXEL_FMT_YCBCR_420_SP) dij_fmt = DIJUN_VPU_FMT_NV12;
                else if (out_sl->bh_format == OHOS_PIXEL_FMT_YCRCB_420_SP) dij_fmt = DIJUN_VPU_FMT_NV21;
                else if (out_sl->bh_format == OHOS_PIXEL_FMT_YCBCR_P010 ||
                         out_sl->bh_format == OHOS_PIXEL_FMT_YCRCB_P010) dij_fmt = DIJUN_VPU_FMT_P010;
                uint32_t min_rb = w * (dijun_vpu_fmt_is_p010(dij_fmt) ? 2u : 1u);
                if (out_sl->bh_stride >= min_rb) hint_stride = out_sl->bh_stride;
            }
            struct dijun_vpu_process_req_v2 dr2;
            memset(&dr2, 0, sizeof(dr2));
            dr2.session_id = sess_id;
            dr2.out_capacity = out_sl ? out_sl->hdr.nAllocLen : 0u;
            dr2.flags = DIJUN_VPU_FLAG_EOS;
            dr2.width = w;
            dr2.height = h;
            dr2.reserved = 0x80000000u | ((dij_fmt & 0x7Fu) << 24) | (hint_stride & 0x00FFFFFFu);
            dr2.timestamp_us = in_sl->hdr.nTimeStamp;

            struct dijun_vpu_process_resp_v2 resp2;
            uint8_t rpu_tmp[DIJUN_VPU_MAX_RPU_BYTES];
            memset(&resp2, 0, sizeof(resp2));
            int drc = 0;

            pthread_mutex_lock(&p->mu);
            int v2_sup = p->bridge_v2_supported;
            int ext_act = p->ext_pool_active;
            pthread_mutex_unlock(&p->mu);

            pthread_mutex_lock(&p->cli_mu);
            if (v2_sup) {
                drc = dijun_vpu_client_drain_eos_v2(&p->cli, &dr2,
                                                    ext_act ? -1 : out_fd,
                                                    &resp2, rpu_tmp, sizeof(rpu_tmp));
            } else {
                struct dijun_vpu_process_req dr1;
                memcpy(&dr1, &dr2, sizeof(dr1));
                struct dijun_vpu_process_resp resp1;
                drc = dijun_vpu_client_drain_eos(&p->cli, &dr1, out_fd, &resp1);
                if (drc == 0) memcpy(&resp2, &resp1, sizeof(resp1));
            }
            pthread_mutex_unlock(&p->cli_mu);

            pthread_mutex_lock(&p->mu);
            if (drc == 0) {
                p->last_frame_wire_flags = resp2.out_flags;
                p->last_dec_resp = resp2;
                p->last_hdr_meta_len = 0u;
                if (resp2.rpu_len > 0u) {
                    if ((resp2.out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) != 0u) {
                        push_rpu_fifo_locked(p, resp2.timestamp_us, rpu_tmp, resp2.rpu_len);
                    }
                    if (resp2.rpu_len <= sizeof(p->last_hdr_meta_buf)) {
                        memcpy(p->last_hdr_meta_buf, rpu_tmp, resp2.rpu_len);
                        p->last_hdr_meta_len = resp2.rpu_len;
                    }
                }
                sync_dec_port1_layout_locked(p, &resp2, 1);
                if (!p->desc.is_encoder && resp2.out_bytes_written > 0u &&
                    !p->ext_pool_active && out_sl && out_sl->is_handle_buf && out_fd > 2) {
                    write_dec_out_dmta_v4_slot_locked(out_sl, &resp2, rpu_tmp, resp2.rpu_len);
                }
            } else if (vpu_rc_is_transport_err(drc)) {
                close_vpu_session_locked(p);
            }
            pthread_mutex_unlock(&p->mu);
            if (drc != 0 && !p->desc.is_encoder) return drc;

            if (drc == 0 && resp2.out_bytes_written > 0u) {
                *out_written = resp2.out_bytes_written;
                *out_w = resp2.out_width ? resp2.out_width : w;
                *out_h = resp2.out_height ? resp2.out_height : h;
                if (out_pts) *out_pts = resp2.timestamp_us;
                if (out_ext_buf_id) *out_ext_buf_id = resp2.out_buf_id;
                if (out_sl && !p->desc.is_encoder && !p->ext_pool_active &&
                    !out_sl->is_fd && !out_sl->has_alloc_bh &&
                    out_sl->hdr.pBuffer && out_sl->mapped != out_sl->hdr.pBuffer) {
                    if (map_slot_rw(out_sl, *out_written) == 0 && *out_written <= out_sl->hdr.nAllocLen) {
                        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                        memcpy(out_sl->hdr.pBuffer, out_sl->mapped, *out_written);
                        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                    }
                }
                if (!p->desc.is_encoder) {
                    /* R3.1-F3: Strictly separate decoded frame from empty EOS buffer.
                     * Never OR OMX_BUFFERFLAG_EOS onto a buffer carrying valid frame data;
                     * keep draining_eos active so worker emits a standalone empty EOS next. */
                    if (out_more_output) *out_more_output = 1;
                    *out_flags = (resp2.out_flags & DIJUN_VPU_FLAG_KEYFRAME) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
                    return 0;
                }
                int eos_more = (resp2.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) ? 1 : 0;
                if (eos_more && out_more_output) *out_more_output = 1;
                return omx_finalize_enc_output(
                    p, out_sl, out_fd, 1,
                    (resp2.out_flags & DIJUN_VPU_FLAG_KEYFRAME) ? 1 : 0,
                    (resp2.out_flags & DIJUN_VPU_FLAG_CODECCFG) ? 1 : 0,
                    eos_more ? 0 : 1,
                    resp2.timestamp_us, out_written, out_flags, out_pts);
            }
        } else if (!p->desc.is_encoder) {
            return -ENOTCONN;
        }
        *out_flags = OMX_BUFFERFLAG_EOS;
        return 0;
    }

    if (!in_sl->is_fd && !in_sl->is_dyn_handle && in_sl->hdr.pBuffer && in_sl->hdr.nFilledLen > 0u) {
        if (in_fd < 0) {
            if (dijun_vpu_alloc_dmabuf_with_ops(NULL, in_sl->hdr.nAllocLen ? in_sl->hdr.nAllocLen : 65536u,
                                                &in_fd, NULL) == 0) {
                in_sl->owned_fd = in_fd;
                in_sl->fd_is_shadow = 1;
            }
        }
        if (in_fd >= 0 && map_slot_rw(in_sl, in_sl->hdr.nOffset + in_sl->hdr.nFilledLen) == 0) {
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
            memcpy(in_sl->mapped + in_sl->hdr.nOffset,
                   in_sl->hdr.pBuffer + in_sl->hdr.nOffset, in_sl->hdr.nFilledLen);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        }
    }
    if (out_sl && !p->ext_pool_active && !out_sl->is_fd && out_fd < 0) {
        uint32_t need = out_sl->hdr.nAllocLen ? out_sl->hdr.nAllocLen : 65536u;
        if (dijun_vpu_alloc_dmabuf_with_ops(NULL, need, &out_fd, NULL) == 0) {
            out_sl->owned_fd = out_fd;
            out_sl->fd_is_shadow = 1;
        }
    }

    uint32_t eff_w = w;
    uint32_t eff_h = h;
    uint32_t raw_pidx = p->desc.is_encoder ? 0u : 1u;
    if (p->desc.is_encoder &&
        (p->port[0].video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_RGBA_1010102 ||
         p->port_pix_fmt[0] == OHOS_PIXEL_FMT_RGBA_1010102)) {
        omx_diag_reject_rl("enc_port_rgba1010102_unsupported", 0ULL,
                           OHOS_PIXEL_FMT_RGBA_1010102, in_sl->is_dyn_handle);
        return -EOPNOTSUPP;
    }
    uint32_t dij_fmt = omx_to_dijun_fmt_ex(p->port[raw_pidx].video.eColorFormat,
                                           (int)p->desc.is_encoder);
    int is_nv21 = (dij_fmt == DIJUN_VPU_FMT_NV21) ? 1 : 0;
    int is_p010 = dijun_vpu_fmt_is_p010(dij_fmt) ? 1 : 0;
    int is_rgba = (dij_fmt == DIJUN_VPU_FMT_RGBA8888) ? 1 :
                  ((dij_fmt == DIJUN_VPU_FMT_BGRA8888) ? 2 : 0);
    uint32_t min_bpp = is_rgba ? 4u : (is_p010 ? 2u : 1u);
    uint32_t def_sb = is_rgba ? ((eff_w * 4u + 63u) & ~63u) : dijun_vpu_aligned_stride_bytes(eff_w, dij_fmt);
    uint32_t hint_stride = (p->port[raw_pidx].video.nStride >= (OMX_S32)(eff_w * min_bpp))
                               ? (uint32_t)p->port[raw_pidx].video.nStride
                               : def_sb;
    uint32_t hint_slice_h = (p->port[raw_pidx].video.nSliceHeight >= eff_h)
                                ? p->port[raw_pidx].video.nSliceHeight
                                : ((eff_h + 15u) & ~15u);
    uint32_t eff_off = ((in_sl->is_dyn_handle || in_sl->is_handle_buf) && in_fd >= 0) ? 0u : in_sl->hdr.nOffset;
    uint32_t eff_filled = in_sl->is_dyn_handle ? in_sl->dyn_bytes :
                          (in_sl->is_handle_buf && in_sl->hdr.nFilledLen == 0u ? in_sl->bh_size : in_sl->hdr.nFilledLen);

    if (in_sl->is_dyn_handle || in_sl->is_handle_buf) {
        uint32_t in_bw = in_sl->is_dyn_handle ? in_sl->dyn_width : in_sl->bh_width;
        uint32_t in_bh = in_sl->is_dyn_handle ? in_sl->dyn_height : in_sl->bh_height;
        uint32_t in_bs = in_sl->is_dyn_handle ? in_sl->dyn_stride : in_sl->bh_stride;
        int32_t  in_bf = in_sl->is_dyn_handle ? in_sl->dyn_format : in_sl->bh_format;
        if (in_bw >= 16u && in_bh >= 16u) {
            eff_w = in_bw;
            eff_h = in_bh;
            *out_w = eff_w;
            *out_h = eff_h;
        }
        if (in_bf == OHOS_PIXEL_FMT_YCBCR_420_SP) {
            dij_fmt = DIJUN_VPU_FMT_NV12; is_nv21 = 0; is_p010 = 0; is_rgba = 0;
        } else if (in_bf == OHOS_PIXEL_FMT_YCRCB_420_SP) {
            dij_fmt = DIJUN_VPU_FMT_NV21; is_nv21 = 1; is_p010 = 0; is_rgba = 0;
        } else if (in_bf == OHOS_PIXEL_FMT_RGB_565 && p->desc.is_encoder) {
            omx_diag_reject_rl("enc_in_rgb565_unsupported",
                               in_sl->is_dyn_handle ? in_sl->dyn_modifier : in_sl->bh_modifier,
                               in_bf, in_sl->is_dyn_handle);
            return -EOPNOTSUPP;
        } else if (in_bf == OHOS_PIXEL_FMT_RGBA_1010102) {
            omx_diag_reject_rl("enc_in_rgba1010102_unsupported",
                               in_sl->is_dyn_handle ? in_sl->dyn_modifier : in_sl->bh_modifier,
                               in_bf, in_sl->is_dyn_handle);
            return -EOPNOTSUPP;
        } else if (in_bf == OHOS_PIXEL_FMT_YCRCB_P010 || in_bf == 2002) {
            dij_fmt = p->desc.is_encoder ? DIJUN_VPU_FMT_P010_VU : DIJUN_VPU_FMT_P010;
            is_nv21 = 0; is_p010 = 1; is_rgba = 0;
        } else if (in_bf == OHOS_PIXEL_FMT_YCBCR_P010 ||
                   in_bf == 54 || in_bf == 7 || in_bf == 6 || in_bf == 2001) {
            dij_fmt = DIJUN_VPU_FMT_P010; is_nv21 = 0; is_p010 = 1; is_rgba = 0;
        } else if (is_ohos_rgbx_or_rgba(in_bf)) {
            dij_fmt = DIJUN_VPU_FMT_RGBA8888; is_rgba = 1; is_nv21 = 0; is_p010 = 0;
        } else if (is_ohos_bgrx_or_bgra(in_bf)) {
            dij_fmt = DIJUN_VPU_FMT_BGRA8888; is_rgba = 2; is_nv21 = 0; is_p010 = 0;
        }
        uint32_t min_rb = eff_w * (is_rgba ? 4u : (is_p010 ? 2u : 1u));
        hint_stride = (in_bs >= min_rb)
                          ? in_bs
                          : (is_rgba ? ((eff_w * 4u + 63u) & ~63u) : dijun_vpu_aligned_stride_bytes(eff_w, dij_fmt));
        /* VPU-BUG-06: OHOS SurfaceBuffer / DynamicBufferHandle YUV planes have tight height = eff_h */
        hint_slice_h = eff_h;
    }

    if (!p->desc.is_encoder && out_sl && out_sl->is_handle_buf) {
        if (out_sl->bh_format == OHOS_PIXEL_FMT_YCBCR_420_SP) {
            dij_fmt = DIJUN_VPU_FMT_NV12; is_nv21 = 0; is_p010 = 0;
        } else if (out_sl->bh_format == OHOS_PIXEL_FMT_YCRCB_420_SP) {
            dij_fmt = DIJUN_VPU_FMT_NV21; is_nv21 = 1; is_p010 = 0;
        } else if (out_sl->bh_format == OHOS_PIXEL_FMT_YCBCR_P010 ||
                   out_sl->bh_format == OHOS_PIXEL_FMT_YCRCB_P010) {
            dij_fmt = DIJUN_VPU_FMT_P010; is_nv21 = 0; is_p010 = 1;
        }
        uint32_t min_out_rb = eff_w * (is_p010 ? 2u : 1u);
        if (out_sl->bh_stride >= min_out_rb) hint_stride = out_sl->bh_stride;
    }

    if (p->desc.is_encoder &&
        (eff_filled == 0u || (in_sl->is_dyn_handle && eff_filled <= 64u)) &&
        in_fd >= 0) {
        struct stat in_st;
        if (fstat(in_fd, &in_st) == 0 && in_st.st_size > 0 &&
            (uint64_t)in_st.st_size > (uint64_t)eff_off) {
            eff_filled = (uint32_t)((uint64_t)in_st.st_size - (uint64_t)eff_off);
        } else if (!in_sl->is_dyn_handle && in_sl->hdr.nAllocLen > eff_off) {
            eff_filled = in_sl->hdr.nAllocLen - eff_off;
        }
    }

    if (p->desc.is_encoder && (in_sl->is_dyn_handle || in_sl->is_handle_buf)) {
        const uint64_t in_mod = in_sl->is_dyn_handle ? in_sl->dyn_modifier : in_sl->bh_modifier;
        if (in_mod != 0ULL) {
            omx_diag_reject_rl("enc_in_afbc_modifier_unsupported", in_mod,
                               in_sl->is_dyn_handle ? in_sl->dyn_format : in_sl->bh_format,
                               in_sl->is_dyn_handle);
            return -EOPNOTSUPP;
        }
    }

    if (!p->desc.is_encoder && out_sl && out_sl->is_handle_buf &&
        out_sl->bh_modifier != 0ULL && !p->ext_pool_active) {
        return -EOPNOTSUPP;
    }

    int rc = -1;
    int sidecar_ok = 0;
    if (use_sidecar && (!is_rgba || (p->desc.is_encoder && p->bridge_v2_supported)) &&
        sess_id != 0u && in_fd >= 0 &&
        (p->ext_pool_active || out_fd >= 0)) {
        int stage_repack = (!p->desc.is_encoder && !p->ext_pool_active &&
                            out_sl && out_sl->is_handle_buf && !p->bridge_supports_repack &&
                            ((hint_stride % 64u) != 0u || (eff_h % 16u) != 0u || is_nv21)) ? 1 : 0;
        int rpc_out_fd = p->ext_pool_active ? -1 : out_fd;
        uint32_t rpc_out_cap = out_sl ? out_sl->hdr.nAllocLen : 0u;
        uint32_t rpc_stride = hint_stride;

        if (stage_repack) {
            uint32_t stg_sb = dijun_vpu_aligned_stride_bytes(eff_w, dij_fmt);
            uint32_t stg_sh = (eff_h + 15u) & ~15u;
            size_t need_stg = (((size_t)stg_sb * (size_t)stg_sh * 3u / 2u) + 4095u) & ~4095u;
            pthread_mutex_lock(&p->mu);
            if (p->stage_dec_fd < 0 || p->stage_dec_cap < need_stg) {
                if (p->stage_dec_map) {
                    munmap(p->stage_dec_map, p->stage_dec_cap);
                    p->stage_dec_map = NULL;
                }
                if (p->stage_dec_fd >= 0) {
                    close(p->stage_dec_fd);
                    p->stage_dec_fd = -1;
                }
                p->stage_dec_cap = 0u;
                int sfd = -1;
                pthread_mutex_lock(&p->cli_mu);
                int sarc = dijun_vpu_client_alloc_dmabuf(&p->cli, (uint32_t)need_stg, &sfd);
                pthread_mutex_unlock(&p->cli_mu);
                if (sarc != 0 || sfd < 0) {
                    (void)dijun_vpu_alloc_dmabuf_with_ops(NULL, (uint32_t)need_stg, &sfd, NULL);
                }
                if (sfd >= 0) {
                    void *sm = mmap(NULL, need_stg, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
                    if (sm != MAP_FAILED) {
                        p->stage_dec_fd = sfd;
                        p->stage_dec_map = (uint8_t *)sm;
                        p->stage_dec_cap = need_stg;
                    } else {
                        close(sfd);
                    }
                }
            }
            if (p->stage_dec_fd >= 0 && p->stage_dec_map != NULL) {
                rpc_out_fd = p->stage_dec_fd;
                rpc_out_cap = (uint32_t)p->stage_dec_cap;
                rpc_stride = stg_sb;
            } else {
                stage_repack = 0;
            }
            pthread_mutex_unlock(&p->mu);
        }

        int rpc_in_fd = in_fd;
        uint32_t rpc_in_off = eff_off;
        uint32_t rpc_in_len = eff_filled;
        if (!p->desc.is_encoder && eff_filled > 0u) {
            pthread_mutex_lock(&p->mu);
            int do_prepend = (p->codec_cfg_pending && p->codec_cfg_len > 0u &&
                              p->codec_cfg_len + eff_filled <= DIJUN_VPU_MAX_DEC_BS_BYTES_8K) ? 1 : 0;
            size_t cfg_len = p->codec_cfg_len;
            if (do_prepend) {
                const uint8_t *in_p = in_sl->is_fd ? NULL : in_sl->hdr.pBuffer;
                if (!in_p && map_slot_prot(in_sl, (size_t)eff_off + (size_t)eff_filled, PROT_READ) == 0) {
                    in_p = in_sl->mapped;
                }
                if (in_p) {
                    const uint8_t *au_p = in_p + eff_off;
                    int is_avc_hevc = (p->desc.codec_type == DIJUN_VPU_CODEC_AVC ||
                                       p->desc.codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
                    int au_has_annexb = (eff_filled >= 4u && au_p[0] == 0x00u && au_p[1] == 0x00u &&
                                         (au_p[2] == 0x01u ||
                                          (eff_filled >= 5u && au_p[2] == 0x00u && au_p[3] == 0x01u))) ? 1 : 0;
                    if (is_avc_hevc && !au_has_annexb) {
                        /* R3.6: Never splice Annex-B codec_cfg_buf ahead of length-prefixed AVCC/HVCC AUs */
                        p->codec_cfg_pending = 0;
                    } else if (!bs_has_param_set(p->desc.codec_type, au_p, eff_filled) &&
                               ensure_stage_in_locked(p, cfg_len + eff_filled) == 0) {
                        dijun_vpu_dmabuf_sync(p->stage_in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                        memcpy(p->stage_in_map, p->codec_cfg_buf, cfg_len);
                        memcpy(p->stage_in_map + cfg_len, au_p, eff_filled);
                        dijun_vpu_dmabuf_sync(p->stage_in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                        rpc_in_fd = p->stage_in_fd;
                        rpc_in_off = 0u;
                        rpc_in_len = (uint32_t)(cfg_len + eff_filled);
                        p->codec_cfg_pending = 0;
                    } else if (bs_has_param_set(p->desc.codec_type, au_p, eff_filled)) {
                        p->codec_cfg_pending = 0;
                    }
                }
            }
            pthread_mutex_unlock(&p->mu);
        }

        int enc_cpu_touched = 0;
        if (p->desc.is_encoder) {
            if (in_sl->fd_is_shadow || in_sl->own_alloc) {
                enc_cpu_touched = 1;
            } else if (in_sl->is_dyn_handle) {
                uint64_t u = in_sl->dyn_usage;
                int pure_hw_prod = ((u & (0x100ULL | 0x20000ULL)) != 0ULL &&
                                    (u & 0x2ULL) == 0ULL) ? 1 : 0;
                if (!pure_hw_prod) enc_cpu_touched = 1;
            } else if (in_sl->is_handle_buf) {
                uint64_t u = in_sl->bh_usage;
                int pure_hw_prod = ((u & (0x100ULL | 0x20000ULL)) != 0ULL &&
                                    (u & 0x2ULL) == 0ULL) ? 1 : 0;
                if (!pure_hw_prod) enc_cpu_touched = 1;
            } else if (in_sl->is_fd) {
                enc_cpu_touched = 1;
            }
        }
        struct dijun_vpu_process_req_v2 pr2;
        memset(&pr2, 0, sizeof(pr2));
        pr2.session_id = sess_id;
        pr2.in_bytes_used = rpc_in_len;
        pr2.in_offset = rpc_in_off;
        pr2.out_capacity = rpc_out_cap;
        pr2.flags = in_sl->hdr.nFlags |
                    ((!p->desc.is_encoder && p->ext_pool_active) ? DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE : 0u) |
                    (force_idr ? DIJUN_VPU_FLAG_FORCE_IDR : 0u) |
                    ((p->desc.is_encoder && p->control_rate == 1u) ? DIJUN_VPU_FLAG_ENC_VBR : 0u) |
                    ((p->desc.is_encoder && (in_sl->is_dyn_handle || in_sl->is_handle_buf))
                         ? DIJUN_VPU_FLAG_TIGHT_PLANE_H : 0u) |
                    (enc_cpu_touched ? DIJUN_VPU_FLAG_CPU_TOUCHED_IN : 0u);
        pr2.width = eff_w;
        pr2.height = eff_h;
        pr2.reserved = 0x80000000u | ((dij_fmt & 0x7Fu) << 24) | (rpc_stride & 0x00FFFFFFu);
        pr2.timestamp_us = in_sl->hdr.nTimeStamp;
        pr2.target_bitrate = p->desc.is_encoder ? cfg_br : 0u;
        pr2.target_fps = p->desc.is_encoder ? cfg_fps : 0u;

        struct dijun_vpu_process_resp_v2 resp2;
        uint8_t rpu_tmp[DIJUN_VPU_MAX_RPU_BYTES];
        memset(&resp2, 0, sizeof(resp2));

        uint8_t dv_rpu_local[DIJUN_VPU_MAX_RPU_BYTES];
        uint32_t dv_rpu_len = 0u;
        uint8_t dv_prof = 0u;
        int dv_vcrc = 1;
        pthread_mutex_lock(&p->mu);
        if (p->desc.is_encoder) {
            uint32_t frame_hdr_flags = 0u;
            extract_enc_vui_and_hdr_locked(p, rpc_in_fd, is_p010, NULL, &frame_hdr_flags, NULL);
            pr2.flags |= frame_hdr_flags;
            if (p->dyn_hdr_rpu_pending && p->dyn_hdr_rpu_len > 0u &&
                p->dyn_hdr_rpu_len <= sizeof(dv_rpu_local)) {
                dv_rpu_len = p->dyn_hdr_rpu_len;
                dv_prof = p->dyn_hdr_enc_profile;
                dv_vcrc = p->dyn_hdr_rpu_verify_crc ? 1 : 0;
                memcpy(dv_rpu_local, p->dyn_hdr_rpu_buf, dv_rpu_len);
                p->dyn_hdr_rpu_pending = 0u;
                p->dyn_hdr_rpu_len = 0u;
            }
        }
        int v2_sup = p->bridge_v2_supported;
        pthread_mutex_unlock(&p->mu);

        /* BUG-GFX-04: Hold ONLY leaf cli_mu across blocking Sidecar VPU RPC so EmptyThisBuffer /
         * FillThisBuffer / GetParameter run concurrently with 0 us p->mu contention! */
        pthread_mutex_lock(&p->cli_mu);
        if (dv_rpu_len > 0u && v2_sup) {
            rc = dijun_vpu_client_set_dyn_hdr_rpu(&p->cli, sess_id, dv_prof, dv_vcrc,
                                               dv_rpu_local, dv_rpu_len, NULL);
            if (rc == 0) {
                rc = dijun_vpu_client_process_frame_v2(&p->cli, &pr2, rpc_in_fd, rpc_out_fd,
                                                       &resp2, rpu_tmp, sizeof(rpu_tmp));
            }
        } else if (v2_sup) {
            rc = dijun_vpu_client_process_frame_v2(&p->cli, &pr2, rpc_in_fd, rpc_out_fd,
                                                   &resp2, rpu_tmp, sizeof(rpu_tmp));
        } else {
            struct dijun_vpu_process_req pr1;
            memcpy(&pr1, &pr2, sizeof(pr1));
            struct dijun_vpu_process_resp resp1;
            rc = dijun_vpu_client_process_frame(&p->cli, &pr1, rpc_in_fd, rpc_out_fd, &resp1);
            if (rc == 0) memcpy(&resp2, &resp1, sizeof(resp1));
        }
        pthread_mutex_unlock(&p->cli_mu);

        /* Bounded interruptible transparent encoder reconnect on transient bridge disconnect
         * (dijun_sidecar_init.c:2553 enforces 1s/2s/4s respawn backoff -> real silicon
         * measured ~1.23s on 1st crash and ~2.24s on 2nd crash). Uses condvar timedwait
         * under p->mu so Idle/Flush/FreeHandle interrupts recovery in <1 ms while covering
         * up to 2.8s of bridge respawn with FORCE_IDR! */
        if (p->desc.is_encoder && vpu_rc_is_transport_err(rc)) {
            static const long k_retry_ms[12] = {
                80L, 120L, 200L, 200L, 250L, 250L,
                250L, 250L, 300L, 300L, 300L, 300L
            };
            for (int rtry = 0; rtry < 12; rtry++) {
                pthread_mutex_lock(&p->mu);
                int abort_retry = (p->stop_worker || p->state != OMX_StateExecuting ||
                                   p->cmd_q_len > 0u) ? 1 : 0;
                close_vpu_session_locked(p);
                if (!abort_retry) {
                    struct timespec dl;
                    clock_gettime(CLOCK_REALTIME, &dl);
                    long add_ns = k_retry_ms[rtry] * 1000000L;
                    dl.tv_sec += add_ns / 1000000000L;
                    dl.tv_nsec += add_ns % 1000000000L;
                    if (dl.tv_nsec >= 1000000000L) {
                        dl.tv_sec += 1;
                        dl.tv_nsec -= 1000000000L;
                    }
                    while (!p->stop_worker && p->state == OMX_StateExecuting && p->cmd_q_len == 0u) {
                        int wrc = pthread_cond_timedwait(&p->cv, &p->mu, &dl);
                        if (wrc == ETIMEDOUT) break;
                    }
                    abort_retry = (p->stop_worker || p->state != OMX_StateExecuting ||
                                   p->cmd_q_len > 0u) ? 1 : 0;
                }
                if (abort_retry) {
                    pthread_mutex_unlock(&p->mu);
                    break;
                }
                OMX_U32 rerr = ensure_vpu_session_locked(p);
                uint32_t new_sid = p->vpu_session_id;
                int new_v2 = p->bridge_v2_supported;
                int re_conn = p->cli_connected;
                pthread_mutex_unlock(&p->mu);

                if (rerr == OMX_ErrorNone && re_conn && new_sid != 0u) {
                    pr2.session_id = new_sid;
                    pr2.flags |= DIJUN_VPU_FLAG_FORCE_IDR;
                    memset(&resp2, 0, sizeof(resp2));
                    pthread_mutex_lock(&p->cli_mu);
                    if (new_v2) {
                        rc = dijun_vpu_client_process_frame_v2(&p->cli, &pr2, rpc_in_fd, rpc_out_fd,
                                                               &resp2, rpu_tmp, sizeof(rpu_tmp));
                    } else {
                        struct dijun_vpu_process_req pr1;
                        memcpy(&pr1, &pr2, sizeof(pr1));
                        struct dijun_vpu_process_resp resp1;
                        rc = dijun_vpu_client_process_frame(&p->cli, &pr1, rpc_in_fd, rpc_out_fd, &resp1);
                        if (rc == 0) memcpy(&resp2, &resp1, sizeof(resp1));
                    }
                    pthread_mutex_unlock(&p->cli_mu);
                    if (rc == 0) {
                        break;
                    }
                    if (!vpu_rc_is_transport_err(rc)) {
                        break;
                    }
                }
            }
            if (vpu_rc_is_transport_err(rc)) {
                pthread_mutex_lock(&p->mu);
                close_vpu_session_locked(p);
                pthread_mutex_unlock(&p->mu);
            }
        }

        pthread_mutex_lock(&p->mu);
        if (rc == -ESHUTDOWN) {
            p->last_frame_wire_flags = resp2.out_flags;
            p->last_dec_resp = resp2;
            p->last_backend_used = resp2.backend_used;
        }
        if (rc == 0) {
            p->last_frame_wire_flags = resp2.out_flags;
            p->last_dec_resp = resp2;
            p->last_backend_used = resp2.backend_used;
            if (resp2.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) {
                p->sw_fallback_frames++;
                if (p->desc.is_encoder && dijun_vpu_strict_hw_enc_enabled()) {
                    rc = -EIO;
                }
            }
            p->last_hdr_meta_len = 0u;
            if (resp2.rpu_len > 0u) {
                if ((resp2.out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) != 0u) {
                    push_rpu_fifo_locked(p, resp2.timestamp_us, rpu_tmp, resp2.rpu_len);
                }
                if (resp2.rpu_len <= sizeof(p->last_hdr_meta_buf)) {
                    memcpy(p->last_hdr_meta_buf, rpu_tmp, resp2.rpu_len);
                    p->last_hdr_meta_len = resp2.rpu_len;
                }
            }
            sync_dec_port1_layout_locked(p, &resp2, !stage_repack);
        }
        if (rc == 0 && stage_repack && out_sl && p->stage_dec_map != NULL && resp2.out_bytes_written > 0u) {
            uint32_t bpp = is_p010 ? 2u : 1u;
            uint32_t raw_pw = resp2.out_width ? resp2.out_width : eff_w;
            uint32_t raw_ph = resp2.out_height ? resp2.out_height : eff_h;
            uint32_t vis_w = (eff_w >= 16u && raw_pw >= eff_w && (raw_pw - eff_w) < 64u) ? eff_w : raw_pw;
            uint32_t vis_h = (eff_h >= 16u && raw_ph >= eff_h && (raw_ph - eff_h) < 64u) ? eff_h : raw_ph;
            uint32_t even_raw_pw = (raw_pw + 1u) & ~1u;
            uint32_t src_sb = (resp2.out_stride_bytes >= even_raw_pw * bpp)
                                  ? resp2.out_stride_bytes
                                  : dijun_vpu_aligned_stride_bytes(raw_pw, dij_fmt);
            uint32_t src_yh = raw_ph;
            if (src_sb > 0u && resp2.out_bytes_written >= src_sb * ((raw_ph + 15u) & ~15u) * 3u / 2u) {
                src_yh = (raw_ph + 15u) & ~15u;
            }
            uint32_t row_b = vis_w * bpp;
            uint32_t uv_row_b = ((vis_w + 1u) & ~1u) * bpp;
            uint32_t uv_h = (vis_h + 1u) / 2u;
            uint32_t def_dst_sb = dijun_vpu_aligned_stride_bytes(vis_w, dij_fmt);
            uint32_t dst_sb = (hint_stride >= uv_row_b)
                                  ? hint_stride
                                  : (((size_t)def_dst_sb * ((size_t)vis_h + (size_t)uv_h) <= (size_t)out_sl->hdr.nAllocLen)
                                         ? def_dst_sb
                                         : ((uv_row_b + 15u) & ~15u));
            size_t dst_total = (size_t)dst_sb * (size_t)vis_h + (size_t)dst_sb * (size_t)uv_h;
            if (dst_total <= (size_t)out_sl->hdr.nAllocLen &&
                (size_t)src_sb * (size_t)src_yh + (size_t)src_sb * (size_t)uv_h <= p->stage_dec_cap &&
                map_slot_rw(out_sl, dst_total) == 0) {
                dijun_vpu_dmabuf_sync(rpc_out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                const uint8_t *s_y = p->stage_dec_map;
                const uint8_t *s_uv = p->stage_dec_map + (size_t)src_sb * (size_t)src_yh;
                uint8_t *d_y = out_sl->mapped;
                uint8_t *d_uv = out_sl->mapped + (size_t)dst_sb * (size_t)vis_h;
                uint32_t eff_uv_b = (uv_row_b <= src_sb && uv_row_b <= dst_sb) ? uv_row_b : row_b;
                for (uint32_t y = 0u; y < vis_h; y++) {
                    memcpy(d_y + (size_t)y * dst_sb, s_y + (size_t)y * src_sb, row_b);
                }
                for (uint32_t y = 0u; y < uv_h; y++) {
                    memcpy(d_uv + (size_t)y * dst_sb, s_uv + (size_t)y * src_sb, eff_uv_b);
                }
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                dijun_vpu_dmabuf_sync(rpc_out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                resp2.out_width = vis_w;
                resp2.out_height = vis_h;
                resp2.out_slice_height = vis_h;
                resp2.out_bytes_written = (uint32_t)dst_total;
                if (!p->desc.is_encoder && vis_h >= 16u) {
                    p->port[1].video.nSliceHeight = vis_h;
                }
            } else {
                rc = -ENOSPC;
            }
        }
        if (rc == 0 && !p->desc.is_encoder && resp2.out_bytes_written > 0u &&
            !p->ext_pool_active && out_sl && out_sl->is_handle_buf && out_fd > 2) {
            write_dec_out_dmta_v4_slot_locked(out_sl, &resp2, rpu_tmp, resp2.rpu_len);
        }
        pthread_mutex_unlock(&p->mu);

        if (rc == 0) {
            sidecar_ok = 1;
            *out_written = resp2.out_bytes_written;
            *out_w = resp2.out_width;
            *out_h = resp2.out_height;
            if (out_pts) *out_pts = resp2.timestamp_us;
            if (out_ext_buf_id) *out_ext_buf_id = resp2.out_buf_id;
            if ((resp2.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) && out_res_changed) {
                *out_res_changed = 1;
            }
            if ((resp2.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) && out_more_output) {
                *out_more_output = 1;
            }
            if ((resp2.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) && out_ext_buf_miss) {
                *out_ext_buf_miss = 1;
            }
            if ((resp2.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) &&
                resp2.out_bytes_written == 0u &&
                (resp2.out_flags & DIJUN_VPU_FLAG_EOS) == 0u) {
                if (out_need_more_input) *out_need_more_input = 1;
                *out_flags = 0u;
            } else {
                int emit_eos = ((resp2.out_flags & DIJUN_VPU_FLAG_EOS) != 0u) ||
                               (is_eos && (resp2.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) == 0u);
                if (!p->desc.is_encoder && resp2.out_bytes_written > 0u && emit_eos) {
                    /* R3.1-F3: Decoder frame buffer NEVER carries OMX_BUFFERFLAG_EOS;
                     * schedule async drain iteration to deliver standalone empty EOS next. */
                    emit_eos = 0;
                    if (out_more_output) *out_more_output = 1;
                }
                int is_sync = (resp2.out_flags & DIJUN_VPU_FLAG_KEYFRAME) ? 1 : 0;
                if (!p->desc.is_encoder) {
                    *out_flags = (is_sync ? OMX_BUFFERFLAG_SYNCFRAME : 0u) |
                                 (emit_eos ? OMX_BUFFERFLAG_EOS : 0u);
                } else {
                    rc = omx_finalize_enc_output(
                        p, out_sl, out_fd, 1, is_sync,
                        (resp2.out_flags & DIJUN_VPU_FLAG_CODECCFG) ? 1 : 0,
                        emit_eos, resp2.timestamp_us, out_written, out_flags, out_pts);
                    if (rc != 0) return rc;
                }
            }
        }
    }

    if (rc != 0) {
        /* Anti-Gray Contract: NEVER fall back to local SW decoder! */
        if (!p->desc.is_encoder) {
            int dec_err = (!use_sidecar || sess_id == 0u) ? -ENOTCONN : rc;
            if (vpu_rc_is_transport_err(dec_err)) {
                pthread_mutex_lock(&p->mu);
                close_vpu_session_locked(p);
                pthread_mutex_unlock(&p->mu);
            }
            return dec_err;
        }
        /* MOD03 Strict HW Encoder Contract: forbid silent local SW encoder fallback! */
        if (dijun_vpu_strict_hw_enc_enabled()) {
            int enc_err = (!use_sidecar || sess_id == 0u) ? -ENOTCONN : rc;
            pthread_mutex_lock(&p->mu);
            p->last_backend_used = DIJUN_VPU_BACKEND_NONE;
            if (vpu_rc_is_transport_err(enc_err)) {
                close_vpu_session_locked(p);
            }
            pthread_mutex_unlock(&p->mu);
            return enc_err;
        }
        if (!out_sl) return -EINVAL;

        size_t need_map = (size_t)eff_off + (size_t)eff_filled;
        const uint8_t *in_ptr = (in_sl->is_dyn_handle || in_sl->is_handle_buf) ? NULL : in_sl->hdr.pBuffer;
        size_t avail_total = eff_filled;
        if (in_sl->is_fd || !in_ptr) {
            if (map_slot_prot(in_sl, need_map, PROT_READ) == 0) {
                in_ptr = in_sl->mapped;
                if (in_sl->map_len > (size_t)eff_off) {
                    size_t m_avail = in_sl->map_len - (size_t)eff_off;
                    if (avail_total == 0u || m_avail < avail_total) avail_total = m_avail;
                }
            }
        }
        uint8_t *out_ptr = out_sl->is_fd ? NULL : out_sl->hdr.pBuffer;
        if (!out_ptr && map_slot_rw(out_sl, out_sl->hdr.nAllocLen) == 0) {
            out_ptr = out_sl->mapped;
        }
        if (!in_ptr || !out_ptr) return -EINVAL;

        size_t written = 0u;
        size_t need_yuv = (size_t)eff_w * (size_t)eff_h * 3u / 2u;
        uint8_t *norm_yuv = (uint8_t *)malloc(need_yuv);
        if (!norm_yuv) return -ENOMEM;

        int did_in_sync = (in_sl->is_fd && in_fd >= 0) ? 1 : 0;
        if (did_in_sync) {
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
        }
        if (is_rgba != 0) {
            uint32_t in_raw_stride = in_sl->is_dyn_handle ? in_sl->dyn_stride : in_sl->bh_stride;
            uint32_t rgba_stride = eff_w * 4u;
            if (in_raw_stride >= eff_w * 4u) {
                rgba_stride = in_raw_stride;
            } else if (in_raw_stride >= eff_w &&
                       avail_total >= (size_t)in_raw_stride * 4u * (size_t)eff_h) {
                rgba_stride = in_raw_stride * 4u;
            }
            if ((eff_w & 1u) || (eff_h & 1u) ||
                avail_total < (size_t)rgba_stride * (size_t)eff_h) {
                if (did_in_sync) {
                    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                }
                free(norm_yuv);
                return -EINVAL;
            }
            const uint8_t *src_rgb = in_ptr + eff_off;
            uint8_t *dy = norm_yuv;
            uint8_t *duv = norm_yuv + (size_t)eff_w * (size_t)eff_h;
            int r_off = (is_rgba == 2) ? 2 : 0;
            int b_off = (is_rgba == 2) ? 0 : 2;
            for (uint32_t y = 0u; y < eff_h; y++) {
                const uint8_t *row = src_rgb + (size_t)y * rgba_stride;
                uint8_t *drow = dy + (size_t)y * eff_w;
                for (uint32_t x = 0u; x < eff_w; x++) {
                    int r = row[x * 4u + (uint32_t)r_off];
                    int g = row[x * 4u + 1u];
                    int b = row[x * 4u + (uint32_t)b_off];
                    drow[x] = (uint8_t)(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
                }
            }
            for (uint32_t y = 0u; y + 1u < eff_h; y += 2u) {
                const uint8_t *r0 = src_rgb + (size_t)y * rgba_stride;
                const uint8_t *r1 = src_rgb + (size_t)(y + 1u) * rgba_stride;
                uint8_t *uvrow = duv + (size_t)(y / 2u) * eff_w;
                for (uint32_t x = 0u; x + 1u < eff_w; x += 2u) {
                    int r = (r0[x * 4u + (uint32_t)r_off] + r0[(x + 1u) * 4u + (uint32_t)r_off] +
                             r1[x * 4u + (uint32_t)r_off] + r1[(x + 1u) * 4u + (uint32_t)r_off]) >> 2;
                    int g = (r0[x * 4u + 1u] + r0[(x + 1u) * 4u + 1u] +
                             r1[x * 4u + 1u] + r1[(x + 1u) * 4u + 1u]) >> 2;
                    int b = (r0[x * 4u + (uint32_t)b_off] + r0[(x + 1u) * 4u + (uint32_t)b_off] +
                             r1[x * 4u + (uint32_t)b_off] + r1[(x + 1u) * 4u + (uint32_t)b_off]) >> 2;
                    uvrow[x] = (uint8_t)(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
                    uvrow[x + 1u] = (uint8_t)(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
                }
            }
            rc = 0;
        } else if (is_p010) {
            if (avail_total < need_yuv * 2u) {
                if (did_in_sync) {
                    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                }
                free(norm_yuv);
                return -EINVAL;
            }
            rc = dijun_vpu_normalize_p010_ex(in_ptr + eff_off, avail_total,
                                             eff_w, eff_h, hint_stride, hint_slice_h,
                                             (dij_fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0,
                                             norm_yuv, NULL);
        } else {
            if (avail_total < need_yuv) {
                if (did_in_sync) {
                    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                }
                free(norm_yuv);
                return -EINVAL;
            }
            rc = dijun_vpu_normalize_yuv420sp(in_ptr + eff_off, avail_total,
                                              eff_w, eff_h, hint_stride, hint_slice_h,
                                              is_nv21, norm_yuv, NULL);
        }
        if (did_in_sync) {
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        }
        int is_idr = 1;
        size_t eff_cap = (out_sl->hdr.nAllocLen < (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2)
                             ? (size_t)out_sl->hdr.nAllocLen
                             : (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2;
        if (rc == 0) {
            if (p->desc.codec_type == DIJUN_VPU_CODEC_AVC) {
                if (!p->local_sw_h264_init || p->local_sw_h264.width != eff_w || p->local_sw_h264.height != eff_h) {
                    rc = dijun_h264_sw_ctx_init(&p->local_sw_h264, eff_w, eff_h,
                                                cfg_fps, cfg_br, cfg_gop);
                    if (rc == 0) p->local_sw_h264_init = 1;
                } else {
                    p->local_sw_h264.fps = cfg_fps;
                    p->local_sw_h264.bitrate = cfg_br;
                    p->local_sw_h264.gop = cfg_gop ? cfg_gop : cfg_fps;
                }
                if (rc == 0) {
                    rc = dijun_sw_encode_h264_au(
                        &p->local_sw_h264, norm_yuv, eff_w, eff_h,
                        cfg_fps, cfg_br, fidx, force_idr,
                        out_ptr, eff_cap, &written, &is_idr);
                }
            } else {
                rc = dijun_sw_encode_hevc_au(norm_yuv, eff_w, eff_h, fidx,
                                             out_ptr, eff_cap, &written);
                is_idr = 1;
            }
        }
        free(norm_yuv);
        if (rc == 0) {
            pthread_mutex_lock(&p->mu);
            p->sw_fallback_frames++;
            p->last_backend_used = DIJUN_VPU_BACKEND_VCMD_SW_CODEC;
            pthread_mutex_unlock(&p->mu);
            *out_written = (uint32_t)written;
            rc = omx_finalize_enc_output(
                p, out_sl, out_fd, 0, is_idr, (fidx == 0u) ? 1 : 0, is_eos,
                in_sl->hdr.nTimeStamp, out_written, out_flags, out_pts);
            if (rc != 0) return rc;
        }
    }

    if (sidecar_ok && !p->desc.is_encoder && !p->ext_pool_active && out_sl &&
        !out_sl->is_fd && !out_sl->has_alloc_bh &&
        out_sl->hdr.pBuffer && out_fd >= 0 && out_sl->mapped != out_sl->hdr.pBuffer) {
        if (map_slot_rw(out_sl, *out_written) == 0 && *out_written <= out_sl->hdr.nAllocLen) {
            memcpy(out_sl->hdr.pBuffer, out_sl->mapped, *out_written);
        }
    }
    return rc;
}

static uint32_t count_port_bufs_locked(const struct omx_vpu_priv *p, OMX_U32 port)
{
    uint32_t cnt = 0u;
    if (!p || port >= 2u) return 0u;
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        if (p->bufs[i].in_use && p->bufs[i].port_idx == port) {
            cnt++;
        }
    }
    return cnt;
}

static void finish_port_enable_locked(struct omx_vpu_priv *p, OMX_U32 port)
{
    if (!p || port >= 2u) return;
    p->port_enabling[port] = 0;
    p->port[port].bPopulated = 1u;
    if (port == 1u && p->port1_reconfig_pending) {
        if (p->ext_pool_active && !p->desc.is_encoder) {
            p->port1_reconfig_priming = 1;
        } else {
            p->port1_reconfig_pending = 0;
            p->port1_reconfig_priming = 0;
        }
        pthread_cond_signal(&p->cv);
    }
}

static int worker_priming_ready_locked(const struct omx_vpu_priv *p)
{
    if (!p || !p->port1_reconfig_priming || !p->port[1].bEnabled) return 0;
    if (p->draining_eos) return 1;
    uint32_t port1_bufs = count_port_bufs_locked(p, 1u);
    uint32_t target_prime = p->port[1].nBufferCountActual;
    if (target_prime == 0u || target_prime > port1_bufs) {
        target_prime = port1_bufs;
    }
    if (target_prime == 0u) return 0;
    return (p->out_q_len >= target_prime) ? 1 : 0;
}

static void apply_res_chg_port1_hints_locked(struct omx_vpu_priv *p,
                                             const struct dijun_vpu_process_resp_v2 *r,
                                             uint32_t ow, uint32_t oh)
{
    if (!p) return;
    uint32_t old_w = p->port[1].video.nFrameWidth;
    uint32_t old_h = p->port[1].video.nFrameHeight;
    OMX_U32 old_cf = p->port[1].video.eColorFormat;
    OMX_S32 old_sb = p->port[1].video.nStride;
    if (ow >= 16u && oh >= 16u) {
        p->port[0].video.nFrameWidth = ow;
        p->port[0].video.nFrameHeight = oh;
        p->port[1].video.nFrameWidth = ow;
        p->port[1].video.nFrameHeight = oh;
    }
    if (r && dijun_vpu_fmt_is_p010(r->out_color_format) != 0u) {
        p->port[1].video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        p->port_pix_fmt[1] = OHOS_PIXEL_FMT_YCBCR_P010;
    }
    if ((ow >= 16u && oh >= 16u && (ow != old_w || oh != old_h)) ||
        p->port[1].video.eColorFormat != old_cf ||
        (r && r->out_stride_bytes >= 64u && old_sb > 0 && (uint32_t)old_sb > r->out_stride_bytes)) {
        p->port[1].nBufferSize = 0u;
    }
    refresh_port_sizes(p);
    if (r) {
        uint32_t p1_fmt = omx_to_dijun_fmt(p->port[1].video.eColorFormat);
        uint32_t eff_ow = (ow >= 16u) ? ow : p->port[1].video.nFrameWidth;
        uint32_t p1_sb = dijun_vpu_aligned_stride_bytes(eff_ow, p1_fmt);
        if (r->out_stride_bytes > p1_sb &&
            r->out_stride_bytes <= p1_sb + 128u &&
            (r->out_stride_bytes % 64u) == 0u) {
            p1_sb = r->out_stride_bytes;
        }
        if (p1_sb > (uint32_t)p->port[1].video.nStride) {
            p->port[1].video.nStride = (OMX_S32)p1_sb;
        }
        uint32_t eff_sh = p->port[1].video.nSliceHeight;
        int sh_hint_valid = ((r->out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u ||
                             r->out_slice_height <= oh + 64u) ? 1 : 0;
        if (oh >= 16u && sh_hint_valid &&
            r->out_slice_height >= oh && r->out_slice_height <= 8192u) {
            p->port[1].video.nSliceHeight = r->out_slice_height;
            eff_sh = r->out_slice_height;
        } else if (eff_sh < oh) {
            eff_sh = oh;
        }
        uint64_t p1_need = (uint64_t)p1_sb * (uint64_t)eff_sh +
                           (uint64_t)p1_sb * (uint64_t)((eff_sh + 1u) / 2u);
        if (p1_need <= 0x7FFFFFFFULL && (OMX_U32)p1_need > p->port[1].nBufferSize) {
            p->port[1].nBufferSize = (OMX_U32)p1_need;
        }
    }
    if (!p->desc.is_encoder && ow >= 16u && oh >= 16u) {
        uint32_t cw = (r && r->crop_w >= 16u) ? r->crop_w : ow;
        uint32_t ch = (r && r->crop_h >= 16u) ? r->crop_h : oh;
        uint32_t cx = r ? r->crop_x : 0u;
        uint32_t cy = r ? r->crop_y : 0u;
        if (omx_crop_fits_port_locked(p, 1u, cx, cy, cw, ch)) {
            p->crop_x = cx;
            p->crop_y = cy;
            p->crop_w = cw;
            p->crop_h = ch;
        } else {
            p->crop_x = 0u;
            p->crop_y = 0u;
            p->crop_w = p->port[1].video.nFrameWidth;
            p->crop_h = p->port[1].video.nFrameHeight;
        }
        p->crop_valid = 1;
        reset_reported_crop_locked(p);
    }
    uint32_t sugg_bufs = 0u;
    if (r) {
        sugg_bufs = dijun_vpu_unpack_res_chg_min_bufs(r);
        if (sugg_bufs > 0u) {
            if (sugg_bufs > DIJUN_VPU_MAX_EXT_OUT_BUFS) sugg_bufs = DIJUN_VPU_MAX_EXT_OUT_BUFS;
            if (sugg_bufs > p->port[1].nBufferCountMin) {
                p->port[1].nBufferCountMin = sugg_bufs;
            }
            if (sugg_bufs > p->port[1].nBufferCountActual) {
                p->port[1].nBufferCountActual = sugg_bufs;
            }
        }
    }
    /* Even when sugg_bufs > 0 (e.g. NV12 16-slot -> P010 4K HDRS_RDY with req=2,
     * sugg=10) or r == NULL (standalone CODECCONFIG dim change), still converge
     * actual slot count down to rec=12 when safe. */
    if (!p->desc.is_encoder && !p->out_buf_cnt_user_set) {
        OMX_U32 rec = omx_recommended_dec_out_bufs(p->port[1].video.nFrameWidth,
                                                   p->port[1].video.nFrameHeight,
                                                   p->port[1].video.eColorFormat,
                                                   omx_dec_profile_is_10bit_locked(p));
        OMX_U32 floor_cnt = p->port[1].nBufferCountMin;
        if (sugg_bufs > floor_cnt) floor_cnt = sugg_bufs;
        if (rec >= floor_cnt && rec < p->port[1].nBufferCountActual) {
            p->port[1].nBufferCountActual = rec;
        }
    }
}

static int worker_front_is_standalone_codeccfg_locked(struct omx_vpu_priv *p)
{
    if (p->desc.is_encoder || p->in_q_len == 0u) return 0;
    struct omx_buf_slot *in_sl = p->in_q[0];
    if ((in_sl->hdr.nFlags & OMX_BUFFERFLAG_CODECCONFIG) == 0u) return 0;
    if ((in_sl->hdr.nFlags & OMX_BUFFERFLAG_EOS) != 0u) return 0;
    return 1;
}

static inline int worker_has_pending_ext_return_locked(const struct omx_vpu_priv *p)
{
    if (!p || !p->ext_pool_active || !p->cli_connected || p->vpu_session_id == 0u ||
        !p->port[1].bEnabled || p->port1_reconfig_pending) {
        return 0;
    }
    for (size_t i = 0u; i < p->out_q_len; i++) {
        const struct omx_buf_slot *sl = p->out_q[i];
        if (!sl) continue;
        if (!sl->ext_registered || sl->ext_pool_gen != p->cur_pool_gen || sl->ext_borrowed) {
            return 1;
        }
    }
    return 0;
}

static void *omx_worker_main(void *arg)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)arg;
    for (;;) {
        pthread_mutex_lock(&p->mu);
        while (!p->stop_worker && p->cmd_q_len == 0u &&
               !(p->hw_fatal_err != OMX_ErrorNone && p->in_q_len > 0u) &&
               !(p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
                 (worker_priming_ready_locked(p) ||
                  worker_has_pending_ext_return_locked(p) ||
                  (p->port[1].bEnabled && !p->port1_reconfig_pending &&
                   (p->draining_eos || p->poll_more_out || p->enc_pending_valid) && p->out_q_len > 0u) ||
                  (p->port[1].bEnabled && !p->port1_reconfig_pending &&
                   !p->ext_miss_wait && p->in_q_len > 0u && p->out_q_len > 0u &&
                   !p->enc_pending_valid) ||
                  (!p->port1_reconfig_pending && !p->ext_miss_wait &&
                   worker_front_is_standalone_codeccfg_locked(p))))) {
            if (p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
                p->ext_miss_wait && !p->port1_reconfig_pending && p->in_q_len > 0u) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_nsec += 200000000L; /* R3.4-P0-1: 200ms safety heartbeat; NEVER clear ext_miss_wait on ETIMEDOUT */
                if (ts.tv_nsec >= 1000000000L) {
                    ts.tv_sec += 1;
                    ts.tv_nsec -= 1000000000L;
                }
                (void)pthread_cond_timedwait(&p->cv, &p->mu, &ts);
                if (p->ext_ret_seq != p->ext_miss_ret_seq ||
                    p->cmd_q_len > 0u || p->stop_worker || p->port1_reconfig_pending) {
                    p->ext_miss_wait = 0;
                }
            } else {
                pthread_cond_wait(&p->cv, &p->mu);
            }
        }
        if (p->stop_worker && p->cmd_q_len == 0u) {
            p->ext_miss_wait = 0;
            pthread_mutex_unlock(&p->mu);
            break;
        }

        if (p->cmd_q_len > 0u) {
            p->ext_miss_wait = 0;
            struct omx_cmd_item cmd = p->cmd_q[0];
            memmove(&p->cmd_q[0], &p->cmd_q[1], (p->cmd_q_len - 1u) * sizeof(cmd));
            p->cmd_q_len--;

            if (cmd.kind == TASK_CMD_STATE) {
                int is_upward_start = (cmd.param1 == OMX_StateExecuting) ||
                                      (cmd.param1 == OMX_StateIdle && p->state == OMX_StateLoaded);
                if (is_upward_start) {
                    if (cmd.param1 == OMX_StateExecuting && !p->desc.is_encoder &&
                        p->vpu_session_id != 0u && p->sw_frame_idx == 0u) {
                        if (reconcile_port1_afbc_lockstep_locked(p) != 0) {
                            p->hw_fatal_err = OMX_ErrorHardware;
                            int emit_err = !p->hw_error_emitted;
                            p->hw_error_emitted = 1;
                            OMX_CALLBACKTYPE cbs = p->cbs;
                            OMX_PTR app = p->app_data;
                            pthread_mutex_unlock(&p->mu);
                            if (emit_err && cbs.EventHandler) {
                                cbs.EventHandler(&p->comp, app, OMX_EventError, OMX_ErrorHardware, 0u, NULL);
                            }
                            continue;
                        }
                        int need_reopen = 0;
                        int want_zc_now = can_use_ext_pool_for_ports(p);
                        if (p->ext_pool_active != want_zc_now) {
                            need_reopen = 1;
                        } else if (p->ext_pool_active &&
                                   p->session_afbc_active != (p->want_afbc_out ? 1 : 0)) {
                            need_reopen = 1;
                        }
                        if (need_reopen) {
                            pthread_mutex_lock(&p->cli_mu);
                            (void)dijun_vpu_client_unreg_out_pool(&p->cli, p->vpu_session_id, 0xFFFFFFFFu, NULL);
                            (void)dijun_vpu_client_destroy_session(&p->cli, p->vpu_session_id);
                            pthread_mutex_unlock(&p->cli_mu);
                            p->vpu_session_id = 0u;
                            p->ext_pool_active = 0;
                            p->session_afbc_active = 0;
                            reset_ext_pool_slot_flags_locked(p);
                            reset_ext_dpb_floor_locked(p);
                        }
                    }
                    OMX_U32 serr = ensure_vpu_session_locked(p);
                    if (omx_strict_hw_required(p) && serr != OMX_ErrorNone) {
                        p->hw_fatal_err = serr;
                        int emit_err = !p->hw_error_emitted;
                        p->hw_error_emitted = 1;
                        OMX_CALLBACKTYPE cbs = p->cbs;
                        OMX_PTR app = p->app_data;
                        pthread_mutex_unlock(&p->mu);
                        if (emit_err && cbs.EventHandler) {
                            cbs.EventHandler(&p->comp, app, OMX_EventError, serr, 0u, NULL);
                        }
                        continue;
                    }
                    if (cmd.param1 == OMX_StateExecuting && !p->desc.is_encoder &&
                        !p->ext_pool_active && port1_has_afbc_handle_locked(p)) {
                        p->hw_fatal_err = OMX_ErrorHardware;
                        int emit_err = !p->hw_error_emitted;
                        p->hw_error_emitted = 1;
                        OMX_CALLBACKTYPE cbs = p->cbs;
                        OMX_PTR app = p->app_data;
                        pthread_mutex_unlock(&p->mu);
                        if (emit_err && cbs.EventHandler) {
                            cbs.EventHandler(&p->comp, app, OMX_EventError, OMX_ErrorHardware, 0u, NULL);
                        }
                        continue;
                    }
                    p->state = cmd.param1;
                } else if (cmd.param1 == OMX_StateLoaded) {
                    p->state = cmd.param1;
                    /* #7C-2: Drain and return any queued buffers before releasing session/pool
                     * so rapid preview cancellation never strands Surface buffers (Surface has been connect). */
                    struct omx_buf_slot *fl_in[MAX_OMX_BUFFERS];
                    struct omx_buf_slot *fl_out[MAX_OMX_BUFFERS];
                    size_t ni = p->in_q_len;
                    size_t no = p->out_q_len;
                    if (ni > 0u) {
                        memcpy(fl_in, p->in_q, ni * sizeof(fl_in[0]));
                        p->in_q_len = 0u;
                        for (size_t i = 0u; i < ni; i++) {
                            if (fl_in[i]->is_dyn_handle) {
                                release_dyn_slot_fd_locked(fl_in[i]);
                            }
                        }
                    }
                    if (no > 0u) {
                        memcpy(fl_out, p->out_q, no * sizeof(fl_out[0]));
                        p->out_q_len = 0u;
                    }
                    release_stage_bufs_locked(p);
                    p->draining_eos = 0;
                    p->poll_more_out = 0;
                    reset_ext_dpb_floor_locked(p);
                    reset_reported_crop_locked(p);
                    p->port1_reconfig_pending = 0;
                    p->port1_reconfig_priming = 0;
                    p->port_disabling[0] = 0;
                    p->port_disabling[1] = 0;
                    p->port_enabling[0] = 0;
                    p->port_enabling[1] = 0;
                    p->hw_fatal_err = OMX_ErrorNone;
                    p->hw_error_emitted = 0;
                    p->codec_cfg_len = 0u;
                    p->codec_cfg_pending = 0;
                    p->sw_frame_idx = 0u;
                    p->enc_codeccfg_emitted = 0;
                    enc_clear_pending_locked(p, 1);
                    p->rpu_head = 0u;
                    p->rpu_count = 0u;
                    close_vpu_session_locked(p);
                    if (ni > 0u || no > 0u) {
                        OMX_CALLBACKTYPE cbs = p->cbs;
                        OMX_PTR app = p->app_data;
                        prepare_flushed_slots_locked(fl_in, ni, fl_out, no, 1);
                        pthread_mutex_unlock(&p->mu);
                        for (size_t i = 0u; i < ni; i++) {
                            if (cbs.EmptyBufferDone) {
                                cbs.EmptyBufferDone(&p->comp, app, &fl_in[i]->hdr);
                            }
                        }
                        for (size_t i = 0u; i < no; i++) {
                            if (cbs.FillBufferDone) {
                                cbs.FillBufferDone(&p->comp, app, &fl_out[i]->hdr);
                            }
                        }
                        finish_flushed_slots_cb(p, fl_in, ni, fl_out, no);
                        if (cbs.EventHandler) {
                            cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                             OMX_CommandStateSet, cmd.param1, NULL);
                        }
                        continue;
                    }
                } else {
                    OMX_U32 prev_state = p->state;
                    p->state = cmd.param1;
                    if (cmd.param1 == OMX_StateIdle) {
                        p->draining_eos = 0;
                        p->poll_more_out = 0;
                        reset_ext_dpb_floor_locked(p);
                        p->port1_reconfig_pending = 0;
                        p->port1_reconfig_priming = 0;
                        p->port_disabling[0] = 0;
                        p->port_disabling[1] = 0;
                        p->port_enabling[0] = 0;
                        p->port_enabling[1] = 0;
                        if (prev_state == OMX_StateExecuting || prev_state == OMX_StatePause) {
                            reset_reported_crop_locked(p);
                            p->sw_frame_idx = 0u;
                            p->enc_codeccfg_emitted = 0;
                            enc_clear_pending_locked(p, 0);
                            p->force_idr_pending = 1u;
                            struct omx_buf_slot *fl_in[MAX_OMX_BUFFERS];
                            struct omx_buf_slot *fl_out[MAX_OMX_BUFFERS];
                            size_t ni = p->in_q_len;
                            size_t no = p->out_q_len;
                            if (ni > 0u) {
                                memcpy(fl_in, p->in_q, ni * sizeof(fl_in[0]));
                                p->in_q_len = 0u;
                                for (size_t i = 0u; i < ni; i++) {
                                    if (fl_in[i]->is_dyn_handle) {
                                        release_dyn_slot_fd_locked(fl_in[i]);
                                    }
                                }
                            }
                            if (no > 0u) {
                                memcpy(fl_out, p->out_q, no * sizeof(fl_out[0]));
                                p->out_q_len = 0u;
                            }
                            if (p->ext_pool_active) {
                                for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
                                    struct omx_buf_slot *bsl = &p->bufs[i];
                                    if (bsl->in_use && bsl->port_idx == 1u &&
                                        bsl->ext_registered && bsl->ext_pool_gen == p->cur_pool_gen) {
                                        bsl->ext_borrowed = 1;
                                    }
                                }
                            }
                            p->rpu_head = 0u;
                            p->rpu_count = 0u;
                            p->codec_cfg_pending = (p->codec_cfg_len > 0u) ? 1 : 0;
                            if (p->cli_connected && p->vpu_session_id != 0u) {
                                pthread_mutex_lock(&p->cli_mu);
                                (void)dijun_vpu_client_flush_session(&p->cli, p->vpu_session_id, OMX_ALL);
                                pthread_mutex_unlock(&p->cli_mu);
                            }
                            OMX_CALLBACKTYPE cbs = p->cbs;
                            OMX_PTR app = p->app_data;
                            prepare_flushed_slots_locked(fl_in, ni, fl_out, no, 1);
                            pthread_mutex_unlock(&p->mu);
                            for (size_t i = 0u; i < ni; i++) {
                                if (cbs.EmptyBufferDone) {
                                    cbs.EmptyBufferDone(&p->comp, app, &fl_in[i]->hdr);
                                }
                            }
                            for (size_t i = 0u; i < no; i++) {
                                if (cbs.FillBufferDone) {
                                    cbs.FillBufferDone(&p->comp, app, &fl_out[i]->hdr);
                                }
                            }
                            finish_flushed_slots_cb(p, fl_in, ni, fl_out, no);
                            if (cbs.EventHandler) {
                                cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                                 OMX_CommandStateSet, cmd.param1, NULL);
                            }
                            continue;
                        }
                    }
                }
            } else if (cmd.kind == TASK_CMD_FLUSH) {
                struct omx_buf_slot *fl_in[MAX_OMX_BUFFERS];
                struct omx_buf_slot *fl_out[MAX_OMX_BUFFERS];
                size_t ni = 0u, no = 0u;
                int flush_in = (cmd.param1 == OMX_ALL || cmd.param1 == 0u);
                int flush_out = (cmd.param1 == OMX_ALL || cmd.param1 == 1u);
                if (flush_in) {
                    ni = p->in_q_len;
                    memcpy(fl_in, p->in_q, ni * sizeof(fl_in[0]));
                    p->in_q_len = 0u;
                    for (size_t i = 0u; i < ni; i++) {
                        if (fl_in[i]->is_dyn_handle) release_dyn_slot_fd_locked(fl_in[i]);
                    }
                }
                if (flush_out) {
                    no = p->out_q_len;
                    memcpy(fl_out, p->out_q, no * sizeof(fl_out[0]));
                    p->out_q_len = 0u;
                    if (p->ext_pool_active) {
                        for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
                            struct omx_buf_slot *bsl = &p->bufs[i];
                            if (bsl->in_use && bsl->port_idx == 1u &&
                                bsl->ext_registered && bsl->ext_pool_gen == p->cur_pool_gen) {
                                bsl->ext_borrowed = 1;
                            }
                        }
                    }
                }
                dijun_vpu_sw_dec_ctx_reset(&p->local_sw_dec);
                p->local_sw_h264.has_ref = 0;
                p->local_sw_h264.frame_num = 0u;
                p->sw_frame_idx = 0u;
                p->enc_codeccfg_emitted = 0;
                if (flush_out) {
                    enc_clear_pending_locked(p, 0);
                    reset_reported_crop_locked(p);
                }
                p->force_idr_pending = 1u;
                p->draining_eos = 0;
                p->poll_more_out = 0;
                reset_ext_dpb_floor_locked(p);
                p->port1_reconfig_pending = 0;
                p->port1_reconfig_priming = 0;
                p->port_disabling[0] = 0;
                p->port_disabling[1] = 0;
                p->port_enabling[0] = 0;
                p->port_enabling[1] = 0;
                p->hw_fatal_err = OMX_ErrorNone;
                pthread_cond_signal(&p->cv);
                p->hw_error_emitted = 0;
                p->rpu_head = 0u;
                p->rpu_count = 0u;
                p->dyn_hdr_rpu_pending = 0u;
                p->dyn_hdr_rpu_len = 0u;
                p->codec_cfg_pending = (p->codec_cfg_len > 0u) ? 1 : 0;
                /* #7C-2: Idempotent Flush in OMX_StateLoaded / OMX_StateIdle ("configured"):
                 * only invoke IPC flush when a live session exists outside OMX_StateLoaded. */
                if (p->state != OMX_StateLoaded && p->cli_connected && p->vpu_session_id != 0u) {
                    pthread_mutex_lock(&p->cli_mu);
                    (void)dijun_vpu_client_flush_session(&p->cli, p->vpu_session_id, cmd.param1);
                    pthread_mutex_unlock(&p->cli_mu);
                }
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                prepare_flushed_slots_locked(fl_in, ni, fl_out, no, 1);
                pthread_mutex_unlock(&p->mu);

                for (size_t i = 0u; i < ni; i++) {
                    if (cbs.EmptyBufferDone) cbs.EmptyBufferDone(&p->comp, app, &fl_in[i]->hdr);
                }
                for (size_t i = 0u; i < no; i++) {
                    if (cbs.FillBufferDone) cbs.FillBufferDone(&p->comp, app, &fl_out[i]->hdr);
                }
                finish_flushed_slots_cb(p, fl_in, ni, fl_out, no);
                if (cbs.EventHandler) {
                    if (cmd.param1 == OMX_ALL) {
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete, OMX_CommandFlush, 0u, NULL);
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete, OMX_CommandFlush, 1u, NULL);
                    } else {
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete, OMX_CommandFlush, cmd.param1, NULL);
                    }
                }
                continue;
            } else if (cmd.kind == TASK_CMD_PORT_DIS) {
                reset_ext_dpb_floor_locked(p);
                struct omx_buf_slot *fl_in[MAX_OMX_BUFFERS];
                struct omx_buf_slot *fl_out[MAX_OMX_BUFFERS];
                size_t ni = 0u, no = 0u;
                if (cmd.param1 == OMX_ALL || cmd.param1 == 0u) {
                    ni = p->in_q_len;
                    memcpy(fl_in, p->in_q, ni * sizeof(fl_in[0]));
                    p->in_q_len = 0u;
                    p->port_enabling[0] = 0;
                    for (size_t i = 0u; i < ni; i++) {
                        if (fl_in[i]->is_dyn_handle) release_dyn_slot_fd_locked(fl_in[i]);
                    }
                }
                if (cmd.param1 == OMX_ALL || cmd.param1 == 1u) {
                    no = p->out_q_len;
                    memcpy(fl_out, p->out_q, no * sizeof(fl_out[0]));
                    p->out_q_len = 0u;
                    enc_clear_pending_locked(p, 0);
                    reset_reported_crop_locked(p);
                    p->port_enabling[1] = 0;
                    p->port1_reconfig_priming = 0;
                    p->poll_more_out = 0;
                    if (p->ext_pool_active && p->cli_connected && p->vpu_session_id != 0u) {
                        struct dijun_vpu_unreg_pool_resp uresp;
                        memset(&uresp, 0, sizeof(uresp));
                        pthread_mutex_lock(&p->cli_mu);
                        int urc = dijun_vpu_client_unreg_out_pool(&p->cli, p->vpu_session_id,
                                                                  p->cur_pool_gen, &uresp);
                        pthread_mutex_unlock(&p->cli_mu);
                        if (urc == 0) {
                            p->cur_pool_gen = (uresp.active_pool_gen > p->cur_pool_gen)
                                                  ? uresp.active_pool_gen
                                                  : (p->cur_pool_gen + 1u);
                        } else {
                            p->cur_pool_gen++;
                        }
                        reset_ext_pool_slot_flags_locked(p);
                    }
                }
                int emit_dis[2] = { 0, 0 };
                for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                    if (cmd.param1 != OMX_ALL && cmd.param1 != pidx) continue;
                    if (count_port_bufs_locked(p, pidx) == 0u) {
                        p->port_disabling[pidx] = 0;
                        p->port[pidx].bPopulated = 0u;
                        emit_dis[pidx] = 1;
                    } else {
                        p->port_disabling[pidx] = 1;
                    }
                }
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                prepare_flushed_slots_locked(fl_in, ni, fl_out, no, 0);
                pthread_mutex_unlock(&p->mu);
                for (size_t i = 0u; i < ni; i++) {
                    if (cbs.EmptyBufferDone) cbs.EmptyBufferDone(&p->comp, app, &fl_in[i]->hdr);
                }
                for (size_t i = 0u; i < no; i++) {
                    if (cbs.FillBufferDone) cbs.FillBufferDone(&p->comp, app, &fl_out[i]->hdr);
                }
                finish_flushed_slots_cb(p, fl_in, ni, fl_out, no);
                if (cbs.EventHandler) {
                    if (emit_dis[0]) {
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                         OMX_CommandPortDisable, 0u, NULL);
                    }
                    if (emit_dis[1]) {
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                         OMX_CommandPortDisable, 1u, NULL);
                    }
                }
                continue;
            } else if (cmd.kind == TASK_CMD_PORT_EN) {
                int emit_en[2] = { 0, 0 };
                for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                    if (cmd.param1 != OMX_ALL && cmd.param1 != pidx) continue;
                    p->port_disabling[pidx] = 0;
                    uint32_t need = p->port[pidx].nBufferCountActual;
                    uint32_t have = count_port_bufs_locked(p, pidx);
                    if (need > 0u && have >= need) {
                        finish_port_enable_locked(p, pidx);
                        emit_en[pidx] = 1;
                    } else {
                        p->port_enabling[pidx] = 1;
                        p->port[pidx].bPopulated = 0u;
                    }
                }
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                pthread_mutex_unlock(&p->mu);
                if (cbs.EventHandler) {
                    if (emit_en[0]) {
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                         OMX_CommandPortEnable, 0u, NULL);
                    }
                    if (emit_en[1]) {
                        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                         OMX_CommandPortEnable, 1u, NULL);
                    }
                }
                continue;
            }

            OMX_CALLBACKTYPE cbs = p->cbs;
            OMX_PTR app = p->app_data;
            pthread_mutex_unlock(&p->mu);
            if (cbs.EventHandler) {
                cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                                 OMX_CommandStateSet, cmd.param1, NULL);
            }
            continue;
        }

        /* R3.2-F3: New-pool priming gate after PortEnable(1): register full pool once before replaying AU0 */
        if (p->state == OMX_StateExecuting && worker_priming_ready_locked(p)) {
            if (p->ext_pool_active && p->out_q_len > 0u) {
                int s_rc = sync_ext_out_pool_locked(p);
                if (s_rc != 0) {
                    OMX_U32 omx_err = map_vpu_rc_to_omx_err(s_rc);
                    p->hw_fatal_err = omx_err;
                    p->port1_reconfig_priming = 0;
                    p->port1_reconfig_pending = 0;
                    p->draining_eos = 0;
                    p->poll_more_out = 0;
                    int emit_err = !p->hw_error_emitted;
                    p->hw_error_emitted = 1;
                    OMX_CALLBACKTYPE cbs = p->cbs;
                    OMX_PTR app = p->app_data;
                    pthread_mutex_unlock(&p->mu);
                    if (emit_err && cbs.EventHandler) {
                        cbs.EventHandler(&p->comp, app, OMX_EventError, omx_err, 0u, NULL);
                    }
                    continue;
                }
            }
            p->port1_reconfig_priming = 0;
            p->port1_reconfig_pending = 0;
            if (p->ext_pool_active && !p->desc.is_encoder) {
                p->poll_more_out = 1;
            }
            pthread_mutex_unlock(&p->mu);
            continue;
        }

        /* R3.3-0C: In hw_fatal_err state, immediately drain queued in_q with EmptyBufferDone and ZERO IPC! */
        if (p->hw_fatal_err != OMX_ErrorNone && p->in_q_len > 0u) {
            struct omx_buf_slot *in_sl = p->in_q[0];
            memmove(&p->in_q[0], &p->in_q[1], (p->in_q_len - 1u) * sizeof(in_sl));
            p->in_q_len--;
            if (in_sl->is_dyn_handle) release_dyn_slot_fd_locked(in_sl);
            in_sl->hdr.nFilledLen = 0u;
            slot_inflight_begin_locked(in_sl);
            OMX_CALLBACKTYPE cbs = p->cbs;
            OMX_PTR app = p->app_data;
            pthread_mutex_unlock(&p->mu);
            if (cbs.EmptyBufferDone) {
                cbs.EmptyBufferDone(&p->comp, app, &in_sl->hdr);
            }
            slot_inflight_end(p, in_sl);
            continue;
        }

        /* Standalone CODECCONFIG (SPS/PPS/VPS or AV1 OBU_SEQUENCE_HEADER) */
        if (p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
            !p->port1_reconfig_pending && !p->ext_miss_wait &&
            worker_front_is_standalone_codeccfg_locked(p)) {
            struct omx_buf_slot *in_sl = p->in_q[0];
            size_t flen = in_sl->hdr.nFilledLen;
            size_t foff = in_sl->hdr.nOffset;
            const uint8_t *cptr = in_sl->is_fd ? NULL : in_sl->hdr.pBuffer;
            if (!cptr && in_sl->is_fd && flen > 0u &&
                map_slot_prot(in_sl, foff + flen, PROT_READ) == 0) {
                cptr = in_sl->mapped;
            }
            int has_vcl = (cptr && flen > 0u)
                              ? bs_has_vcl_unit(p->desc.codec_type, cptr + foff, flen)
                              : 0;
            if (!has_vcl) {
                memmove(&p->in_q[0], &p->in_q[1], (p->in_q_len - 1u) * sizeof(in_sl));
                p->in_q_len--;
                slot_inflight_begin_locked(in_sl);
                uint32_t cur_w = p->port[1].video.nFrameWidth;
                uint32_t cur_h = p->port[1].video.nFrameHeight;
                uint32_t cur_fmt = omx_to_dijun_fmt(p->port[1].video.eColorFormat);
                uint32_t pw = cur_w, ph = cur_h;
                int emit_port_changed = 0;

                if (cptr && flen > 0u) {
                    int has_sc = 0;
                    for (size_t si = 0u; si + 2u < flen; si++) {
                        if (cptr[foff + si] == 0x00u && cptr[foff + si + 1u] == 0x00u &&
                            (cptr[foff + si + 2u] == 0x01u ||
                             (si + 3u < flen && cptr[foff + si + 2u] == 0x00u &&
                              cptr[foff + si + 3u] == 0x01u))) {
                            has_sc = 1;
                            break;
                        }
                    }
                    int is_raw_avcc_hvcc = ((p->desc.codec_type == DIJUN_VPU_CODEC_AVC ||
                                             p->desc.codec_type == DIJUN_VPU_CODEC_HEVC) &&
                                            cptr[foff] == 0x01u && !has_sc) ? 1 : 0;
                    if (!is_raw_avcc_hvcc && flen <= sizeof(p->codec_cfg_buf)) {
                        if (!p->codec_cfg_pending ||
                            p->codec_cfg_len + flen > sizeof(p->codec_cfg_buf)) {
                            memcpy(p->codec_cfg_buf, cptr + foff, flen);
                            p->codec_cfg_len = flen;
                        } else if (!(p->codec_cfg_len == flen &&
                                     memcmp(p->codec_cfg_buf, cptr + foff, flen) == 0)) {
                            memcpy(p->codec_cfg_buf + p->codec_cfg_len, cptr + foff, flen);
                            p->codec_cfg_len += flen;
                        }
                        p->codec_cfg_pending = 1;
                    } else if (is_raw_avcc_hvcc) {
                        /* R3.3-0B: Server expands avcC/hvcC into Annex-B hdr_cache; never prepend raw box */
                        p->codec_cfg_len = 0u;
                        p->codec_cfg_pending = 0;
                    }
                    if (!is_raw_avcc_hvcc && p->desc.codec_type != DIJUN_VPU_CODEC_AV1) {
                        size_t dummy_b = 0u;
                        int hdrs_only = 0;
                        (void)dijun_sw_decode_annexb_ctx(&p->local_sw_dec, p->desc.codec_type,
                                                         cptr + foff, flen, cur_w, cur_h,
                                                         DIJUN_VPU_FMT_NV12, 0u, 0u,
                                                         NULL, 0u, &pw, &ph, &dummy_b, &hdrs_only);
                    }
                    OMX_U32 cfg_err = OMX_ErrorNone;
                    int has_cresp2 = 0;
                    struct dijun_vpu_process_resp_v2 cresp2;
                    memset(&cresp2, 0, sizeof(cresp2));
                    if (!p->desc.is_encoder && (!p->cli_connected || p->vpu_session_id == 0u)) {
                        cfg_err = ensure_vpu_session_locked(p);
                    }
                    if (cfg_err == OMX_ErrorNone && p->cli_connected && p->vpu_session_id != 0u &&
                        ensure_stage_in_locked(p, flen) == 0) {
                        int cfg_in_fd = in_sl->owned_fd;
                        uint32_t cfg_in_off = (uint32_t)foff;
                        if (cfg_in_fd < 0) {
                            dijun_vpu_dmabuf_sync(p->stage_in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                            memcpy(p->stage_in_map, cptr + foff, flen);
                            dijun_vpu_dmabuf_sync(p->stage_in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                            cfg_in_fd = p->stage_in_fd;
                            cfg_in_off = 0u;
                        }
                        struct dijun_vpu_process_req_v2 cr2;
                        memset(&cr2, 0, sizeof(cr2));
                        cr2.session_id = p->vpu_session_id;
                        cr2.in_bytes_used = (uint32_t)flen;
                        cr2.in_offset = cfg_in_off;
                        cr2.out_capacity = 4096u;
                        cr2.flags = DIJUN_VPU_FLAG_CODECCFG;
                        cr2.width = p->port[1].video.nFrameWidth;
                        cr2.height = p->port[1].video.nFrameHeight;
                        cr2.timestamp_us = in_sl->hdr.nTimeStamp;

                        int crc = 0;
                        int v2_sup = p->bridge_v2_supported;
                        int ext_act = p->ext_pool_active;
                        int stg_fd = p->stage_in_fd;
                        pthread_mutex_unlock(&p->mu);

                        pthread_mutex_lock(&p->cli_mu);
                        if (v2_sup) {
                            crc = dijun_vpu_client_process_frame_v2(&p->cli, &cr2, cfg_in_fd,
                                                                    ext_act ? -1 : stg_fd,
                                                                    &cresp2, NULL, 0u);
                        } else {
                            struct dijun_vpu_process_req cr1;
                            memcpy(&cr1, &cr2, sizeof(cr1));
                            struct dijun_vpu_process_resp cresp1;
                            crc = dijun_vpu_client_process_frame(&p->cli, &cr1, cfg_in_fd,
                                                                 stg_fd, &cresp1);
                            if (crc == 0) memcpy(&cresp2, &cresp1, sizeof(cresp1));
                        }
                        pthread_mutex_unlock(&p->cli_mu);

                        pthread_mutex_lock(&p->mu);
                        if (crc == 0) {
                            has_cresp2 = 1;
                            p->last_dec_resp = cresp2;
                            p->last_frame_wire_flags = cresp2.out_flags;
                            if (cresp2.out_width >= 16u && cresp2.out_height >= 16u) {
                                pw = cresp2.out_width;
                                ph = cresp2.out_height;
                            }
                        } else if (!p->desc.is_encoder) {
                            cfg_err = map_vpu_rc_to_omx_err(crc);
                            if (vpu_rc_is_transport_err(crc)) close_vpu_session_locked(p);
                        }
                    }
                    /* R3.3-G1: Sync P010 color format & RES_CHANGED on standalone CODECCONFIG and gate
                     * Port 1 reconfig ONLY when Port 1 is enabled and already owns an old pool/buffers! */
                    if (cfg_err == OMX_ErrorNone) {
                        int cfg_dim_chg = (pw >= 16u && ph >= 16u && (pw != cur_w || ph != cur_h)) ? 1 : 0;
                        int cfg_fmt_chg = (has_cresp2 &&
                                           dijun_vpu_fmt_is_p010(cresp2.out_color_format) &&
                                           !dijun_vpu_fmt_is_p010(cur_fmt)) ? 1 : 0;
                        int cfg_res_chg = (cfg_dim_chg ||
                                           (has_cresp2 &&
                                            (cresp2.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u)) ? 1 : 0;
                        if (cfg_res_chg || cfg_fmt_chg) {
                            apply_res_chg_port1_hints_locked(p, has_cresp2 ? &cresp2 : NULL, pw, ph);
                            reset_ext_dpb_floor_locked(p);
                            if (p->port[1].bEnabled && count_port_bufs_locked(p, 1u) > 0u) {
                                p->port1_reconfig_pending = 1;
                                p->port1_reconfig_priming = 0;
                                p->poll_more_out = 0;
                                p->ext_miss_wait = 0;
                            }
                            emit_port_changed = 1;
                        }
                    }
                    if (cfg_err != OMX_ErrorNone && !p->desc.is_encoder) {
                        p->hw_fatal_err = cfg_err;
                        int emit_err = !p->hw_error_emitted;
                        p->hw_error_emitted = 1;
                        OMX_CALLBACKTYPE cbs = p->cbs;
                        OMX_PTR app = p->app_data;
                        pthread_mutex_unlock(&p->mu);
                        if (emit_err && cbs.EventHandler) {
                            cbs.EventHandler(&p->comp, app, OMX_EventError, cfg_err, 0u, NULL);
                        }
                        if (cbs.EmptyBufferDone) {
                            cbs.EmptyBufferDone(&p->comp, app, &in_sl->hdr);
                        }
                        slot_inflight_end(p, in_sl);
                        continue;
                    }
                }
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                pthread_mutex_unlock(&p->mu);
                if (cbs.EmptyBufferDone) {
                    cbs.EmptyBufferDone(&p->comp, app, &in_sl->hdr);
                }
                slot_inflight_end(p, in_sl);
                if (emit_port_changed && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventPortSettingsChanged,
                                     1u, OMX_IndexParamPortDefinition, NULL);
                }
                continue;
            }
            if (p->out_q_len == 0u || !p->port[1].bEnabled) {
                pthread_cond_wait(&p->cv, &p->mu);
                pthread_mutex_unlock(&p->mu);
                continue;
            }
        }

        /* R3.4-P0-2: High-priority external pool sync/return fast path.
         * Immediately sends OP_RETURN_OUT_BUF / OP_REG_OUT_BUF even when in_q_len == 0
         * or ext_miss_wait == 1 so VC8000D DPB reclaims buffers in <1ms. */
        if (p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
            worker_has_pending_ext_return_locked(p)) {
            int s_rc = sync_ext_out_pool_locked(p);
            if (s_rc != 0) {
                if (vpu_rc_is_transport_err(s_rc)) {
                    close_vpu_session_locked(p);
                }
                OMX_U32 omx_err = map_vpu_rc_to_omx_err(s_rc);
                p->hw_fatal_err = omx_err;
                p->draining_eos = 0;
                p->poll_more_out = 0;
                p->ext_miss_wait = 0;
                int emit_err = !p->hw_error_emitted;
                p->hw_error_emitted = 1;
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                pthread_mutex_unlock(&p->mu);
                if (emit_err && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventError, omx_err, 0u, NULL);
                }
                continue;
            }
            if (p->ext_miss_wait && p->ext_ret_seq != p->ext_miss_ret_seq) {
                p->ext_miss_wait = 0;
            }
            pthread_mutex_unlock(&p->mu);
            continue;
        }

        /* Standalone pending VCL/IDR delivery after split CODECCONFIG emission */
        if (p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
            p->port[1].bEnabled && !p->port1_reconfig_pending &&
            p->enc_pending_valid && p->out_q_len > 0u) {
            struct omx_buf_slot *pend_sl = p->out_q[0];
            size_t plen = p->enc_pending_len;
            int64_t ppts = p->enc_pending_pts;
            uint32_t pflags = p->enc_pending_flags;
            if (plen > (size_t)pend_sl->hdr.nAllocLen) {
                p->hw_fatal_err = OMX_ErrorInsufficientResources;
                enc_clear_pending_locked(p, 0);
                int emit_err = !p->hw_error_emitted;
                p->hw_error_emitted = 1;
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                pthread_mutex_unlock(&p->mu);
                if (emit_err && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventError,
                                     OMX_ErrorInsufficientResources, 0u, NULL);
                }
                continue;
            }
            memmove(&p->out_q[0], &p->out_q[1], (p->out_q_len - 1u) * sizeof(pend_sl));
            p->out_q_len--;
            slot_inflight_begin_locked(pend_sl);
            int copy_ok = 1;
            if (plen > 0u && p->enc_pending_buf) {
                if (!pend_sl->is_fd && !pend_sl->has_alloc_bh && pend_sl->hdr.pBuffer) {
                    memcpy(pend_sl->hdr.pBuffer, p->enc_pending_buf, plen);
                }
                if (pend_sl->is_fd || pend_sl->has_alloc_bh || pend_sl->owned_fd >= 0) {
                    if (pend_sl->owned_fd >= 0 && map_slot_rw(pend_sl, plen) == 0 &&
                        pend_sl->mapped && plen <= pend_sl->map_len) {
                        dijun_vpu_dmabuf_sync(pend_sl->owned_fd,
                                              DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                        memcpy(pend_sl->mapped, p->enc_pending_buf, plen);
                        dijun_vpu_dmabuf_sync(pend_sl->owned_fd,
                                              DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                    } else if (pend_sl->is_fd || pend_sl->has_alloc_bh) {
                        copy_ok = 0;
                    }
                }
            }
            enc_clear_pending_locked(p, 0);
            if (!copy_ok) {
                p->hw_fatal_err = OMX_ErrorHardware;
                int emit_err = !p->hw_error_emitted;
                p->hw_error_emitted = 1;
                pend_sl->hdr.nOffset = 0u;
                pend_sl->hdr.nFilledLen = 0u;
                pend_sl->hdr.nTimeStamp = ppts;
                pend_sl->hdr.nFlags = 0u;
                pend_sl->hdr.pAppPrivate = NULL;
                OMX_CALLBACKTYPE cbs = p->cbs;
                OMX_PTR app = p->app_data;
                pthread_mutex_unlock(&p->mu);
                if (emit_err && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventError, OMX_ErrorHardware, 0u, NULL);
                }
                if (cbs.FillBufferDone) {
                    cbs.FillBufferDone(&p->comp, app, &pend_sl->hdr);
                }
                slot_inflight_end(p, pend_sl);
                continue;
            }
            pend_sl->hdr.nOffset = 0u;
            pend_sl->hdr.nFilledLen = (OMX_U32)plen;
            pend_sl->hdr.nTimeStamp = ppts;
            pend_sl->hdr.nFlags = pflags;
            pend_sl->hdr.pAppPrivate = NULL;
            OMX_CALLBACKTYPE cbs = p->cbs;
            OMX_PTR app = p->app_data;
            pthread_mutex_unlock(&p->mu);
            if (cbs.FillBufferDone) {
                cbs.FillBufferDone(&p->comp, app, &pend_sl->hdr);
            }
            slot_inflight_end(p, pend_sl);
            continue;
        }

        /* Async buffered DPB drain / multi-output poll branch */
        if (p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
            p->port[1].bEnabled && !p->port1_reconfig_pending &&
            !p->enc_pending_valid && (p->draining_eos || p->poll_more_out) && p->out_q_len > 0u) {
            if (p->ext_pool_active) {
                int s_rc = sync_ext_out_pool_locked(p);
                if (s_rc != 0) {
                    OMX_U32 omx_err = map_vpu_rc_to_omx_err(s_rc);
                    p->hw_fatal_err = omx_err;
                    p->draining_eos = 0;
                    p->poll_more_out = 0;
                    int emit_err = !p->hw_error_emitted;
                    p->hw_error_emitted = 1;
                    OMX_CALLBACKTYPE cbs = p->cbs;
                    OMX_PTR app = p->app_data;
                    pthread_mutex_unlock(&p->mu);
                    if (emit_err && cbs.EventHandler) {
                        cbs.EventHandler(&p->comp, app, OMX_EventError, omx_err, 0u, NULL);
                    }
                    continue;
                }
            }

            int was_draining = p->draining_eos;
            int64_t pending_ts = p->eos_pending_ts;
            uint32_t cur_w = p->port[1].video.nFrameWidth;
            uint32_t cur_h = p->port[1].video.nFrameHeight;
            uint32_t dij_fmt = omx_to_dijun_fmt(p->port[1].video.eColorFormat);
            uint32_t hint_stride = dijun_vpu_aligned_stride_bytes(cur_w, dij_fmt);

            struct omx_buf_slot *head_sl = p->out_q[0];
            struct omx_buf_slot *pinned_head = NULL;
            if (!p->ext_pool_active) {
                memmove(&p->out_q[0], &p->out_q[1], (p->out_q_len - 1u) * sizeof(head_sl));
                p->out_q_len--;
                pinned_head = head_sl;
                slot_inflight_begin_locked(pinned_head);
                if (head_sl->is_handle_buf) {
                    if (head_sl->bh_format == OHOS_PIXEL_FMT_YCBCR_420_SP) dij_fmt = DIJUN_VPU_FMT_NV12;
                    else if (head_sl->bh_format == OHOS_PIXEL_FMT_YCRCB_420_SP) dij_fmt = DIJUN_VPU_FMT_NV21;
                    else if (head_sl->bh_format == OHOS_PIXEL_FMT_YCBCR_P010 ||
                             head_sl->bh_format == OHOS_PIXEL_FMT_YCRCB_P010) dij_fmt = DIJUN_VPU_FMT_P010;
                    uint32_t min_rb = cur_w * ((dij_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u);
                    if (head_sl->bh_stride >= min_rb) hint_stride = head_sl->bh_stride;
                }
                if (!head_sl->is_fd && head_sl->owned_fd < 0) {
                    uint32_t need = head_sl->hdr.nAllocLen ? head_sl->hdr.nAllocLen : 65536u;
                    int sfd = -1;
                    if (dijun_vpu_alloc_dmabuf_with_ops(NULL, need, &sfd, NULL) == 0) {
                        head_sl->owned_fd = sfd;
                        head_sl->fd_is_shadow = 1;
                    }
                }
            }

            struct dijun_vpu_process_resp_v2 dresp;
            uint8_t rpu_tmp[DIJUN_VPU_MAX_RPU_BYTES];
            memset(&dresp, 0, sizeof(dresp));
            int drc = -ENOTCONN;

            if (p->cli_connected && !p->desc.is_encoder && p->vpu_session_id != 0u &&
                (p->ext_pool_active || head_sl->owned_fd >= 0)) {
                struct dijun_vpu_process_req_v2 dr2;
                memset(&dr2, 0, sizeof(dr2));
                dr2.session_id = p->vpu_session_id;
                dr2.out_capacity = p->ext_pool_active ? 0u : head_sl->hdr.nAllocLen;
                dr2.flags = was_draining ? DIJUN_VPU_FLAG_EOS : 0u;
                dr2.width = cur_w;
                dr2.height = cur_h;
                dr2.reserved = 0x80000000u | ((dij_fmt & 0x7Fu) << 24) | (hint_stride & 0x00FFFFFFu);
                dr2.timestamp_us = pending_ts;

                int v2_sup = p->bridge_v2_supported;
                int ext_act = p->ext_pool_active;
                int h_fd = head_sl->owned_fd;
                pthread_mutex_unlock(&p->mu);

                pthread_mutex_lock(&p->cli_mu);
                if (v2_sup) {
                    drc = dijun_vpu_client_drain_eos_v2(&p->cli, &dr2,
                                                        ext_act ? -1 : h_fd,
                                                        &dresp, rpu_tmp, sizeof(rpu_tmp));
                } else {
                    struct dijun_vpu_process_req dr1;
                    memcpy(&dr1, &dr2, sizeof(dr1));
                    struct dijun_vpu_process_resp dresp1;
                    drc = dijun_vpu_client_drain_eos(&p->cli, &dr1, h_fd, &dresp1);
                    if (drc == 0) memcpy(&dresp, &dresp1, sizeof(dresp1));
                }
                pthread_mutex_unlock(&p->cli_mu);

                pthread_mutex_lock(&p->mu);
                if (drc == 0) {
                    p->last_frame_wire_flags = dresp.out_flags;
                    p->last_dec_resp = dresp;
                    p->last_hdr_meta_len = 0u;
                    if (dresp.rpu_len > 0u) {
                        if ((dresp.out_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) != 0u) {
                            push_rpu_fifo_locked(p, dresp.timestamp_us, rpu_tmp, dresp.rpu_len);
                        }
                        if (dresp.rpu_len <= sizeof(p->last_hdr_meta_buf)) {
                            memcpy(p->last_hdr_meta_buf, rpu_tmp, dresp.rpu_len);
                            p->last_hdr_meta_len = dresp.rpu_len;
                        }
                    }
                    sync_dec_port1_layout_locked(p, &dresp, 1);
                } else if (vpu_rc_is_transport_err(drc)) {
                    close_vpu_session_locked(p);
                }
            }
            OMX_CALLBACKTYPE cbs = p->cbs;
            OMX_PTR app = p->app_data;

            if (drc != 0 && !p->desc.is_encoder) {
                OMX_U32 omx_err = map_vpu_rc_to_omx_err(drc);
                p->hw_fatal_err = omx_err;
                p->draining_eos = 0;
                p->poll_more_out = 0;
                int emit_err = !p->hw_error_emitted;
                p->hw_error_emitted = 1;
                if (!p->ext_pool_active && p->out_q_len < MAX_OMX_BUFFERS) {
                    memmove(&p->out_q[1], &p->out_q[0], p->out_q_len * sizeof(head_sl));
                    p->out_q[0] = head_sl;
                    p->out_q_len++;
                }
                slot_inflight_end_locked(p, pinned_head);
                pthread_mutex_unlock(&p->mu);
                if (emit_err && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventError, omx_err, 0u, NULL);
                }
                continue;
            }

            if (drc == 0 && dresp.out_bytes_written > 0u) {
                struct omx_buf_slot *emit_sl = p->ext_pool_active
                                                   ? pop_ext_slot_from_out_q_locked(p, dresp.out_buf_id)
                                                   : head_sl;
                if (emit_sl) {
                    if (emit_sl != pinned_head) {
                        slot_inflight_begin_locked(emit_sl);
                    }
                    if (dresp.out_slice_height < dresp.out_height &&
                        p->port[1].video.nSliceHeight >= dresp.out_height) {
                        dresp.out_slice_height = p->port[1].video.nSliceHeight;
                    }
                    uint32_t flen = p->ext_pool_active
                                        ? compute_ext_slot_filled_bytes(emit_sl, &dresp)
                                        : dresp.out_bytes_written;
                    if (emit_sl->is_handle_buf && emit_sl->owned_fd > 2) {
                        write_dec_out_dmta_v4_slot_locked(emit_sl, &dresp,
                                                          p->last_hdr_meta_buf, p->last_hdr_meta_len);
                    }
                    if (!emit_sl->is_fd && !emit_sl->has_alloc_bh && emit_sl->hdr.pBuffer &&
                        emit_sl->mapped != emit_sl->hdr.pBuffer &&
                        map_slot_rw(emit_sl, flen) == 0 && flen <= emit_sl->hdr.nAllocLen) {
                        dijun_vpu_dmabuf_sync(emit_sl->owned_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                        memcpy(emit_sl->hdr.pBuffer, emit_sl->mapped, flen);
                        dijun_vpu_dmabuf_sync(emit_sl->owned_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                    }
                    int got_eos = (dresp.out_flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;
                    int has_more = (dresp.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) ? 1 : 0;
                    int attach_eos = (p->desc.is_encoder && got_eos) ? 1 : 0;
                    if (!p->desc.is_encoder) {
                        /* R3.1-F3: Decoder frame buffer NEVER carries OMX_BUFFERFLAG_EOS;
                         * keep draining_eos=1 so the next iteration emits standalone empty EOS. */
                        if (got_eos || was_draining) {
                            p->draining_eos = 1;
                            p->poll_more_out = 0;
                            reset_ext_dpb_floor_locked(p);
                        } else {
                            p->poll_more_out = has_more;
                        }
                    } else if (got_eos) {
                        p->draining_eos = 0;
                        p->poll_more_out = 0;
                    } else {
                        p->poll_more_out = has_more;
                    }
                    emit_sl->hdr.nOffset = 0u;
                    emit_sl->hdr.nFilledLen = flen;
                    emit_sl->hdr.nTimeStamp = dresp.timestamp_us;
                    emit_sl->hdr.nFlags = ((dresp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) ? OMX_BUFFERFLAG_SYNCFRAME : 0u) |
                                          (attach_eos ? OMX_BUFFERFLAG_EOS : 0u);
                    emit_sl->hdr.pAppPrivate = NULL;
                    int fire_drain_crop = 0;
                    if (!p->desc.is_encoder && p->ext_pool_active &&
                        (dresp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) == 0u &&
                        dresp.out_width >= 16u && dresp.out_height >= 16u &&
                        dresp.out_width <= cur_w && dresp.out_height <= cur_h &&
                        (cur_w - dresp.out_width) < 16u && (cur_h - dresp.out_height) < 16u &&
                        (dresp.out_width != cur_w || dresp.out_height != cur_h || p->crop_reported_valid)) {
                        fire_drain_crop = omx_record_sub16_crop_event_locked(
                            p, &dresp, dresp.out_width, dresp.out_height);
                    }
                    pthread_mutex_unlock(&p->mu);
                    if (cbs.FillBufferDone) {
                        cbs.FillBufferDone(&p->comp, app, &emit_sl->hdr);
                    }
                    slot_inflight_end(p, emit_sl);
                    if (fire_drain_crop && cbs.EventHandler) {
                        cbs.EventHandler(&p->comp, app, OMX_EventPortSettingsChanged,
                                         1u, OMX_IndexConfigCommonOutputCropAlt, NULL);
                    }
                    continue;
                } else if (p->ext_pool_active && dresp.out_buf_id != 0u) {
                    /* R3.3-G2: Never fabricate FillBufferDone on mismatched out_q[0]; return orphan HW slot! */
                    uint32_t orphan_gen = dresp.out_pool_gen;
                    uint32_t orphan_bid = dresp.out_buf_id;
                    uint32_t orphan_sid = p->vpu_session_id;
                    int orphan_cli = p->cli_connected;
                    int has_more = (dresp.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) ? 1 : 0;
                    if (was_draining) {
                        p->draining_eos = 1;
                        p->poll_more_out = 0;
                        reset_ext_dpb_floor_locked(p);
                    } else {
                        p->poll_more_out = has_more;
                    }
                    slot_inflight_end_locked(p, pinned_head);
                    pthread_mutex_unlock(&p->mu);
                    if (orphan_cli && orphan_sid != 0u) {
                        pthread_mutex_lock(&p->cli_mu);
                        (void)dijun_vpu_client_return_out_buf(&p->cli, orphan_sid,
                                                              orphan_gen, orphan_bid);
                        pthread_mutex_unlock(&p->cli_mu);
                    }
                    continue;
                }
            }

            if (drc == 0 && (dresp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u) {
                p->port1_reconfig_pending = 1; /* R3.2: Pause in_q & drain until Port 1 reconfig + priming completes */
                p->port1_reconfig_priming = 0;
                p->poll_more_out = 0; /* Do NOT poll before PortDisable -> FreeBuffer -> PortEnable -> FTB priming */
                p->ext_miss_wait = 0;
                reset_ext_dpb_floor_locked(p);
                apply_res_chg_port1_hints_locked(p, &dresp, dresp.out_width, dresp.out_height);
                if (!p->ext_pool_active && p->out_q_len < MAX_OMX_BUFFERS) {
                    memmove(&p->out_q[1], &p->out_q[0], p->out_q_len * sizeof(head_sl));
                    p->out_q[0] = head_sl;
                    p->out_q_len++;
                }
                slot_inflight_end_locked(p, pinned_head);
                pthread_mutex_unlock(&p->mu);
                if (cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventPortSettingsChanged,
                                     1u, OMX_IndexParamPortDefinition, NULL);
                }
                continue;
            }

            if (was_draining) {
                struct omx_buf_slot *eos_sl = head_sl;
                if (p->ext_pool_active) {
                    if (p->out_q_len == 0u) {
                        slot_inflight_end_locked(p, pinned_head);
                        pthread_mutex_unlock(&p->mu);
                        continue;
                    }
                    eos_sl = p->out_q[0];
                    memmove(&p->out_q[0], &p->out_q[1], (p->out_q_len - 1u) * sizeof(eos_sl));
                    p->out_q_len--;
                }
                if (eos_sl != pinned_head) {
                    slot_inflight_begin_locked(eos_sl);
                }
                p->draining_eos = 0;
                p->poll_more_out = 0;
                eos_sl->hdr.nOffset = 0u;
                eos_sl->hdr.nFilledLen = 0u;
                eos_sl->hdr.nTimeStamp = pending_ts;
                eos_sl->hdr.nFlags = OMX_BUFFERFLAG_EOS;
                eos_sl->hdr.pAppPrivate = NULL;
                pthread_mutex_unlock(&p->mu);
                if (cbs.FillBufferDone) {
                    cbs.FillBufferDone(&p->comp, app, &eos_sl->hdr);
                }
                slot_inflight_end(p, eos_sl);
                continue;
            }

            p->poll_more_out = 0;
            if (!p->ext_pool_active && p->out_q_len < MAX_OMX_BUFFERS) {
                memmove(&p->out_q[1], &p->out_q[0], p->out_q_len * sizeof(head_sl));
                p->out_q[0] = head_sl;
                p->out_q_len++;
            }
            slot_inflight_end_locked(p, pinned_head);
            pthread_mutex_unlock(&p->mu);
            continue;
        }

        if (p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone &&
            p->port[1].bEnabled && !p->port1_reconfig_pending &&
            !p->enc_pending_valid && !p->ext_miss_wait && p->in_q_len > 0u && p->out_q_len > 0u) {
            if (p->ext_pool_active) {
                int s_rc = sync_ext_out_pool_locked(p);
                if (s_rc != 0) {
                    OMX_U32 omx_err = map_vpu_rc_to_omx_err(s_rc);
                    p->hw_fatal_err = omx_err;
                    int emit_err = !p->hw_error_emitted;
                    p->hw_error_emitted = 1;
                    OMX_CALLBACKTYPE cbs = p->cbs;
                    OMX_PTR app = p->app_data;
                    pthread_mutex_unlock(&p->mu);
                    if (emit_err && cbs.EventHandler) {
                        cbs.EventHandler(&p->comp, app, OMX_EventError, omx_err, 0u, NULL);
                    }
                    continue;
                }
            }

            if (p->ext_dpb_floor > 0u &&
                (p->draining_eos || p->out_q_len >= (size_t)p->ext_dpb_floor + 2u)) {
                reset_ext_dpb_floor_locked(p);
            }
            /* R3.5: Preemptive DPB-floor backpressure gate.
             * Once >=2 EXT_BUF_MISS hits have established the stream's locked DPB floor,
             * park directly on ext_miss_wait instead of issuing a guaranteed-failing
             * OP_PROCESS_FRAME_V2 IPC. EOS / CODECCONFIG and draining_eos always bypass. */
            if (p->ext_pool_active && !p->desc.is_encoder &&
                p->ext_miss_hits >= 2u && p->ext_dpb_floor > 0u &&
                p->out_q_len <= (size_t)p->ext_dpb_floor && !p->draining_eos &&
                (p->in_q[0]->hdr.nFlags & (OMX_BUFFERFLAG_EOS | OMX_BUFFERFLAG_CODECCONFIG)) == 0u) {
                p->ext_miss_wait = 1;
                p->ext_miss_ret_seq = p->ext_ret_seq;
                pthread_mutex_unlock(&p->mu);
                continue;
            }

            struct omx_buf_slot *in_sl = p->in_q[0];
            memmove(&p->in_q[0], &p->in_q[1], (p->in_q_len - 1u) * sizeof(in_sl));
            p->in_q_len--;
            slot_inflight_begin_locked(in_sl);

            struct omx_buf_slot *out_sl = NULL;
            if (!p->ext_pool_active) {
                out_sl = p->out_q[0];
                memmove(&p->out_q[0], &p->out_q[1], (p->out_q_len - 1u) * sizeof(out_sl));
                p->out_q_len--;
                slot_inflight_begin_locked(out_sl);
            }
            int out_sl_pinned = (out_sl != NULL) ? 1 : 0;

            uint64_t ret_seq_before = p->ext_ret_seq;
            size_t out_q_len_before = p->out_q_len;
            uint32_t w = p->port[0].video.nFrameWidth;
            uint32_t h = p->port[0].video.nFrameHeight;
            uint32_t out_cur_w = p->port[1].video.nFrameWidth;
            uint32_t out_cur_h = p->port[1].video.nFrameHeight;
            int use_sc = p->cli_connected;
            uint32_t sid = p->vpu_session_id;
            uint32_t fidx = p->sw_frame_idx++;
            uint32_t cfg_fps = p->target_fps ? p->target_fps : ((p->port[0].video.xFramerate >> 16) ? (p->port[0].video.xFramerate >> 16) : 30u);
            uint32_t cfg_br = omx_effective_enc_bitrate_locked(p, cfg_fps);
            uint32_t cfg_gop = p->gop_frames ? p->gop_frames : cfg_fps;
            int force_idr = p->force_idr_pending ? 1 : 0;
            int in_was_eos = (in_sl->hdr.nFlags & OMX_BUFFERFLAG_EOS) ? 1 : 0;
            int64_t in_ts = in_sl->hdr.nTimeStamp;
            p->force_idr_pending = 0u;
            OMX_CALLBACKTYPE cbs = p->cbs;
            OMX_PTR app = p->app_data;
            pthread_mutex_unlock(&p->mu);

            uint32_t written = 0u, out_flags = 0u, ow = w, oh = h, ext_bid = 0u;
            int64_t out_pts = in_ts;
            int res_changed = 0, need_more_in = 0, more_out = 0, ext_buf_miss = 0;
            int prc = process_pair_unlocked(p, in_sl, out_sl, w, h, use_sc, sid, fidx,
                                            cfg_fps, cfg_br, cfg_gop, force_idr,
                                            &written, &out_flags, &ow, &oh, &out_pts,
                                            &res_changed, &need_more_in, &more_out,
                                            &ext_buf_miss, &ext_bid);

            /* R3.3-G2: Deadlock-free EXT_BUF_MISS backpressure:
             * Do NOT emit EmptyBufferDone; re-queue in_sl at in_q[0] and wait for FillThisBuffer
             * (immediately interrupted by any cmd_q / stop_worker). If bridge also set
             * NEED_MORE_INPUT (pre-header fault where owned==0 and FTB can never arrive),
             * consume in_sl via the need_more_in branch instead of deadlocking on ext_miss_wait! */
            if (prc == 0 && ext_buf_miss && !need_more_in) {
                struct omx_buf_slot *emit_out = NULL;
                uint32_t orphan_gen = 0u, orphan_sid = 0u;
                int return_orphan = 0;
                pthread_mutex_lock(&p->mu);
                if (p->sw_frame_idx > 0u) p->sw_frame_idx--;
                if (p->in_q_len < MAX_OMX_BUFFERS) {
                    memmove(&p->in_q[1], &p->in_q[0], p->in_q_len * sizeof(in_sl));
                    p->in_q[0] = in_sl;
                    p->in_q_len++;
                }
                slot_inflight_end_locked(p, in_sl);
                if (p->ext_pool_active && written > 0u && ext_bid != 0u) {
                    emit_out = pop_ext_slot_from_out_q_locked(p, ext_bid);
                    if (emit_out) {
                        slot_inflight_begin_locked(emit_out);
                        struct dijun_vpu_process_resp_v2 tmp_r = p->last_dec_resp;
                        tmp_r.out_bytes_written = written;
                        tmp_r.out_width = ow;
                        tmp_r.out_height = oh;
                        tmp_r.out_flags = p->last_frame_wire_flags;
                        if (tmp_r.out_slice_height < oh && p->port[1].video.nSliceHeight >= oh) {
                            tmp_r.out_slice_height = p->port[1].video.nSliceHeight;
                        }
                        if (tmp_r.out_color_format == 0u) {
                            tmp_r.out_color_format = omx_to_dijun_fmt(p->port[1].video.eColorFormat);
                        }
                        written = compute_ext_slot_filled_bytes(emit_out, &tmp_r);
                        if (emit_out->is_handle_buf && emit_out->owned_fd > 2) {
                            write_dec_out_dmta_v4_slot_locked(emit_out, &tmp_r,
                                                              p->last_hdr_meta_buf, p->last_hdr_meta_len);
                        }
                        if (!emit_out->is_fd && !emit_out->has_alloc_bh && emit_out->hdr.pBuffer &&
                            emit_out->mapped != emit_out->hdr.pBuffer &&
                            map_slot_rw(emit_out, written) == 0 && written <= emit_out->hdr.nAllocLen) {
                            dijun_vpu_dmabuf_sync(emit_out->owned_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                            memcpy(emit_out->hdr.pBuffer, emit_out->mapped, written);
                            dijun_vpu_dmabuf_sync(emit_out->owned_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                        }
                        emit_out->hdr.nOffset = 0u;
                        emit_out->hdr.nFilledLen = written;
                        emit_out->hdr.nTimeStamp = out_pts;
                        emit_out->hdr.nFlags = out_flags;
                        emit_out->hdr.pAppPrivate = NULL;
                    } else {
                        orphan_gen = p->last_dec_resp.out_pool_gen;
                        orphan_sid = p->vpu_session_id;
                        return_orphan = (p->cli_connected && orphan_sid != 0u) ? 1 : 0;
                    }
                } else if (!p->ext_pool_active && out_sl && p->out_q_len < MAX_OMX_BUFFERS) {
                    memmove(&p->out_q[1], &p->out_q[0], p->out_q_len * sizeof(out_sl));
                    p->out_q[0] = out_sl;
                    p->out_q_len++;
                }
                if (out_sl_pinned) {
                    slot_inflight_end_locked(p, out_sl);
                }
                if (p->ext_pool_active && !p->desc.is_encoder) {
                    size_t miss_q_len = (p->ext_ret_seq == ret_seq_before)
                                            ? p->out_q_len
                                            : ((emit_out && out_q_len_before > 0u)
                                                   ? (out_q_len_before - 1u)
                                                   : out_q_len_before);
                    p->ext_miss_hits++;
                    if (miss_q_len > 0u && miss_q_len <= 8u) {
                        p->ext_dpb_floor = (uint32_t)miss_q_len;
                    }
                    if (p->ext_dpb_floor > 0u &&
                        (p->draining_eos || p->out_q_len >= (size_t)p->ext_dpb_floor + 2u)) {
                        reset_ext_dpb_floor_locked(p);
                    }
                }
                if (p->ext_ret_seq == ret_seq_before) {
                    p->ext_miss_wait = 1;
                    p->ext_miss_ret_seq = ret_seq_before;
                } else {
                    p->ext_miss_wait = 0;
                }
                if (more_out && !res_changed) {
                    p->poll_more_out = 1;
                }
                pthread_mutex_unlock(&p->mu);
                if (return_orphan) {
                    pthread_mutex_lock(&p->cli_mu);
                    (void)dijun_vpu_client_return_out_buf(&p->cli, orphan_sid, orphan_gen, ext_bid);
                    pthread_mutex_unlock(&p->cli_mu);
                }
                if (emit_out) {
                    if (cbs.FillBufferDone) {
                        cbs.FillBufferDone(&p->comp, app, &emit_out->hdr);
                    }
                    slot_inflight_end(p, emit_out);
                }
                continue;
            }

            if (in_sl->is_dyn_handle) {
                pthread_mutex_lock(&p->mu);
                release_dyn_slot_fd_locked(in_sl);
                pthread_mutex_unlock(&p->mu);
            }

            if (prc == 0 && need_more_in) {
                int fire_port_changed = 0;
                pthread_mutex_lock(&p->mu);
                if (!p->desc.is_encoder && ow >= 16u && oh >= 16u &&
                    (res_changed || ow != out_cur_w || oh != out_cur_h)) {
                    apply_res_chg_port1_hints_locked(p, &p->last_dec_resp, ow, oh);
                    p->port1_reconfig_pending = 1; /* R3.4-C3: Always pause in_q & drain until Port 1 reconfig + priming completes */
                    p->port1_reconfig_priming = 0;
                    p->poll_more_out = 0; /* Do NOT poll before old pool disabled & new pool primed */
                    p->ext_miss_wait = 0;
                    reset_ext_dpb_floor_locked(p);
                    fire_port_changed = 1;
                }
                if (!p->ext_pool_active && out_sl && p->out_q_len < MAX_OMX_BUFFERS) {
                    memmove(&p->out_q[1], &p->out_q[0], p->out_q_len * sizeof(out_sl));
                    p->out_q[0] = out_sl;
                    p->out_q_len++;
                }
                if (out_sl_pinned) {
                    slot_inflight_end_locked(p, out_sl);
                }
                if (in_was_eos) {
                    p->eos_pending_ts = in_ts;
                    if (!res_changed && !fire_port_changed) {
                        p->draining_eos = 1;
                        reset_ext_dpb_floor_locked(p);
                        pthread_cond_signal(&p->cv);
                    }
                }
                pthread_mutex_unlock(&p->mu);
                if (cbs.EmptyBufferDone) {
                    cbs.EmptyBufferDone(&p->comp, app, &in_sl->hdr);
                }
                slot_inflight_end(p, in_sl);
                if (fire_port_changed && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventPortSettingsChanged,
                                     1u, OMX_IndexParamPortDefinition, NULL);
                }
                continue;
            }

            if (prc != 0 && (omx_strict_hw_required(p) || prc == -EOPNOTSUPP ||
                             prc == -ENOMEM || prc == -EFBIG)) {
                OMX_U32 omx_err = map_vpu_rc_to_omx_err(prc);
                pthread_mutex_lock(&p->mu);
                p->hw_fatal_err = omx_err;
                p->draining_eos = 0;
                p->poll_more_out = 0;
                enc_clear_pending_locked(p, 0);
                int emit_err = !p->hw_error_emitted;
                p->hw_error_emitted = 1;
                if (!p->ext_pool_active && out_sl && p->out_q_len < MAX_OMX_BUFFERS) {
                    memmove(&p->out_q[1], &p->out_q[0], p->out_q_len * sizeof(out_sl));
                    p->out_q[0] = out_sl;
                    p->out_q_len++;
                }
                if (out_sl_pinned) {
                    slot_inflight_end_locked(p, out_sl);
                }
                pthread_mutex_unlock(&p->mu);
                if (emit_err && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventError, omx_err, 0u, NULL);
                }
                if (cbs.EmptyBufferDone) {
                    cbs.EmptyBufferDone(&p->comp, app, &in_sl->hdr);
                }
                slot_inflight_end(p, in_sl);
                continue;
            }

            /* P0-2: Snapshot response and compute old-frame FillBufferDone geometry BEFORE
             * mutating port[1] for any pending resolution change, then deliver EBD + FBD
             * prior to updating port[1] and emitting OMX_EventPortSettingsChanged. */
            struct dijun_vpu_process_resp_v2 saved_dec_resp;
            memset(&saved_dec_resp, 0, sizeof(saved_dec_resp));
            int need_post_layout_check = 0;
            int is_sub16_crop_only = 0;
            int will_reconfig_port1 = 0;
            uint32_t orphan_gen = 0u, orphan_sid = 0u;
            int return_orphan = 0;

            pthread_mutex_lock(&p->mu);
            saved_dec_resp = p->last_dec_resp;
            if (p->ext_pool_active) {
                if (written > 0u && ext_bid != 0u) {
                    out_sl = pop_ext_slot_from_out_q_locked(p, ext_bid);
                    if (out_sl) {
                        slot_inflight_begin_locked(out_sl);
                        struct dijun_vpu_process_resp_v2 tmp_r = saved_dec_resp;
                        tmp_r.out_bytes_written = written;
                        tmp_r.out_width = ow;
                        tmp_r.out_height = oh;
                        tmp_r.out_flags = p->last_frame_wire_flags;
                        if (tmp_r.out_slice_height < oh && p->port[1].video.nSliceHeight >= oh) {
                            tmp_r.out_slice_height = p->port[1].video.nSliceHeight;
                        }
                        if (tmp_r.out_color_format == 0u) {
                            tmp_r.out_color_format = omx_to_dijun_fmt(p->port[1].video.eColorFormat);
                        }
                        written = compute_ext_slot_filled_bytes(out_sl, &tmp_r);
                        if (out_sl->is_handle_buf && out_sl->owned_fd > 2) {
                            write_dec_out_dmta_v4_slot_locked(out_sl, &tmp_r,
                                                              p->last_hdr_meta_buf, p->last_hdr_meta_len);
                        }
                        if (!out_sl->is_fd && !out_sl->has_alloc_bh && out_sl->hdr.pBuffer &&
                            out_sl->mapped != out_sl->hdr.pBuffer &&
                            map_slot_rw(out_sl, written) == 0 && written <= out_sl->hdr.nAllocLen) {
                            dijun_vpu_dmabuf_sync(out_sl->owned_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                            memcpy(out_sl->hdr.pBuffer, out_sl->mapped, written);
                            dijun_vpu_dmabuf_sync(out_sl->owned_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                        }
                    } else {
                        /* R3.3-G2: Never fabricate FillBufferDone on mismatched out_q[0]; return orphan HW slot! */
                        orphan_gen = saved_dec_resp.out_pool_gen;
                        orphan_sid = p->vpu_session_id;
                        return_orphan = (p->cli_connected && orphan_sid != 0u) ? 1 : 0;
                    }
                } else if ((out_flags & OMX_BUFFERFLAG_EOS) != 0u && p->out_q_len > 0u) {
                    out_sl = p->out_q[0];
                    memmove(&p->out_q[0], &p->out_q[1], (p->out_q_len - 1u) * sizeof(out_sl));
                    p->out_q_len--;
                    slot_inflight_begin_locked(out_sl);
                }
            }

            if (prc == 0 && !p->desc.is_encoder && ow >= 16u && oh >= 16u) {
                int dim_diff = (res_changed || ow != out_cur_w || oh != out_cur_h) ? 1 : 0;
                int sub16_cand = (!res_changed && p->ext_pool_active && written > 0u &&
                                  ow <= out_cur_w && oh <= out_cur_h &&
                                  (out_cur_w - ow) < 16u && (out_cur_h - oh) < 16u &&
                                  (dim_diff || p->crop_reported_valid)) ? 1 : 0;
                if (sub16_cand) {
                    need_post_layout_check = 1;
                    is_sub16_crop_only = 1;
                } else if (dim_diff) {
                    need_post_layout_check = 1;
                    will_reconfig_port1 = 1;
                }
            }

            if (prc == 0 && more_out && !res_changed && !will_reconfig_port1) {
                p->poll_more_out = 1;
                if (in_was_eos || (!p->desc.is_encoder && (p->last_frame_wire_flags & DIJUN_VPU_FLAG_EOS) != 0u)) {
                    p->draining_eos = 1;
                    reset_ext_dpb_floor_locked(p);
                    p->eos_pending_ts = in_ts;
                }
                pthread_cond_signal(&p->cv);
            }
            if (out_sl) {
                out_sl->hdr.nOffset = 0u;
                out_sl->hdr.nFilledLen = (prc == 0) ? written : 0u;
                out_sl->hdr.nTimeStamp = (prc == 0) ? out_pts : in_ts;
                out_sl->hdr.nFlags = (prc == 0) ? out_flags : 0u;
                out_sl->hdr.pAppPrivate = NULL;
            }
            pthread_mutex_unlock(&p->mu);

            if (return_orphan) {
                pthread_mutex_lock(&p->cli_mu);
                (void)dijun_vpu_client_return_out_buf(&p->cli, orphan_sid, orphan_gen, ext_bid);
                pthread_mutex_unlock(&p->cli_mu);
            }

            if (cbs.EmptyBufferDone) {
                cbs.EmptyBufferDone(&p->comp, app, &in_sl->hdr);
            }
            slot_inflight_end(p, in_sl);
            if (out_sl) {
                if (cbs.FillBufferDone) {
                    cbs.FillBufferDone(&p->comp, app, &out_sl->hdr);
                }
                slot_inflight_end(p, out_sl);
            }

            if (need_post_layout_check) {
                int fire_port_changed = 0;
                int fire_crop_changed = 0;
                pthread_mutex_lock(&p->mu);
                if (!p->stop_worker && p->state == OMX_StateExecuting && p->hw_fatal_err == OMX_ErrorNone) {
                    if (is_sub16_crop_only) {
                        fire_crop_changed = omx_record_sub16_crop_event_locked(p, &saved_dec_resp, ow, oh);
                    } else if (will_reconfig_port1) {
                        apply_res_chg_port1_hints_locked(p, &saved_dec_resp, ow, oh);
                        p->port1_reconfig_pending = 1; /* R3.4-C3: Pause in_q & drain until Port 1 reconfig + priming completes */
                        p->port1_reconfig_priming = 0;
                        p->poll_more_out = 0; /* Do NOT poll before old pool disabled & new pool primed */
                        p->ext_miss_wait = 0;
                        reset_ext_dpb_floor_locked(p);
                        fire_port_changed = 1;
                    }
                }
                pthread_mutex_unlock(&p->mu);
                if (fire_port_changed && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventPortSettingsChanged,
                                     1u, OMX_IndexParamPortDefinition, NULL);
                } else if (fire_crop_changed && cbs.EventHandler) {
                    cbs.EventHandler(&p->comp, app, OMX_EventPortSettingsChanged,
                                     1u, OMX_IndexConfigCommonOutputCropAlt, NULL);
                }
            }
            continue;
        }
        pthread_mutex_unlock(&p->mu);
    }
    return NULL;
}

static OMX_U32 comp_get_version(OMX_HANDLETYPE hComp, OMX_STRING pName, OMX_U32 *pCompVer,
                                OMX_U32 *pSpecVer, OMX_U8 *pUUID)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p) return OMX_ErrorInvalidComponent;
    if (pName) snprintf(pName, 128, "%s", p->desc.name);
    if (pCompVer) *pCompVer = 0x01000002u;
    if (pSpecVer) *pSpecVer = 0x01010002u;
    if (pUUID) memset(pUUID, 0, 128);
    return OMX_ErrorNone;
}

static OMX_U32 comp_send_command(OMX_HANDLETYPE hComp, OMX_U32 Cmd, OMX_U32 nParam1, OMX_PTR pCmdData)
{
    (void)pCmdData;
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p) return OMX_ErrorInvalidComponent;

    enum omx_task_kind k = TASK_NONE;
    if (Cmd == OMX_CommandStateSet) {
        k = TASK_CMD_STATE;
    } else if (Cmd == OMX_CommandFlush) {
        if (nParam1 != OMX_ALL && nParam1 >= 2u) return OMX_ErrorBadPortIndex;
        k = TASK_CMD_FLUSH;
    } else if (Cmd == OMX_CommandPortDisable) {
        if (nParam1 != OMX_ALL && nParam1 >= 2u) return OMX_ErrorBadPortIndex;
        k = TASK_CMD_PORT_DIS;
    } else if (Cmd == OMX_CommandPortEnable) {
        if (nParam1 != OMX_ALL && nParam1 >= 2u) return OMX_ErrorBadPortIndex;
        k = TASK_CMD_PORT_EN;
    } else {
        return OMX_ErrorBadParameter;
    }

    pthread_mutex_lock(&p->mu);
    if (Cmd == OMX_CommandPortDisable) {
        if (nParam1 == OMX_ALL) {
            p->port[0].bEnabled = 0u;
            p->port[1].bEnabled = 0u;
        } else if (nParam1 < 2u) {
            p->port[nParam1].bEnabled = 0u;
        }
    }
    if (Cmd == OMX_CommandPortEnable) {
        if (nParam1 == OMX_ALL) {
            p->port[0].bEnabled = 1u;
            p->port[1].bEnabled = 1u;
        } else if (nParam1 < 2u) {
            p->port[nParam1].bEnabled = 1u;
        }
    }
    if (p->cmd_q_len >= 32u) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorInsufficientResources;
    }
    p->cmd_q[p->cmd_q_len].kind = k;
    p->cmd_q[p->cmd_q_len].param1 = nParam1;
    p->cmd_q_len++;
    p->ext_miss_wait = 0;
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return OMX_ErrorNone;
}

static OMX_U32 comp_get_parameter(OMX_HANDLETYPE hComp, OMX_U32 nParamIndex, OMX_PTR pCompParam)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pCompParam) return OMX_ErrorBadParameter;

    pthread_mutex_lock(&p->mu);
    OMX_U32 rc = OMX_ErrorNone;
    switch (nParamIndex) {
    case OMX_IndexParamVideoInit: {
        OMX_PORT_PARAM_TYPE *pp = (OMX_PORT_PARAM_TYPE *)pCompParam;
        if (pp->nSize < sizeof(*pp)) { rc = OMX_ErrorBadParameter; break; }
        pp->nPorts = 2u;
        pp->nStartPortNumber = 0u;
        break;
    }
    case OMX_IndexParamPortDefinition: {
        OMX_PARAM_PORTDEFINITIONTYPE *pd = (OMX_PARAM_PORTDEFINITIONTYPE *)pCompParam;
        if (pd->nPortIndex >= 2u || pd->nSize < sizeof(OMX_U32) * 10u) {
            rc = OMX_ErrorBadParameter;
            break;
        }
        size_t cpy = pd->nSize < sizeof(p->port[0]) ? pd->nSize : sizeof(p->port[0]);
        OMX_U32 orig_sz = pd->nSize;
        memcpy(pd, &p->port[pd->nPortIndex], cpy);
        pd->nSize = orig_sz;
        if (!p->desc.is_encoder && pd->nPortIndex == 1u) {
            p->port1_last_get_cnt = p->port[1].nBufferCountActual;
        }
        break;
    }
    case OMX_IndexParamVideoPortFormat: {
        OMX_VIDEO_PARAM_PORTFORMATTYPE *vf = (OMX_VIDEO_PARAM_PORTFORMATTYPE *)pCompParam;
        if (vf->nPortIndex >= 2u || vf->nIndex > 5u) {
            rc = OMX_ErrorNoMore;
            break;
        }
        vf->eCompressionFormat = p->port[vf->nPortIndex].video.eCompressionFormat;
        if (vf->eCompressionFormat != 0u) {
            if (vf->nIndex > 0u) { rc = OMX_ErrorNoMore; break; }
            vf->eColorFormat = 0u;
        } else {
            static const OMX_U32 k_fmts[6] = {
                (OMX_U32)OHOS_PIXEL_FMT_YCBCR_420_SP,
                OMX_COLOR_FormatYUV420SemiPlanar,
                (OMX_U32)OHOS_PIXEL_FMT_YCRCB_420_SP,
                (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010,
                (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010,
                OMX_COLOR_FormatYUV420Planar
            };
            vf->eColorFormat = (vf->nIndex == 0u && p->port[vf->nPortIndex].video.eColorFormat != 0u)
                ? p->port[vf->nPortIndex].video.eColorFormat
                : k_fmts[vf->nIndex];
        }
        vf->xFramerate = p->port[vf->nPortIndex].video.xFramerate;
        break;
    }
    case OMX_IndexParamStandardComponentRole: {
        OMX_PARAM_COMPONENTROLETYPE *rt = (OMX_PARAM_COMPONENTROLETYPE *)pCompParam;
        snprintf((char *)rt->cRole, sizeof(rt->cRole), "%s", p->desc.role);
        break;
    }
    case OMX_IndexParamVideoBitrate: {
        OMX_VIDEO_PARAM_BITRATETYPE *bt = (OMX_VIDEO_PARAM_BITRATETYPE *)pCompParam;
        if (bt->nSize < sizeof(*bt)) { rc = OMX_ErrorBadParameter; break; }
        bt->eControlRate = p->control_rate ? p->control_rate : 1u;
        bt->nTargetBitrate = p->target_bitrate;
        break;
    }
    case OMX_IndexParamControlRateSQR: {
        rc = fill_sqr_param_locked(p, (OMX_EXT_VIDEO_PARAM_SQR *)pCompParam);
        break;
    }
    case OMX_IndexParamVideoAvc: {
        OMX_VIDEO_PARAM_AVCTYPE *avc = (OMX_VIDEO_PARAM_AVCTYPE *)pCompParam;
        if (avc->nSize >= sizeof(*avc)) {
            OMX_U32 orig_sz = avc->nSize;
            OMX_U32 orig_port = avc->nPortIndex;
            memcpy(avc, &p->avc_param, sizeof(*avc));
            avc->nSize = orig_sz;
            avc->nPortIndex = orig_port;
        }
        break;
    }
    case OMX_IndexParamVideoProfileLevelQuery: {
        /* BUG-CAM-04: Enumerate supported hardware Profiles (including HEVC Main10 / Main10HDR10) & Levels */
        OMX_VIDEO_PARAM_PROFILELEVELTYPE *pl = (OMX_VIDEO_PARAM_PROFILELEVELTYPE *)pCompParam;
        if (pl->nSize < sizeof(*pl)) { rc = OMX_ErrorBadParameter; break; }
        if (p->desc.codec_type == DIJUN_VPU_CODEC_HEVC) {
            static const struct { OMX_U32 prof; OMX_U32 lvl; } k_hevc_pl[4] = {
                { 0x1u,    0x4000000u }, /* HEVCProfileMain, MainTierLevel61 */
                { 0x2u,    0x4000000u }, /* HEVCProfileMain10, MainTierLevel61 */
                { 0x1000u, 0x4000000u }, /* HEVCProfileMain10HDR10, MainTierLevel61 */
                { 0x2000u, 0x4000000u }, /* HEVCProfileMain10HDR10Plus, MainTierLevel61 */
            };
            if (pl->nProfileIndex >= 4u) { rc = OMX_ErrorNoMore; break; }
            pl->eProfile = k_hevc_pl[pl->nProfileIndex].prof;
            pl->eLevel   = k_hevc_pl[pl->nProfileIndex].lvl;
        } else if (p->desc.codec_type == DIJUN_VPU_CODEC_AVC) {
            static const struct { OMX_U32 prof; OMX_U32 lvl; } k_avc_pl[4] = {
                { 0x1u,  0x10000u }, /* AVCProfileBaseline, Level6 */
                { 0x2u,  0x10000u }, /* AVCProfileMain, Level6 */
                { 0x8u,  0x10000u }, /* AVCProfileHigh, Level6 */
                { 0x10u, 0x10000u }, /* AVCProfileHigh10, Level6 */
            };
            if (pl->nProfileIndex >= 4u) { rc = OMX_ErrorNoMore; break; }
            pl->eProfile = k_avc_pl[pl->nProfileIndex].prof;
            pl->eLevel   = k_avc_pl[pl->nProfileIndex].lvl;
        } else if (p->desc.codec_type == DIJUN_VPU_CODEC_VP9) {
            static const struct { OMX_U32 prof; OMX_U32 lvl; } k_vp9_pl[2] = {
                { 0x1u, 0x800u }, /* VP9Profile0 (8-bit), Level6 */
                { 0x4u, 0x800u }, /* VP9Profile2 (10-bit), Level6 */
            };
            if (pl->nProfileIndex >= 2u) { rc = OMX_ErrorNoMore; break; }
            pl->eProfile = k_vp9_pl[pl->nProfileIndex].prof;
            pl->eLevel   = k_vp9_pl[pl->nProfileIndex].lvl;
        } else {
            static const struct { OMX_U32 prof; OMX_U32 lvl; } k_av1_pl[2] = {
                { 0x1u, 0x20000u }, /* AV1ProfileMain8, Level60 */
                { 0x2u, 0x20000u }, /* AV1ProfileMain10, Level60 */
            };
            if (pl->nProfileIndex >= 2u) { rc = OMX_ErrorNoMore; break; }
            pl->eProfile = k_av1_pl[pl->nProfileIndex].prof;
            pl->eLevel   = k_av1_pl[pl->nProfileIndex].lvl;
        }
        break;
    }
    case OMX_IndexParamVideoHevc:
    case OMX_IndexExtCodecVideoHevc: {
        OMX_EXT_CODEC_PARAM_HEVC *hv = (OMX_EXT_CODEC_PARAM_HEVC *)pCompParam;
        if (hv->nSize < sizeof(*hv)) { rc = OMX_ErrorBadParameter; break; }
        OMX_U32 orig_sz = hv->nSize;
        OMX_U32 orig_port = hv->nPortIndex;
        *hv = p->hevc_param;
        hv->nSize = orig_sz;
        hv->nPortIndex = orig_port;
        break;
    }
    case OMX_IndexExtGetVendorBufferConfig: {
        OMX_EXT_VENDOR_BUFFER_CONFIG *vc = (OMX_EXT_VENDOR_BUFFER_CONFIG *)pCompParam;
        if (vc->nSize < 16u || vc->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        uint32_t alloc_types = 0u, use_types = 0u;
        if (p->desc.is_encoder) {
            if (vc->nPortIndex == 0u) {
                alloc_types = OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD |
                              OHOS_CODEC_BUF_TYPE_HANDLE  | OHOS_CODEC_BUF_TYPE_DYN_HDL;
                use_types = alloc_types;
            } else {
                alloc_types = OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD;
                use_types = alloc_types;
            }
        } else {
            if (vc->nPortIndex == 0u) {
                alloc_types = OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD;
                use_types = alloc_types;
            } else {
                char mode_buf[64];
                read_hwcodec_mode_str(mode_buf, sizeof(mode_buf));
                if (mode_has_token(mode_buf, "use_preset")) {
                    alloc_types = OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD;
                } else {
                    alloc_types = OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD |
                                  OHOS_CODEC_BUF_TYPE_HANDLE;
                }
                use_types = OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD |
                            OHOS_CODEC_BUF_TYPE_HANDLE;
            }
        }
        vc->allocateBufferTypes = alloc_types;
        if (vc->nSize >= sizeof(*vc)) vc->useBufferTypes = use_types;
        break;
    }
    case OMX_IndexExtSupportBufferTypeLegacy:
    case 0x7F000001u: {
        OMX_EXT_SUPPORT_BUFFER_TYPE *sb = (OMX_EXT_SUPPORT_BUFFER_TYPE *)pCompParam;
        if (sb->nSize < 16u || sb->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        if (p->desc.is_encoder) {
            sb->bufferTypes = (sb->nPortIndex == 0u)
                ? (OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD |
                   OHOS_CODEC_BUF_TYPE_HANDLE  | OHOS_CODEC_BUF_TYPE_DYN_HDL)
                : (OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD);
        } else {
            sb->bufferTypes = (sb->nPortIndex == 0u)
                ? (OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD)
                : (OHOS_CODEC_BUF_TYPE_AVSHARE | OHOS_CODEC_BUF_TYPE_DMA_FD |
                   OHOS_CODEC_BUF_TYPE_HANDLE);
        }
        if (sb->nSize >= sizeof(*sb)) sb->reserved = 0u;
        break;
    }
    case OMX_IndexExtUseBufferType:
    case OMX_IndexExtAllocateBufferType: {
        OMX_EXT_USE_BUFFER_TYPE *ub = (OMX_EXT_USE_BUFFER_TYPE *)pCompParam;
        if (ub->nSize < sizeof(*ub) || ub->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        ub->bufferType = p->port_buf_type[ub->nPortIndex];
        break;
    }
    case OMX_IndexExtGetBufferHandleUsage: {
        OMX_EXT_BUFFER_HANDLE_USAGE *bu = (OMX_EXT_BUFFER_HANDLE_USAGE *)pCompParam;
        if (bu->nSize < sizeof(*bu) || bu->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        bu->usage = p->port_usage[bu->nPortIndex] ? p->port_usage[bu->nPortIndex] : 0x0BULL;
        break;
    }
    case OMX_IndexExtCodecVideoPortFormat: {
        OMX_EXT_CODEC_VIDEO_PORT_FORMAT *cf = (OMX_EXT_CODEC_VIDEO_PORT_FORMAT *)pCompParam;
        if (cf->nSize < sizeof(*cf) || cf->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        int is_bs = (p->desc.is_encoder && cf->nPortIndex == 1u) ||
                    (!p->desc.is_encoder && cf->nPortIndex == 0u);
        if (is_bs) {
            if (cf->colorFormatIndex > 0u) { rc = OMX_ErrorNoMore; break; }
            cf->compressionFormat = p->port[cf->nPortIndex].video.eCompressionFormat;
            cf->pixelFormat = 0;
        } else {
            static const OMX_S32 k_pix_fmts[8] = {
                OHOS_PIXEL_FMT_YCBCR_420_SP,
                OHOS_PIXEL_FMT_YCRCB_420_SP,
                OHOS_PIXEL_FMT_YCBCR_P010,
                OHOS_PIXEL_FMT_YCRCB_P010,
                OHOS_PIXEL_FMT_RGBA_8888,
                OHOS_PIXEL_FMT_RGBX_8888,
                OHOS_PIXEL_FMT_BGRA_8888,
                OHOS_PIXEL_FMT_BGRX_8888
            };
            if (cf->colorFormatIndex >= 8u) { rc = OMX_ErrorNoMore; break; }
            cf->compressionFormat = 0u;
            cf->pixelFormat = (cf->colorFormatIndex == 0u && p->port_pix_fmt[cf->nPortIndex] != 0)
                ? p->port_pix_fmt[cf->nPortIndex]
                : k_pix_fmts[cf->colorFormatIndex];
        }
        cf->xFramerate = p->port[cf->nPortIndex].video.xFramerate;
        break;
    }
    case OMX_IndexExtVideoColorspace: {
        OMX_EXT_VIDEO_COLORSPACE *cs = (OMX_EXT_VIDEO_COLORSPACE *)pCompParam;
        if (cs->nSize < sizeof(*cs)) { rc = OMX_ErrorBadParameter; break; }
        OMX_U32 orig_sz = cs->nSize;
        OMX_U32 orig_port = cs->nPortIndex;
        *cs = p->colorspace;
        cs->nSize = orig_sz;
        cs->nPortIndex = orig_port;
        break;
    }
    case OMX_IndexExtHdrMasteringDisplayColourVolume:
        rc = omx_get_hdr_colour_volume_locked(
            p, (OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME *)pCompParam);
        break;
    case OMX_IndexExtHdrContentLightLevel:
        rc = omx_get_hdr_content_light_locked(
            p, (OMX_EXT_HDR_CONTENT_LIGHT_LEVEL *)pCompParam);
        break;
    case OMX_IndexExtGetChannelId: {
        OMX_EXT_CHANNEL_ID *ch = (OMX_EXT_CHANNEL_ID *)pCompParam;
        if (ch->nSize < sizeof(*ch)) { rc = OMX_ErrorBadParameter; break; }
        ch->channelId = (OMX_S32)(p->vpu_session_id ? p->vpu_session_id : 1u);
        break;
    }
    case OMX_IndexExtDijunEnableAfbc: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompParam;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = p->want_afbc_out ? 1u : 0u;
        break;
    }
    case OMX_IndexExtDijunLastFrameFlags: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompParam;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = p->last_frame_wire_flags;
        break;
    }
    case OMX_IndexExtDijunSwFallbackFrames: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompParam;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = (p->sw_fallback_frames > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (OMX_U32)p->sw_fallback_frames;
        break;
    }
    case OMX_IndexExtDijunLastBackendUsed: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompParam;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = p->last_backend_used;
        break;
    }
    case OMX_IndexExtDijunSpatialDapEncConfig: {
        OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *dv = (OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *)pCompParam;
        if (dv->nSize < 28u) { rc = OMX_ErrorBadParameter; break; }
        dv->dyn_hdrProfile = p->dyn_hdr_enc_profile;
        dv->verifyCrc = p->dyn_hdr_rpu_verify_crc;
        dv->rpuLen = p->dyn_hdr_rpu_pending ? p->dyn_hdr_rpu_len : 0u;
        dv->reserved = 0u;
        if (dv->rpuLen > 0u && dv->nSize >= 28u + dv->rpuLen) {
            memcpy(dv->rpuData, p->dyn_hdr_rpu_buf, dv->rpuLen);
        }
        break;
    }
    case OMX_IndexExtDijunThermalState: {
        OMX_EXT_DIJUN_THERMAL_STATE *ts = (OMX_EXT_DIJUN_THERMAL_STATE *)pCompParam;
        if (ts->nSize < sizeof(*ts)) { rc = OMX_ErrorBadParameter; break; }
        memset(&ts->state, 0, sizeof(ts->state));
        if (!p->cli_connected || !p->bridge_v2_supported) {
            rc = OMX_ErrorInsufficientResources;
            break;
        }
        uint32_t qsid = p->vpu_session_id;
        pthread_mutex_lock(&p->cli_mu);
        int qrc = dijun_vpu_client_query_thermal(&p->cli, qsid, &ts->state);
        pthread_mutex_unlock(&p->cli_mu);
        if (qrc != 0) rc = map_vpu_rc_to_omx_err(qrc);
        break;
    }
    default:
        break;
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

static OMX_U32 comp_set_parameter(OMX_HANDLETYPE hComp, OMX_U32 nParamIndex, OMX_PTR pCompParam)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pCompParam) return OMX_ErrorBadParameter;

    pthread_mutex_lock(&p->mu);
    OMX_U32 rc = OMX_ErrorNone;
    switch (nParamIndex) {
    case OMX_IndexParamPortDefinition: {
        const OMX_PARAM_PORTDEFINITIONTYPE *pd = (const OMX_PARAM_PORTDEFINITIONTYPE *)pCompParam;
        if (pd->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        OMX_U32 idx = pd->nPortIndex;
        OMX_U32 prev_port1_cnt = p->port[1].nBufferCountActual;
        if (!p->desc.is_encoder && idx == 1u) {
            /* VPU-BUG-10: Clamp decoder Port 1 nBufferCountActual >= nBufferCountMin (12).
             * Do NOT treat an unchanged stale GetParameter(port=1) echo as an explicit
             * caller override when an intervening port 0/format call auto-tuned port 1. */
            if (pd->nBufferCountActual > 0u) {
                int stale_get_echo = (!p->out_buf_cnt_user_set &&
                                      p->port1_last_get_cnt > 0u &&
                                      pd->nBufferCountActual == p->port1_last_get_cnt &&
                                      prev_port1_cnt != p->port1_last_get_cnt) ? 1 : 0;
                if (!stale_get_echo) {
                    OMX_U32 req_cnt = pd->nBufferCountActual;
                    if (req_cnt < p->port[1].nBufferCountMin) req_cnt = p->port[1].nBufferCountMin;
                    if (req_cnt > DIJUN_VPU_MAX_EXT_OUT_BUFS) req_cnt = DIJUN_VPU_MAX_EXT_OUT_BUFS;
                    p->port[1].nBufferCountActual = req_cnt;
                    if (pd->nBufferCountActual != prev_port1_cnt) {
                        p->out_buf_cnt_user_set = 1;
                    }
                }
            }
        } else if (pd->nBufferCountActual >= p->port[idx].nBufferCountMin &&
                   pd->nBufferCountActual <= MAX_OMX_BUFFERS) {
            p->port[idx].nBufferCountActual = pd->nBufferCountActual;
        }
        OMX_U32 prev_p1_w = p->port[1].video.nFrameWidth;
        OMX_U32 prev_p1_h = p->port[1].video.nFrameHeight;
        if (pd->video.nFrameWidth >= 16u && pd->video.nFrameHeight >= 16u &&
            pd->video.nFrameWidth <= 8192u && pd->video.nFrameHeight <= 8192u) {
            p->port[0].video.nFrameWidth = pd->video.nFrameWidth;
            p->port[0].video.nFrameHeight = pd->video.nFrameHeight;
            p->port[1].video.nFrameWidth = pd->video.nFrameWidth;
            p->port[1].video.nFrameHeight = pd->video.nFrameHeight;
            if (p->crop_valid &&
                (p->port[1].video.nFrameWidth != prev_p1_w ||
                 p->port[1].video.nFrameHeight != prev_p1_h ||
                 !omx_crop_fits_port_locked(p, 1u, p->crop_x, p->crop_y, p->crop_w, p->crop_h))) {
                p->crop_valid = 0;
                p->crop_x = 0u;
                p->crop_y = 0u;
                p->crop_w = 0u;
                p->crop_h = 0u;
                reset_reported_crop_locked(p);
            } else if (p->port[1].video.nFrameWidth != prev_p1_w ||
                       p->port[1].video.nFrameHeight != prev_p1_h) {
                reset_reported_crop_locked(p);
            }
        }
        OMX_S32 prev_stride = p->port[idx].video.nStride;
        OMX_U32 prev_slice_h = p->port[idx].video.nSliceHeight;
        if (pd->video.xFramerate > 0u) {
            p->port[idx].video.xFramerate = pd->video.xFramerate;
            OMX_U32 fps = pd->video.xFramerate >> 16;
            if (fps >= 1u && fps <= 240u) {
                p->target_fps = fps;
                p->port[0].video.xFramerate = pd->video.xFramerate;
                p->port[1].video.xFramerate = pd->video.xFramerate;
            }
        }
        if (pd->video.nBitrate > 0u) {
            int stale_default_8m = (p->bitrate_explicit_set &&
                                    p->target_bitrate != 8000000u &&
                                    pd->video.nBitrate == 8000000u) ? 1 : 0;
            if (!stale_default_8m) {
                uint32_t pw = p->port[0].video.nFrameWidth;
                uint32_t ph = p->port[0].video.nFrameHeight;
                uint32_t pmd = (pw >= ph) ? pw : ph;
                OMX_U32 cbr = dijun_vpu_clamp_bitrate_ex(pd->video.nBitrate,
                                                         pmd ? pmd : pw,
                                                         p->target_fps);
                if (pd->video.nBitrate != 8000000u) {
                    p->bitrate_explicit_set = 1;
                }
                p->target_bitrate = cbr;
                p->port[0].video.nBitrate = cbr;
                p->port[1].video.nBitrate = cbr;
            }
        }
        int is_bs = (p->desc.is_encoder && idx == 1u) || (!p->desc.is_encoder && idx == 0u);
        if (!is_bs && pd->video.eColorFormat != 0u) {
            if (pd->video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_RGBA_1010102) {
                omx_diag_reject_rl("setparam_portdef_rgba1010102_unsupported", 0ULL,
                                   (int32_t)pd->video.eColorFormat, 0);
                rc = OMX_ErrorUnsupportedSetting;
                break;
            }
            int32_t gfmt = omx_or_graphic_to_ohos_pixfmt_ex(pd->video.eColorFormat, 0,
                                                            (int)p->desc.is_encoder);
            p->port_pix_fmt[idx] = gfmt;
            p->port[idx].video.eColorFormat = (OMX_U32)gfmt;
        }
        int dims_changed_sp = (p->port[1].video.nFrameWidth != prev_p1_w ||
                               p->port[1].video.nFrameHeight != prev_p1_h) ? 1 : 0;
        if (pd->nBufferSize > p->port[idx].nBufferSize) p->port[idx].nBufferSize = pd->nBufferSize;
        refresh_port_sizes(p);
        omx_refresh_dec_out_buf_count_locked(p);
        if ((!dims_changed_sp || pd->video.nStride != prev_stride) &&
            pd->video.nStride > p->port[idx].video.nStride && pd->video.nStride <= 32768) {
            p->port[idx].video.nStride = pd->video.nStride;
            p->port[0].video.nStride = pd->video.nStride;
        }
        if ((!dims_changed_sp || pd->video.nSliceHeight != prev_slice_h) &&
            pd->video.nSliceHeight > p->port[idx].video.nSliceHeight && pd->video.nSliceHeight <= 8192u) {
            p->port[idx].video.nSliceHeight = pd->video.nSliceHeight;
            p->port[0].video.nSliceHeight = pd->video.nSliceHeight;
        }
        if (!is_bs && p->port[idx].video.nStride > 0 && p->port[idx].video.nSliceHeight > 0u) {
            uint32_t p_fmt = omx_to_dijun_fmt_ex(p->port[idx].video.eColorFormat, (int)p->desc.is_encoder);
            uint32_t eff_sb = (uint32_t)p->port[idx].video.nStride;
            uint32_t eff_sh = p->port[idx].video.nSliceHeight;
            uint64_t need_sz = dijun_vpu_fmt_is_rgb32(p_fmt)
                                   ? ((uint64_t)eff_sb * (uint64_t)eff_sh)
                                   : ((uint64_t)eff_sb * (uint64_t)eff_sh +
                                      (uint64_t)eff_sb * (uint64_t)((eff_sh + 1u) / 2u));
            if (need_sz <= 0x7FFFFFFFULL && (OMX_U32)need_sz > p->port[idx].nBufferSize) {
                p->port[idx].nBufferSize = (OMX_U32)need_sz;
            }
        }
        break;
    }
    case OMX_IndexParamVideoPortFormat: {
        const OMX_VIDEO_PARAM_PORTFORMATTYPE *vf = (const OMX_VIDEO_PARAM_PORTFORMATTYPE *)pCompParam;
        if (vf->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        int is_bs = (p->desc.is_encoder && vf->nPortIndex == 1u) ||
                    (!p->desc.is_encoder && vf->nPortIndex == 0u);
        if (!is_bs && vf->eColorFormat != 0u) {
            if (vf->eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_RGBA_1010102) {
                omx_diag_reject_rl("setparam_vpf_rgba1010102_unsupported", 0ULL,
                                   (int32_t)vf->eColorFormat, 0);
                rc = OMX_ErrorUnsupportedSetting;
                break;
            }
            int32_t gfmt = omx_or_graphic_to_ohos_pixfmt_ex(vf->eColorFormat, 0,
                                                            (int)p->desc.is_encoder);
            p->port_pix_fmt[vf->nPortIndex] = gfmt;
            p->port[vf->nPortIndex].video.eColorFormat = (OMX_U32)gfmt;
            refresh_port_sizes(p);
            omx_refresh_dec_out_buf_count_locked(p);
        }
        if (vf->xFramerate != 0u) {
            p->port[vf->nPortIndex].video.xFramerate = vf->xFramerate;
            OMX_U32 fps = vf->xFramerate >> 16;
            if (fps >= 1u && fps <= 240u) {
                p->target_fps = fps;
                p->port[0].video.xFramerate = vf->xFramerate;
                p->port[1].video.xFramerate = vf->xFramerate;
            }
        }
        break;
    }
    case OMX_IndexParamVideoBitrate: {
        const OMX_VIDEO_PARAM_BITRATETYPE *bt = (const OMX_VIDEO_PARAM_BITRATETYPE *)pCompParam;
        if (bt->nSize < sizeof(*bt)) { rc = OMX_ErrorBadParameter; break; }
        if (bt->eControlRate == 1u || bt->eControlRate == 3u) {
            p->control_rate = 1u; /* VBR / VBR-skip */
        } else if (bt->eControlRate == 2u || bt->eControlRate == 4u) {
            p->control_rate = 2u; /* CBR / CBR-skip */
        }
        if (bt->nTargetBitrate > 0u) {
            uint32_t pw = p->port[0].video.nFrameWidth;
            uint32_t ph = p->port[0].video.nFrameHeight;
            uint32_t pmd = (pw >= ph) ? pw : ph;
            OMX_U32 cbr = dijun_vpu_clamp_bitrate_ex(bt->nTargetBitrate,
                                                     pmd ? pmd : pw,
                                                     p->target_fps);
            p->target_bitrate = cbr;
            p->port[0].video.nBitrate = cbr;
            p->port[1].video.nBitrate = cbr;
            p->bitrate_explicit_set = 1;
        }
        break;
    }
    case OMX_IndexParamControlRateSQR: {
        rc = apply_sqr_param_locked(p, (const OMX_EXT_VIDEO_PARAM_SQR *)pCompParam);
        break;
    }
    case OMX_IndexParamVideoAvc: {
        const OMX_VIDEO_PARAM_AVCTYPE *avc = (const OMX_VIDEO_PARAM_AVCTYPE *)pCompParam;
        if (avc->nSize < sizeof(*avc)) { rc = OMX_ErrorBadParameter; break; }
        p->avc_param = *avc;
        p->gop_frames = (avc->nPFrames < 300u) ? (avc->nPFrames + 1u) : 300u;
        break;
    }
    case OMX_IndexParamVideoHevc:
    case OMX_IndexExtCodecVideoHevc: {
        const OMX_EXT_CODEC_PARAM_HEVC *hv = (const OMX_EXT_CODEC_PARAM_HEVC *)pCompParam;
        if (hv->nSize < sizeof(*hv)) { rc = OMX_ErrorBadParameter; break; }
        p->hevc_param = *hv;
        if (hv->keyFrameInterval >= 1u) {
            p->gop_frames = (hv->keyFrameInterval <= 300u) ? hv->keyFrameInterval : 300u;
        }
        /* BUG-CAM-04: When HEVC Main10 / HDR10 profile is configured on an encoder,
         * auto-upgrade Port 0 InputSurface format & nBufferSize to 10-bit YCBCR_P010 (24.9 MB @ 4K)! */
        if (p->desc.is_encoder && is_hevc_10bit_profile(hv->profile) &&
            !is_p010_color(p->port[0].video.eColorFormat)) {
            p->port_pix_fmt[0] = OHOS_PIXEL_FMT_YCBCR_P010;
            p->port[0].video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
            refresh_port_sizes(p);
        } else if (!p->desc.is_encoder) {
            omx_refresh_dec_out_buf_count_locked(p);
        }
        break;
    }
    case OMX_IndexExtUseBufferType:
    case OMX_IndexExtAllocateBufferType: {
        const OMX_EXT_USE_BUFFER_TYPE *ub = (const OMX_EXT_USE_BUFFER_TYPE *)pCompParam;
        if (ub->nSize < sizeof(*ub) || ub->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        p->port_buf_type[ub->nPortIndex] = ub->bufferType;
        p->port_alloc_handle_mode[ub->nPortIndex] = (nParamIndex == OMX_IndexExtAllocateBufferType) ? 1 : 0;
        break;
    }
    case OMX_IndexExtSetBufferHandleUsage: {
        const OMX_EXT_BUFFER_HANDLE_USAGE *bu = (const OMX_EXT_BUFFER_HANDLE_USAGE *)pCompParam;
        if (bu->nSize < sizeof(*bu) || bu->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        if (bu->usage != 0ULL) p->port_usage[bu->nPortIndex] = bu->usage;
        break;
    }
    case OMX_IndexExtCodecVideoPortFormat: {
        const OMX_EXT_CODEC_VIDEO_PORT_FORMAT *cf = (const OMX_EXT_CODEC_VIDEO_PORT_FORMAT *)pCompParam;
        if (cf->nSize < sizeof(*cf) || cf->nPortIndex >= 2u) { rc = OMX_ErrorBadParameter; break; }
        if (cf->pixelFormat != 0) {
            if (cf->pixelFormat == OHOS_PIXEL_FMT_RGBA_1010102 ||
                cf->pixelFormat == OHOS_PIXEL_FMT_RGB_565) {
                omx_diag_reject_rl("setparam_ext_pixfmt_unsupported", 0ULL,
                                   (int32_t)cf->pixelFormat, 0);
                rc = OMX_ErrorUnsupportedSetting;
                break;
            }
            int32_t gfmt = omx_or_graphic_to_ohos_pixfmt_ex((OMX_U32)cf->pixelFormat, 1,
                                                            (int)p->desc.is_encoder);
            p->port_pix_fmt[cf->nPortIndex] = gfmt;
            p->port[cf->nPortIndex].video.eColorFormat = (OMX_U32)gfmt;
            refresh_port_sizes(p);
            omx_refresh_dec_out_buf_count_locked(p);
        }
        if (cf->xFramerate != 0u) {
            p->port[cf->nPortIndex].video.xFramerate = cf->xFramerate;
            OMX_U32 fps = cf->xFramerate >> 16;
            if (fps >= 1u && fps <= 240u) {
                p->target_fps = fps;
                p->port[0].video.xFramerate = cf->xFramerate;
                p->port[1].video.xFramerate = cf->xFramerate;
            }
        }
        break;
    }
    case OMX_IndexExtVideoColorspace: {
        const OMX_EXT_VIDEO_COLORSPACE *cs = (const OMX_EXT_VIDEO_COLORSPACE *)pCompParam;
        if (cs->nSize < sizeof(*cs)) { rc = OMX_ErrorBadParameter; break; }
        p->colorspace = *cs;
        p->colorspace_user_set = 1;
        break;
    }
    case OMX_IndexExtHdrMasteringDisplayColourVolume:
        rc = omx_set_hdr_colour_volume_locked(
            p, (const OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME *)pCompParam);
        break;
    case OMX_IndexExtHdrContentLightLevel:
        rc = omx_set_hdr_content_light_locked(
            p, (const OMX_EXT_HDR_CONTENT_LIGHT_LEVEL *)pCompParam);
        break;
    case OMX_IndexExtDijunEnableAfbc: {
        const OMX_PARAM_U32TYPE *u = (const OMX_PARAM_U32TYPE *)pCompParam;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        p->want_afbc_out = (u->nU32 != 0u) ? 1 : 0;
        break;
    }
    case OMX_IndexExtDijunSpatialDapEncConfig: {
        const OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *dv = (const OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *)pCompParam;
        if (dv->nSize < 28u) { rc = OMX_ErrorBadParameter; break; }
        if (!p->desc.is_encoder || p->desc.codec_type != DIJUN_VPU_CODEC_HEVC) {
            rc = OMX_ErrorUnsupportedSetting;
            break;
        }
        if (dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_NONE &&
            dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_8_4 &&
            dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_8_1) {
            rc = OMX_ErrorUnsupportedSetting;
            break;
        }
        if (dv->rpuLen > DIJUN_VPU_MAX_RPU_BYTES ||
            (dv->rpuLen > 0u && dv->nSize < 28u + dv->rpuLen)) {
            rc = OMX_ErrorBadParameter;
            break;
        }
        p->dyn_hdr_enc_profile = (uint8_t)dv->dyn_hdrProfile;
        p->dyn_hdr_rpu_verify_crc = dv->verifyCrc ? 1u : 0u;
        if (dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_NONE) {
            p->hevc_param.profile = 2u;
            p->port[0].video.eColorFormat = OMX_COLOR_FormatVendorP010;
            p->port_pix_fmt[0] = OHOS_PIXEL_FMT_YCBCR_P010;
            p->colorspace.primary = 9u;
            p->colorspace.transfer = (dv->dyn_hdrProfile == DIJUN_DYN_HDR_ENC_PROFILE_8_1) ? 16u : 18u;
            p->colorspace.matrix = 9u;
            p->colorspace.isFullRange = 0u;
            p->colorspace_user_set = 1;
        }
        if (dv->rpuLen > 0u) {
            memcpy(p->dyn_hdr_rpu_buf, dv->rpuData, dv->rpuLen);
            p->dyn_hdr_rpu_len = dv->rpuLen;
            p->dyn_hdr_rpu_pending = 1u;
        } else {
            p->dyn_hdr_rpu_len = 0u;
            p->dyn_hdr_rpu_pending = 0u;
        }
        break;
    }
    default:
        break;
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

static OMX_U32 comp_get_config(OMX_HANDLETYPE hComp, OMX_U32 nIndex, OMX_PTR pCompConfig)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p) return OMX_ErrorInvalidComponent;
    if (!pCompConfig) return OMX_ErrorBadParameter;
    pthread_mutex_lock(&p->mu);
    OMX_U32 rc = OMX_ErrorNone;
    switch (nIndex) {
    case OMX_IndexConfigVideoBitrate: {
        OMX_VIDEO_CONFIG_BITRATETYPE *cb = (OMX_VIDEO_CONFIG_BITRATETYPE *)pCompConfig;
        if (cb->nSize < sizeof(*cb)) { rc = OMX_ErrorBadParameter; break; }
        cb->nEncodeBitrate = p->target_bitrate;
        break;
    }
    case OMX_IndexParamControlRateSQR: {
        rc = fill_sqr_param_locked(p, (OMX_EXT_VIDEO_PARAM_SQR *)pCompConfig);
        break;
    }
    case OMX_IndexConfigVideoFramerate: {
        OMX_CONFIG_FRAMERATETYPE *cf = (OMX_CONFIG_FRAMERATETYPE *)pCompConfig;
        if (cf->nSize < sizeof(*cf)) { rc = OMX_ErrorBadParameter; break; }
        cf->xEncodeFramerate = (p->target_fps << 16);
        break;
    }
    case OMX_IndexConfigVideoIntraVOPRefresh: {
        OMX_CONFIG_INTRAREFRESHVOPTYPE *ci = (OMX_CONFIG_INTRAREFRESHVOPTYPE *)pCompConfig;
        if (ci->nSize < sizeof(*ci)) { rc = OMX_ErrorBadParameter; break; }
        ci->IntraRefreshVOP = p->force_idr_pending ? 1u : 0u;
        break;
    }
    case OMX_IndexConfigCommonOutputCrop:
    case OMX_IndexConfigCommonOutputCropAlt: {
        OMX_CONFIG_RECTTYPE *cr = (OMX_CONFIG_RECTTYPE *)pCompConfig;
        if (cr->nSize < sizeof(*cr)) { rc = OMX_ErrorBadParameter; break; }
        uint32_t pidx = (cr->nPortIndex < 2u) ? cr->nPortIndex : 1u;
        uint32_t fw = p->port[pidx].video.nFrameWidth ? p->port[pidx].video.nFrameWidth : 1280u;
        uint32_t fh = p->port[pidx].video.nFrameHeight ? p->port[pidx].video.nFrameHeight : 720u;
        if (!p->desc.is_encoder && p->crop_valid &&
            omx_crop_fits_port_locked(p, pidx, p->crop_x, p->crop_y, p->crop_w, p->crop_h)) {
            cr->nLeft = (OMX_S32)p->crop_x;
            cr->nTop = (OMX_S32)p->crop_y;
            cr->nWidth = p->crop_w;
            cr->nHeight = p->crop_h;
        } else {
            cr->nLeft = 0;
            cr->nTop = 0;
            cr->nWidth = fw;
            cr->nHeight = fh;
        }
        break;
    }
    case OMX_IndexConfigOperatingRate:
    case OMX_IndexExtOperatingRate: {
        OMX_PARAM_U32TYPE *op = (OMX_PARAM_U32TYPE *)pCompConfig;
        if (op->nSize < sizeof(*op)) { rc = OMX_ErrorBadParameter; break; }
        op->nU32 = p->operating_rate ? p->operating_rate : (p->target_fps << 16);
        break;
    }
    case OMX_IndexExtDijunLastFrameFlags: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompConfig;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = p->last_frame_wire_flags;
        break;
    }
    case OMX_IndexExtDijunSwFallbackFrames: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompConfig;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = (p->sw_fallback_frames > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (OMX_U32)p->sw_fallback_frames;
        break;
    }
    case OMX_IndexExtDijunLastBackendUsed: {
        OMX_PARAM_U32TYPE *u = (OMX_PARAM_U32TYPE *)pCompConfig;
        if (u->nSize < sizeof(*u)) { rc = OMX_ErrorBadParameter; break; }
        u->nU32 = p->last_backend_used;
        break;
    }
    case OMX_IndexExtHdrMasteringDisplayColourVolume:
        rc = omx_get_hdr_colour_volume_locked(
            p, (OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME *)pCompConfig);
        break;
    case OMX_IndexExtHdrContentLightLevel:
        rc = omx_get_hdr_content_light_locked(
            p, (OMX_EXT_HDR_CONTENT_LIGHT_LEVEL *)pCompConfig);
        break;
    case OMX_IndexExtDijunThermalState: {
        OMX_EXT_DIJUN_THERMAL_STATE *ts = (OMX_EXT_DIJUN_THERMAL_STATE *)pCompConfig;
        if (ts->nSize < sizeof(*ts)) { rc = OMX_ErrorBadParameter; break; }
        memset(&ts->state, 0, sizeof(ts->state));
        if (!p->cli_connected || !p->bridge_v2_supported) {
            rc = OMX_ErrorInsufficientResources;
            break;
        }
        uint32_t qsid = p->vpu_session_id;
        pthread_mutex_lock(&p->cli_mu);
        int qrc = dijun_vpu_client_query_thermal(&p->cli, qsid, &ts->state);
        pthread_mutex_unlock(&p->cli_mu);
        if (qrc != 0) rc = map_vpu_rc_to_omx_err(qrc);
        break;
    }
    case OMX_IndexExtDijunSpatialDapEncConfig: {
        OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *dv = (OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *)pCompConfig;
        if (dv->nSize < 28u) { rc = OMX_ErrorBadParameter; break; }
        dv->dyn_hdrProfile = p->dyn_hdr_enc_profile;
        dv->verifyCrc = p->dyn_hdr_rpu_verify_crc;
        dv->rpuLen = p->dyn_hdr_rpu_pending ? p->dyn_hdr_rpu_len : 0u;
        dv->reserved = 0u;
        if (dv->rpuLen > 0u && dv->nSize >= 28u + dv->rpuLen) {
            memcpy(dv->rpuData, p->dyn_hdr_rpu_buf, dv->rpuLen);
        }
        break;
    }
    default:
        break;
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

static OMX_U32 comp_set_config(OMX_HANDLETYPE hComp, OMX_U32 nIndex, OMX_PTR pCompConfig)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p) return OMX_ErrorInvalidComponent;
    if (!pCompConfig) return OMX_ErrorBadParameter;
    pthread_mutex_lock(&p->mu);
    OMX_U32 rc = OMX_ErrorNone;
    switch (nIndex) {
    case OMX_IndexConfigVideoBitrate: {
        const OMX_VIDEO_CONFIG_BITRATETYPE *cb = (const OMX_VIDEO_CONFIG_BITRATETYPE *)pCompConfig;
        if (cb->nSize < sizeof(*cb)) { rc = OMX_ErrorBadParameter; break; }
        if (cb->nEncodeBitrate > 0u) {
            uint32_t pw = p->port[0].video.nFrameWidth;
            uint32_t ph = p->port[0].video.nFrameHeight;
            uint32_t pmd = (pw >= ph) ? pw : ph;
            OMX_U32 cbr = dijun_vpu_clamp_bitrate_ex(cb->nEncodeBitrate,
                                                     pmd ? pmd : pw,
                                                     p->target_fps);
            p->target_bitrate = cbr;
            p->port[0].video.nBitrate = cbr;
            p->port[1].video.nBitrate = cbr;
            p->bitrate_explicit_set = 1;
        }
        break;
    }
    case OMX_IndexParamControlRateSQR: {
        rc = apply_sqr_param_locked(p, (const OMX_EXT_VIDEO_PARAM_SQR *)pCompConfig);
        break;
    }
    case OMX_IndexConfigVideoFramerate: {
        const OMX_CONFIG_FRAMERATETYPE *cf = (const OMX_CONFIG_FRAMERATETYPE *)pCompConfig;
        if (cf->nSize < sizeof(*cf)) { rc = OMX_ErrorBadParameter; break; }
        OMX_U32 fps = cf->xEncodeFramerate >> 16;
        if (fps >= 1u && fps <= 240u) {
            p->target_fps = fps;
            p->port[0].video.xFramerate = (fps << 16);
            p->port[1].video.xFramerate = (fps << 16);
        }
        break;
    }
    case OMX_IndexConfigVideoIntraVOPRefresh: {
        const OMX_CONFIG_INTRAREFRESHVOPTYPE *ci = (const OMX_CONFIG_INTRAREFRESHVOPTYPE *)pCompConfig;
        if (ci->nSize < sizeof(*ci)) { rc = OMX_ErrorBadParameter; break; }
        if (ci->IntraRefreshVOP != 0u) p->force_idr_pending = 1u;
        break;
    }
    case OMX_IndexConfigOperatingRate:
    case OMX_IndexExtOperatingRate: {
        const OMX_PARAM_U32TYPE *op = (const OMX_PARAM_U32TYPE *)pCompConfig;
        if (op->nSize < sizeof(*op)) { rc = OMX_ErrorBadParameter; break; }
        if (op->nU32 > 0u) p->operating_rate = op->nU32;
        break;
    }
    case OMX_IndexExtHdrMasteringDisplayColourVolume:
        rc = omx_set_hdr_colour_volume_locked(
            p, (const OMX_EXT_HDR_MASTERING_DISPLAY_COLOUR_VOLUME *)pCompConfig);
        break;
    case OMX_IndexExtHdrContentLightLevel:
        rc = omx_set_hdr_content_light_locked(
            p, (const OMX_EXT_HDR_CONTENT_LIGHT_LEVEL *)pCompConfig);
        break;
    case OMX_IndexExtDijunSpatialDapEncConfig: {
        const OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *dv = (const OMX_EXT_DIJUN_SPATIAL_DAP_ENC_CONFIG *)pCompConfig;
        if (dv->nSize < 28u) { rc = OMX_ErrorBadParameter; break; }
        if (!p->desc.is_encoder || p->desc.codec_type != DIJUN_VPU_CODEC_HEVC) {
            rc = OMX_ErrorUnsupportedSetting;
            break;
        }
        if (dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_NONE &&
            dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_8_4 &&
            dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_8_1) {
            rc = OMX_ErrorUnsupportedSetting;
            break;
        }
        if (dv->rpuLen > DIJUN_VPU_MAX_RPU_BYTES ||
            (dv->rpuLen > 0u && dv->nSize < 28u + dv->rpuLen)) {
            rc = OMX_ErrorBadParameter;
            break;
        }
        if (dv->dyn_hdrProfile != DIJUN_DYN_HDR_ENC_PROFILE_NONE) {
            p->dyn_hdr_enc_profile = (uint8_t)dv->dyn_hdrProfile;
        }
        p->dyn_hdr_rpu_verify_crc = dv->verifyCrc ? 1u : 0u;
        if (dv->rpuLen > 0u) {
            memcpy(p->dyn_hdr_rpu_buf, dv->rpuData, dv->rpuLen);
            p->dyn_hdr_rpu_len = dv->rpuLen;
            p->dyn_hdr_rpu_pending = 1u;
        }
        break;
    }
    default:
        break;
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

static OMX_U32 comp_get_ext_index(OMX_HANDLETYPE hComp, OMX_STRING cParameterName, OMX_U32 *pIndexType)
{
    if (!hComp || !cParameterName || !pIndexType) return OMX_ErrorBadParameter;
    if (strcmp(cParameterName, g_dijun_omx_build_tag) == 0 ||
        strcmp(cParameterName, g_dijun_omx_r4p9_m1_next_tag) == 0 ||
        strcmp(cParameterName, g_dijun_omx_r4p8_m1_tag) == 0 ||
        strcmp(cParameterName, g_dijun_omx_w44_tag) == 0 ||
        strcmp(cParameterName, g_dijun_omx_compat_tag) == 0 ||
        strcmp(cParameterName, "dijun-omx-core-w42p1-20261125") == 0 ||
        strcmp(cParameterName, "dijun-omx-core-w42-20261125") == 0 ||
        strcmp(cParameterName, "dijun-omx-core-w41r5-20261125") == 0 ||
        strcmp(cParameterName, "dijun-omx-core-w38r4-20261124") == 0) {
        *pIndexType = 0x7F000099u;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "MasteringDisplayColourVolume") != NULL) {
        *pIndexType = OMX_IndexExtHdrMasteringDisplayColourVolume;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "ContentLightLevel") != NULL) {
        *pIndexType = OMX_IndexExtHdrContentLightLevel;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "PopSpatialDapRpu") != NULL) {
        *pIndexType = OMX_IndexExtDijunPopSpatialDapRpu;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "EnableAfbc") != NULL) {
        *pIndexType = OMX_IndexExtDijunEnableAfbc;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "LastFrameFlags") != NULL) {
        *pIndexType = OMX_IndexExtDijunLastFrameFlags;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "SwFallbackFrames") != NULL) {
        *pIndexType = OMX_IndexExtDijunSwFallbackFrames;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "LastBackendUsed") != NULL) {
        *pIndexType = OMX_IndexExtDijunLastBackendUsed;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "SpatialDapEncConfig") != NULL) {
        *pIndexType = OMX_IndexExtDijunSpatialDapEncConfig;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "ThermalState") != NULL) {
        *pIndexType = OMX_IndexExtDijunThermalState;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "SupportBufferType") != NULL) {
        *pIndexType = 0x7F000001u;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "OperatingRate") != NULL ||
        strstr(cParameterName, "operatingRate") != NULL) {
        *pIndexType = OMX_IndexConfigOperatingRate;
        return OMX_ErrorNone;
    }
    if (strstr(cParameterName, "enableAndroidNativeBuffers") != NULL) {
        *pIndexType = 0x7F000002u;
        return OMX_ErrorNone;
    }
    *pIndexType = 0x7F000010u;
    return OMX_ErrorNone;
}

static OMX_U32 comp_get_state(OMX_HANDLETYPE hComp, OMX_U32 *pState)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pState) return OMX_ErrorBadParameter;
    pthread_mutex_lock(&p->mu);
    *pState = p->state;
    pthread_mutex_unlock(&p->mu);
    return OMX_ErrorNone;
}

static OMX_U32 comp_tunnel_request(OMX_HANDLETYPE hComp, OMX_U32 nPort, OMX_HANDLETYPE hTun,
                                   OMX_U32 nTunPort, OMX_PTR pSetup)
{
    (void)hComp; (void)nPort; (void)hTun; (void)nTunPort; (void)pSetup;
    return OMX_ErrorNotImplemented;
}

static struct omx_buf_slot *alloc_slot_locked(struct omx_vpu_priv *p, uint32_t *out_slot_id)
{
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        if (!p->bufs[i].in_use) {
            if (out_slot_id) *out_slot_id = (uint32_t)(i + 1u);
            return &p->bufs[i];
        }
    }
    return NULL;
}

static OMX_U32 comp_use_buffer(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBufferHdr,
                               OMX_U32 nPortIndex, OMX_PTR pAppPrivate,
                               OMX_U32 nSizeBytes, OMX_U8 *pBuffer)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !ppBufferHdr || nPortIndex >= 2u || !pBuffer) return OMX_ErrorBadParameter;

    pthread_mutex_lock(&p->mu);
    uint32_t port_btype = p->port_buf_type[nPortIndex];
    pthread_mutex_unlock(&p->mu);

    int32_t maybe_fd = -1;
    if (nSizeBytes >= sizeof(int32_t)) {
        memcpy(&maybe_fd, pBuffer, sizeof(int32_t));
    }

    int treat_as_fd = 0;
    int is_handle_buf = 0;
    struct ohos_buffer_handle_prefix bh;
    memset(&bh, 0, sizeof(bh));

    if (port_btype == OHOS_CODEC_BUF_TYPE_HANDLE ||
        (pAppPrivate == NULL && port_btype == 0u && nSizeBytes >= sizeof(bh))) {
        if (nSizeBytes < sizeof(bh)) return OMX_ErrorBadParameter;
        memcpy(&bh, pBuffer, sizeof(bh));
        if (bh.fd > 2 &&
            bh.width >= 16 && bh.width <= 16384 &&
            bh.height >= 16 && bh.height <= 16384 &&
            bh.stride >= 16 && bh.stride <= 65536 &&
            bh.size >= bh.width * bh.height &&
            is_dmabuf_or_memfd(bh.fd, 1u)) {
            treat_as_fd = 1;
            is_handle_buf = 1;
            maybe_fd = bh.fd;
        } else if (port_btype == OHOS_CODEC_BUF_TYPE_HANDLE) {
            return OMX_ErrorBadParameter;
        }
    }

    if (!treat_as_fd && pAppPrivate != NULL) {
        uintptr_t ap_untagged = ((uintptr_t)pAppPrivate) & 0x00FFFFFFFFFFFFFFULL;
        if (ap_untagged >= 0x10000ULL && (ap_untagged & (sizeof(int32_t) - 1u)) == 0ULL) {
            int32_t priv_fd = -1;
            memcpy(&priv_fd, pAppPrivate, sizeof(int32_t));
            if (priv_fd > 2 && priv_fd == maybe_fd && is_dmabuf_or_memfd(maybe_fd, 1u)) {
                treat_as_fd = 1;
            }
        }
    }
    if (!treat_as_fd && port_btype == OHOS_CODEC_BUF_TYPE_DMA_FD &&
        is_dmabuf_or_memfd(maybe_fd, 1u)) {
        treat_as_fd = 1;
    }
    if (!treat_as_fd && port_btype == 0u &&
        is_dmabuf_or_memfd(maybe_fd, nSizeBytes)) {
        treat_as_fd = 1;
    }

    uint64_t bh_mod = 0ULL;
    uint64_t bh_usage = 0ULL;
    uint32_t bh_slice_h = (is_handle_buf && bh.height > 0) ? (uint32_t)bh.height : 0u;
    if (is_handle_buf &&
        (nSizeBytes >= (OMX_U32)sizeof(ohos_buffer_handle_full) ||
         port_btype == OHOS_CODEC_BUF_TYPE_HANDLE)) {
        ohos_buffer_handle_full bh_full;
        memcpy(&bh_full, pBuffer, sizeof(bh_full));
        bh_usage = bh_full.usage;
        bh_mod = extract_omx_bh_drm_modifier(pBuffer);
        bh_slice_h = extract_omx_bh_slice_height(pBuffer, (uint32_t)bh.height);
    }

    int dup_fd = -1;
    if (treat_as_fd) {
        dup_fd = fcntl(maybe_fd, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) return OMX_ErrorInsufficientResources;
    }

    pthread_mutex_lock(&p->mu);
    uint32_t slot_id = 0u;
    struct omx_buf_slot *sl = alloc_slot_locked(p, &slot_id);
    if (!sl) {
        pthread_mutex_unlock(&p->mu);
        if (dup_fd >= 0) close(dup_fd);
        return OMX_ErrorInsufficientResources;
    }
    memset(sl, 0, sizeof(*sl));
    sl->slot_id = slot_id;
    sl->in_use = 1;
    sl->is_fd = treat_as_fd;
    sl->owned_fd = dup_fd;
    sl->own_alloc = 0;
    sl->is_handle_buf = is_handle_buf;
    if (is_handle_buf) {
        sl->bh_width = (uint32_t)bh.width;
        sl->bh_height = (uint32_t)bh.height;
        sl->bh_slice_height = (bh_slice_h >= (uint32_t)bh.height) ? bh_slice_h : (uint32_t)bh.height;
        sl->bh_stride = (uint32_t)bh.stride;
        sl->bh_size = (uint32_t)bh.size;
        sl->bh_format = bh.format;
        sl->bh_usage = bh_usage;
        sl->bh_modifier = bh_mod;
    }
    sl->is_dyn_handle = (!treat_as_fd &&
                         (port_btype == OHOS_CODEC_BUF_TYPE_DYN_HDL ||
                          (p->desc.is_encoder && nPortIndex == 0u &&
                           pAppPrivate == NULL && nSizeBytes >= 16u && nSizeBytes <= 64u))) ? 1 : 0;
    sl->port_idx = nPortIndex;
    sl->hdr.nSize = (OMX_U32)sizeof(sl->hdr);
    sl->hdr.nVersion = 0x01010002u;
    sl->hdr.pBuffer = pBuffer;
    if (is_handle_buf) {
        /* BUG-GFX-07: Compute actual pixel footprint from bh.stride (NOT (w+15)&~15!) so
         * 128B-aligned portrait SurfaceHandles (720x1280->768, 540x960->640, 480x852->512)
         * never falsely lose 4096 bytes of backing capacity! */
        uint32_t act_sb = (uint32_t)bh.stride;
        uint32_t act_h_even = ((uint32_t)bh.height + 1u) & ~1u;
        uint32_t act_h_c16  = (act_h_even + 15u) & ~15u;
        uint32_t act_h_c64  = ((uint32_t)bh.height + 63u) & ~63u;
        uint64_t vis_px64 = 0ULL, c16_px64 = 0ULL, c64_px64 = 0ULL;
        if (is_ohos_rgb32_8bit(bh.format) || bh.format == OHOS_PIXEL_FMT_RGBA_1010102) {
            uint32_t bh_back = ((uint32_t)bh.height + 3u) & ~3u;
            vis_px64 = (uint64_t)act_sb * (uint64_t)bh_back;
            c16_px64 = vis_px64;
            c64_px64 = (uint64_t)act_sb * (uint64_t)act_h_c64;
        } else {
            vis_px64 = (uint64_t)act_sb * (uint64_t)act_h_even * 3ULL / 2ULL;
            c16_px64 = (uint64_t)act_sb * (uint64_t)act_h_c16 * 3ULL / 2ULL;
            c64_px64 = (uint64_t)act_sb * (uint64_t)act_h_c64 * 3ULL / 2ULL;
        }
        uint32_t actual_vis_px = (uint32_t)((vis_px64 + 4095ULL) & ~4095ULL);
        uint32_t actual_c16_px = (uint32_t)((c16_px64 + 4095ULL) & ~4095ULL);
        uint32_t actual_c64_px = (uint32_t)((c64_px64 + 4095ULL) & ~4095ULL);

        struct stat bh_st;
        int has_sep_dmta_tail = (dup_fd >= 0 && fstat(dup_fd, &bh_st) == 0 &&
                                 bh_st.st_size > 0 &&
                                 (uint64_t)bh_st.st_size >= (uint64_t)(uint32_t)bh.size + 4096ULL) ? 1 : 0;
        if (has_sep_dmta_tail) {
            /* buffer_vdi SurfaceHandles store pure pixel backing in bh.size and +4096 DMTA in st_size */
            sl->hdr.nAllocLen = (uint32_t)bh.size;
        } else if ((bh_mod != 0ULL ||
                    (uint32_t)bh.size == actual_vis_px + 4096u ||
                    (uint32_t)bh.size == actual_c16_px + 4096u ||
                    (uint32_t)bh.size >= actual_c64_px + 4096u) &&
                   (uint32_t)bh.size > 4096u && ((uint32_t)bh.size & 4095u) == 0u) {
            sl->hdr.nAllocLen = (uint32_t)bh.size - 4096u;
        } else {
            sl->hdr.nAllocLen = ((uint32_t)bh.size > nSizeBytes) ? (uint32_t)bh.size : nSizeBytes;
        }
    } else {
        sl->hdr.nAllocLen = nSizeBytes;
    }
    sl->hdr.pPlatformPrivate = sl;
    sl->hdr.nInputPortIndex = nPortIndex;
    sl->hdr.nOutputPortIndex = nPortIndex;
    *ppBufferHdr = &sl->hdr;
    int emit_port_en = 0;
    OMX_CALLBACKTYPE cbs = p->cbs;
    OMX_PTR app = p->app_data;
    if (nPortIndex < 2u) {
        uint32_t need = p->port[nPortIndex].nBufferCountActual;
        uint32_t have = count_port_bufs_locked(p, nPortIndex);
        if (need > 0u && have >= need) {
            p->port[nPortIndex].bPopulated = 1u;
            if (p->port_enabling[nPortIndex]) {
                finish_port_enable_locked(p, nPortIndex);
                emit_port_en = 1;
            }
        }
    }
    pthread_mutex_unlock(&p->mu);
    if (emit_port_en && cbs.EventHandler) {
        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                         OMX_CommandPortEnable, nPortIndex, NULL);
    }
    return OMX_ErrorNone;
}

static OMX_U32 comp_allocate_buffer(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppBuffer,
                                    OMX_U32 nPortIndex, OMX_PTR pAppPrivate, OMX_U32 nSizeBytes)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !ppBuffer || nPortIndex >= 2u) return OMX_ErrorBadParameter;

    pthread_mutex_lock(&p->mu);
    OMX_U32 sess_err = ensure_vpu_session_locked(p);
    if (omx_strict_hw_required(p) && sess_err != OMX_ErrorNone) {
        p->hw_fatal_err = sess_err;
        pthread_mutex_unlock(&p->mu);
        return sess_err;
    }

    int is_bitstream = (p->desc.is_encoder && nPortIndex == 1u) ||
                       (!p->desc.is_encoder && nPortIndex == 0u);
    int alloc_as_handle = (!is_bitstream &&
                           (p->port_buf_type[nPortIndex] == OHOS_CODEC_BUF_TYPE_HANDLE ||
                            (nSizeBytes == 0u && !p->desc.is_encoder && nPortIndex == 1u))) ? 1 : 0;

    uint32_t bh_w = 0u, bh_h = 0u, bh_slice_h = 0u, bh_stride = 0u;
    uint32_t pixel_bytes = 0u, aligned_pixels = 0u, alloc_total = 0u;
    int32_t bh_fmt = OHOS_PIXEL_FMT_YCBCR_420_SP;

    if (alloc_as_handle) {
        bh_fmt = (p->port_pix_fmt[nPortIndex] != 0)
                     ? p->port_pix_fmt[nPortIndex]
                     : omx_or_graphic_to_ohos_pixfmt_ex(p->port[nPortIndex].video.eColorFormat,
                                                        0, (int)p->desc.is_encoder);
        /* MOD04-R4: Keep BufferHandle->height equal to visible height (e.g. 1080/536/804/810)
         * so ArkWeb frame_info_helper AND ordinary CPU OH_NativeBuffer_Map consumers agree 100%
         * with VC9000D PPU0 compact output, while still reserving full aligned backing_h
         * (align64(align16/8(vis_h)) + 4KB DMTA tail) for any uncropped/interlaced fallback! */
        uint32_t raw_vis_w = p->port[nPortIndex].video.nFrameWidth;
        uint32_t raw_vis_h = p->port[nPortIndex].video.nFrameHeight;
        uint32_t min_backing_h = (p->desc.codec_type == DIJUN_VPU_CODEC_AVC)
                                     ? ((raw_vis_h + 15u) & ~15u)
                                     : ((raw_vis_h + 7u) & ~7u);
        uint32_t eff_slice_h = p->port[nPortIndex].video.nSliceHeight;
        if (eff_slice_h < min_backing_h) eff_slice_h = min_backing_h;
        calc_surface_handle_layout(raw_vis_w,
                                   eff_slice_h,
                                   bh_fmt, &bh_w, &bh_slice_h, &bh_stride,
                                   &pixel_bytes, &aligned_pixels, &alloc_total);
        uint32_t vis_h_norm = (raw_vis_h >= 16u) ? raw_vis_h : bh_slice_h;
        if (vis_h_norm > 16384u) vis_h_norm = 16384u;
        if (!is_ohos_rgb32_8bit(bh_fmt) && bh_fmt != OHOS_PIXEL_FMT_RGBA_1010102) {
            vis_h_norm = (vis_h_norm + 1u) & ~1u;
        }
        bh_h = (vis_h_norm <= bh_slice_h) ? vis_h_norm : bh_slice_h;
        if (nSizeBytes > aligned_pixels) {
            aligned_pixels = (nSizeBytes + 4095u) & ~4095u;
            alloc_total = aligned_pixels + 4096u;
        }
    } else {
        alloc_total = nSizeBytes;
        if (alloc_total == 0u) {
            alloc_total = p->port[nPortIndex].nBufferSize ? p->port[nPortIndex].nBufferSize : 65536u;
        }
    }

    int fd = -1;
    uint32_t alloc_heap_used = DIJUN_VPU_HEAP_NONE;
    if (p->cli_connected) {
        pthread_mutex_lock(&p->cli_mu);
        (void)dijun_vpu_client_alloc_dmabuf_ex(&p->cli, alloc_total, &fd, &alloc_heap_used);
        pthread_mutex_unlock(&p->cli_mu);
    }
    if (fd < 0) {
        alloc_heap_used = DIJUN_VPU_HEAP_NONE;
        (void)dijun_vpu_alloc_dmabuf_with_ops(NULL, alloc_total, &fd, &alloc_heap_used);
    }
    if (fd < 0) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorInsufficientResources;
    }

    uint32_t slot_id = 0u;
    struct omx_buf_slot *sl = alloc_slot_locked(p, &slot_id);
    if (!sl) {
        pthread_mutex_unlock(&p->mu);
        close(fd);
        return OMX_ErrorInsufficientResources;
    }
    memset(sl, 0, sizeof(*sl));
    sl->slot_id = slot_id;
    sl->in_use = 1;
    sl->is_fd = 1;
    sl->owned_fd = fd;
    sl->own_alloc = 1;
    sl->port_idx = nPortIndex;
    if (map_slot_rw(sl, alloc_total) != 0 || !sl->mapped) {
        memset(sl, 0, sizeof(*sl));
        sl->owned_fd = -1;
        pthread_mutex_unlock(&p->mu);
        close(fd);
        return OMX_ErrorInsufficientResources;
    }

    sl->hdr.nSize = (OMX_U32)sizeof(sl->hdr);
    sl->hdr.nVersion = 0x01010002u;
    sl->hdr.pPlatformPrivate = sl;
    sl->hdr.nInputPortIndex = nPortIndex;
    sl->hdr.nOutputPortIndex = nPortIndex;

    if (alloc_as_handle) {
        uint32_t vis_w = p->port[nPortIndex].video.nFrameWidth ? p->port[nPortIndex].video.nFrameWidth : bh_w;
        uint32_t vis_h = p->port[nPortIndex].video.nFrameHeight ? p->port[nPortIndex].video.nFrameHeight : bh_h;
        /* MOD04-R4: All linear decoders (AVC/HEVC/VP9/AV1) pack chroma at visible even height
         * via VC9000D PPU0 compact output. Keep 'DJMD' reserve[4] == bh_h so CPU mmap, ArkWeb,
         * BufferVDI/DPU, and Mali OES agree 100%, while leaving Priority 2 DMTA_KEY_DIJUN_SLICE_H
         * unshadowed to dynamically convey coded slice_h on rare uncropped/interlaced fallbacks! */
        uint32_t bh_res_slice_h = (!p->desc.is_encoder) ? bh_h : bh_slice_h;
        init_surface_dmta_v4_buffer(fd, sl->mapped, aligned_pixels, alloc_total,
                                    bh_stride, bh_res_slice_h, vis_w, vis_h, bh_fmt,
                                    alloc_heap_used);
        sl->is_handle_buf = 1;
        sl->has_alloc_bh = 1;
        sl->bh_width = bh_w;
        sl->bh_height = bh_h;
        sl->bh_slice_height = bh_res_slice_h;
        sl->bh_stride = bh_stride;
        sl->bh_size = alloc_total;
        sl->bh_format = bh_fmt;

        memset(&sl->alloc_bh_storage, 0, sizeof(sl->alloc_bh_storage));
        sl->alloc_bh_storage.bh.fd = fd;
        sl->alloc_bh_storage.bh.width = (int32_t)bh_w;
        sl->alloc_bh_storage.bh.stride = (int32_t)bh_stride;
        sl->alloc_bh_storage.bh.height = (int32_t)bh_h;
        sl->alloc_bh_storage.bh.size = (int32_t)alloc_total;
        sl->alloc_bh_storage.bh.format = bh_fmt;
        sl->alloc_bh_storage.bh.usage = p->port_usage[nPortIndex] ? p->port_usage[nPortIndex] : 0x8408ULL;
        sl->alloc_bh_storage.bh.reserveFds = 0u;
        sl->alloc_bh_storage.bh.reserveInts = 5u;
        sl->alloc_bh_storage.reserve[0] = (int32_t)0x444A4D44u; /* 'DJMD' */
        sl->alloc_bh_storage.reserve[1] = 0; /* linear drm_modifier lo */
        sl->alloc_bh_storage.reserve[2] = 0; /* linear drm_modifier hi */
        sl->alloc_bh_storage.reserve[3] = 0;
        sl->alloc_bh_storage.reserve[4] = (int32_t)bh_res_slice_h;
        sl->hdr.pBuffer = (OMX_U8 *)&sl->alloc_bh_storage.bh;
        sl->hdr.nAllocLen = aligned_pixels;
    } else {
        sl->hdr.pBuffer = sl->mapped;
        sl->hdr.nAllocLen = alloc_total;
        if (pAppPrivate != NULL) {
            int32_t out_fd = fd;
            memcpy(pAppPrivate, &out_fd, sizeof(out_fd));
        }
    }

    *ppBuffer = &sl->hdr;
    int emit_port_en = 0;
    OMX_CALLBACKTYPE cbs = p->cbs;
    OMX_PTR app = p->app_data;
    if (nPortIndex < 2u) {
        uint32_t need = p->port[nPortIndex].nBufferCountActual;
        uint32_t have = count_port_bufs_locked(p, nPortIndex);
        if (need > 0u && have >= need) {
            p->port[nPortIndex].bPopulated = 1u;
            if (p->port_enabling[nPortIndex]) {
                finish_port_enable_locked(p, nPortIndex);
                emit_port_en = 1;
            }
        }
    }
    pthread_mutex_unlock(&p->mu);
    if (emit_port_en && cbs.EventHandler) {
        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                         OMX_CommandPortEnable, nPortIndex, NULL);
    }
    return OMX_ErrorNone;
}

static OMX_U32 comp_free_buffer(OMX_HANDLETYPE hComp, OMX_U32 nPortIndex, OMX_BUFFERHEADERTYPE *pBuffer)
{
    (void)nPortIndex;
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pBuffer) return OMX_ErrorBadParameter;

    pthread_mutex_lock(&p->mu);
    struct omx_buf_slot *sl = NULL;
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        if (p->bufs[i].in_use && &p->bufs[i].hdr == pBuffer) {
            sl = &p->bufs[i];
            break;
        }
    }
    if (!sl) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorBadParameter;
    }
    while (sl->cb_inflight > 0 &&
           !(p->worker_started && pthread_equal(pthread_self(), p->worker))) {
        pthread_cond_wait(&p->free_cv, &p->mu);
    }
    if (!sl->in_use || &sl->hdr != pBuffer) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorBadParameter;
    }
    for (size_t i = 0u; i < p->in_q_len; i++) {
        if (p->in_q[i] == sl) {
            memmove(&p->in_q[i], &p->in_q[i + 1u], (p->in_q_len - i - 1u) * sizeof(sl));
            p->in_q_len--;
            break;
        }
    }
    for (size_t i = 0u; i < p->out_q_len; i++) {
        if (p->out_q[i] == sl) {
            memmove(&p->out_q[i], &p->out_q[i + 1u], (p->out_q_len - i - 1u) * sizeof(sl));
            p->out_q_len--;
            break;
        }
    }
    OMX_U32 freed_port = sl->port_idx;
    if (freed_port == 1u && sl->ext_registered && sl->ext_pool_gen == p->cur_pool_gen) {
        p->ext_pool_dirty_unreg = 1;
    }
    if (sl->dmta_map) {
        munmap(sl->dmta_map, 4096u);
        sl->dmta_map = NULL;
    }
    if (sl->mapped) {
        munmap(sl->mapped, sl->map_len);
        sl->mapped = NULL;
        sl->map_len = 0u;
    }
    if (sl->owned_fd >= 0) {
        close(sl->owned_fd);
        sl->owned_fd = -1;
    }
    memset(sl, 0, sizeof(*sl));
    sl->owned_fd = -1;
    int emit_port_dis = 0;
    int do_unreg_pool = 0;
    uint32_t unreg_sid = 0u;
    uint32_t unreg_gen = 0u;
    OMX_CALLBACKTYPE cbs = p->cbs;
    OMX_PTR app = p->app_data;
    if (freed_port < 2u) {
        uint32_t rem = count_port_bufs_locked(p, freed_port);
        if (rem == 0u) {
            p->port[freed_port].bPopulated = 0u;
            /* R8-r10 VPU-3: If port 1 becomes completely unpopulated outside
             * OMX_CommandPortDisable while an external output pool generation
             * had registered slots, unregister that generation on sidecar so
             * sidecar releases stale DMA-BUF slots cleanly. */
            if (freed_port == 1u && p->ext_pool_active && p->ext_pool_dirty_unreg &&
                p->cli_connected && p->vpu_session_id != 0u) {
                unreg_sid = p->vpu_session_id;
                unreg_gen = p->cur_pool_gen;
                p->cur_pool_gen++;
                reset_ext_pool_slot_flags_locked(p);
                do_unreg_pool = 1;
            }
            if (p->port_disabling[freed_port]) {
                p->port_disabling[freed_port] = 0;
                emit_port_dis = 1;
            }
        }
    }
    pthread_mutex_unlock(&p->mu);
    if (do_unreg_pool) {
        struct dijun_vpu_unreg_pool_resp uresp;
        memset(&uresp, 0, sizeof(uresp));
        pthread_mutex_lock(&p->cli_mu);
        int urc = dijun_vpu_client_unreg_out_pool(&p->cli, unreg_sid, unreg_gen, &uresp);
        pthread_mutex_unlock(&p->cli_mu);
        if (urc == 0) {
            pthread_mutex_lock(&p->mu);
            if (uresp.active_pool_gen > p->cur_pool_gen) {
                p->cur_pool_gen = uresp.active_pool_gen;
            }
            pthread_mutex_unlock(&p->mu);
        }
    }
    if (emit_port_dis && cbs.EventHandler) {
        cbs.EventHandler(&p->comp, app, OMX_EventCmdComplete,
                         OMX_CommandPortDisable, freed_port, NULL);
    }
    return OMX_ErrorNone;
}

static OMX_U32 comp_empty_this_buffer(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE *pBuffer)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pBuffer) return OMX_ErrorBadParameter;
    pthread_mutex_lock(&p->mu);
    if (omx_strict_hw_required(p) && p->hw_fatal_err != OMX_ErrorNone) {
        OMX_U32 e = p->hw_fatal_err;
        pthread_mutex_unlock(&p->mu);
        return e;
    }
    struct omx_buf_slot *sl = (struct omx_buf_slot *)pBuffer->pPlatformPrivate;
    if (!sl || !sl->in_use || &sl->hdr != pBuffer || p->in_q_len >= MAX_OMX_BUFFERS) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorBadParameter;
    }
    /* R8-r10 VPU-2: Reject wrong-port, disabled/disabling-port, and duplicate enqueue. */
    if (sl->port_idx != 0u) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorBadPortIndex;
    }
    if (!p->port[0].bEnabled || p->port_disabling[0]) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorInvalidState;
    }
    for (size_t i = 0u; i < p->in_q_len; i++) {
        if (p->in_q[i] == sl) {
            pthread_mutex_unlock(&p->mu);
            return OMX_ErrorBadParameter;
        }
    }

    int is_dyn_cand = (p->desc.is_encoder && sl->port_idx == 0u && !sl->own_alloc &&
                       (sl->is_dyn_handle ||
                        (!sl->is_fd && sl->hdr.pBuffer &&
                         sl->hdr.nAllocLen >= 16u && sl->hdr.nAllocLen <= 64u)));
    if (is_dyn_cand) {
        sl->is_dyn_handle = 1;
        if (pBuffer->nFlags & OMX_BUFFERFLAG_EOS) {
            release_dyn_slot_fd_locked(sl);
        } else {
            const uint8_t *dyn_ptr = (const uint8_t *)pBuffer->pBuffer;
            uintptr_t ptr_val = 0u;
            if (!dyn_ptr) {
                release_dyn_slot_fd_locked(sl);
                pthread_mutex_unlock(&p->mu);
                return OMX_ErrorBadParameter;
            }
            if (sl->hdr.nAllocLen >= 16u && sizeof(ptr_val) == 8u) {
                memcpy(&ptr_val, dyn_ptr + 8u, sizeof(ptr_val));
            }
            if (ptr_val == 0u && sl->hdr.nAllocLen >= sizeof(ptr_val)) {
                memcpy(&ptr_val, dyn_ptr, sizeof(ptr_val));
            }
            uint64_t untagged = ((uint64_t)ptr_val) & 0x00FFFFFFFFFFFFFFULL;
            if (untagged < 0x10000ULL || (untagged & (sizeof(void *) - 1u)) != 0ULL) {
                release_dyn_slot_fd_locked(sl);
                pthread_mutex_unlock(&p->mu);
                return OMX_ErrorBadParameter;
            }
            ohos_buffer_handle_full bh;
            memset(&bh, 0, sizeof(bh));
            memcpy(&bh, (const void *)ptr_val, sizeof(bh));
            if (bh.fd <= 2 || !is_dmabuf_or_memfd(bh.fd, 1u)) {
                release_dyn_slot_fd_locked(sl);
                pthread_mutex_unlock(&p->mu);
                return OMX_ErrorBadParameter;
            }
            int new_fd = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
            if (new_fd < 0) {
                release_dyn_slot_fd_locked(sl);
                pthread_mutex_unlock(&p->mu);
                return OMX_ErrorInsufficientResources;
            }
            release_dyn_slot_fd_locked(sl);
            sl->is_fd = 1;
            sl->owned_fd = new_fd;
            sl->dyn_width = (bh.width >= 16 && bh.width <= 16384) ? (uint32_t)bh.width : 0u;
            sl->dyn_height = (bh.height >= 16 && bh.height <= 16384) ? (uint32_t)bh.height : 0u;
            sl->dyn_stride = (bh.stride >= 16 && bh.stride <= 65536) ? (uint32_t)bh.stride : 0u;
            sl->dyn_format = bh.format;
            sl->dyn_usage = bh.usage;
            sl->dyn_modifier = extract_omx_bh_drm_modifier((const void *)ptr_val);
            uint32_t bh_sz = (bh.size > 0) ? (uint32_t)bh.size : 0u;
            struct stat dyn_st;
            if (fstat(new_fd, &dyn_st) == 0 && dyn_st.st_size > 0 &&
                (uint64_t)dyn_st.st_size <= 0xFFFFFFFFULL && bh_sz == 0u) {
                bh_sz = (uint32_t)dyn_st.st_size;
            }
            sl->dyn_bytes = bh_sz;
        }
    }

    p->in_q[p->in_q_len++] = sl;
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return OMX_ErrorNone;
}

static OMX_U32 comp_fill_this_buffer(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE *pBuffer)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pBuffer) return OMX_ErrorBadParameter;
    pthread_mutex_lock(&p->mu);
    if (omx_strict_hw_required(p) && p->hw_fatal_err != OMX_ErrorNone) {
        OMX_U32 e = p->hw_fatal_err;
        pthread_mutex_unlock(&p->mu);
        return e;
    }
    struct omx_buf_slot *sl = (struct omx_buf_slot *)pBuffer->pPlatformPrivate;
    if (!sl || !sl->in_use || &sl->hdr != pBuffer || p->out_q_len >= MAX_OMX_BUFFERS) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorBadParameter;
    }
    /* R8-r10 VPU-2: Reject wrong-port, disabled/disabling-port, and duplicate enqueue. */
    if (sl->port_idx != 1u) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorBadPortIndex;
    }
    if (!p->port[1].bEnabled || p->port_disabling[1]) {
        pthread_mutex_unlock(&p->mu);
        return OMX_ErrorInvalidState;
    }
    for (size_t i = 0u; i < p->out_q_len; i++) {
        if (p->out_q[i] == sl) {
            pthread_mutex_unlock(&p->mu);
            return OMX_ErrorBadParameter;
        }
    }
    p->out_q[p->out_q_len++] = sl;
    p->ext_ret_seq++;
    p->ext_miss_wait = 0;
    if (p->ext_dpb_floor > 0u && p->out_q_len >= (size_t)p->ext_dpb_floor + 2u) {
        reset_ext_dpb_floor_locked(p);
    }
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return OMX_ErrorNone;
}

static OMX_U32 comp_set_callbacks(OMX_HANDLETYPE hComp, OMX_CALLBACKTYPE *pCallbacks, OMX_PTR pAppData)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !pCallbacks) return OMX_ErrorBadParameter;
    pthread_mutex_lock(&p->mu);
    p->cbs = *pCallbacks;
    p->app_data = pAppData;
    pthread_mutex_unlock(&p->mu);
    return OMX_ErrorNone;
}

static OMX_U32 comp_deinit(OMX_HANDLETYPE hComp)
{
    if (!hComp) return OMX_ErrorInvalidComponent;
    const struct omx_vpu_priv *cand = (const struct omx_vpu_priv *)hComp;
    struct omx_vpu_priv *p = NULL;
    pthread_mutex_lock(&g_core_mu);
    struct omx_vpu_priv **pp = &g_active_handles;
    while (*pp) {
        if (*pp == cand) {
            if ((*pp)->worker_started && pthread_equal(pthread_self(), (*pp)->worker)) {
                pthread_mutex_unlock(&g_core_mu);
                return OMX_ErrorInvalidState;
            }
            p = *pp;
            *pp = p->reg_next;
            p->reg_next = NULL;
            p->deinit_started = 1;
            break;
        }
        pp = &(*pp)->reg_next;
    }
    pthread_mutex_unlock(&g_core_mu);
    if (!p) return OMX_ErrorInvalidComponent;

    pthread_mutex_lock(&p->mu);
    p->stop_worker = 1;
    pthread_cond_broadcast(&p->cv);
    int started = p->worker_started;
    pthread_mutex_unlock(&p->mu);

    if (started) pthread_join(p->worker, NULL);
    dijun_h264_sw_ctx_free(&p->local_sw_h264);
    p->local_sw_h264_init = 0;
    dijun_vpu_sw_dec_ctx_free(&p->local_sw_dec);

    pthread_mutex_lock(&p->mu);
    close_vpu_session_locked(p);
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) {
        if (p->bufs[i].dmta_map) {
            munmap(p->bufs[i].dmta_map, 4096u);
            p->bufs[i].dmta_map = NULL;
        }
        if (p->bufs[i].mapped) {
            munmap(p->bufs[i].mapped, p->bufs[i].map_len);
            p->bufs[i].mapped = NULL;
        }
        if (p->bufs[i].owned_fd >= 0) {
            close(p->bufs[i].owned_fd);
            p->bufs[i].owned_fd = -1;
        }
        p->bufs[i].in_use = 0;
    }
    release_stage_bufs_locked(p);
    enc_clear_pending_locked(p, 1);
    if (p->dec_budget_tracked) {
        p->dec_budget_tracked = 0;
        __atomic_sub_fetch(&g_omx_active_dec_handles, 1u, __ATOMIC_ACQ_REL);
    }
    p->priv_magic = 0u;
    pthread_mutex_unlock(&p->mu);
    pthread_cond_destroy(&p->free_cv);
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->cli_mu);
    pthread_mutex_destroy(&p->mu);
    free(p);
    return OMX_ErrorNone;
}

static OMX_U32 comp_use_egl_image(OMX_HANDLETYPE hComp, OMX_BUFFERHEADERTYPE **ppHdr,
                                  OMX_U32 nPort, OMX_PTR pApp, void *eglImg)
{
    (void)hComp; (void)ppHdr; (void)nPort; (void)pApp; (void)eglImg;
    return OMX_ErrorNotImplemented;
}

static OMX_U32 comp_role_enum(OMX_HANDLETYPE hComp, OMX_U8 *cRole, OMX_U32 nIndex)
{
    struct omx_vpu_priv *p = (struct omx_vpu_priv *)hComp;
    if (!p || !cRole) return OMX_ErrorBadParameter;
    if (nIndex > 0u) return OMX_ErrorNoMore;
    snprintf((char *)cRole, 128, "%s", p->desc.role);
    return OMX_ErrorNone;
}

/* ---- OpenMAX IL 1.1.2 Core Entrypoints ---- */

OMX_U32 OMX_Init(void)
{
    pthread_mutex_lock(&g_core_mu);
    g_omx_init_ref++;
    pthread_mutex_unlock(&g_core_mu);
    return OMX_ErrorNone;
}

OMX_U32 OMX_Deinit(void)
{
    pthread_mutex_lock(&g_core_mu);
    if (g_omx_init_ref > 0u) g_omx_init_ref--;
    pthread_mutex_unlock(&g_core_mu);
    return OMX_ErrorNone;
}

OMX_U32 OMX_ComponentNameEnum(OMX_STRING cComponentName, OMX_U32 nNameLength, OMX_U32 nIndex)
{
    if (!cComponentName || nNameLength == 0u) return OMX_ErrorBadParameter;
    OMX_U32 seen = 0u;
    for (size_t i = 0u; i < g_omx_comp_cnt; i++) {
        if (!comp_visible_now(&g_omx_comps[i])) continue;
        if (seen == nIndex) {
            snprintf(cComponentName, nNameLength, "%s", g_omx_comps[i].name);
            return OMX_ErrorNone;
        }
        seen++;
    }
    return OMX_ErrorNoMore;
}

OMX_U32 OMX_GetHandle(OMX_HANDLETYPE *pHandle, OMX_STRING cComponentName,
                      OMX_PTR pAppData, OMX_CALLBACKTYPE *pCallBacks)
{
    if (!pHandle || !cComponentName || !pCallBacks) return OMX_ErrorBadParameter;
    *pHandle = NULL;

    const struct omx_comp_desc *found = NULL;
    for (size_t i = 0u; i < g_omx_comp_cnt; i++) {
        if (strcmp(g_omx_comps[i].name, cComponentName) == 0 &&
            comp_visible_now(&g_omx_comps[i])) {
            found = &g_omx_comps[i];
            break;
        }
    }
    if (!found) return OMX_ErrorComponentNotFound;

    /* Mandatory Anti-Gray Gate:
     * Verify Sidecar vpu.v1 is live AND VC8000D hw_vdec=1 BEFORE granting a decoder handle! */
    struct dijun_vpu_client pre_cli;
    memset(&pre_cli, 0, sizeof(pre_cli));
    pre_cli.sock_fd = -1;
    int pre_connected = 0;
    int pre_v2 = 0;
    int pre_repack = 0;
    int pre_hw_vdec = 0;
    int pre_hw_venc = 0;
    struct dijun_vpu_probe_resp_v2 pre_caps;
    memset(&pre_caps, 0, sizeof(pre_caps));

    if (!found->is_encoder || dijun_vpu_strict_hw_enc_enabled()) {
        if (dijun_vpu_client_connect(&pre_cli, NULL) != 0) {
            return OMX_ErrorInsufficientResources;
        }
        if (dijun_vpu_client_query_caps(&pre_cli, &pre_caps) == 0) {
            pre_v2 = 1;
        } else if (dijun_vpu_client_probe(&pre_cli, &pre_caps.base) != 0) {
            dijun_vpu_client_close(&pre_cli);
            return OMX_ErrorInsufficientResources;
        }
        pre_hw_vdec = probe_resp_has_hw_vdec(&pre_caps.base);
        pre_hw_venc = probe_resp_has_hw_venc(&pre_caps.base);
        if (!found->is_encoder && !pre_hw_vdec) {
            dijun_vpu_client_close(&pre_cli);
            return OMX_ErrorHardware;
        }
        if (found->is_encoder && !pre_hw_venc) {
            dijun_vpu_client_close(&pre_cli);
            return OMX_ErrorHardware;
        }
        if (!found->is_encoder && found->codec_type == DIJUN_VPU_CODEC_AV1 &&
            (!pre_v2 || (pre_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_AV1) == 0u)) {
            dijun_vpu_client_close(&pre_cli);
            return OMX_ErrorHardware;
        }
        pre_repack = (strstr(pre_caps.base.backend_desc, "repack=1") != NULL) ? 1 : 0;
        pre_connected = 1;
    }

    struct omx_vpu_priv *p = (struct omx_vpu_priv *)calloc(1u, sizeof(*p));
    if (!p) {
        if (pre_connected) dijun_vpu_client_close(&pre_cli);
        return OMX_ErrorInsufficientResources;
    }

    p->priv_magic = OMX_PRIV_MAGIC;
    p->desc = *found;
    p->cbs = *pCallBacks;
    p->app_data = pAppData;
    p->state = OMX_StateLoaded;
    if (pre_connected) {
        p->cli = pre_cli;
        p->cli_connected = 1;
        p->bridge_probed = 1;
        p->bridge_v2_supported = pre_v2;
        p->bridge_supports_repack = pre_repack;
        p->bridge_hw_vdec = pre_hw_vdec;
        p->bridge_hw_venc = pre_hw_venc;
        p->bridge_caps = pre_caps;
    } else {
        p->cli.sock_fd = -1;
    }
    p->stage_dec_fd = -1;
    p->stage_in_fd = -1;
    for (size_t i = 0u; i < MAX_OMX_BUFFERS; i++) p->bufs[i].owned_fd = -1;

    init_default_ports(p);
    if (strcmp(found->name, "c2.xring.spatial_dap.encoder") == 0) {
        p->dyn_hdr_enc_profile = DIJUN_DYN_HDR_ENC_PROFILE_8_4;
        p->dyn_hdr_rpu_verify_crc = 1u;
        p->hevc_param.profile = 2u; /* HEVC Main10 */
        p->port[0].video.eColorFormat = OMX_COLOR_FormatVendorP010;
        p->port_pix_fmt[0] = OHOS_PIXEL_FMT_YCBCR_P010;
        uint32_t p010_sb = dijun_vpu_aligned_stride_bytes(p->port[0].video.nFrameWidth,
                                                          DIJUN_VPU_FMT_P010);
        p->port[0].video.nStride = (OMX_S32)p010_sb;
        p->port[0].nBufferSize = p010_sb * p->port[0].video.nSliceHeight * 3u / 2u;
        p->colorspace.primary = 9u;
        p->colorspace.transfer = 18u;
        p->colorspace.matrix = 9u;
        p->colorspace.isFullRange = 0u;
        p->colorspace_user_set = 1;
    }
    pthread_mutex_init(&p->mu, NULL);
    pthread_mutex_init(&p->cli_mu, NULL);
    pthread_cond_init(&p->cv, NULL);
    pthread_cond_init(&p->free_cv, NULL);

    p->comp.nSize = (OMX_U32)sizeof(OMX_COMPONENTTYPE);
    p->comp.nVersion = 0x01010002u;
    p->comp.pComponentPrivate = p;
    p->comp.pApplicationPrivate = pAppData;
    p->comp.GetComponentVersion = comp_get_version;
    p->comp.SendCommand = comp_send_command;
    p->comp.GetParameter = comp_get_parameter;
    p->comp.SetParameter = comp_set_parameter;
    p->comp.GetConfig = comp_get_config;
    p->comp.SetConfig = comp_set_config;
    p->comp.GetExtensionIndex = comp_get_ext_index;
    p->comp.GetState = comp_get_state;
    p->comp.ComponentTunnelRequest = comp_tunnel_request;
    p->comp.UseBuffer = comp_use_buffer;
    p->comp.AllocateBuffer = comp_allocate_buffer;
    p->comp.FreeBuffer = comp_free_buffer;
    p->comp.EmptyThisBuffer = comp_empty_this_buffer;
    p->comp.FillThisBuffer = comp_fill_this_buffer;
    p->comp.SetCallbacks = comp_set_callbacks;
    p->comp.ComponentDeInit = comp_deinit;
    p->comp.UseEGLImage = comp_use_egl_image;
    p->comp.ComponentRoleEnum = comp_role_enum;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512u * 1024u);
    pthread_mutex_lock(&p->mu);
    if (pthread_create(&p->worker, &attr, omx_worker_main, p) != 0) {
        pthread_mutex_unlock(&p->mu);
        pthread_attr_destroy(&attr);
        if (p->cli_connected) dijun_vpu_client_close(&p->cli);
        pthread_cond_destroy(&p->free_cv);
        pthread_cond_destroy(&p->cv);
        pthread_mutex_destroy(&p->cli_mu);
        pthread_mutex_destroy(&p->mu);
        free(p);
        return OMX_ErrorInsufficientResources;
    }
    p->worker_started = 1;
    if (!p->desc.is_encoder) {
        __atomic_add_fetch(&g_omx_active_dec_handles, 1u, __ATOMIC_ACQ_REL);
        p->dec_budget_tracked = 1;
    }
    pthread_mutex_unlock(&p->mu);
    pthread_attr_destroy(&attr);

    pthread_mutex_lock(&g_core_mu);
    p->reg_next = g_active_handles;
    g_active_handles = p;
    pthread_mutex_unlock(&g_core_mu);

    *pHandle = &p->comp;
    return OMX_ErrorNone;
}

OMX_U32 OMX_FreeHandle(OMX_HANDLETYPE hComponent)
{
    return comp_deinit(hComponent);
}

OMX_U32 OMX_GetComponentsOfRole(OMX_STRING role, OMX_U32 *pNumComps, OMX_U8 **compNames)
{
    if (!role || !pNumComps) return OMX_ErrorBadParameter;
    OMX_U32 max_out = *pNumComps;
    OMX_U32 count = 0u;
    for (size_t i = 0u; i < g_omx_comp_cnt; i++) {
        if (!comp_visible_now(&g_omx_comps[i])) continue;
        if (strcmp(g_omx_comps[i].role, role) == 0 ||
            strcmp(g_omx_comps[i].mime, role) == 0 ||
            (g_omx_comps[i].alt_mime && strcmp(g_omx_comps[i].alt_mime, role) == 0)) {
            if (compNames && count < max_out && compNames[count]) {
                snprintf((char *)compNames[count], 128, "%s", g_omx_comps[i].name);
            }
            count++;
        }
    }
    *pNumComps = count;
    return OMX_ErrorNone;
}

OMX_U32 OMX_GetRolesOfComponent(OMX_STRING compName, OMX_U32 *pNumRoles, OMX_U8 **roles)
{
    if (!compName || !pNumRoles) return OMX_ErrorBadParameter;
    OMX_U32 max_out = *pNumRoles;
    for (size_t i = 0u; i < g_omx_comp_cnt; i++) {
        if (strcmp(g_omx_comps[i].name, compName) == 0 &&
            comp_visible_now(&g_omx_comps[i])) {
            if (roles && max_out > 0u && roles[0]) {
                snprintf((char *)roles[0], 128, "%s", g_omx_comps[i].role);
            }
            *pNumRoles = 1u;
            return OMX_ErrorNone;
        }
    }
    *pNumRoles = 0u;
    return OMX_ErrorComponentNotFound;
}

OMX_U32 OMX_SetupTunnel(OMX_HANDLETYPE hOutput, OMX_U32 nPortOutput,
                        OMX_HANDLETYPE hInput, OMX_U32 nPortInput)
{
    (void)hOutput; (void)nPortOutput; (void)hInput; (void)nPortInput;
    return OMX_ErrorNotImplemented;
}

OMX_U32 OMX_GetContentPipe(OMX_HANDLETYPE *hPipe, OMX_STRING szURI)
{
    (void)hPipe; (void)szURI;
    return OMX_ErrorNotImplemented;
}
