/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_ondevice_test.c - Dual-Layer On-Device Hardware VPU Capability &
 * Performance Benchmark Suite for Xiaomi 15S Pro (dijun / XRING O1 / HMOS 7.0)
 *
 * Task: MOD03-VPU-ONDEVICE-BENCH-SUITE (03.3, 100% pure offline offline)
 *
 * Architecture:
 *   - Layer A (Direct OMX/VDI Layer):
 *       * Dynamic dlopen of /vendor/lib64/libdijun_vpu_codec_vdi.z.so &
 *         /vendor/lib64/libOMX_Core.z.so
 *       * VDI v2 External DMA-BUF Zero-Copy Pool decode (11 profiles:
 *         720x1280 portrait H264/HEVC, 1080p60 H264/HEVC/VP9/AV1,
 *         4K60 HEVC 8-bit & 10-bit P010, true 8K30 HEVC/VP9/AV1)
 *       * OMX IL 1.1.2 state-machine direct test (HEVC/AV1 dec, HEVC enc)
 *       * VDI v2 Zero-Copy HW encode (7 profiles incl. 4K60 P010 HDR Vivid
 *         SPS VUI + NAL 39 CUVA SEI audit & 8K24 HEVC) with HW-decode
 *         round-trip PSNR >= 32 dB verification
 *   - Layer B (HarmonyOS Northbound OH_AVCodec C-API Layer):
 *       * Full OH_AVCapability enumeration (quantifies hdf_default.hcb)
 *       * Buffer mode, ConsumerSurface Zero-Copy mode, Flush Seek re-feed,
 *         and strict EOS drain (out_frames == in_frames)
 *       * HW decode (1080p/4K/4K-P010/8K/VP9/AV1) & HW encode (1080p/4K-HDR-Vivid/8K)
 *   - Concurrent Stress (--concurrent):
 *       * 4 VDEC + 2 VENC = 6 parallel workers synchronized via pthread_barrier
 *       * Strict zero-deadlock, zero-crash, fd_delta == 0 verification
 *   - Built-in Five-Fold Anti-Cheat Hardware Verification Gates
 *
 * Strict C11, zero abort()/assert(), zero fchmod/chmod, DT_NEEDED = libc.so only.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_ohos_abi.h"
#include "dijun_vpu_ondevice_bench_utils.h"
#include "dijun_vpu_realplayer_test.h"
#include "../codec_vdi/dijun_vpu_codec_vdi.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#ifndef OHOS_PIXEL_FMT_RGB_565
#define OHOS_PIXEL_FMT_RGB_565       3
#endif
#ifndef OHOS_PIXEL_FMT_RGBX_8888
#define OHOS_PIXEL_FMT_RGBX_8888     11
#endif
#ifndef OHOS_PIXEL_FMT_BGRX_8888
#define OHOS_PIXEL_FMT_BGRX_8888     19
#endif
#ifndef OHOS_PIXEL_FMT_RGBA_1010102
#define OHOS_PIXEL_FMT_RGBA_1010102  34
#endif
#ifndef DIJUN_BENCH_USAGE_HW_COMPOSER
#define DIJUN_BENCH_USAGE_HW_COMPOSER (1ULL << 10)
#endif
#ifndef DIJUN_BENCH_USAGE_VIDEO_ENCODER
#define DIJUN_BENCH_USAGE_VIDEO_ENCODER (1ULL << 14)
#endif

#define SUITE_VERSION_STR          "mod03-vpu-bench-v1.4-r3p2-20261203"
#define DEFAULT_STREAMS_DIR        "/data/local/tmp/vpu_bench/streams"
#define DEFAULT_REPORT_JSON        "/data/local/tmp/vpu_bench/vpu_bench_report.json"
#define DEFAULT_VDI_SO             "/vendor/lib64/libdijun_vpu_codec_vdi.z.so"
#define DEFAULT_OMX_SO             "/vendor/lib64/libOMX_Core.z.so"
#define DEFAULT_DIAG_LOG           "/data/vendor/vpu_bridge_diag.log"

#define VDI_EXT_POOL_SLOTS         16u
#define ENC_INPUT_RING_SLOTS       4u
#define ENC_LOOPBACK_KEEP_FRAMES   4u
#define LB_QUEUE_CAP               128u
#define LB_WAIT_TIMEOUT_MS         15000u
#define LB_WAIT_TIMEOUT_8K_MS      30000u

static inline uint32_t bench_wait_timeout_ms(uint32_t width, uint32_t height)
{
    uint64_t px = (uint64_t)width * (uint64_t)height;
    return ((width >= 7680u && height >= 4320u) || px >= 33177600ULL)
               ? LB_WAIT_TIMEOUT_8K_MS
               : LB_WAIT_TIMEOUT_MS;
}

/* ============================================================================
 * CLI Options & Dynamic Library Tables
 * ============================================================================ */

struct bench_opts {
    int         run_layer_a;
    int         run_layer_b;
    int         run_concurrent;
    int         run_afbc_hw_surf;
    int         run_real_player;
    int         run_rp8_ext;
    int         run_venc_screencap;
    int         strict_hw;
    uint32_t    max_enc_frames;
    uint32_t    avc_sc_bitrate;
    const char *streams_dir;
    const char *report_json;
    const char *socket_path;
    const char *vdi_so_path;
    const char *omx_so_path;
    const char *diag_log_path;
    const char *case_filter;
};

struct vdi_dl_api {
    void *dl;
    int   loaded;
    char  err[256];

    void (*set_socket_override)(const char *path);
    int  (*client_connect)(struct dijun_vpu_client *cli, const char *path);
    void (*client_close)(struct dijun_vpu_client *cli);
    int  (*client_probe)(struct dijun_vpu_client *cli, struct dijun_vpu_probe_resp *out);
    int  (*client_query_caps)(struct dijun_vpu_client *cli, struct dijun_vpu_probe_resp_v2 *out);
    int  (*client_alloc_dmabuf)(struct dijun_vpu_client *cli, uint32_t size, int *out_fd);
    int  (*client_create_session_v2)(struct dijun_vpu_client *cli,
                                     const struct dijun_vpu_create_req_v2 *req,
                                     struct dijun_vpu_create_resp_v2 *resp);
    int  (*client_reg_out_buf)(struct dijun_vpu_client *cli,
                               const struct dijun_vpu_reg_buf_req *req,
                               int dmabuf_fd,
                               struct dijun_vpu_reg_buf_resp *resp);
    int  (*client_return_out_buf)(struct dijun_vpu_client *cli,
                                  uint32_t session_id, uint32_t pool_gen, uint32_t buf_id);
    int  (*client_unreg_out_pool)(struct dijun_vpu_client *cli,
                                  uint32_t session_id, uint32_t pool_gen,
                                  struct dijun_vpu_unreg_pool_resp *resp);
    int  (*client_process_frame_v2)(struct dijun_vpu_client *cli,
                                    const struct dijun_vpu_process_req_v2 *req,
                                    int in_fd, int out_fd,
                                    struct dijun_vpu_process_resp_v2 *resp,
                                    uint8_t *out_rpu, uint32_t rpu_cap);
    int  (*client_drain_eos_v2)(struct dijun_vpu_client *cli,
                                const struct dijun_vpu_process_req_v2 *req,
                                int out_fd,
                                struct dijun_vpu_process_resp_v2 *resp,
                                uint8_t *out_rpu, uint32_t rpu_cap);
    int  (*client_flush_session)(struct dijun_vpu_client *cli, uint32_t session_id, uint32_t port_mask);
    int  (*client_destroy_session)(struct dijun_vpu_client *cli, uint32_t session_id);
};

struct omx_dl_api {
    void   *dl;
    int     loaded;
    char    err[256];
    OMX_U32 (*init)(void);
    OMX_U32 (*deinit)(void);
    OMX_U32 (*comp_name_enum)(OMX_STRING name, OMX_U32 len, OMX_U32 idx);
    OMX_U32 (*get_handle)(OMX_HANDLETYPE *h, OMX_STRING name, OMX_PTR ud, OMX_CALLBACKTYPE *cb);
    OMX_U32 (*free_handle)(OMX_HANDLETYPE h);
};

static int case_matches_filter(const struct bench_opts *opts, const char *case_id)
{
    if (!opts || !opts->case_filter || !opts->case_filter[0]) return 1;
    return (strstr(case_id, opts->case_filter) != NULL) ? 1 : 0;
}

static void dmabuf_sync(int fd, uint64_t flags)
{
    dijun_bench_dmabuf_sync(fd, flags);
}

/* R3.1: Prefer local /dev/dma_heap/system-uncached (automatic fallback to
 * /dev/dma_heap/system on ENOENT/EACCES, then VDI IPC allocator if both unavailable)
 * to eliminate cached DMA-BUF flush overhead on 8K bitstream writes and reads. */
static int bench_alloc_dmabuf(const struct vdi_dl_api *vdi,
                              struct dijun_vpu_client *cli,
                              uint32_t size, int *out_fd)
{
    if (!out_fd) return -EINVAL;
    *out_fd = -1;
    uint32_t heap_used = DIJUN_BENCH_HEAP_NONE;
    if (dijun_bench_alloc_dmabuf_with_ops(NULL, size, out_fd, &heap_used) == 0 && *out_fd >= 0) {
        return 0;
    }
    if (vdi && vdi->client_alloc_dmabuf && cli) {
        return vdi->client_alloc_dmabuf(cli, size, out_fd);
    }
    return -ENOMEM;
}

static int load_vdi_api(struct vdi_dl_api *v, const char *so_path)
{
    memset(v, 0, sizeof(*v));
    const char *cands[2] = { so_path, "libdijun_vpu_codec_vdi.z.so" };
    v->dl = dijun_ohos_dlopen_first(cands, 2u, RTLD_NOW | RTLD_LOCAL, v->err, sizeof(v->err));
    if (!v->dl) return -1;

#define VDI_SYM(f, s) do { *(void **)(&(v->f)) = dlsym(v->dl, (s)); } while (0)
    VDI_SYM(set_socket_override,      "dijun_vpu_set_socket_override");
    VDI_SYM(client_connect,           "dijun_vpu_client_connect");
    VDI_SYM(client_close,             "dijun_vpu_client_close");
    VDI_SYM(client_probe,             "dijun_vpu_client_probe");
    VDI_SYM(client_query_caps,        "dijun_vpu_client_query_caps");
    VDI_SYM(client_alloc_dmabuf,      "dijun_vpu_client_alloc_dmabuf");
    VDI_SYM(client_create_session_v2, "dijun_vpu_client_create_session_v2");
    VDI_SYM(client_reg_out_buf,       "dijun_vpu_client_reg_out_buf");
    VDI_SYM(client_return_out_buf,    "dijun_vpu_client_return_out_buf");
    VDI_SYM(client_unreg_out_pool,    "dijun_vpu_client_unreg_out_pool");
    VDI_SYM(client_process_frame_v2,  "dijun_vpu_client_process_frame_v2");
    VDI_SYM(client_drain_eos_v2,      "dijun_vpu_client_drain_eos_v2");
    VDI_SYM(client_flush_session,     "dijun_vpu_client_flush_session");
    VDI_SYM(client_destroy_session,   "dijun_vpu_client_destroy_session");
#undef VDI_SYM

    if (!v->client_connect || !v->client_close || !v->client_alloc_dmabuf ||
        !v->client_create_session_v2 || !v->client_process_frame_v2 ||
        !v->client_drain_eos_v2 || !v->client_destroy_session) {
        snprintf(v->err, sizeof(v->err), "missing required dijun_vpu_client_*_v2 symbols");
        dlclose(v->dl);
        v->dl = NULL;
        return -1;
    }
    v->loaded = 1;
    return 0;
}

static void unload_vdi_api(struct vdi_dl_api *v)
{
    if (v && v->dl) {
        dlclose(v->dl);
        v->dl = NULL;
    }
    if (v) v->loaded = 0;
}

static int load_omx_api(struct omx_dl_api *o, const char *so_path)
{
    memset(o, 0, sizeof(*o));
    const char *cands[2] = { so_path, "libOMX_Core.z.so" };
    o->dl = dijun_ohos_dlopen_first(cands, 2u, RTLD_NOW | RTLD_LOCAL, o->err, sizeof(o->err));
    if (!o->dl) return -1;

#define OMX_SYM(f, s) do { *(void **)(&(o->f)) = dlsym(o->dl, (s)); } while (0)
    OMX_SYM(init,           "OMX_Init");
    OMX_SYM(deinit,         "OMX_Deinit");
    OMX_SYM(comp_name_enum, "OMX_ComponentNameEnum");
    OMX_SYM(get_handle,     "OMX_GetHandle");
    OMX_SYM(free_handle,    "OMX_FreeHandle");
#undef OMX_SYM

    if (!o->init || !o->deinit || !o->comp_name_enum || !o->get_handle || !o->free_handle) {
        snprintf(o->err, sizeof(o->err), "missing required OMX_* symbols");
        dlclose(o->dl);
        o->dl = NULL;
        return -1;
    }
    o->loaded = 1;
    return 0;
}

static void unload_omx_api(struct omx_dl_api *o)
{
    if (o && o->dl) {
        dlclose(o->dl);
        o->dl = NULL;
    }
    if (o) o->loaded = 0;
}

/* ============================================================================
 * Stream Spec Table (Matches outputs/.../streams/streams_manifest.json)
 * ============================================================================ */

struct dec_stream_spec {
    const char                 *case_suffix;
    const char                 *bs_file;
    const char                 *ref_file;
    const char                 *codec_str;
    enum dijun_bench_codec      bench_codec;
    uint32_t                    wire_codec;
    enum dijun_bench_container  container;
    enum dijun_bench_pixfmt     pixfmt;
    uint32_t                    wire_fmt;
    uint32_t                    width;
    uint32_t                    height;
    uint32_t                    fps;
    uint32_t                    bit_depth;
};

static const struct dec_stream_spec g_dec_streams[] = {
    { "720x1280_h264",   "dec_720x1280_h264.h264",  "dec_720x1280_h264.ref",  "h264",
      DIJUN_BENCH_CODEC_AVC,  DIJUN_VPU_CODEC_AVC,  DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12,  720u, 1280u, 60u,  8u },
    { "720x1280_hevc",   "dec_720x1280_hevc.h265",  "dec_720x1280_hevc.ref",  "hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12,  720u, 1280u, 60u,  8u },
    { "1080p60_h264",    "dec_1080p60_h264.h264",   "dec_1080p60_h264.ref",   "h264",
      DIJUN_BENCH_CODEC_AVC,  DIJUN_VPU_CODEC_AVC,  DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 1920u, 1080u, 60u,  8u },
    { "1080p60_hevc",    "dec_1080p60_hevc.h265",   "dec_1080p60_hevc.ref",   "hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 1920u, 1080u, 60u,  8u },
    { "1080p60_vp9",     "dec_1080p60_vp9.ivf",     "dec_1080p60_vp9.ref",    "vp9",
      DIJUN_BENCH_CODEC_VP9,  DIJUN_VPU_CODEC_VP9,  DIJUN_BENCH_CONT_IVF,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 1920u, 1080u, 60u,  8u },
    { "1080p60_av1",     "dec_1080p60_av1.ivf",     "dec_1080p60_av1.ref",    "av1",
      DIJUN_BENCH_CODEC_AV1,  DIJUN_VPU_CODEC_AV1,  DIJUN_BENCH_CONT_IVF,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 1920u, 1080u, 60u,  8u },
    { "4k60_hevc_8bit",  "dec_4k60_hevc_8bit.h265", "dec_4k60_hevc_8bit.ref", "hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 3840u, 2160u, 60u,  8u },
    { "4k60_hevc_p010",  "dec_4k60_hevc_p010.h265", "dec_4k60_hevc_p010.ref", "hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_P010, DIJUN_VPU_FMT_P010, 3840u, 2160u, 60u, 10u },
    { "8k30_hevc",       "dec_8k30_hevc.h265",      "dec_8k30_hevc.ref",      "hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 7680u, 4320u, 30u,  8u },
    { "8k30_vp9",        "dec_8k30_vp9.ivf",        "dec_8k30_vp9.ref",       "vp9",
      DIJUN_BENCH_CODEC_VP9,  DIJUN_VPU_CODEC_VP9,  DIJUN_BENCH_CONT_IVF,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 7680u, 4320u, 30u,  8u },
    { "8k30_av1",        "dec_8k30_av1.ivf",        "dec_8k30_av1.ref",       "av1",
      DIJUN_BENCH_CODEC_AV1,  DIJUN_VPU_CODEC_AV1,  DIJUN_BENCH_CONT_IVF,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 7680u, 4320u, 30u,  8u },
};

static const size_t g_dec_stream_cnt = sizeof(g_dec_streams) / sizeof(g_dec_streams[0]);

static const struct dec_stream_spec *find_dec_spec(const char *suffix)
{
    for (size_t i = 0u; i < g_dec_stream_cnt; i++) {
        if (strcmp(g_dec_streams[i].case_suffix, suffix) == 0) return &g_dec_streams[i];
    }
    return NULL;
}

struct enc_profile_spec {
    const char             *case_suffix;
    const char             *codec_str;
    enum dijun_bench_codec  bench_codec;
    uint32_t                wire_codec;
    enum dijun_bench_pixfmt pixfmt;
    uint32_t                wire_fmt;
    uint32_t                width;
    uint32_t                height;
    uint32_t                fps;
    uint32_t                frames;
    uint32_t                bitrate;
    uint32_t                bit_depth;
    int                     is_hdr_vivid;
};

static const struct enc_profile_spec g_enc_profiles[] = {
    { "720x1280_h264",          "h264", DIJUN_BENCH_CODEC_AVC,  DIJUN_VPU_CODEC_AVC,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12,  720u, 1280u, 60u, 60u,  4000000u,  8u, 0 },
    { "720x1280_hevc",          "hevc", DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12,  720u, 1280u, 60u, 60u,  4000000u,  8u, 0 },
    { "1080p60_h264",           "h264", DIJUN_BENCH_CODEC_AVC,  DIJUN_VPU_CODEC_AVC,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 1920u, 1080u, 60u, 60u, 12000000u,  8u, 0 },
    { "1080p60_hevc",           "hevc", DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 1920u, 1080u, 60u, 60u, 12000000u,  8u, 0 },
    { "4k60_hevc_nv12",         "hevc", DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 3840u, 2160u, 60u, 60u, 45000000u,  8u, 0 },
    { "4k60_hevc_p010_hdrvivid","hevc", DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC,
      DIJUN_BENCH_FMT_P010, DIJUN_VPU_FMT_P010, 3840u, 2160u, 60u, 60u, 50000000u, 10u, 1 },
    { "8k24_hevc",              "hevc", DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC,
      DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, 7680u, 4320u, 24u, 30u, 80000000u,  8u, 0 },
};

static const size_t g_enc_profile_cnt = sizeof(g_enc_profiles) / sizeof(g_enc_profiles[0]);

static struct dijun_bench_case_result *alloc_report_case(struct dijun_bench_report *rep)
{
    if (!rep || rep->case_count >= DIJUN_BENCH_MAX_CASES) return NULL;
    struct dijun_bench_case_result *r = &rep->cases[rep->case_count++];
    memset(r, 0, sizeof(*r));
    r->min_std_y = 0.0;
    r->min_psnr_db = 0.0;
    return r;
}

static void begin_case_fd_track(struct dijun_bench_case_result *r)
{
    if (!r) return;
    r->fd_before = dijun_bench_count_open_fds();
    r->fd_after = r->fd_before;
    r->fd_delta = 0;
    r->fd_checked = (r->fd_before >= 0) ? 1 : 0;
}

static void finish_and_eval_case(struct dijun_bench_case_result *r, int strict_hw)
{
    if (!r) return;
    if (r->fd_checked) {
        r->fd_after = dijun_bench_count_open_fds();
        r->fd_delta = (r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;
    }
    dijun_bench_evaluate_case(r, strict_hw);
}

static int load_stream_and_ref(const char *streams_dir, const struct dec_stream_spec *sp,
                               uint8_t **out_raw, size_t *out_raw_len,
                               struct dijun_bitstream_au_list *out_aus,
                               struct dijun_ref_baseline *out_ref,
                               char *err_buf, size_t err_cap)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", streams_dir, sp->bs_file);
    int rc = dijun_bench_read_entire_file(path, out_raw, out_raw_len);
    if (rc != 0) {
        snprintf(err_buf, err_cap, "open stream %s failed (%d)", sp->bs_file, rc);
        return rc;
    }

    if (sp->container == DIJUN_BENCH_CONT_IVF) {
        rc = dijun_bench_parse_ivf(*out_raw, *out_raw_len, out_aus);
    } else {
        rc = dijun_bench_parse_annexb(*out_raw, *out_raw_len, sp->bench_codec, sp->fps, out_aus);
    }
    if (rc != 0 || out_aus->count == 0u) {
        snprintf(err_buf, err_cap, "parse bitstream %s failed (rc=%d,aus=%zu)",
                 sp->bs_file, rc, out_aus->count);
        free(*out_raw);
        *out_raw = NULL;
        *out_raw_len = 0u;
        return -EINVAL;
    }

    if (out_ref && sp->ref_file) {
        snprintf(path, sizeof(path), "%s/%s", streams_dir, sp->ref_file);
        rc = dijun_bench_load_ref_file(path, out_ref);
        if (rc != 0) {
            snprintf(err_buf, err_cap, "load ref %s failed (%d)", sp->ref_file, rc);
            dijun_bench_free_au_list(out_aus);
            free(*out_raw);
            *out_raw = NULL;
            *out_raw_len = 0u;
            return rc;
        }
    }
    return 0;
}

static void record_frame_quality_and_psnr(struct dijun_bench_case_result *r,
                                          const uint8_t *yuv, size_t yuv_len,
                                          uint32_t stride, uint32_t slice_h,
                                          enum dijun_bench_pixfmt fmt,
                                          const struct dijun_ref_baseline *ref,
                                          uint32_t frame_idx,
                                          double *psnr_sum_io)
{
    if (!yuv || yuv_len == 0u) return;
    struct dijun_frame_quality q;
    if (dijun_bench_check_frame_quality(yuv, yuv_len, r->width, r->height,
                                        stride, slice_h, fmt, &q) == 0) {
        if (r->min_std_y == 0.0 || q.std_y < r->min_std_y) {
            r->min_std_y = q.std_y;
        }
        if (!q.valid) {
            r->flat_or_green_frames++;
        }
    } else {
        r->flat_or_green_frames++;
    }

    if (ref && dijun_bench_find_ref_sample(ref, frame_idx) != NULL) {
        struct dijun_psnr_result pr;
        if (dijun_bench_compute_psnr_vs_ref(yuv, yuv_len, stride, slice_h,
                                            fmt, ref, frame_idx, &pr) == 0 && pr.compared) {
            if (r->psnr_samples == 0u || pr.psnr_yuv_db < r->min_psnr_db) {
                r->min_psnr_db = pr.psnr_yuv_db;
            }
            if (psnr_sum_io) *psnr_sum_io += pr.psnr_yuv_db;
            r->psnr_samples++;
        }
    }
}

/* ============================================================================
 * Encoded Bitstream Round-Trip Hardware Decode PSNR Helper (Via VDI v2)
 * ============================================================================ */

struct enc_saved_au {
    uint8_t *data;
    size_t   len;
    uint32_t src_slot;
};

struct enc_steady_psnr_telemetry {
    uint32_t mid_frame;
    uint32_t tail_frame;
    uint32_t samples;
    double   mid_psnr_db;
    double   tail_psnr_db;
};

static void score_roundtrip_decoded_pic(const struct enc_profile_spec *sp,
                                        const struct enc_saved_au *aus,
                                        size_t au_count,
                                        uint8_t *const *src_maps,
                                        size_t src_buf_len,
                                        uint32_t src_stride,
                                        uint32_t src_slice_h,
                                        int out_fd,
                                        const uint8_t *out_map,
                                        uint32_t out_cap,
                                        uint32_t dec_stride,
                                        uint32_t dec_slice,
                                        uint32_t step,
                                        const struct dijun_vpu_process_resp_v2 *pres,
                                        uint32_t *dec_idx_io,
                                        int *seen_nonzero_pts_io,
                                        int *mid_done_io,
                                        int *tail_done_io,
                                        double *psnr_sum_io,
                                        struct dijun_bench_case_result *r,
                                        struct enc_steady_psnr_telemetry *steady)
{
    uint32_t dec_idx = *dec_idx_io;
    uint32_t frame_idx = dec_idx;
    if (pres->timestamp_us > 0LL && (pres->timestamp_us % 33333LL) == 0LL) {
        uint64_t t_idx = (uint64_t)(pres->timestamp_us / 33333LL);
        if (t_idx < (uint64_t)au_count) {
            frame_idx = (uint32_t)t_idx;
            *seen_nonzero_pts_io = 1;
        }
    } else if (pres->timestamp_us == 0LL && *seen_nonzero_pts_io && dec_idx > 0u) {
        frame_idx = 0u;
    }

    int want_gate = (!steady || dec_idx < 2u) ? 1 : 0;
    int want_mid  = (steady && !(*mid_done_io) && steady->mid_frame >= 2u &&
                     frame_idx == steady->mid_frame) ? 1 : 0;
    int want_tail = (steady && !(*tail_done_io) && steady->tail_frame > steady->mid_frame &&
                     frame_idx == steady->tail_frame) ? 1 : 0;
    if (want_gate || want_mid || want_tail) {
        dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
        uint32_t os = pres->out_stride_bytes ? pres->out_stride_bytes : dec_stride;
        uint32_t oh = pres->out_slice_height ? pres->out_slice_height : dec_slice;
        uint32_t slot = (frame_idx < (uint32_t)au_count) ? aus[frame_idx].src_slot : 0u;
        struct dijun_psnr_result p;
        if (src_maps[slot] &&
            dijun_bench_compute_psnr_frames(src_maps[slot], src_buf_len, src_stride, src_slice_h,
                                            out_map, out_cap, os, oh,
                                            sp->width, sp->height, sp->pixfmt, step, &p) == 0 &&
            p.compared) {
            if (want_gate) {
                if (r->psnr_samples == 0u || p.psnr_yuv_db < r->min_psnr_db) {
                    r->min_psnr_db = p.psnr_yuv_db;
                }
                *psnr_sum_io += p.psnr_yuv_db;
                r->psnr_samples++;
            }
            if (want_mid) {
                steady->mid_psnr_db = p.psnr_yuv_db;
                steady->samples++;
                *mid_done_io = 1;
            }
            if (want_tail) {
                steady->tail_psnr_db = p.psnr_yuv_db;
                steady->samples++;
                *tail_done_io = 1;
            }
        }
        dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    }
    (*dec_idx_io)++;
}

static int verify_encoded_roundtrip_psnr_ex(const struct vdi_dl_api *vdi,
                                            const char *sock_path,
                                            const struct enc_profile_spec *sp,
                                            const struct enc_saved_au *aus,
                                            size_t au_count,
                                            uint8_t *const *src_maps,
                                            size_t src_buf_len,
                                            uint32_t src_stride,
                                            uint32_t src_slice_h,
                                            struct dijun_bench_case_result *r,
                                            struct enc_steady_psnr_telemetry *steady)
{
    if (!vdi || !vdi->loaded || !aus || au_count == 0u) return -EINVAL;

    struct dijun_vpu_client cli;
    memset(&cli, 0, sizeof(cli));
    cli.sock_fd = -1;
    if (vdi->client_connect(&cli, sock_path) != 0) return -ECONNREFUSED;

    struct dijun_vpu_create_req_v2 cr;
    struct dijun_vpu_create_resp_v2 cres;
    memset(&cr, 0, sizeof(cr));
    memset(&cres, 0, sizeof(cres));
    cr.codec_type   = sp->wire_codec;
    cr.is_encoder   = 0u;
    cr.width        = sp->width;
    cr.height       = sp->height;
    cr.fps          = sp->fps;
    cr.color_format = sp->wire_fmt;
    cr.bit_depth    = sp->bit_depth;

    int rc = vdi->client_create_session_v2(&cli, &cr, &cres);
    if (rc != 0 || cres.session_id == 0u) {
        vdi->client_close(&cli);
        return -EIO;
    }

    uint32_t in_cap = (cres.in_buf_size > 2u * 1024u * 1024u)
                          ? cres.in_buf_size
                          : ((sp->width > 4096u) ? DIJUN_VPU_MAX_DEC_BS_BYTES_8K : (2u * 1024u * 1024u));
    uint32_t dec_stride = cres.stride ? cres.stride
                                      : dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
    uint32_t dec_slice = cres.slice_height ? cres.slice_height : ((sp->height + 15u) & ~15u);
    uint32_t out_cap = cres.out_buf_size;
    uint32_t min_out = dec_stride * dec_slice * 3u / 2u + 4096u;
    if (out_cap < min_out) out_cap = min_out;

    int in_fd = -1, out_fd = -1;
    uint8_t *in_map = MAP_FAILED, *out_map = MAP_FAILED;
    if (bench_alloc_dmabuf(vdi, &cli, in_cap, &in_fd) != 0 ||
        bench_alloc_dmabuf(vdi, &cli, out_cap, &out_fd) != 0) {
        rc = -ENOMEM;
        goto cleanup;
    }
    in_map = (uint8_t *)mmap(NULL, in_cap, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    out_map = (uint8_t *)mmap(NULL, out_cap, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
    if (in_map == MAP_FAILED || out_map == MAP_FAILED) {
        rc = -ENOMEM;
        goto cleanup;
    }

    double psnr_sum = 0.0;
    uint32_t dec_idx = 0u;
    int seen_nonzero_pts = 0;
    int mid_done = 0, tail_done = 0;
    uint32_t step = (sp->width >= 7680u) ? 16u : ((sp->width >= 3840u) ? 8u : 4u);

    for (size_t i = 0u; i < au_count; i++) {
        if (aus[i].len == 0u || aus[i].len > in_cap) continue;
        dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        memcpy(in_map, aus[i].data, aus[i].len);
        dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);

        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 pres;
        memset(&pr, 0, sizeof(pr));
        memset(&pres, 0, sizeof(pres));
        pr.session_id    = cres.session_id;
        pr.in_bytes_used = (uint32_t)aus[i].len;
        pr.out_capacity  = out_cap;
        pr.width         = sp->width;
        pr.height        = sp->height;
        pr.timestamp_us  = (int64_t)i * 33333LL;
        pr.flags         = DIJUN_VPU_FLAG_CPU_TOUCHED_IN | ((i == 0u) ? DIJUN_VPU_FLAG_KEYFRAME : 0u);

        if (vdi->client_process_frame_v2(&cli, &pr, in_fd, out_fd, &pres, NULL, 0u) == 0 &&
            pres.out_bytes_written > 0u) {
            score_roundtrip_decoded_pic(sp, aus, au_count, src_maps, src_buf_len,
                                        src_stride, src_slice_h, out_fd, out_map, out_cap,
                                        dec_stride, dec_slice, step, &pres,
                                        &dec_idx, &seen_nonzero_pts, &mid_done, &tail_done,
                                        &psnr_sum, r, steady);
            uint32_t more_lim = (uint32_t)au_count + 8u;
            uint32_t more_it = 0u;
            while ((pres.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u &&
                   dec_idx < au_count && more_it < more_lim) {
                more_it++;
                struct dijun_vpu_process_req_v2 mpr;
                memset(&mpr, 0, sizeof(mpr));
                memset(&pres, 0, sizeof(pres));
                mpr.session_id   = cres.session_id;
                mpr.out_capacity = out_cap;
                mpr.width        = sp->width;
                mpr.height       = sp->height;
                mpr.flags        = 0u; /* non-EOS drain for MORE_OUTPUT bursts */
                if (vdi->client_drain_eos_v2(&cli, &mpr, out_fd, &pres, NULL, 0u) != 0 ||
                    pres.out_bytes_written == 0u) {
                    break;
                }
                score_roundtrip_decoded_pic(sp, aus, au_count, src_maps, src_buf_len,
                                            src_stride, src_slice_h, out_fd, out_map, out_cap,
                                            dec_stride, dec_slice, step, &pres,
                                            &dec_idx, &seen_nonzero_pts, &mid_done, &tail_done,
                                            &psnr_sum, r, steady);
            }
        }
    }

    uint32_t eos_lim = (uint32_t)au_count + 32u;
    for (uint32_t d = 0u; d < eos_lim && dec_idx < au_count; d++) {
        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 pres;
        memset(&pr, 0, sizeof(pr));
        memset(&pres, 0, sizeof(pres));
        pr.session_id   = cres.session_id;
        pr.out_capacity = out_cap;
        pr.width        = sp->width;
        pr.height       = sp->height;
        pr.flags        = DIJUN_VPU_FLAG_EOS;
        if (vdi->client_drain_eos_v2(&cli, &pr, out_fd, &pres, NULL, 0u) != 0) break;
        if (pres.out_bytes_written > 0u) {
            score_roundtrip_decoded_pic(sp, aus, au_count, src_maps, src_buf_len,
                                        src_stride, src_slice_h, out_fd, out_map, out_cap,
                                        dec_stride, dec_slice, step, &pres,
                                        &dec_idx, &seen_nonzero_pts, &mid_done, &tail_done,
                                        &psnr_sum, r, steady);
        }
        if (pres.out_flags & DIJUN_VPU_FLAG_EOS) break;
    }

    if (r->psnr_samples > 0u) {
        r->avg_psnr_db = psnr_sum / (double)r->psnr_samples;
    }
    rc = 0;

cleanup:
    if (in_map != MAP_FAILED) munmap(in_map, in_cap);
    if (out_map != MAP_FAILED) munmap(out_map, out_cap);
    if (in_fd >= 0) close(in_fd);
    if (out_fd >= 0) close(out_fd);
    (void)vdi->client_destroy_session(&cli, cres.session_id);
    vdi->client_close(&cli);
    return rc;
}

static int verify_encoded_roundtrip_psnr(const struct vdi_dl_api *vdi,
                                         const char *sock_path,
                                         const struct enc_profile_spec *sp,
                                         const struct enc_saved_au *aus,
                                         size_t au_count,
                                         uint8_t *const *src_maps,
                                         size_t src_buf_len,
                                         uint32_t src_stride,
                                         uint32_t src_slice_h,
                                         struct dijun_bench_case_result *r)
{
    return verify_encoded_roundtrip_psnr_ex(vdi, sock_path, sp, aus, au_count,
                                            src_maps, src_buf_len, src_stride, src_slice_h,
                                            r, NULL);
}

/* ============================================================================
 * Layer A-1: VDI v2 Direct External DMA-BUF Zero-Copy Pool Hardware Decode
 * ============================================================================ */

struct ext_pool_slot {
    int      fd;
    uint8_t *map;
    uint32_t size;
    uint32_t buf_id;
};

struct vdi_dec_frame_ctx {
    const struct vdi_dl_api         *vdi;
    struct dijun_vpu_client         *cli;
    const struct dec_stream_spec    *sp;
    const struct dijun_ref_baseline *ref;
    struct dijun_bench_case_result  *r;
    const struct ext_pool_slot      *pool;
    uint32_t                         pool_cnt;
    uint32_t                         pool_gen;
    uint32_t                         session_id;
    uint32_t                         stride;
    uint32_t                         slice_h;
    uint32_t                         out_buf_sz;
    int                              use_ext_pool;
    int                              fallback_out_fd;
    const uint8_t                   *fallback_out_map;
    double                          *lat_ms;
    size_t                           lat_cap;
    size_t                          *lat_cnt;
    uint64_t                        *t_first_out;
    uint64_t                        *cpu_check_ns;
    double                          *psnr_sum;
    struct dijun_vpu_process_resp_v2 cur_pres;
    uint64_t                         cur_tf0;
    uint64_t                         cur_tf1;
};

static void vdi_dec_consume_frame(struct vdi_dec_frame_ctx *fc,
                                  const struct dijun_vpu_process_resp_v2 *pres,
                                  uint64_t tf0, uint64_t tf1, int is_eos_phase)
{
    struct dijun_bench_case_result *r = fc->r;
    if (*fc->t_first_out == 0ULL) *fc->t_first_out = tf1;
    if (fc->lat_ms && *fc->lat_cnt < fc->lat_cap) {
        fc->lat_ms[(*fc->lat_cnt)++] = (double)(tf1 - tf0) / 1e6;
    }
    if (pres->backend_used == DIJUN_VPU_BACKEND_OS4_HW) {
        r->hw_frames++;
        r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_OS4_HW);
    } else if (pres->backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) {
        r->sw_fallback_frames++;
        r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_VCMD_SW_CODEC);
    }
    if (pres->out_flags & (DIJUN_VPU_FLAG_ZEROCOPY_IOVA | DIJUN_VPU_FLAG_EXT_POOL_MODE)) {
        r->zerocopy_frames++;
    }
    r->total_out_bytes += pres->out_bytes_written;

    uint64_t tc0 = dijun_bench_now_ns();
    uint32_t os = pres->out_stride_bytes ? pres->out_stride_bytes : fc->stride;
    uint32_t oh = pres->out_slice_height ? pres->out_slice_height : fc->slice_h;
    const uint8_t *ymap = fc->fallback_out_map;
    size_t ylen = fc->out_buf_sz;
    int yfd = fc->fallback_out_fd;
    if (fc->use_ext_pool && pres->out_buf_id >= 1u && pres->out_buf_id <= fc->pool_cnt) {
        ymap = fc->pool[pres->out_buf_id - 1u].map;
        ylen = fc->pool[pres->out_buf_id - 1u].size;
        yfd  = fc->pool[pres->out_buf_id - 1u].fd;
    }
    if (ymap != MAP_FAILED) {
        dmabuf_sync(yfd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
        int do_check = (dijun_bench_find_ref_sample(fc->ref, r->out_frames) != NULL ||
                        r->out_frames == 0u ||
                        (!is_eos_phase && (r->out_frames % 15u) == 0u) ||
                        (is_eos_phase && r->out_frames + 1u == r->in_frames)) ? 1 : 0;
        if (do_check) {
            record_frame_quality_and_psnr(r, ymap, ylen, os, oh, fc->sp->pixfmt,
                                          fc->ref, r->out_frames, fc->psnr_sum);
        }
        dmabuf_sync(yfd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    }
    if (fc->use_ext_pool && pres->out_buf_id != 0u) {
        (void)fc->vdi->client_return_out_buf(fc->cli, fc->session_id,
                                             pres->out_pool_gen ? pres->out_pool_gen : fc->pool_gen,
                                             pres->out_buf_id);
    }
    *fc->cpu_check_ns += (dijun_bench_now_ns() - tc0);
    r->out_frames++;
}

static int vdi_dec_more_drain_cb(uint32_t req_flags,
                                 uint32_t *out_bytes_written,
                                 uint32_t *out_buf_id,
                                 uint32_t *out_flags,
                                 void *user_data)
{
    struct vdi_dec_frame_ctx *fc = (struct vdi_dec_frame_ctx *)user_data;
    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));
    memset(&fc->cur_pres, 0, sizeof(fc->cur_pres));
    pr.session_id   = fc->session_id;
    pr.out_capacity = fc->out_buf_sz;
    pr.width        = fc->sp->width;
    pr.height       = fc->sp->height;
    pr.flags        = req_flags; /* F6-4: EXT_POOL_MODE only; R3-4 EOS phase adds EOS */

    fc->cur_tf0 = dijun_bench_now_ns();
    int drc = fc->vdi->client_drain_eos_v2(fc->cli, &pr,
                                           fc->use_ext_pool ? -1 : fc->fallback_out_fd,
                                           &fc->cur_pres, NULL, 0u);
    fc->cur_tf1 = dijun_bench_now_ns();
    if (drc != 0) return drc;
    if (out_bytes_written) *out_bytes_written = fc->cur_pres.out_bytes_written;
    if (out_buf_id)        *out_buf_id        = fc->cur_pres.out_buf_id;
    if (out_flags)         *out_flags         = fc->cur_pres.out_flags;
    return 0;
}

static void vdi_dec_more_consume_cb(void *user_data)
{
    struct vdi_dec_frame_ctx *fc = (struct vdi_dec_frame_ctx *)user_data;
    vdi_dec_consume_frame(fc, &fc->cur_pres, fc->cur_tf0, fc->cur_tf1, 0);
}

static void vdi_dec_eos_consume_cb(void *user_data)
{
    struct vdi_dec_frame_ctx *fc = (struct vdi_dec_frame_ctx *)user_data;
    vdi_dec_consume_frame(fc, &fc->cur_pres, fc->cur_tf0, fc->cur_tf1, 1);
}

static void run_layer_a_vdi_decode_case(const struct bench_opts *opts,
                                        const struct vdi_dl_api *vdi,
                                        const struct dec_stream_spec *sp,
                                        struct dijun_bench_report *rep)
{
    char case_id[64];
    snprintf(case_id, sizeof(case_id), "la_dec_%s", sp->case_suffix);
    if (!case_matches_filter(opts, case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_a");
    snprintf(r->direction, sizeof(r->direction), "decode");
    snprintf(r->mode, sizeof(r->mode), "vdi_zc");
    snprintf(r->codec, sizeof(r->codec), "%s", sp->codec_str);
    snprintf(r->component_name, sizeof(r->component_name), "dijun_vpu_bridge.vdec.%s", sp->codec_str);
    r->width = sp->width;
    r->height = sp->height;
    r->bit_depth = sp->bit_depth;
    r->target_fps = sp->fps;
    r->is_encoder = 0;
    r->fps_floor = dijun_bench_hw_fps_floor(sp->width, sp->height, 0);
    r->psnr_required = 1;
    r->psnr_floor_db = DIJUN_BENCH_MIN_DEC_PSNR_DB;
    r->cap_is_hardware = rep->vpu_probe_ok ? 1 : 0;
    r->cap_checked = 1;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!vdi->loaded || !rep->vpu_probe_ok) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdi_or_bridge_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&ref, 0, sizeof(ref));
    if (load_stream_and_ref(opts->streams_dir, sp, &raw, &raw_len, &aus, &ref,
                            r->fail_reason, sizeof(r->fail_reason)) != 0) {
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    struct dijun_vpu_client cli;
    memset(&cli, 0, sizeof(cli));
    cli.sock_fd = -1;
    if (vdi->client_connect(&cli, opts->socket_path) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vpu_socket_connect_failed");
        dijun_bench_free_ref_file(&ref);
        dijun_bench_free_au_list(&aus);
        free(raw);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    struct dijun_vpu_create_req_v2 cr;
    struct dijun_vpu_create_resp_v2 cres;
    memset(&cr, 0, sizeof(cr));
    memset(&cres, 0, sizeof(cres));
    cr.codec_type   = sp->wire_codec;
    cr.is_encoder   = 0u;
    cr.width        = sp->width;
    cr.height       = sp->height;
    cr.fps          = sp->fps;
    cr.color_format = sp->wire_fmt;
    cr.bit_depth    = sp->bit_depth;
    cr.flags        = (vdi->client_reg_out_buf && vdi->client_return_out_buf)
                          ? DIJUN_VPU_FLAG_EXT_POOL_MODE
                          : 0u;

    if (vdi->client_create_session_v2(&cli, &cr, &cres) != 0 || cres.session_id == 0u) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "create_session_v2_failed");
        vdi->client_close(&cli);
        dijun_bench_free_ref_file(&ref);
        dijun_bench_free_au_list(&aus);
        free(raw);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    int use_ext_pool = ((cres.active_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u &&
                        vdi->client_reg_out_buf && vdi->client_return_out_buf) ? 1 : 0;

    uint32_t stride = cres.stride ? cres.stride
                                  : dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
    uint32_t slice_h = cres.slice_height ? cres.slice_height : ((sp->height + 15u) & ~15u);
    uint32_t out_buf_sz = cres.out_buf_size;
    uint32_t min_out_sz = stride * slice_h * 3u / 2u + 4096u;
    if (out_buf_sz < min_out_sz) out_buf_sz = min_out_sz;

    size_t max_au_len = 0u;
    for (size_t i = 0u; i < aus.count; i++) {
        if (aus.items[i].length > max_au_len) max_au_len = aus.items[i].length;
    }
    uint32_t in_buf_sz = cres.in_buf_size;
    if (in_buf_sz < (uint32_t)max_au_len + 4096u) in_buf_sz = (uint32_t)max_au_len + 4096u;
    if (in_buf_sz < 262144u) in_buf_sz = 262144u;

    int in_fd = -1;
    uint8_t *in_map = MAP_FAILED;
    struct ext_pool_slot pool[VDI_EXT_POOL_SLOTS];
    uint32_t pool_cnt = 0u;
    uint32_t pool_gen = 1u;
    int fallback_out_fd = -1;
    uint8_t *fallback_out_map = MAP_FAILED;
    size_t lat_cap = aus.count + 64u;
    double *lat_ms = (double *)calloc(lat_cap, sizeof(double));
    size_t lat_cnt = 0u;

    for (uint32_t i = 0u; i < VDI_EXT_POOL_SLOTS; i++) {
        pool[i].fd = -1;
        pool[i].map = MAP_FAILED;
        pool[i].size = 0u;
        pool[i].buf_id = i + 1u;
    }

    if (bench_alloc_dmabuf(vdi, &cli, in_buf_sz, &in_fd) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "alloc_in_dmabuf_failed");
        goto cleanup;
    }
    in_map = (uint8_t *)mmap(NULL, in_buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    if (in_map == MAP_FAILED) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "mmap_in_dmabuf_failed");
        goto cleanup;
    }

    if (use_ext_pool) {
        uint32_t want_slots = cres.min_out_bufs ? cres.min_out_bufs : 12u;
        if (want_slots < 12u) want_slots = 12u;
        if (want_slots > VDI_EXT_POOL_SLOTS) want_slots = VDI_EXT_POOL_SLOTS;
        for (uint32_t s = 0u; s < want_slots; s++) {
            if (bench_alloc_dmabuf(vdi, &cli, out_buf_sz, &pool[s].fd) != 0) {
                use_ext_pool = 0;
                break;
            }
            pool[s].map = (uint8_t *)mmap(NULL, out_buf_sz, PROT_READ | PROT_WRITE,
                                          MAP_SHARED, pool[s].fd, 0);
            if (pool[s].map == MAP_FAILED) {
                use_ext_pool = 0;
                break;
            }
            pool[s].size = out_buf_sz;
            struct dijun_vpu_reg_buf_req rr;
            struct dijun_vpu_reg_buf_resp rres;
            memset(&rr, 0, sizeof(rr));
            memset(&rres, 0, sizeof(rres));
            rr.session_id    = cres.session_id;
            rr.pool_gen      = pool_gen;
            rr.buf_id        = pool[s].buf_id;
            rr.size          = out_buf_sz;
            rr.stride_bytes  = stride;
            rr.chroma_stride = stride;
            rr.slice_height  = slice_h;
            rr.color_format  = sp->wire_fmt;
            if (vdi->client_reg_out_buf(&cli, &rr, pool[s].fd, &rres) != 0 || !rres.registered) {
                use_ext_pool = 0;
                break;
            }
            pool_cnt++;
        }
    }

    if (!use_ext_pool) {
        if (bench_alloc_dmabuf(vdi, &cli, out_buf_sz, &fallback_out_fd) != 0) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "alloc_out_dmabuf_failed");
            goto cleanup;
        }
        fallback_out_map = (uint8_t *)mmap(NULL, out_buf_sz, PROT_READ | PROT_WRITE,
                                           MAP_SHARED, fallback_out_fd, 0);
        if (fallback_out_map == MAP_FAILED) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "mmap_out_dmabuf_failed");
            goto cleanup;
        }
    }

    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    uint64_t cpu_check_ns = 0ULL;
    double psnr_sum = 0.0;

    struct vdi_dec_frame_ctx fc;
    memset(&fc, 0, sizeof(fc));
    fc.vdi              = vdi;
    fc.cli              = &cli;
    fc.sp               = sp;
    fc.ref              = &ref;
    fc.r                = r;
    fc.pool             = pool;
    fc.pool_cnt         = pool_cnt;
    fc.pool_gen         = pool_gen;
    fc.session_id       = cres.session_id;
    fc.stride           = stride;
    fc.slice_h          = slice_h;
    fc.out_buf_sz       = out_buf_sz;
    fc.use_ext_pool     = use_ext_pool;
    fc.fallback_out_fd  = fallback_out_fd;
    fc.fallback_out_map = fallback_out_map;
    fc.lat_ms           = lat_ms;
    fc.lat_cap          = lat_cap;
    fc.lat_cnt          = &lat_cnt;
    fc.t_first_out      = &t_first_out;
    fc.cpu_check_ns     = &cpu_check_ns;
    fc.psnr_sum         = &psnr_sum;

    for (size_t i = 0u; i < aus.count; i++) {
        const struct dijun_au_slice *au = &aus.items[i];
        dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        memcpy(in_map, raw + au->offset, au->length);
        dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);

        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 pres;
        memset(&pr, 0, sizeof(pr));
        memset(&pres, 0, sizeof(pres));
        pr.session_id    = cres.session_id;
        pr.in_bytes_used = (uint32_t)au->length;
        pr.out_capacity  = out_buf_sz;
        pr.width         = sp->width;
        pr.height        = sp->height;
        pr.timestamp_us  = au->pts_us;
        pr.flags         = DIJUN_VPU_FLAG_CPU_TOUCHED_IN |
                           (au->is_keyframe ? DIJUN_VPU_FLAG_KEYFRAME : 0u) |
                           (use_ext_pool ? DIJUN_VPU_FLAG_EXT_POOL_MODE : 0u);

        r->in_frames++;
        uint64_t tf0 = dijun_bench_now_ns();
        int prc = vdi->client_process_frame_v2(&cli, &pr, in_fd,
                                               use_ext_pool ? -1 : fallback_out_fd,
                                               &pres, NULL, 0u);
        uint64_t tf1 = dijun_bench_now_ns();
        if (prc != 0) {
            snprintf(r->fail_reason, sizeof(r->fail_reason),
                     "process_frame_v2 failed at au=%zu rc=%d", i, prc);
            break;
        }

        /* R3-4: Support 1-frame in-flight async prefetch under ext_pool_mode && >=4K:
         * f0 returns rc==0, out_bytes_written==0, out_flags & NEED_MORE_INPUT;
         * f1..f(N-1) emit f0..f(N-2); EOS drain flushes f(N-1) cleanly. */
        int got_frame = dijun_bench_vdi_resp_has_frame(
            pres.out_bytes_written, pres.out_buf_id, pres.out_flags,
            use_ext_pool, DIJUN_VPU_FLAG_NEED_MORE_INPUT);
        if (got_frame) {
            vdi_dec_consume_frame(&fc, &pres, tf0, tf1, 0);
        }

        /* F6-4: Immediately drain any queued ready pictures when MORE_OUTPUT or
         * EXT_BUF_MISS is signaled (EXT_POOL_MODE only, NO EOS flag) and return
         * each external slot promptly to prevent DPB starvation and frame drift. */
        if (pres.out_flags & (DIJUN_VPU_FLAG_MORE_OUTPUT | DIJUN_VPU_FLAG_EXT_BUF_MISS)) {
            uint32_t extra_drained = 0u;
            int mrc = dijun_bench_drain_pending_outputs(
                pres.out_flags, use_ext_pool,
                DIJUN_VPU_FLAG_MORE_OUTPUT,
                DIJUN_VPU_FLAG_EXT_BUF_MISS,
                DIJUN_VPU_FLAG_NEED_MORE_INPUT,
                DIJUN_VPU_FLAG_EXT_POOL_MODE,
                32u,
                vdi_dec_more_drain_cb,
                vdi_dec_more_consume_cb,
                &fc,
                &extra_drained);
            if (mrc != 0) {
                snprintf(r->fail_reason, sizeof(r->fail_reason),
                         "drain_more_output_v2 failed at au=%zu rc=%d", i, mrc);
                break;
            }
        }
    }

    /* R3-4: Complete EOS drain loop until EOS with no MORE_OUTPUT remaining */
    if (r->fail_reason[0] == '\0' && r->out_frames < r->in_frames) {
        uint32_t eos_drained = 0u;
        int eos_reached = 0;
        int erc = dijun_bench_drain_eos_outputs(
            use_ext_pool,
            DIJUN_VPU_FLAG_EOS,
            DIJUN_VPU_FLAG_MORE_OUTPUT,
            DIJUN_VPU_FLAG_EXT_BUF_MISS,
            DIJUN_VPU_FLAG_NEED_MORE_INPUT,
            DIJUN_VPU_FLAG_EXT_POOL_MODE,
            64u,
            vdi_dec_more_drain_cb,
            vdi_dec_eos_consume_cb,
            &fc,
            &eos_drained,
            &eos_reached);
        if (erc != 0 && r->out_frames < r->in_frames) {
            snprintf(r->fail_reason, sizeof(r->fail_reason),
                     "drain_eos_v2 failed rc=%d (drained=%u, out=%u/%u)",
                     erc, eos_drained, r->out_frames, r->in_frames);
        }
    }

    uint64_t t_end = dijun_bench_now_ns();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);

    uint64_t hw_ns = (t_end > t_start + cpu_check_ns) ? (t_end - t_start - cpu_check_ns)
                                                      : (t_end - t_start);
    r->elapsed_ms = (double)hw_ns / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) {
        r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    }
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);
    if (r->psnr_samples > 0u) r->avg_psnr_db = psnr_sum / (double)r->psnr_samples;

cleanup:
    free(lat_ms);
    if (use_ext_pool && vdi->client_unreg_out_pool) {
        struct dijun_vpu_unreg_pool_resp ures;
        memset(&ures, 0, sizeof(ures));
        (void)vdi->client_unreg_out_pool(&cli, cres.session_id, 0xFFFFFFFFu, &ures);
    }
    (void)vdi->client_destroy_session(&cli, cres.session_id);
    for (uint32_t i = 0u; i < VDI_EXT_POOL_SLOTS; i++) {
        if (pool[i].map != MAP_FAILED) munmap(pool[i].map, pool[i].size);
        if (pool[i].fd >= 0) close(pool[i].fd);
    }
    if (fallback_out_map != MAP_FAILED) munmap(fallback_out_map, out_buf_sz);
    if (fallback_out_fd >= 0) close(fallback_out_fd);
    if (in_map != MAP_FAILED) munmap(in_map, in_buf_sz);
    if (in_fd >= 0) close(in_fd);
    vdi->client_close(&cli);
    dijun_bench_free_ref_file(&ref);
    dijun_bench_free_au_list(&aus);
    free(raw);
    finish_and_eval_case(r, opts->strict_hw);
}

/* ============================================================================
 * Layer A-2: VDI v2 Zero-Copy Hardware Encode (+ HDR Vivid Audit + Loopback PSNR)
 * ============================================================================ */

static void run_layer_a_vdi_encode_case(const struct bench_opts *opts,
                                        const struct vdi_dl_api *vdi,
                                        const struct enc_profile_spec *sp,
                                        struct dijun_bench_report *rep)
{
    char case_id[64];
    snprintf(case_id, sizeof(case_id), "la_enc_%s", sp->case_suffix);
    if (!case_matches_filter(opts, case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_a");
    snprintf(r->direction, sizeof(r->direction), "encode");
    snprintf(r->mode, sizeof(r->mode), "vdi_zc");
    snprintf(r->codec, sizeof(r->codec), "%s", sp->codec_str);
    snprintf(r->component_name, sizeof(r->component_name), "dijun_vpu_bridge.venc.%s", sp->codec_str);
    r->width = sp->width;
    r->height = sp->height;
    r->bit_depth = sp->bit_depth;
    r->target_fps = sp->fps;
    r->is_encoder = 1;
    r->is_hdr_vivid = sp->is_hdr_vivid;
    r->hdr_audit_required = sp->is_hdr_vivid;
    r->fps_floor = dijun_bench_hw_fps_floor(sp->width, sp->height, 1);
    r->psnr_required = 1;
    r->psnr_floor_db = DIJUN_BENCH_MIN_ENC_PSNR_DB;
    r->cap_is_hardware = rep->vpu_probe_ok ? 1 : 0;
    r->cap_checked = 1;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!vdi->loaded || !rep->vpu_probe_ok) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdi_or_bridge_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    uint32_t total_frames = (opts->max_enc_frames > 0u && opts->max_enc_frames < sp->frames)
                                ? opts->max_enc_frames
                                : sp->frames;

    struct dijun_vpu_client cli;
    memset(&cli, 0, sizeof(cli));
    cli.sock_fd = -1;
    if (vdi->client_connect(&cli, opts->socket_path) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vpu_socket_connect_failed");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    struct dijun_vpu_create_req_v2 cr;
    struct dijun_vpu_create_resp_v2 cres;
    memset(&cr, 0, sizeof(cr));
    memset(&cres, 0, sizeof(cres));
    cr.codec_type   = sp->wire_codec;
    cr.is_encoder   = 1u;
    cr.width        = sp->width;
    cr.height       = sp->height;
    cr.bitrate      = sp->bitrate;
    cr.fps          = sp->fps;
    cr.color_format = sp->wire_fmt;
    cr.bit_depth    = sp->bit_depth;
    if (sp->is_hdr_vivid) {
        cr.flags       = DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_VIVID | DIJUN_VPU_FLAG_BT2020;
        cr.reserved_v2 = dijun_vpu_pack_vui_u32(9u, 18u, 9u, 0u, 2u);
    }

    if (vdi->client_create_session_v2(&cli, &cr, &cres) != 0 || cres.session_id == 0u) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "enc_create_session_v2_failed");
        vdi->client_close(&cli);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    uint32_t in_stride = dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
    uint32_t in_slice_h = sp->height; /* Tight plane layout matching DIJUN_VPU_FLAG_TIGHT_PLANE_H */
    uint32_t in_buf_sz = in_stride * in_slice_h * 3u / 2u + 4096u;
    uint32_t out_buf_sz = (cres.out_buf_size >= DIJUN_VPU_MAX_PKT_BYTES_V2)
                              ? cres.out_buf_size
                              : DIJUN_VPU_MAX_PKT_BYTES_V2;

    int in_fds[ENC_INPUT_RING_SLOTS];
    uint8_t *in_maps[ENC_INPUT_RING_SLOTS];
    for (uint32_t s = 0u; s < ENC_INPUT_RING_SLOTS; s++) {
        in_fds[s] = -1;
        in_maps[s] = MAP_FAILED;
    }
    int out_fd = -1;
    uint8_t *out_map = MAP_FAILED;
    double *lat_ms = (double *)calloc(total_frames + 8u, sizeof(double));
    size_t lat_cnt = 0u;
    struct enc_saved_au saved[ENC_LOOPBACK_KEEP_FRAMES];
    memset(saved, 0, sizeof(saved));
    size_t saved_cnt = 0u;

    for (uint32_t s = 0u; s < ENC_INPUT_RING_SLOTS; s++) {
        if (bench_alloc_dmabuf(vdi, &cli, in_buf_sz, &in_fds[s]) != 0) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "alloc_enc_in_dmabuf_failed");
            goto cleanup;
        }
        in_maps[s] = (uint8_t *)mmap(NULL, in_buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[s], 0);
        if (in_maps[s] == MAP_FAILED) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "mmap_enc_in_dmabuf_failed");
            goto cleanup;
        }
        dmabuf_sync(in_fds[s], DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        dijun_bench_gen_yuv_frame(in_maps[s], sp->width, sp->height, in_stride, in_slice_h,
                                  sp->pixfmt, s * 5u);
        dmabuf_sync(in_fds[s], DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    }

    if (bench_alloc_dmabuf(vdi, &cli, out_buf_sz, &out_fd) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "alloc_enc_out_dmabuf_failed");
        goto cleanup;
    }
    out_map = (uint8_t *)mmap(NULL, out_buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
    if (out_map == MAP_FAILED) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "mmap_enc_out_dmabuf_failed");
        goto cleanup;
    }

    uint32_t enc_reserved = 0x80000000u | ((sp->wire_fmt & 0x7Fu) << 24) | (in_stride & 0xFFFFFFu);
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);
    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    uint64_t cpu_copy_ns = 0ULL;

    for (uint32_t f = 0u; f < total_frames; f++) {
        uint32_t slot = f % ENC_INPUT_RING_SLOTS;
        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 pres;
        memset(&pr, 0, sizeof(pr));
        memset(&pres, 0, sizeof(pres));
        pr.session_id    = cres.session_id;
        pr.in_bytes_used = in_stride * in_slice_h * 3u / 2u;
        pr.out_capacity  = out_buf_sz;
        pr.width         = sp->width;
        pr.height        = sp->height;
        pr.reserved      = enc_reserved;
        pr.timestamp_us  = (int64_t)f * (1000000LL / (int64_t)sp->fps);
        pr.flags         = DIJUN_VPU_FLAG_TIGHT_PLANE_H | DIJUN_VPU_FLAG_CPU_TOUCHED_IN |
                           ((f == 0u) ? DIJUN_VPU_FLAG_FORCE_IDR : 0u);
        if (sp->is_hdr_vivid) {
            pr.flags |= DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_VIVID | DIJUN_VPU_FLAG_BT2020;
        }

        r->in_frames++;
        uint64_t tf0 = dijun_bench_now_ns();
        int prc = vdi->client_process_frame_v2(&cli, &pr, in_fds[slot], out_fd, &pres, NULL, 0u);
        uint64_t tf1 = dijun_bench_now_ns();
        if (prc != 0) {
            snprintf(r->fail_reason, sizeof(r->fail_reason),
                     "enc_process_frame_v2 failed at f=%u rc=%d", f, prc);
            break;
        }
        if (pres.out_bytes_written > 0u) {
            if (t_first_out == 0ULL) t_first_out = tf1;
            if (lat_ms && lat_cnt < total_frames + 8u) {
                lat_ms[lat_cnt++] = (double)(tf1 - tf0) / 1e6;
            }
            if (pres.backend_used == DIJUN_VPU_BACKEND_OS4_HW) {
                r->hw_frames++;
                r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_OS4_HW);
            } else if (pres.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) {
                r->sw_fallback_frames++;
                r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_VCMD_SW_CODEC);
            }
            if (pres.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) {
                r->zerocopy_frames++;
            }
            r->total_out_bytes += pres.out_bytes_written;
            r->out_frames++;

            if (saved_cnt < ENC_LOOPBACK_KEEP_FRAMES && pres.out_bytes_written <= out_buf_sz) {
                uint64_t tc0 = dijun_bench_now_ns();
                dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                saved[saved_cnt].data = (uint8_t *)malloc(pres.out_bytes_written);
                if (saved[saved_cnt].data) {
                    memcpy(saved[saved_cnt].data, out_map, pres.out_bytes_written);
                    saved[saved_cnt].len = pres.out_bytes_written;
                    saved[saved_cnt].src_slot = slot;
                    saved_cnt++;
                }
                dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                cpu_copy_ns += (dijun_bench_now_ns() - tc0);
            }
        }
    }

    uint64_t t_end = dijun_bench_now_ns();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);

    uint64_t hw_ns = (t_end > t_start + cpu_copy_ns) ? (t_end - t_start - cpu_copy_ns)
                                                     : (t_end - t_start);
    r->elapsed_ms = (double)hw_ns / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) {
        r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    }
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);

    /* Close encoder session before round-trip decode & HDR audit */
    (void)vdi->client_destroy_session(&cli, cres.session_id);
    cres.session_id = 0u;
    vdi->client_close(&cli);

    if (saved_cnt > 0u) {
        /* Merge saved AUs for bitstream SPS VUI + NAL 39 CUVA SEI audit */
        size_t total_saved = 0u;
        for (size_t i = 0u; i < saved_cnt; i++) total_saved += saved[i].len;
        uint8_t *merged = (uint8_t *)malloc(total_saved);
        if (merged) {
            size_t pos = 0u;
            for (size_t i = 0u; i < saved_cnt; i++) {
                memcpy(merged + pos, saved[i].data, saved[i].len);
                pos += saved[i].len;
            }
            (void)dijun_bench_audit_bitstream_hdr(sp->bench_codec, merged, total_saved, &r->hdr_audit);
            free(merged);
        }

        uint8_t *src_ptrs[ENC_INPUT_RING_SLOTS];
        for (uint32_t s = 0u; s < ENC_INPUT_RING_SLOTS; s++) {
            src_ptrs[s] = (in_maps[s] != MAP_FAILED) ? in_maps[s] : NULL;
        }
        (void)verify_encoded_roundtrip_psnr(vdi, opts->socket_path, sp, saved, saved_cnt,
                                            src_ptrs, in_buf_sz, in_stride, in_slice_h, r);
    }

cleanup:
    for (size_t i = 0u; i < saved_cnt; i++) free(saved[i].data);
    free(lat_ms);
    if (cres.session_id != 0u) {
        (void)vdi->client_destroy_session(&cli, cres.session_id);
    }
    if (cli.sock_fd >= 0) vdi->client_close(&cli);
    if (out_map != MAP_FAILED) munmap(out_map, out_buf_sz);
    if (out_fd >= 0) close(out_fd);
    for (uint32_t s = 0u; s < ENC_INPUT_RING_SLOTS; s++) {
        if (in_maps[s] != MAP_FAILED) munmap(in_maps[s], in_buf_sz);
        if (in_fds[s] >= 0) close(in_fds[s]);
    }
    finish_and_eval_case(r, opts->strict_hw);
}

/* ============================================================================
 * Layer A-3: Direct OMX IL 1.1.2 Component State-Machine Verification
 * ============================================================================ */

#define DIJUN_OMX_SYNC_Q_CAP 34u /* Matches DIJUN_VPU_MAX_EXT_OUT_BUFS (>= DIJUN_RP8_OMX_MAX_BUFS=32) */

struct omx_sync_ctx {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    int             has_err;
    OMX_U32         err_code;
    int             eos_seen;
    uint32_t        ebd_count;
    uint32_t        fbd_count;
    OMX_BUFFERHEADERTYPE *in_free[DIJUN_OMX_SYNC_Q_CAP];
    uint32_t        in_free_cnt;
    OMX_BUFFERHEADERTYPE *out_ready[DIJUN_OMX_SYNC_Q_CAP];
    uint32_t        out_ready_cnt;
};

static OMX_U32 omx_cb_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                            OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct omx_sync_ctx *ctx = (struct omx_sync_ctx *)pAppData;
    if (!ctx) return OMX_ErrorNone;
    pthread_mutex_lock(&ctx->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        ctx->cur_state = nData2;
    } else if (eEvent == OMX_EventError) {
        ctx->has_err = 1;
        ctx->err_code = nData1;
    }
    pthread_cond_broadcast(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);
    return OMX_ErrorNone;
}

static OMX_U32 omx_cb_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct omx_sync_ctx *ctx = (struct omx_sync_ctx *)pAppData;
    if (!ctx) return OMX_ErrorNone;
    pthread_mutex_lock(&ctx->mu);
    ctx->ebd_count++;
    if (ctx->in_free_cnt < DIJUN_OMX_SYNC_Q_CAP) {
        ctx->in_free[ctx->in_free_cnt++] = (OMX_BUFFERHEADERTYPE *)pBuffer;
    }
    pthread_cond_broadcast(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);
    return OMX_ErrorNone;
}

static OMX_U32 omx_cb_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct omx_sync_ctx *ctx = (struct omx_sync_ctx *)pAppData;
    if (!ctx) return OMX_ErrorNone;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&ctx->mu);
    ctx->fbd_count++;
    if (hdr && (hdr->nFlags & OMX_BUFFERFLAG_EOS)) ctx->eos_seen = 1;
    if (ctx->out_ready_cnt < DIJUN_OMX_SYNC_Q_CAP) {
        ctx->out_ready[ctx->out_ready_cnt++] = hdr;
    }
    pthread_cond_broadcast(&ctx->cv);
    pthread_mutex_unlock(&ctx->mu);
    return OMX_ErrorNone;
}

static int omx_wait_state(struct omx_sync_ctx *ctx, OMX_U32 target, uint32_t timeout_ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(timeout_ms / 1000u);
    ts.tv_nsec += (long)((timeout_ms % 1000u) * 1000000u);
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&ctx->mu);
    while (ctx->cur_state != target && !ctx->has_err) {
        if (pthread_cond_timedwait(&ctx->cv, &ctx->mu, &ts) == ETIMEDOUT) break;
    }
    int ok = (ctx->cur_state == target && !ctx->has_err) ? 1 : 0;
    pthread_mutex_unlock(&ctx->mu);
    return ok ? 0 : -ETIMEDOUT;
}

static void run_layer_a_omx_dec_case(const struct bench_opts *opts,
                                     const struct omx_dl_api *omx,
                                     const char *comp_name,
                                     const struct dec_stream_spec *sp,
                                     struct dijun_bench_report *rep)
{
    char case_id[64];
    snprintf(case_id, sizeof(case_id), "la_omx_dec_%s", sp->case_suffix);
    if (!case_matches_filter(opts, case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_a");
    snprintf(r->direction, sizeof(r->direction), "omx_il");
    snprintf(r->mode, sizeof(r->mode), "omx");
    snprintf(r->codec, sizeof(r->codec), "%s", sp->codec_str);
    snprintf(r->component_name, sizeof(r->component_name), "%s", comp_name);
    r->width = sp->width;
    r->height = sp->height;
    r->bit_depth = sp->bit_depth;
    r->target_fps = sp->fps;
    r->is_encoder = 0;
    r->fps_floor = dijun_bench_hw_fps_floor(sp->width, sp->height, 0);
    r->psnr_required = 1;
    r->psnr_floor_db = DIJUN_BENCH_MIN_DEC_PSNR_DB;
    r->cap_is_hardware = (omx->loaded && dijun_bench_name_is_hw_codec(comp_name)) ? 1 : 0;
    r->cap_checked = 1;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!omx->loaded || !rep->vpu_probe_ok) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "omx_or_bridge_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&ref, 0, sizeof(ref));
    if (load_stream_and_ref(opts->streams_dir, sp, &raw, &raw_len, &aus, &ref,
                            r->fail_reason, sizeof(r->fail_reason)) != 0) {
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    struct omx_sync_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    ctx.cur_state = OMX_StateLoaded;

    OMX_CALLBACKTYPE cbs = { omx_cb_event, omx_cb_ebd, omx_cb_fbd };
    OMX_HANDLETYPE hcomp = NULL;
    if (omx->get_handle(&hcomp, (OMX_STRING)comp_name, &ctx, &cbs) != OMX_ErrorNone || !hcomp) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OMX_GetHandle(%s)_failed", comp_name);
        goto cleanup_stream;
    }
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)hcomp;

    /* Configure input (port 0) and output (port 1) definitions */
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = (OMX_U32)sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 0u;
    (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = sp->width;
    pd.video.nFrameHeight = sp->height;
    pd.nBufferCountActual = 4u;
    pd.nBufferSize = 1048576u;
    (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);

    memset(&pd, 0, sizeof(pd));
    pd.nSize = (OMX_U32)sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 1u;
    (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = sp->width;
    pd.video.nFrameHeight = sp->height;
    pd.video.eColorFormat = (sp->pixfmt == DIJUN_BENCH_FMT_P010)
                                ? OMX_COLOR_FormatVendorP010
                                : OMX_COLOR_FormatYUV420SemiPlanar;
    uint32_t out_stride = dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
    uint32_t out_slice = (sp->height + 15u) & ~15u;
    uint32_t out_sz = out_stride * out_slice * 3u / 2u + 4096u;
    pd.video.nStride = (OMX_S32)out_stride;
    pd.video.nSliceHeight = out_slice;
    pd.nBufferCountActual = 4u;
    pd.nBufferSize = out_sz;
    (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);

    OMX_BUFFERHEADERTYPE *in_hdrs[4] = { NULL, NULL, NULL, NULL };
    OMX_BUFFERHEADERTYPE *out_hdrs[4] = { NULL, NULL, NULL, NULL };
    int alloc_ok = 1;
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
    for (uint32_t i = 0u; i < 4u; i++) {
        /* Pass NULL for pAppPrivate: libomx_core_vpu writes int32_t fd into non-NULL pAppPrivate */
        if (comp->AllocateBuffer(hcomp, &in_hdrs[i], 0u, NULL, 1048576u) != OMX_ErrorNone) alloc_ok = 0;
        if (comp->AllocateBuffer(hcomp, &out_hdrs[i], 1u, NULL, out_sz) != OMX_ErrorNone) alloc_ok = 0;
    }
    if (!alloc_ok || omx_wait_state(&ctx, OMX_StateIdle, 5000u) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OMX_Loaded_to_Idle_failed");
        goto cleanup_omx;
    }
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    if (omx_wait_state(&ctx, OMX_StateExecuting, 5000u) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OMX_Idle_to_Executing_failed");
        goto cleanup_omx;
    }

    for (uint32_t i = 0u; i < 4u; i++) {
        ctx.in_free[ctx.in_free_cnt++] = in_hdrs[i];
        (void)comp->FillThisBuffer(hcomp, out_hdrs[i]);
    }

    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);
    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    uint64_t cpu_check_ns = 0ULL;
    double psnr_sum = 0.0;
    double *lat_ms = (double *)calloc(aus.count + 8u, sizeof(double));
    size_t lat_cnt = 0u;

    size_t next_au = 0u;
    int eos_sent = 0;
    uint64_t deadline = dijun_bench_now_ns() +
                        (uint64_t)bench_wait_timeout_ms(sp->width, sp->height) * 1000000ULL;

    while (dijun_bench_now_ns() < deadline) {
        OMX_BUFFERHEADERTYPE *inb = NULL;
        OMX_BUFFERHEADERTYPE *outb = NULL;

        pthread_mutex_lock(&ctx.mu);
        if (ctx.out_ready_cnt > 0u) {
            outb = ctx.out_ready[0];
            memmove(&ctx.out_ready[0], &ctx.out_ready[1], (--ctx.out_ready_cnt) * sizeof(outb));
        } else if (ctx.in_free_cnt > 0u && (!eos_sent)) {
            inb = ctx.in_free[0];
            memmove(&ctx.in_free[0], &ctx.in_free[1], (--ctx.in_free_cnt) * sizeof(inb));
        } else if (ctx.eos_seen || ctx.has_err || (eos_sent && r->out_frames >= r->in_frames)) {
            pthread_mutex_unlock(&ctx.mu);
            break;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 20000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
        }
        pthread_mutex_unlock(&ctx.mu);

        if (inb) {
            if (next_au < aus.count) {
                const struct dijun_au_slice *au = &aus.items[next_au++];
                if (au->length <= inb->nAllocLen) {
                    memcpy(inb->pBuffer, raw + au->offset, au->length);
                    inb->nFilledLen = (OMX_U32)au->length;
                    inb->nOffset = 0u;
                    inb->nTimeStamp = au->pts_us;
                    inb->nFlags = au->is_keyframe ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
                    r->in_frames++;
                    (void)comp->EmptyThisBuffer(hcomp, inb);
                }
            } else if (!eos_sent) {
                inb->nFilledLen = 0u;
                inb->nOffset = 0u;
                inb->nFlags = OMX_BUFFERFLAG_EOS;
                eos_sent = 1;
                (void)comp->EmptyThisBuffer(hcomp, inb);
            }
        }

        if (outb) {
            uint64_t now = dijun_bench_now_ns();
            if (outb->nFilledLen > 0u) {
                if (t_first_out == 0ULL) t_first_out = now;
                if (lat_ms && lat_cnt < aus.count + 8u) {
                    size_t li = lat_cnt++;
                    lat_ms[li] = (double)(now - t_start) / 1e6 / (double)(li + 1u);
                }
                OMX_PARAM_U32TYPE lf;
                memset(&lf, 0, sizeof(lf));
                lf.nSize = (OMX_U32)sizeof(lf);
                lf.nVersion = 0x01010002u;
                if (comp->GetParameter(hcomp, OMX_IndexExtDijunLastFrameFlags, &lf) == OMX_ErrorNone) {
                    if (lf.nU32 & (DIJUN_VPU_FLAG_ZEROCOPY_IOVA | DIJUN_VPU_FLAG_EXT_POOL_MODE)) {
                        r->zerocopy_frames++;
                    }
                }
                OMX_PARAM_U32TYPE lb;
                memset(&lb, 0, sizeof(lb));
                lb.nSize = (OMX_U32)sizeof(lb);
                lb.nVersion = 0x01010002u;
                if (comp->GetParameter(hcomp, OMX_IndexExtDijunLastBackendUsed, &lb) == OMX_ErrorNone &&
                    lb.nU32 != 0u) {
                    if (lb.nU32 == DIJUN_VPU_BACKEND_OS4_HW) {
                        r->hw_frames++;
                        r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_OS4_HW);
                    } else if (lb.nU32 == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) {
                        r->sw_fallback_frames++;
                        r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_VCMD_SW_CODEC);
                    }
                } else {
                    r->hw_frames++;
                    r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_OS4_HW);
                }
                r->total_out_bytes += outb->nFilledLen;

                uint64_t tc0 = dijun_bench_now_ns();
                if (dijun_bench_find_ref_sample(&ref, r->out_frames) != NULL || r->out_frames == 0u) {
                    record_frame_quality_and_psnr(r, outb->pBuffer + outb->nOffset, outb->nFilledLen,
                                                  out_stride, out_slice, sp->pixfmt,
                                                  &ref, r->out_frames, &psnr_sum);
                }
                cpu_check_ns += (dijun_bench_now_ns() - tc0);
                r->out_frames++;
            }
            if (outb->nFlags & OMX_BUFFERFLAG_EOS) break;
            outb->nFilledLen = 0u;
            outb->nFlags = 0u;
            (void)comp->FillThisBuffer(hcomp, outb);
        }
    }

    uint64_t t_end = dijun_bench_now_ns();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    uint64_t hw_ns = (t_end > t_start + cpu_check_ns) ? (t_end - t_start - cpu_check_ns)
                                                      : (t_end - t_start);
    r->elapsed_ms = (double)hw_ns / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);
    if (r->psnr_samples > 0u) r->avg_psnr_db = psnr_sum / (double)r->psnr_samples;
    free(lat_ms);

    OMX_PARAM_U32TYPE swf;
    memset(&swf, 0, sizeof(swf));
    swf.nSize = (OMX_U32)sizeof(swf);
    swf.nVersion = 0x01010002u;
    if (comp->GetParameter(hcomp, OMX_IndexExtDijunSwFallbackFrames, &swf) == OMX_ErrorNone &&
        swf.nU32 > r->sw_fallback_frames) {
        r->sw_fallback_frames = swf.nU32;
    }

cleanup_omx:
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
    (void)omx_wait_state(&ctx, OMX_StateIdle, 3000u);
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    for (uint32_t i = 0u; i < 4u; i++) {
        if (in_hdrs[i]) (void)comp->FreeBuffer(hcomp, 0u, in_hdrs[i]);
        if (out_hdrs[i]) (void)comp->FreeBuffer(hcomp, 1u, out_hdrs[i]);
    }
    (void)omx_wait_state(&ctx, OMX_StateLoaded, 3000u);
    (void)omx->free_handle(hcomp);

cleanup_stream:
    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);
    dijun_bench_free_ref_file(&ref);
    dijun_bench_free_au_list(&aus);
    free(raw);
    finish_and_eval_case(r, opts->strict_hw);
}

static void run_layer_a_omx_enc_case(const struct bench_opts *opts,
                                     const struct omx_dl_api *omx,
                                     const char *comp_name,
                                     const struct enc_profile_spec *sp,
                                     struct dijun_bench_report *rep)
{
    char case_id[64];
    snprintf(case_id, sizeof(case_id), "la_omx_enc_%s", sp->case_suffix);
    if (!case_matches_filter(opts, case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_a");
    snprintf(r->direction, sizeof(r->direction), "omx_il");
    snprintf(r->mode, sizeof(r->mode), "omx");
    snprintf(r->codec, sizeof(r->codec), "%s", sp->codec_str);
    snprintf(r->component_name, sizeof(r->component_name), "%s", comp_name);
    r->width = sp->width;
    r->height = sp->height;
    r->bit_depth = sp->bit_depth;
    r->target_fps = sp->fps;
    r->is_encoder = 1;
    r->fps_floor = dijun_bench_hw_fps_floor(sp->width, sp->height, 1);
    r->psnr_required = 0;
    r->cap_is_hardware = (omx->loaded && dijun_bench_name_is_hw_codec(comp_name)) ? 1 : 0;
    r->cap_checked = 1;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!omx->loaded || !rep->vpu_probe_ok) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "omx_or_bridge_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    uint32_t total_frames = (opts->max_enc_frames > 0u && opts->max_enc_frames < sp->frames)
                                ? opts->max_enc_frames
                                : sp->frames;

    struct omx_sync_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    ctx.cur_state = OMX_StateLoaded;

    OMX_CALLBACKTYPE cbs = { omx_cb_event, omx_cb_ebd, omx_cb_fbd };
    OMX_HANDLETYPE hcomp = NULL;
    if (omx->get_handle(&hcomp, (OMX_STRING)comp_name, &ctx, &cbs) != OMX_ErrorNone || !hcomp) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OMX_GetHandle(%s)_failed", comp_name);
        pthread_cond_destroy(&ctx.cv);
        pthread_mutex_destroy(&ctx.mu);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)hcomp;

    uint32_t in_stride = dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
    uint32_t in_slice  = sp->height;
    uint32_t in_sz     = in_stride * in_slice * 3u / 2u + 4096u;
    uint32_t out_sz    = 1048576u;

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = (OMX_U32)sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 0u;
    (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = sp->width;
    pd.video.nFrameHeight = sp->height;
    pd.video.nStride = (OMX_S32)in_stride;
    pd.video.nSliceHeight = in_slice;
    pd.video.eColorFormat = OMX_COLOR_FormatYUV420SemiPlanar;
    pd.nBufferCountActual = 4u;
    pd.nBufferSize = in_sz;
    (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);

    memset(&pd, 0, sizeof(pd));
    pd.nSize = (OMX_U32)sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 1u;
    (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = sp->width;
    pd.video.nFrameHeight = sp->height;
    pd.video.nBitrate = sp->bitrate;
    pd.video.xFramerate = sp->fps << 16;
    pd.nBufferCountActual = 4u;
    pd.nBufferSize = out_sz;
    (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);

    OMX_BUFFERHEADERTYPE *in_hdrs[4] = { NULL, NULL, NULL, NULL };
    OMX_BUFFERHEADERTYPE *out_hdrs[4] = { NULL, NULL, NULL, NULL };
    int alloc_ok = 1;
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
    for (uint32_t i = 0u; i < 4u; i++) {
        if (comp->AllocateBuffer(hcomp, &in_hdrs[i], 0u, NULL, in_sz) != OMX_ErrorNone) alloc_ok = 0;
        if (comp->AllocateBuffer(hcomp, &out_hdrs[i], 1u, NULL, out_sz) != OMX_ErrorNone) alloc_ok = 0;
    }
    if (!alloc_ok || omx_wait_state(&ctx, OMX_StateIdle, 5000u) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OMX_enc_Loaded_to_Idle_failed");
        goto cleanup_enc_omx;
    }
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    if (omx_wait_state(&ctx, OMX_StateExecuting, 5000u) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OMX_enc_Idle_to_Executing_failed");
        goto cleanup_enc_omx;
    }

    for (uint32_t i = 0u; i < 4u; i++) {
        dijun_bench_gen_yuv_frame(in_hdrs[i]->pBuffer, sp->width, sp->height, in_stride, in_slice,
                                  sp->pixfmt, i * 5u);
        ctx.in_free[ctx.in_free_cnt++] = in_hdrs[i];
        (void)comp->FillThisBuffer(hcomp, out_hdrs[i]);
    }

    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);
    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    double *lat_ms = (double *)calloc(total_frames + 8u, sizeof(double));
    size_t lat_cnt = 0u;
    uint32_t sent = 0u;
    int eos_sent = 0;
    uint64_t deadline = dijun_bench_now_ns() +
                        (uint64_t)bench_wait_timeout_ms(sp->width, sp->height) * 1000000ULL;

    while (dijun_bench_now_ns() < deadline) {
        OMX_BUFFERHEADERTYPE *inb = NULL;
        OMX_BUFFERHEADERTYPE *outb = NULL;

        pthread_mutex_lock(&ctx.mu);
        if (ctx.out_ready_cnt > 0u) {
            outb = ctx.out_ready[0];
            memmove(&ctx.out_ready[0], &ctx.out_ready[1], (--ctx.out_ready_cnt) * sizeof(outb));
        } else if (ctx.in_free_cnt > 0u && !eos_sent) {
            inb = ctx.in_free[0];
            memmove(&ctx.in_free[0], &ctx.in_free[1], (--ctx.in_free_cnt) * sizeof(inb));
        } else if (ctx.eos_seen || ctx.has_err || (eos_sent && r->out_frames >= r->in_frames)) {
            pthread_mutex_unlock(&ctx.mu);
            break;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 20000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
        }
        pthread_mutex_unlock(&ctx.mu);

        if (inb) {
            if (sent < total_frames) {
                inb->nFilledLen = in_stride * in_slice * 3u / 2u;
                inb->nOffset = 0u;
                inb->nTimeStamp = (OMX_TICKS)sent * (1000000LL / (OMX_TICKS)sp->fps);
                inb->nFlags = (sent == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
                r->in_frames++;
                sent++;
                (void)comp->EmptyThisBuffer(hcomp, inb);
            } else if (!eos_sent) {
                inb->nFilledLen = 0u;
                inb->nOffset = 0u;
                inb->nFlags = OMX_BUFFERFLAG_EOS;
                eos_sent = 1;
                (void)comp->EmptyThisBuffer(hcomp, inb);
            }
        }
        if (outb) {
            uint64_t now = dijun_bench_now_ns();
            int oob_out = (outb->nFilledLen > 0u && outb->nAllocLen > 0u &&
                           ((uint64_t)outb->nOffset + (uint64_t)outb->nFilledLen > (uint64_t)outb->nAllocLen)) ? 1 : 0;
            int is_eos_tail = (!oob_out)
                                  ? dijun_bench_is_eos_only_bitstream(
                                        sp->bench_codec,
                                        outb->pBuffer ? (outb->pBuffer + outb->nOffset) : NULL,
                                        outb->nFilledLen, outb->nFlags, OMX_BUFFERFLAG_EOS)
                                  : 0;
            int is_pure_csd = ((outb->nFlags & OMX_BUFFERFLAG_CODECCONFIG) != 0u &&
                               (outb->nFlags & OMX_BUFFERFLAG_SYNCFRAME) == 0u) ? 1 : 0;
            if (!oob_out && outb->nFilledLen > 0u && !is_pure_csd && !is_eos_tail) {
                if (t_first_out == 0ULL) t_first_out = now;
                if (lat_ms && lat_cnt < total_frames + 8u) {
                    size_t li = lat_cnt++;
                    lat_ms[li] = (double)(now - t_start) / 1e6 / (double)(li + 1u);
                }
                OMX_PARAM_U32TYPE lf;
                memset(&lf, 0, sizeof(lf));
                lf.nSize = (OMX_U32)sizeof(lf);
                lf.nVersion = 0x01010002u;
                if (comp->GetParameter(hcomp, OMX_IndexExtDijunLastFrameFlags, &lf) == OMX_ErrorNone &&
                    (lf.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA)) {
                    r->zerocopy_frames++;
                }
                OMX_PARAM_U32TYPE lb;
                memset(&lb, 0, sizeof(lb));
                lb.nSize = (OMX_U32)sizeof(lb);
                lb.nVersion = 0x01010002u;
                if (comp->GetParameter(hcomp, OMX_IndexExtDijunLastBackendUsed, &lb) == OMX_ErrorNone &&
                    lb.nU32 != 0u) {
                    if (lb.nU32 == DIJUN_VPU_BACKEND_OS4_HW) {
                        r->hw_frames++;
                        r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_OS4_HW);
                    } else if (lb.nU32 == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) {
                        r->sw_fallback_frames++;
                        r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_VCMD_SW_CODEC);
                    }
                } else {
                    r->hw_frames++;
                    r->backend_used_mask |= (1u << DIJUN_VPU_BACKEND_OS4_HW);
                }
                r->total_out_bytes += outb->nFilledLen;
                r->out_frames++;
            }
            if (outb->nFlags & OMX_BUFFERFLAG_EOS) break;
            outb->nFilledLen = 0u;
            outb->nFlags = 0u;
            (void)comp->FillThisBuffer(hcomp, outb);
        }
    }

    uint64_t t_end = dijun_bench_now_ns();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    OMX_PARAM_U32TYPE swf;
    memset(&swf, 0, sizeof(swf));
    swf.nSize = (OMX_U32)sizeof(swf);
    swf.nVersion = 0x01010002u;
    if (comp->GetParameter(hcomp, OMX_IndexExtDijunSwFallbackFrames, &swf) == OMX_ErrorNone &&
        swf.nU32 > r->sw_fallback_frames) {
        r->sw_fallback_frames = swf.nU32;
    }

    r->elapsed_ms = (double)(t_end - t_start) / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);
    free(lat_ms);

cleanup_enc_omx:
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
    (void)omx_wait_state(&ctx, OMX_StateIdle, 3000u);
    (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    for (uint32_t i = 0u; i < 4u; i++) {
        if (in_hdrs[i]) (void)comp->FreeBuffer(hcomp, 0u, in_hdrs[i]);
        if (out_hdrs[i]) (void)comp->FreeBuffer(hcomp, 1u, out_hdrs[i]);
    }
    (void)omx_wait_state(&ctx, OMX_StateLoaded, 3000u);
    (void)omx->free_handle(hcomp);
    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);
    finish_and_eval_case(r, opts->strict_hw);
}

/* ============================================================================
 * Layer B: HarmonyOS Northbound OH_AVCodec End-to-End Benchmarks
 * ============================================================================ */

static void record_one_oh_cap(const struct dijun_ohos_media_api *oh,
                              OH_AVCapability *cap, const char *fallback_mime,
                              int is_encoder, struct dijun_bench_report *rep)
{
    if (!cap || !rep || rep->oh_cap_count >= DIJUN_BENCH_MAX_CAPS) return;
    const char *name = oh->cap_get_name ? oh->cap_get_name(cap) : NULL;
    if (!name || !name[0]) return;

    /* Deduplicate by (name, is_encoder) */
    for (uint32_t i = 0u; i < rep->oh_cap_count; i++) {
        if (strcmp(rep->oh_caps[i].name, name) == 0 &&
            rep->oh_caps[i].is_encoder == is_encoder) {
            return;
        }
    }

    struct dijun_oh_cap_entry *e = &rep->oh_caps[rep->oh_cap_count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->name, sizeof(e->name), "%s", name);
    const char *mime = (oh->cap_get_mime && oh->cap_get_mime(cap))
                           ? oh->cap_get_mime(cap)
                           : (fallback_mime ? fallback_mime : "");
    snprintf(e->mime, sizeof(e->mime), "%s", mime);
    e->is_encoder  = is_encoder;
    e->is_hardware = (oh->cap_is_hw && oh->cap_is_hw(cap)) ? 1 : 0;
    e->is_secure   = (oh->cap_is_secure && oh->cap_is_secure(cap)) ? 1 : 0;
    e->max_instances = oh->cap_get_max_inst ? oh->cap_get_max_inst(cap) : 0;

    OH_AVRange rng = { 0, 0 };
    if (oh->cap_get_w_range && oh->cap_get_w_range(cap, &rng) == OH_AV_ERR_OK) {
        e->min_width = rng.minVal; e->max_width = rng.maxVal;
    }
    if (oh->cap_get_h_range && oh->cap_get_h_range(cap, &rng) == OH_AV_ERR_OK) {
        e->min_height = rng.minVal; e->max_height = rng.maxVal;
    }
    if (oh->cap_get_fps_range && oh->cap_get_fps_range(cap, &rng) == OH_AV_ERR_OK) {
        e->min_fps = rng.minVal; e->max_fps = rng.maxVal;
    }
    if (is_encoder && oh->cap_get_br_range && oh->cap_get_br_range(cap, &rng) == OH_AV_ERR_OK) {
        e->min_bitrate = rng.minVal; e->max_bitrate = rng.maxVal;
    }

    const int32_t *fmts = NULL;
    uint32_t fcnt = 0u;
    if (oh->cap_get_pix_fmts && oh->cap_get_pix_fmts(cap, &fmts, &fcnt) == OH_AV_ERR_OK && fmts) {
        for (uint32_t i = 0u; i < fcnt && i < 16u; i++) {
            e->pixel_formats[e->pixel_format_count++] = fmts[i];
            if (fmts[i] == OH_AV_PIXEL_FORMAT_NV12) e->has_nv12 = 1;
        }
    }
    fmts = NULL;
    fcnt = 0u;
    if (oh->cap_get_nb_fmts && oh->cap_get_nb_fmts(cap, &fmts, &fcnt) == OH_AV_ERR_OK && fmts) {
        for (uint32_t i = 0u; i < fcnt && i < 16u; i++) {
            e->native_formats[e->native_format_count++] = fmts[i];
            if (fmts[i] == OH_NB_FMT_YCBCR_420_SP) e->has_nv12 = 1;
            if (fmts[i] == OH_NB_FMT_YCBCR_P010 || fmts[i] == OH_NB_FMT_YCRCB_P010) e->has_p010 = 1;
        }
    }
}

static void enumerate_oh_capabilities(const struct dijun_ohos_media_api *oh,
                                      struct dijun_bench_report *rep)
{
    if (!oh || !oh->core_ready) return;

    if (oh->get_cap_list) {
        uint32_t cnt = 0u;
        OH_AVCapability **list = oh->get_cap_list(OH_AVCODEC_TYPE_VIDEO_DECODER, &cnt);
        if (list) {
            for (uint32_t i = 0u; i < cnt; i++) record_one_oh_cap(oh, list[i], NULL, 0, rep);
        }
        cnt = 0u;
        list = oh->get_cap_list(OH_AVCODEC_TYPE_VIDEO_ENCODER, &cnt);
        if (list) {
            for (uint32_t i = 0u; i < cnt; i++) record_one_oh_cap(oh, list[i], NULL, 1, rep);
        }
    }

    const char *mimes[4] = { oh->mime_avc, oh->mime_hevc, oh->mime_vp9, oh->mime_av1 };
    for (int is_enc = 0; is_enc <= 1; is_enc++) {
        for (size_t i = 0u; i < 4u; i++) {
            OH_AVCapability *hw = oh->get_cap_by_cat(mimes[i], is_enc != 0, OH_AVCODEC_CAT_HARDWARE);
            if (hw) record_one_oh_cap(oh, hw, mimes[i], is_enc, rep);
            OH_AVCapability *sw = oh->get_cap_by_cat(mimes[i], is_enc != 0, OH_AVCODEC_CAT_SOFTWARE);
            if (sw) record_one_oh_cap(oh, sw, mimes[i], is_enc, rep);
        }
    }

    printf("\n[Layer B] OH_AVCapability Table (%u entries, validates hdf_default.hcb):\n", rep->oh_cap_count);
    for (uint32_t i = 0u; i < rep->oh_cap_count; i++) {
        const struct dijun_oh_cap_entry *e = &rep->oh_caps[i];
        printf("  %-34s %-11s %-3s %-2s max=%dx%d fps=%d..%d br=%d..%d NV12=%d P010=%d\n",
               e->name, e->mime, e->is_encoder ? "ENC" : "DEC",
               e->is_hardware ? "HW" : "SW",
               e->max_width, e->max_height, e->min_fps, e->max_fps,
               e->min_bitrate, e->max_bitrate, e->has_nv12, e->has_p010);
    }
}

static const char *codec_to_oh_mime(const struct dijun_ohos_media_api *oh,
                                    enum dijun_bench_codec c)
{
    switch (c) {
    case DIJUN_BENCH_CODEC_AVC:  return oh->mime_avc;
    case DIJUN_BENCH_CODEC_HEVC: return oh->mime_hevc;
    case DIJUN_BENCH_CODEC_VP9:  return oh->mime_vp9;
    case DIJUN_BENCH_CODEC_AV1:  return oh->mime_av1;
    default:                     return oh->mime_hevc;
    }
}

struct lb_buf_item {
    uint32_t     index;
    OH_AVBuffer *buffer;
    uint64_t     cb_ns;
};

struct lb_async_ctx {
    const struct dijun_ohos_media_api *oh;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    struct lb_buf_item in_q[LB_QUEUE_CAP];
    uint32_t        in_head;
    uint32_t        in_tail;
    uint32_t        in_cnt;
    struct lb_buf_item out_q[LB_QUEUE_CAP];
    uint32_t        out_head;
    uint32_t        out_tail;
    uint32_t        out_cnt;
    int32_t         stride;
    int32_t         slice_height;
    int32_t         last_err;
    int             has_err;
    uint32_t        err_count;
    uint32_t        surf_frames_avail;
};

static void lb_ctx_init(struct lb_async_ctx *c, const struct dijun_ohos_media_api *oh,
                        int32_t def_stride, int32_t def_slice_h)
{
    memset(c, 0, sizeof(*c));
    c->oh = oh;
    c->stride = def_stride;
    c->slice_height = def_slice_h;
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
}

static void lb_ctx_clear_queues(struct lb_async_ctx *c)
{
    pthread_mutex_lock(&c->mu);
    c->in_head = c->in_tail = c->in_cnt = 0u;
    c->out_head = c->out_tail = c->out_cnt = 0u;
    c->surf_frames_avail = 0u;
    pthread_mutex_unlock(&c->mu);
}

static void lb_ctx_destroy(struct lb_async_ctx *c)
{
    pthread_cond_destroy(&c->cv);
    pthread_mutex_destroy(&c->mu);
}

static void lb_on_error(OH_AVCodec *codec, int32_t errorCode, void *ud)
{
    (void)codec;
    struct lb_async_ctx *c = (struct lb_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->has_err = 1;
    c->last_err = errorCode;
    c->err_count++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void lb_on_stream_changed(OH_AVCodec *codec, OH_AVFormat *fmt, void *ud)
{
    (void)codec;
    struct lb_async_ctx *c = (struct lb_async_ctx *)ud;
    if (!c || !fmt || !c->oh || !c->oh->format_get_int) return;
    int32_t s = 0, sh = 0;
    pthread_mutex_lock(&c->mu);
    if (c->oh->format_get_int(fmt, c->oh->key_video_stride, &s) && s > 0) c->stride = s;
    if (c->oh->format_get_int(fmt, c->oh->key_video_slice_height, &sh) && sh > 0) c->slice_height = sh;
    pthread_mutex_unlock(&c->mu);
}

static void lb_on_need_input(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buf, void *ud)
{
    (void)codec;
    struct lb_async_ctx *c = (struct lb_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (c->in_cnt < LB_QUEUE_CAP) {
        c->in_q[c->in_tail].index = index;
        c->in_q[c->in_tail].buffer = buf;
        c->in_q[c->in_tail].cb_ns = dijun_bench_now_ns();
        c->in_tail = (c->in_tail + 1u) % LB_QUEUE_CAP;
        c->in_cnt++;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void lb_on_new_output(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buf, void *ud)
{
    (void)codec;
    struct lb_async_ctx *c = (struct lb_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (c->out_cnt < LB_QUEUE_CAP) {
        c->out_q[c->out_tail].index = index;
        c->out_q[c->out_tail].buffer = buf;
        c->out_q[c->out_tail].cb_ns = dijun_bench_now_ns();
        c->out_tail = (c->out_tail + 1u) % LB_QUEUE_CAP;
        c->out_cnt++;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void lb_on_surface_frame_avail(void *ud)
{
    struct lb_async_ctx *c = (struct lb_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->surf_frames_avail++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static int lb_extract_nwb_dmabuf_fd(const struct dijun_ohos_media_api *oh,
                                    OHNativeWindowBuffer *nwb,
                                    OH_NativeBuffer *nb)
{
    if (!oh) return -1;
    if (nwb && oh->nw_get_buf_handle) {
        const OH_BufferHandle *bh = oh->nw_get_buf_handle(nwb);
        if (bh && bh->fd >= 0) return (int)bh->fd;
    }
    if (nb && oh->nb_get_buf_handle) {
        const OH_BufferHandle *bh = oh->nb_get_buf_handle(nb);
        if (bh && bh->fd >= 0) return (int)bh->fd;
    }
    return -1;
}

static void *lb_adapt_avbuf_get_nb(void *user_ctx, void *avbuf)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)user_ctx;
    if (!oh || !oh->buf_get_native_buffer || !avbuf) return NULL;
    return (void *)oh->buf_get_native_buffer((OH_AVBuffer *)avbuf);
}

static int32_t lb_adapt_nb_extract_fd(void *user_ctx, void *nb)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)user_ctx;
    if (!oh || !oh->nb_get_buf_handle || !nb) return -1;
    const OH_BufferHandle *bh = oh->nb_get_buf_handle((OH_NativeBuffer *)nb);
    return (bh && bh->fd >= 0) ? bh->fd : -1;
}

static int32_t lb_adapt_nb_unref(void *user_ctx, void *nb)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)user_ctx;
    if (!oh || !oh->nb_unref || !nb) return -1;
    return oh->nb_unref((OH_NativeBuffer *)nb);
}

static void lb_drain_consumer_surface_ready(const struct dijun_ohos_media_api *oh,
                                            OH_NativeImage *consumer,
                                            struct lb_async_ctx *ctx,
                                            const struct dec_stream_spec *sp,
                                            const struct dijun_ref_baseline *ref,
                                            uint32_t expected_frames,
                                            struct dijun_bench_case_result *r,
                                            uint32_t *surf_frame_idx_io,
                                            double *psnr_sum_io,
                                            int check_quality)
{
    if (!oh || !consumer || !oh->ni_acquire_buf || !oh->ni_release_buf) return;
    for (uint32_t drain_i = 0u; drain_i < 64u; drain_i++) {
        OHNativeWindowBuffer *nwb = NULL;
        int fence_fd = -1;
        int acq_rc = oh->ni_acquire_buf(consumer, &nwb, &fence_fd);
        if (acq_rc != 0 || !nwb) {
            if (fence_fd >= 0) {
                if (oh->nf_close) oh->nf_close(fence_fd);
                else close(fence_fd);
            }
            break;
        }
        if (ctx) {
            pthread_mutex_lock(&ctx->mu);
            if (ctx->surf_frames_avail > 0u) ctx->surf_frames_avail--;
            pthread_mutex_unlock(&ctx->mu);
        }
        if (fence_fd >= 0) {
            if (check_quality && oh->nf_wait) (void)oh->nf_wait(fence_fd, 1000u);
            if (oh->nf_close) oh->nf_close(fence_fd);
            else close(fence_fd);
        }
        if (check_quality && r && sp && surf_frame_idx_io) {
            uint32_t fidx = *surf_frame_idx_io;
            if (dijun_bench_find_ref_sample(ref, fidx) != NULL ||
                fidx == 0u || (expected_frames > 0u && fidx + 1u == expected_frames)) {
                OH_NativeBuffer *nb = NULL;
                if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(nwb, &nb) == 0 && nb) {
                    OH_NativeBuffer_Config cfg;
                    memset(&cfg, 0, sizeof(cfg));
                    if (oh->nb_get_config) oh->nb_get_config(nb, &cfg);
                    int sync_fd = lb_extract_nwb_dmabuf_fd(oh, nwb, nb);
                    void *va = NULL;
                    if (oh->nb_map && oh->nb_map(nb, &va) == 0 && va) {
                        uint32_t ns = (cfg.stride > 0)
                                          ? (uint32_t)cfg.stride
                                          : dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
                        uint32_t nh = (cfg.height > 0) ? (uint32_t)cfg.height : sp->height;
                        size_t nlen = (size_t)ns * nh * 3u / 2u;
                        struct dijun_bench_lb_read_sync_guard rsg;
                        dijun_bench_lb_read_sync_begin_fd(&rsg, NULL, sync_fd);
                        record_frame_quality_and_psnr(r, (const uint8_t *)va, nlen,
                                                      ns, nh, sp->pixfmt,
                                                      ref, fidx, psnr_sum_io);
                        dijun_bench_lb_read_sync_end(&rsg);
                        if (oh->nb_unmap) (void)oh->nb_unmap(nb);
                    }
                    /* F1-A: nb returned by OH_NativeBuffer_FromNativeWindowBuffer is
                     * a non-owning borrowed pointer; NEVER call oh->nb_unref(nb). */
                }
            }
            (*surf_frame_idx_io)++;
        }
        (void)oh->ni_release_buf(consumer, nwb, -1);
    }
}

static void run_layer_b_decode_case(const struct bench_opts *opts,
                                    const struct dijun_ohos_media_api *oh,
                                    const struct dec_stream_spec *sp,
                                    int surface_mode,
                                    int flush_seek_test,
                                    struct dijun_bench_report *rep)
{
    char case_id[64];
    const char *tag = flush_seek_test ? "flush" : (surface_mode ? "surf" : "buf");
    snprintf(case_id, sizeof(case_id), "lb_dec_%s_%s", sp->case_suffix, tag);
    if (!case_matches_filter(opts, case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_b");
    snprintf(r->direction, sizeof(r->direction), "%s", flush_seek_test ? "flush_seek" : "decode");
    snprintf(r->mode, sizeof(r->mode), "%s", surface_mode ? "surface_zc" : "buffer");
    snprintf(r->codec, sizeof(r->codec), "%s", sp->codec_str);
    r->width = sp->width;
    r->height = sp->height;
    r->bit_depth = sp->bit_depth;
    r->target_fps = sp->fps;
    r->is_encoder = 0;
    r->fps_floor = dijun_bench_hw_fps_floor(sp->width, sp->height, 0);
    r->psnr_required = 1;
    r->psnr_floor_db = DIJUN_BENCH_MIN_DEC_PSNR_DB;
    r->cap_checked = 1;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!oh || !oh->core_ready) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "ohos_media_api_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    if (surface_mode && (!oh->surface_ready || !oh->native_image_ready)) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "ohos_consumer_surface_api_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    const char *mime = codec_to_oh_mime(oh, sp->bench_codec);
    OH_AVCapability *cap = oh->get_cap_by_cat(mime, false, OH_AVCODEC_CAT_HARDWARE);
    int is_vp9_or_av1 = (sp->bench_codec == DIJUN_BENCH_CODEC_VP9 ||
                         sp->bench_codec == DIJUN_BENCH_CODEC_AV1) ? 1 : 0;
    if (!cap || !oh->cap_is_hw(cap)) {
        if (is_vp9_or_av1 && !surface_mode && !flush_seek_test) {
            /* F3: Honest split-track for Layer B VP9/AV1 when closed-source system_b
             * libhcodec.z.so 3-protocol table (AVC/HEVC/VVC) has no HW entry.
             * NEVER forge cap_is_hardware=1; probe OH_AVCODEC_CAT_SOFTWARE explicitly. */
            OH_AVCapability *sw_cap = oh->get_cap_by_cat(mime, false, OH_AVCODEC_CAT_SOFTWARE);
            if (!sw_cap) {
                snprintf(r->fail_reason, sizeof(r->fail_reason),
                         "no_hw_or_sw_decoder_cap_for_%s", mime);
                finish_and_eval_case(r, opts->strict_hw);
                return;
            }
            cap = sw_cap;
            r->cap_is_hardware = 0;
            r->is_upstream_sw_boundary = 1;
            snprintf(r->mode, sizeof(r->mode), "buffer_sw_northbound");
            snprintf(r->upstream_boundary, sizeof(r->upstream_boundary),
                     "libhcodec_3proto_ceiling(avc/hevc/vvc); hw_verified_in_layer_a");
            r->fps_floor = 0.0;
        } else {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "no_hw_decoder_cap_for_%s", mime);
            finish_and_eval_case(r, opts->strict_hw);
            return;
        }
    } else {
        r->cap_is_hardware = oh->cap_is_hw(cap) ? 1 : 0;
    }
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&ref, 0, sizeof(ref));
    if (load_stream_and_ref(opts->streams_dir, sp, &raw, &raw_len, &aus, &ref,
                            r->fail_reason, sizeof(r->fail_reason)) != 0) {
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "CreateByName(%s)_failed", cname);
        goto cleanup_stream;
    }

    struct lb_async_ctx ctx;
    /* P2: Default slice_height matches sp->height (not 16-aligned 1088) to avoid UV plane shift */
    lb_ctx_init(&ctx, oh, (int32_t)dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt),
                (int32_t)sp->height);

    OH_NativeImage *consumer = NULL;
    OHNativeWindow *win = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;

    OH_AVCodecCallback cb = {
        lb_on_error, lb_on_stream_changed, lb_on_need_input, lb_on_new_output
    };
    if (oh->vdec_register_cb(dec, cb, &ctx) != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, (int32_t)sp->width);
    (void)oh->format_set_int(fmt, oh->key_height, (int32_t)sp->height);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)sp->fps);
    if (sp->pixfmt == DIJUN_BENCH_FMT_P010) {
        /* R3-2: Set P010 native buffer format in BOTH Buffer and Surface modes so
         * hcodec allocates the 25MB 10-bit P010 SurfaceBuffer pool on Day-0. */
        (void)oh->format_set_int(fmt, oh->key_native_buf_format, OH_NB_FMT_YCBCR_P010);
    } else if (!surface_mode) {
        /* P2: Select NV12 pixel format in Buffer mode */
        (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_NV12);
    }
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_configure_failed(%d)", err);
        goto cleanup_dec;
    }

    if (surface_mode) {
        consumer = oh->cs_create();
        if (!consumer) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "OH_ConsumerSurface_Create_failed");
            goto cleanup_dec;
        }
        if (oh->cs_set_def_size) {
            (void)oh->cs_set_def_size(consumer, (int32_t)sp->width, (int32_t)sp->height);
        }
        if (oh->cs_set_def_usage) {
            (void)oh->cs_set_def_usage(consumer,
                                       OH_NB_USAGE_CPU_READ | OH_NB_USAGE_CPU_READ_OFTEN | OH_NB_USAGE_MEM_DMA);
        }
        if (oh->ni_set_listener) {
            OH_OnFrameAvailableListener l = { &ctx, lb_on_surface_frame_avail };
            if (oh->ni_set_listener(consumer, l) == 0) {
                surf_listener_ok = 1;
            }
        }
        win = oh->ni_acquire_win(consumer);
        if (!win) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "AcquireNativeWindow_failed");
            goto cleanup_dec;
        }
        if (sp->pixfmt == DIJUN_BENCH_FMT_P010 && oh->nw_handle_opt) {
            (void)oh->nw_handle_opt(win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_P010);
        }
        err = oh->vdec_set_surface(dec, win);
        if (err != OH_AV_ERR_OK) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_set_surface_failed(%d)", err);
            goto cleanup_dec;
        }
    }

    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_start_failed(%d)", err);
        goto cleanup_dec;
    }
    dec_started = 1;

    struct dijun_bridge_diag_snapshot d_before, d_after;
    dijun_bench_read_bridge_diag(opts->diag_log_path, &d_before);
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    /* Optional Phase 0 for Flush-Seek test: decode 15 frames, then Flush + Start */
    if (flush_seek_test && aus.count >= 20u) {
        size_t pre_in = 0u, pre_out = 0u;
        uint64_t pre_dl = dijun_bench_now_ns() + 6000000000ULL;
        while (pre_out < 10u && dijun_bench_now_ns() < pre_dl) {
            struct lb_buf_item it;
            int got_in = 0, got_out = 0;
            pthread_mutex_lock(&ctx.mu);
            if (ctx.out_cnt > 0u) {
                it = ctx.out_q[ctx.out_head];
                ctx.out_head = (ctx.out_head + 1u) % LB_QUEUE_CAP;
                ctx.out_cnt--;
                got_out = 1;
            } else if (ctx.in_cnt > 0u && pre_in < 20u) {
                it = ctx.in_q[ctx.in_head];
                ctx.in_head = (ctx.in_head + 1u) % LB_QUEUE_CAP;
                ctx.in_cnt--;
                got_in = 1;
            } else if (ctx.has_err) {
                pthread_mutex_unlock(&ctx.mu);
                break;
            } else {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_nsec += 15000000L;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
                (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
            }
            pthread_mutex_unlock(&ctx.mu);

            if (got_in) {
                const struct dijun_au_slice *au = &aus.items[pre_in++];
                uint8_t *dst = oh->buf_get_addr(it.buffer);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : (int32_t)au->length;
                if (dst && cap_b >= (int32_t)au->length) {
                    memcpy(dst, raw + au->offset, au->length);
                    OH_AVCodecBufferAttr a = { au->pts_us, (int32_t)au->length, 0,
                                               au->is_keyframe ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    (void)oh->vdec_push_in_buf(dec, it.index);
                }
            }
            if (got_out) {
                (void)oh->vdec_free_out_buf(dec, it.index);
                pre_out++;
            }
        }
        err = oh->vdec_flush(dec);
        if (err != OH_AV_ERR_OK) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_flush_failed(%d)", err);
            goto cleanup_dec;
        }
        lb_ctx_clear_queues(&ctx);
        err = oh->vdec_start(dec);
        if (err != OH_AV_ERR_OK) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_start_after_flush_failed(%d)", err);
            goto cleanup_dec;
        }
    }

    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    uint64_t cpu_check_ns = 0ULL;
    double psnr_sum = 0.0;
    double *lat_ms = (double *)calloc(aus.count + 16u, sizeof(double));
    uint64_t *in_ts_ns = (uint64_t *)calloc(aus.count + 16u, sizeof(uint64_t));
    size_t lat_cnt = 0u;
    size_t next_au = 0u;
    uint32_t surf_frame_idx = 0u;
    int eos_sent = 0;
    int eos_received = 0;
    uint64_t deadline = dijun_bench_now_ns() +
                        (uint64_t)bench_wait_timeout_ms(sp->width, sp->height) * 1000000ULL;

    while (!eos_received && dijun_bench_now_ns() < deadline) {
        struct lb_buf_item it;
        int got_in = 0, got_out = 0;

        pthread_mutex_lock(&ctx.mu);
        if (ctx.out_cnt > 0u) {
            it = ctx.out_q[ctx.out_head];
            ctx.out_head = (ctx.out_head + 1u) % LB_QUEUE_CAP;
            ctx.out_cnt--;
            got_out = 1;
        } else if (ctx.in_cnt > 0u && !eos_sent) {
            it = ctx.in_q[ctx.in_head];
            ctx.in_head = (ctx.in_head + 1u) % LB_QUEUE_CAP;
            ctx.in_cnt--;
            got_in = 1;
        } else if (ctx.has_err) {
            pthread_mutex_unlock(&ctx.mu);
            snprintf(r->fail_reason, sizeof(r->fail_reason), "oh_vdec_async_err(%d)", ctx.last_err);
            break;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 15000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
        }
        pthread_mutex_unlock(&ctx.mu);

        if (got_in) {
            if (next_au < aus.count) {
                const struct dijun_au_slice *au = &aus.items[next_au];
                uint8_t *dst = oh->buf_get_addr(it.buffer);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : (int32_t)au->length;
                if (dst && cap_b >= (int32_t)au->length) {
                    memcpy(dst, raw + au->offset, au->length);
                    OH_AVCodecBufferAttr a = { au->pts_us, (int32_t)au->length, 0,
                                               au->is_keyframe ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    if (in_ts_ns) in_ts_ns[next_au] = dijun_bench_now_ns();
                    (void)oh->vdec_push_in_buf(dec, it.index);
                    r->in_frames++;
                    next_au++;
                } else {
                    snprintf(r->fail_reason, sizeof(r->fail_reason),
                             "input_avbuffer_too_small(%d<%zu)", cap_b, au->length);
                    break;
                }
            } else if (!eos_sent) {
                OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
                (void)oh->buf_set_attr(it.buffer, &a);
                (void)oh->vdec_push_in_buf(dec, it.index);
                eos_sent = 1;
            }
        }

        if (got_out) {
            OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
            (void)oh->buf_get_attr(it.buffer, &a);
            int is_eos = (a.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
            enum dijun_oh_out_kind dec_kind = dijun_bench_classify_oh_dec_output(
                a.flags, OH_AVCODEC_BUFFER_FLAGS_EOS, a.size);

            if (!is_eos && dec_kind == DIJUN_OH_OUT_FRAME) {
                uint64_t now = it.cb_ns ? it.cb_ns : dijun_bench_now_ns();
                if (t_first_out == 0ULL) t_first_out = now;
                if (lat_ms && in_ts_ns && r->out_frames < aus.count && in_ts_ns[r->out_frames] > 0ULL &&
                    now >= in_ts_ns[r->out_frames]) {
                    lat_ms[lat_cnt++] = (double)(now - in_ts_ns[r->out_frames]) / 1e6;
                }
                if (!r->is_upstream_sw_boundary) {
                    r->hw_frames++;
                }

                if (surface_mode) {
                    r->zerocopy_frames++;
                    (void)oh->vdec_render_out_buf(dec, it.index);
                    uint64_t tc0 = dijun_bench_now_ns();
                    /* P3: Event-driven wait on ctx.surf_frames_avail via condvar (500ms cap),
                     * then drain all ready ConsumerSurface buffers in a loop. */
                    if (surf_listener_ok) {
                        struct timespec wait_ts;
                        clock_gettime(CLOCK_REALTIME, &wait_ts);
                        wait_ts.tv_nsec += 500000000L;
                        if (wait_ts.tv_nsec >= 1000000000L) {
                            wait_ts.tv_sec += 1;
                            wait_ts.tv_nsec -= 1000000000L;
                        }
                        pthread_mutex_lock(&ctx.mu);
                        while (ctx.surf_frames_avail == 0u && !ctx.has_err) {
                            if (pthread_cond_timedwait(&ctx.cv, &ctx.mu, &wait_ts) == ETIMEDOUT) {
                                break;
                            }
                        }
                        pthread_mutex_unlock(&ctx.mu);
                    }
                    lb_drain_consumer_surface_ready(oh, consumer, &ctx, sp, &ref,
                                                    (uint32_t)aus.count, r,
                                                    &surf_frame_idx, &psnr_sum, 1);
                    cpu_check_ns += (dijun_bench_now_ns() - tc0);
                } else {
                    uint64_t tc0 = dijun_bench_now_ns();
                    uint8_t *addr = oh->buf_get_addr(it.buffer);
                    r->total_out_bytes += (a.size > 0) ? (uint64_t)a.size : 0ULL;
                    if (addr && a.size > 0 &&
                        (dijun_bench_find_ref_sample(&ref, r->out_frames) != NULL ||
                         r->out_frames == 0u || (r->out_frames % 15u) == 0u)) {
                        /* P2: Lock ctx.mu before reading stride/slice_height updated by
                         * lb_on_stream_changed, and guard buffer bounds before PSNR check. */
                        pthread_mutex_lock(&ctx.mu);
                        int32_t cur_s = ctx.stride;
                        int32_t cur_sh = ctx.slice_height;
                        pthread_mutex_unlock(&ctx.mu);
                        if (oh->vdec_get_out_desc) {
                            OH_AVFormat *od = oh->vdec_get_out_desc(dec);
                            if (od) {
                                int32_t tmp = 0;
                                if (oh->format_get_int(od, oh->key_video_stride, &tmp) && tmp > 0) cur_s = tmp;
                                if (oh->format_get_int(od, oh->key_video_slice_height, &tmp) && tmp > 0) cur_sh = tmp;
                                oh->format_destroy(od);
                            }
                        }
                        uint32_t min_s = sp->width * ((sp->pixfmt == DIJUN_BENCH_FMT_P010) ? 2u : 1u);
                        if (cur_s < (int32_t)min_s) cur_s = (int32_t)min_s;
                        if (cur_sh < (int32_t)sp->height) cur_sh = (int32_t)sp->height;
                        if (((size_t)cur_s * (size_t)cur_sh * 3u / 2u) > (size_t)a.size) {
                            cur_sh = (int32_t)sp->height;
                            if (((size_t)cur_s * (size_t)cur_sh * 3u / 2u) > (size_t)a.size) {
                                cur_s = (int32_t)min_s;
                            }
                        }
                        struct dijun_bench_lb_read_sync_guard rsg;
                        dijun_bench_lb_read_sync_begin_avbuf(
                            &rsg, NULL, (void *)(uintptr_t)oh, (void *)it.buffer,
                            oh->buf_get_native_buffer ? lb_adapt_avbuf_get_nb : NULL,
                            oh->nb_get_buf_handle ? lb_adapt_nb_extract_fd : NULL,
                            oh->nb_unref ? lb_adapt_nb_unref : NULL);
                        record_frame_quality_and_psnr(r, addr + a.offset, (size_t)a.size,
                                                      (uint32_t)cur_s, (uint32_t)cur_sh,
                                                      sp->pixfmt, &ref, r->out_frames, &psnr_sum);
                        dijun_bench_lb_read_sync_end(&rsg);
                    }
                    cpu_check_ns += (dijun_bench_now_ns() - tc0);
                    (void)oh->vdec_free_out_buf(dec, it.index);
                }
                r->out_frames++;
            } else {
                (void)oh->vdec_free_out_buf(dec, it.index);
            }
            if (is_eos) eos_received = 1;
        }
    }

    uint64_t t_end = dijun_bench_now_ns();
    if (surface_mode && consumer) {
        /* P3: Drain any trailing rendered frames before computing final PSNR stats */
        if (surf_listener_ok && surf_frame_idx < r->out_frames) {
            struct timespec tail_ts;
            clock_gettime(CLOCK_REALTIME, &tail_ts);
            tail_ts.tv_nsec += 200000000L;
            if (tail_ts.tv_nsec >= 1000000000L) {
                tail_ts.tv_sec += 1;
                tail_ts.tv_nsec -= 1000000000L;
            }
            pthread_mutex_lock(&ctx.mu);
            while (ctx.surf_frames_avail == 0u && !ctx.has_err) {
                if (pthread_cond_timedwait(&ctx.cv, &ctx.mu, &tail_ts) == ETIMEDOUT) break;
            }
            pthread_mutex_unlock(&ctx.mu);
        }
        lb_drain_consumer_surface_ready(oh, consumer, &ctx, sp, &ref,
                                        (uint32_t)aus.count, r,
                                        &surf_frame_idx, &psnr_sum, 1);
    }
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    dijun_bench_read_bridge_diag(opts->diag_log_path, &d_after);
    if (d_before.readable && d_after.readable) {
        if (d_after.sw_fallback_frames > d_before.sw_fallback_frames) {
            r->sw_fallback_frames += (uint32_t)(d_after.sw_fallback_frames - d_before.sw_fallback_frames);
        }
        if (d_after.zerocopy_dec_frames > d_before.zerocopy_dec_frames && r->zerocopy_frames == 0u) {
            r->zerocopy_frames = (uint32_t)(d_after.zerocopy_dec_frames - d_before.zerocopy_dec_frames);
        }
    }

    uint64_t hw_ns = (t_end > t_start + cpu_check_ns) ? (t_end - t_start - cpu_check_ns)
                                                      : (t_end - t_start);
    r->elapsed_ms = (double)hw_ns / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);
    if (r->psnr_samples > 0u) r->avg_psnr_db = psnr_sum / (double)r->psnr_samples;
    free(lat_ms);
    free(in_ts_ns);

cleanup_dec:
    /* P1, P3 & R3-1C: Strict reverse teardown order:
     * vdec_stop -> vdec_destroy -> drop borrowed win pointer (NO nw_destroy;
     * OH_NativeImage_Destroy frees its cached OHNativeWindow internally) ->
     * drain residual consumer bufs -> ni_unset_listener -> ni_destroy(&consumer)
     * -> lb_ctx_destroy(&ctx) */
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    win = NULL;
    if (consumer) {
        lb_drain_consumer_surface_ready(oh, consumer, &ctx, NULL, NULL, 0u, NULL, NULL, NULL, 0);
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    lb_ctx_destroy(&ctx);
cleanup_stream:
    dijun_bench_free_ref_file(&ref);
    dijun_bench_free_au_list(&aus);
    free(raw);
    finish_and_eval_case(r, opts->strict_hw);
}

/* ---- R3.2: Pure-Hardware AFBC Surface Decode Probe (--afbc-hw-surf) ---- */

static uint32_t lb_drain_afbc_hw_surface_ready(const struct dijun_ohos_media_api *oh,
                                               OH_NativeImage *consumer,
                                               struct lb_async_ctx *ctx,
                                               struct dijun_bench_case_result *r,
                                               int wait_fence)
{
    if (!oh || !consumer || !oh->ni_acquire_buf || !oh->ni_release_buf) return 0u;
    uint32_t drained = 0u;
    for (uint32_t drain_i = 0u; drain_i < 64u; drain_i++) {
        OHNativeWindowBuffer *nwb = NULL;
        int fence_fd = -1;
        int acq_rc = oh->ni_acquire_buf(consumer, &nwb, &fence_fd);
        if (acq_rc != 0 || !nwb) {
            if (fence_fd >= 0) {
                if (oh->nf_close) oh->nf_close(fence_fd);
                else close(fence_fd);
            }
            break;
        }
        drained++;
        if (ctx) {
            pthread_mutex_lock(&ctx->mu);
            if (ctx->surf_frames_avail > 0u) ctx->surf_frames_avail--;
            pthread_mutex_unlock(&ctx->mu);
        }
        if (fence_fd >= 0) {
            if (wait_fence && oh->nf_wait) (void)oh->nf_wait(fence_fd, 1000u);
            if (oh->nf_close) oh->nf_close(fence_fd);
            else close(fence_fd);
        }
        if (r) {
            /* Pure hardware AFBC Surface: NEVER call OH_NativeBuffer_Map!
             * Inspect BufferHandle format / usage / size / modifier only. */
            const OH_BufferHandle *bh = NULL;
            if (oh->nw_get_buf_handle) {
                bh = oh->nw_get_buf_handle(nwb);
            }
            if (!bh && oh->nb_from_nw_buf && oh->nb_get_buf_handle) {
                OH_NativeBuffer *nb = NULL;
                if (oh->nb_from_nw_buf(nwb, &nb) == 0 && nb) {
                    bh = oh->nb_get_buf_handle(nb);
                    /* Borrowed OH_NativeBuffer from FromNativeWindowBuffer: never call nb_unref */
                }
            }
            if (bh) {
                uint64_t mod = 0ULL;
                uint32_t hdr_bytes = 0u;
                (void)dijun_bench_extract_bh_modifier(bh, sizeof(*bh),
                                                      bh->reserveFds, bh->reserveInts,
                                                      &mod, &hdr_bytes);
                dijun_bench_record_afbc_surf_bh(r, bh->format, bh->usage, bh->size,
                                                bh->width, bh->height, bh->stride,
                                                mod, hdr_bytes);
            }
        }
        (void)oh->ni_release_buf(consumer, nwb, -1);
    }
    return drained;
}

static void run_afbc_hw_surf_decode_case(const struct bench_opts *opts,
                                         const struct dijun_ohos_media_api *oh,
                                         const struct dijun_afbc_hw_surf_case_spec *afbc_sp,
                                         struct dijun_bench_report *rep)
{
    if (!opts || !afbc_sp || !rep) return;
    if (!case_matches_filter(opts, afbc_sp->case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    const struct dec_stream_spec *sp = find_dec_spec(afbc_sp->stream_suffix);
    snprintf(r->case_id, sizeof(r->case_id), "%s", afbc_sp->case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_b");
    snprintf(r->direction, sizeof(r->direction), "decode");
    snprintf(r->mode, sizeof(r->mode), "afbc_hw_surf");
    snprintf(r->codec, sizeof(r->codec), "%s", afbc_sp->codec_str);
    r->width = afbc_sp->width;
    r->height = afbc_sp->height;
    r->bit_depth = afbc_sp->bit_depth;
    r->target_fps = sp ? sp->fps : 60u;
    r->is_encoder = 0;
    r->fps_floor = afbc_sp->min_fps;
    r->psnr_required = 0;
    r->cap_checked = 1;
    r->afbc_hw_surf_mode = 1;
    r->expected_frames = afbc_sp->expected_frames;
    r->surf_req_usage = afbc_sp->surface_usage;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!sp) {
        snprintf(r->fail_reason, sizeof(r->fail_reason),
                 "missing_stream_spec(%s)", afbc_sp->stream_suffix);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    if (!oh || !oh->core_ready) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "ohos_media_api_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    if (!oh->surface_ready || !oh->native_image_ready || !oh->cs_set_def_usage) {
        snprintf(r->fail_reason, sizeof(r->fail_reason),
                 "ohos_consumer_surface_or_set_def_usage_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    if (!dijun_bench_usage_is_pure_hw_afbc(afbc_sp->surface_usage)) {
        snprintf(r->fail_reason, sizeof(r->fail_reason),
                 "invalid_afbc_surface_usage(0x%llx)",
                 (unsigned long long)afbc_sp->surface_usage);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    const char *mime = codec_to_oh_mime(oh, sp->bench_codec);
    OH_AVCapability *cap = oh->get_cap_by_cat(mime, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "no_hw_decoder_cap_for_%s", mime);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    r->cap_is_hardware = 1;
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    memset(&aus, 0, sizeof(aus));
    if (load_stream_and_ref(opts->streams_dir, sp, &raw, &raw_len, &aus, NULL,
                            r->fail_reason, sizeof(r->fail_reason)) != 0) {
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    if (aus.count != afbc_sp->expected_frames) {
        snprintf(r->fail_reason, sizeof(r->fail_reason),
                 "stream_frame_count_mismatch(%zu!=%u)", aus.count, afbc_sp->expected_frames);
        goto cleanup_stream;
    }

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "CreateByName(%s)_failed", cname);
        goto cleanup_stream;
    }

    struct lb_async_ctx ctx;
    lb_ctx_init(&ctx, oh, (int32_t)dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt),
                (int32_t)sp->height);

    OH_NativeImage *consumer = NULL;
    OHNativeWindow *win = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;

    OH_AVCodecCallback cb = {
        lb_on_error, lb_on_stream_changed, lb_on_need_input, lb_on_new_output
    };
    if (oh->vdec_register_cb(dec, cb, &ctx) != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, (int32_t)sp->width);
    (void)oh->format_set_int(fmt, oh->key_height, (int32_t)sp->height);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)sp->fps);
    if (sp->pixfmt == DIJUN_BENCH_FMT_P010) {
        (void)oh->format_set_int(fmt, oh->key_native_buf_format, OH_NB_FMT_YCBCR_P010);
    }
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_configure_failed(%d)", err);
        goto cleanup_dec;
    }

    consumer = oh->cs_create();
    if (!consumer) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "OH_ConsumerSurface_Create_failed");
        goto cleanup_dec;
    }
    if (oh->cs_set_def_size) {
        (void)oh->cs_set_def_size(consumer, (int32_t)sp->width, (int32_t)sp->height);
    }
    /* Pure-hardware AFBC Surface: strictly NO CPU_READ / CPU_WRITE / CPU_READ_OFTEN */
    if (oh->cs_set_def_usage(consumer, afbc_sp->surface_usage) != 0) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "cs_set_def_usage_failed");
        goto cleanup_dec;
    }
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &ctx, lb_on_surface_frame_avail };
        if (oh->ni_set_listener(consumer, l) == 0) {
            surf_listener_ok = 1;
        }
    }
    win = oh->ni_acquire_win(consumer);
    if (!win) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "AcquireNativeWindow_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY,
                                (int32_t)sp->width, (int32_t)sp->height);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, (uint64_t)afbc_sp->surface_usage);
        if (sp->pixfmt == DIJUN_BENCH_FMT_P010) {
            (void)oh->nw_handle_opt(win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_P010);
        }
    }
    err = oh->vdec_set_surface(dec, win);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_set_surface_failed(%d)", err);
        goto cleanup_dec;
    }

    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "vdec_start_failed(%d)", err);
        goto cleanup_dec;
    }
    dec_started = 1;

    struct dijun_bridge_diag_snapshot d_before, d_after;
    dijun_bench_read_bridge_diag(opts->diag_log_path, &d_before);
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    double *lat_ms = (double *)calloc(aus.count + 16u, sizeof(double));
    uint64_t *in_ts_ns = (uint64_t *)calloc(aus.count + 16u, sizeof(uint64_t));
    size_t lat_cnt = 0u;
    size_t next_au = 0u;
    int eos_sent = 0;
    int eos_received = 0;
    uint64_t deadline = dijun_bench_now_ns() +
                        (uint64_t)bench_wait_timeout_ms(sp->width, sp->height) * 1000000ULL;

    while (!eos_received && dijun_bench_now_ns() < deadline) {
        struct lb_buf_item it;
        int got_in = 0, got_out = 0;

        pthread_mutex_lock(&ctx.mu);
        if (ctx.has_err) {
            uint32_t ec = ctx.err_count;
            int32_t le = ctx.last_err;
            pthread_mutex_unlock(&ctx.mu);
            r->async_err_count = ec;
            r->last_async_err = le;
            snprintf(r->fail_reason, sizeof(r->fail_reason),
                     "oh_vdec_async_err(cnt=%u,last=0x%08x/%d)",
                     ec, (unsigned int)le, le);
            break;
        } else if (ctx.out_cnt > 0u) {
            it = ctx.out_q[ctx.out_head];
            ctx.out_head = (ctx.out_head + 1u) % LB_QUEUE_CAP;
            ctx.out_cnt--;
            got_out = 1;
        } else if (ctx.in_cnt > 0u && !eos_sent) {
            it = ctx.in_q[ctx.in_head];
            ctx.in_head = (ctx.in_head + 1u) % LB_QUEUE_CAP;
            ctx.in_cnt--;
            got_in = 1;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 15000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
        }
        pthread_mutex_unlock(&ctx.mu);

        if (got_in) {
            if (next_au < aus.count) {
                const struct dijun_au_slice *au = &aus.items[next_au];
                uint8_t *dst = oh->buf_get_addr(it.buffer);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : (int32_t)au->length;
                if (dst && cap_b >= (int32_t)au->length) {
                    memcpy(dst, raw + au->offset, au->length);
                    OH_AVCodecBufferAttr a = { au->pts_us, (int32_t)au->length, 0,
                                               au->is_keyframe ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    if (in_ts_ns) in_ts_ns[next_au] = dijun_bench_now_ns();
                    (void)oh->vdec_push_in_buf(dec, it.index);
                    r->in_frames++;
                    next_au++;
                } else {
                    snprintf(r->fail_reason, sizeof(r->fail_reason),
                             "input_avbuffer_too_small(%d<%zu)", cap_b, au->length);
                    break;
                }
            } else if (!eos_sent) {
                OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
                (void)oh->buf_set_attr(it.buffer, &a);
                (void)oh->vdec_push_in_buf(dec, it.index);
                eos_sent = 1;
            }
        }

        if (got_out) {
            OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
            (void)oh->buf_get_attr(it.buffer, &a);
            int is_eos = (a.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
            enum dijun_oh_out_kind dec_kind = dijun_bench_classify_oh_dec_output(
                a.flags, OH_AVCODEC_BUFFER_FLAGS_EOS, a.size);

            if (!is_eos && dec_kind == DIJUN_OH_OUT_FRAME) {
                uint64_t now = it.cb_ns ? it.cb_ns : dijun_bench_now_ns();
                if (t_first_out == 0ULL) t_first_out = now;
                if (lat_ms && in_ts_ns && r->out_frames < aus.count &&
                    in_ts_ns[r->out_frames] > 0ULL && now >= in_ts_ns[r->out_frames]) {
                    lat_ms[lat_cnt++] = (double)(now - in_ts_ns[r->out_frames]) / 1e6;
                }
                r->hw_frames++;
                r->zerocopy_frames++;
                OH_AVErrCode rerr = oh->vdec_render_out_buf(dec, it.index);
                if (rerr != OH_AV_ERR_OK && r->fail_reason[0] == '\0') {
                    snprintf(r->fail_reason, sizeof(r->fail_reason),
                             "vdec_render_out_buf_failed(%d)", rerr);
                }
                r->out_frames++;

                (void)lb_drain_afbc_hw_surface_ready(oh, consumer, &ctx, r, 1);
                if (surf_listener_ok &&
                    r->out_frames > r->surf_frames_acquired &&
                    (r->out_frames - r->surf_frames_acquired) >= 2u) {
                    struct timespec wait_ts;
                    clock_gettime(CLOCK_REALTIME, &wait_ts);
                    wait_ts.tv_nsec += 500000000L;
                    if (wait_ts.tv_nsec >= 1000000000L) {
                        wait_ts.tv_sec += 1;
                        wait_ts.tv_nsec -= 1000000000L;
                    }
                    pthread_mutex_lock(&ctx.mu);
                    while (ctx.surf_frames_avail == 0u && !ctx.has_err) {
                        if (pthread_cond_timedwait(&ctx.cv, &ctx.mu, &wait_ts) == ETIMEDOUT) {
                            break;
                        }
                    }
                    pthread_mutex_unlock(&ctx.mu);
                    (void)lb_drain_afbc_hw_surface_ready(oh, consumer, &ctx, r, 1);
                }
            } else {
                (void)oh->vdec_free_out_buf(dec, it.index);
            }
            if (is_eos) eos_received = 1;
        }
    }

    uint64_t t_end = dijun_bench_now_ns();

    /* Drain any trailing rendered Surface frames (up to 1000ms) without CPU Map */
    if (consumer) {
        uint64_t tail_dl = dijun_bench_now_ns() + 1000000000ULL;
        while (r->surf_frames_acquired < r->out_frames && dijun_bench_now_ns() < tail_dl) {
            if (lb_drain_afbc_hw_surface_ready(oh, consumer, &ctx, r, 1) > 0u) {
                continue;
            }
            if (!surf_listener_ok) {
                struct timespec sl = { 0, 5000000L };
                (void)nanosleep(&sl, NULL);
                continue;
            }
            struct timespec tail_ts;
            clock_gettime(CLOCK_REALTIME, &tail_ts);
            tail_ts.tv_nsec += 100000000L;
            if (tail_ts.tv_nsec >= 1000000000L) {
                tail_ts.tv_sec += 1;
                tail_ts.tv_nsec -= 1000000000L;
            }
            pthread_mutex_lock(&ctx.mu);
            int err_now = ctx.has_err;
            int stale_cnt = 0;
            if (!err_now) {
                if (ctx.surf_frames_avail > 0u) {
                    /* Previous eager acquire may have consumed a frame before its callback ran */
                    ctx.surf_frames_avail--;
                    stale_cnt = 1;
                } else {
                    (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &tail_ts);
                }
            }
            pthread_mutex_unlock(&ctx.mu);
            if (err_now) break;
            if (stale_cnt) {
                struct timespec sl = { 0, 2000000L };
                (void)nanosleep(&sl, NULL);
            }
        }
        (void)lb_drain_afbc_hw_surface_ready(oh, consumer, &ctx, r, 1);
    }

    pthread_mutex_lock(&ctx.mu);
    r->async_err_count = ctx.err_count;
    r->last_async_err = ctx.last_err;
    pthread_mutex_unlock(&ctx.mu);
    if (r->async_err_count > 0u && r->fail_reason[0] == '\0') {
        snprintf(r->fail_reason, sizeof(r->fail_reason),
                 "oh_vdec_async_err(cnt=%u,last=0x%08x/%d)",
                 r->async_err_count, (unsigned int)r->last_async_err, r->last_async_err);
    } else if (!eos_received && r->fail_reason[0] == '\0') {
        snprintf(r->fail_reason, sizeof(r->fail_reason),
                 "eos_timeout(out=%u/%u)", r->out_frames, r->expected_frames);
    }

    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    dijun_bench_read_bridge_diag(opts->diag_log_path, &d_after);
    if (d_before.readable && d_after.readable) {
        if (d_after.sw_fallback_frames > d_before.sw_fallback_frames) {
            r->sw_fallback_frames += (uint32_t)(d_after.sw_fallback_frames - d_before.sw_fallback_frames);
        }
    }

    uint64_t hw_ns = (t_end > t_start) ? (t_end - t_start) : 0ULL;
    r->elapsed_ms = (double)hw_ns / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);
    free(lat_ms);
    free(in_ts_ns);

cleanup_dec:
    /* Strict reverse teardown order matching run_layer_b_decode_case */
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    win = NULL;
    if (consumer) {
        (void)lb_drain_afbc_hw_surface_ready(oh, consumer, &ctx, NULL, 0);
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    lb_ctx_destroy(&ctx);
cleanup_stream:
    dijun_bench_free_au_list(&aus);
    free(raw);
    finish_and_eval_case(r, opts->strict_hw);
}

static void run_layer_b_encode_case(const struct bench_opts *opts,
                                    const struct dijun_ohos_media_api *oh,
                                    const struct vdi_dl_api *vdi,
                                    const struct enc_profile_spec *sp,
                                    int surface_mode,
                                    struct dijun_bench_report *rep)
{
    char case_id[64];
    snprintf(case_id, sizeof(case_id), "lb_enc_%s_%s", sp->case_suffix, surface_mode ? "surf" : "buf");
    if (!case_matches_filter(opts, case_id)) return;

    struct dijun_bench_case_result *r = alloc_report_case(rep);
    if (!r) return;
    begin_case_fd_track(r);

    snprintf(r->case_id, sizeof(r->case_id), "%s", case_id);
    snprintf(r->layer, sizeof(r->layer), "layer_b");
    snprintf(r->direction, sizeof(r->direction), "encode");
    snprintf(r->mode, sizeof(r->mode), "%s", surface_mode ? "surface_zc" : "buffer");
    snprintf(r->codec, sizeof(r->codec), "%s", sp->codec_str);
    r->width = sp->width;
    r->height = sp->height;
    r->bit_depth = sp->bit_depth;
    r->target_fps = sp->fps;
    r->is_encoder = 1;
    r->is_hdr_vivid = sp->is_hdr_vivid;
    r->hdr_audit_required = sp->is_hdr_vivid;
    r->fps_floor = dijun_bench_hw_fps_floor(sp->width, sp->height, 1);
    r->psnr_required = (vdi && vdi->loaded && rep->vpu_probe_ok) ? 1 : 0;
    r->psnr_floor_db = DIJUN_BENCH_MIN_ENC_PSNR_DB;
    r->cap_checked = 1;
    r->irq_enforced = (rep->vpu_irq_lines_found > 0u) ? 1 : 0;

    if (!oh || !oh->core_ready) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "ohos_media_api_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    if (surface_mode && !oh->surface_ready) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "ohos_native_window_api_unavailable");
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    const char *mime = codec_to_oh_mime(oh, sp->bench_codec);
    OH_AVCapability *cap = oh->get_cap_by_cat(mime, true, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "no_hw_encoder_cap_for_%s", mime);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");
    r->cap_is_hardware = oh->cap_is_hw(cap) ? 1 : 0;

    uint32_t total_frames = (opts->max_enc_frames > 0u && opts->max_enc_frames < sp->frames)
                                ? opts->max_enc_frames
                                : sp->frames;

    OH_AVCodec *enc = oh->venc_create_by_name(cname);
    if (!enc) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "venc_CreateByName(%s)_failed", cname);
        finish_and_eval_case(r, opts->strict_hw);
        return;
    }

    struct lb_async_ctx ctx;
    uint32_t def_stride = dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
    lb_ctx_init(&ctx, oh, (int32_t)def_stride, (int32_t)sp->height);

    OHNativeWindow *enc_win = NULL;
    int enc_started = 0;

    OH_AVCodecCallback cb = {
        lb_on_error, lb_on_stream_changed, lb_on_need_input, lb_on_new_output
    };
    if (oh->venc_register_cb(enc, cb, &ctx) != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "venc_register_cb_failed");
        goto cleanup_enc;
    }

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_enc;
    }
    (void)oh->format_set_int(fmt, oh->key_width, (int32_t)sp->width);
    (void)oh->format_set_int(fmt, oh->key_height, (int32_t)sp->height);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)sp->fps);
    (void)oh->format_set_long(fmt, oh->key_bitrate, (int64_t)sp->bitrate);
    (void)oh->format_set_int(fmt, oh->key_i_frame_interval, 1000);
    (void)oh->format_set_int(fmt, oh->key_bitrate_mode, OH_BITRATE_MODE_VBR);
    if (surface_mode) {
        (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_SURFACE_FORMAT);
    } else if (sp->pixfmt == DIJUN_BENCH_FMT_P010) {
        (void)oh->format_set_int(fmt, oh->key_native_buf_format, OH_NB_FMT_YCBCR_P010);
    } else {
        (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_NV12);
    }
    if (sp->is_hdr_vivid) {
        (void)oh->format_set_int(fmt, oh->key_profile, OH_HEVC_PROFILE_MAIN_10);
        (void)oh->format_set_int(fmt, oh->key_color_primaries, OH_COLOR_PRIMARY_BT2020);
        (void)oh->format_set_int(fmt, oh->key_transfer_char, OH_TRANSFER_HLG);
        (void)oh->format_set_int(fmt, oh->key_matrix_coeffs, OH_MATRIX_BT2020_NCL);
        (void)oh->format_set_int(fmt, oh->key_range_flag, 0);
        (void)oh->format_set_int(fmt, oh->key_is_hdr_vivid, 1);
    }
    OH_AVErrCode err = oh->venc_configure(enc, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "venc_configure_failed(%d)", err);
        goto cleanup_enc;
    }

    if (surface_mode) {
        err = oh->venc_get_surface(enc, &enc_win);
        if (err != OH_AV_ERR_OK || !enc_win) {
            snprintf(r->fail_reason, sizeof(r->fail_reason), "venc_get_surface_failed(%d)", err);
            goto cleanup_enc;
        }
        (void)oh->nw_handle_opt(enc_win, OH_NW_OP_SET_BUFFER_GEOMETRY,
                                (int)sp->width, (int)sp->height);
        (void)oh->nw_handle_opt(enc_win, OH_NW_OP_SET_FORMAT,
                                (sp->pixfmt == DIJUN_BENCH_FMT_P010)
                                    ? OH_NB_FMT_YCBCR_P010
                                    : OH_NB_FMT_YCBCR_420_SP);
        (void)oh->nw_handle_opt(enc_win, OH_NW_OP_SET_USAGE,
                                (uint64_t)(OH_NB_USAGE_CPU_WRITE | OH_NB_USAGE_CPU_READ | OH_NB_USAGE_MEM_DMA));
    }

    if (oh->venc_prepare) (void)oh->venc_prepare(enc);
    err = oh->venc_start(enc);
    if (err != OH_AV_ERR_OK) {
        snprintf(r->fail_reason, sizeof(r->fail_reason), "venc_start_failed(%d)", err);
        goto cleanup_enc;
    }
    enc_started = 1;

    /* Pre-render 4 reference YUV patterns in host RAM for zero-overhead feeding & roundtrip PSNR */
    uint32_t pat_stride = def_stride;
    uint32_t pat_slice = sp->height;
    if (!surface_mode && oh->venc_get_in_desc) {
        OH_AVFormat *id = oh->venc_get_in_desc(enc);
        if (id) {
            int32_t tmp = 0;
            if (oh->format_get_int(id, oh->key_video_stride, &tmp) && tmp > 0) pat_stride = (uint32_t)tmp;
            if (oh->format_get_int(id, oh->key_video_slice_height, &tmp) && tmp > 0) pat_slice = (uint32_t)tmp;
            oh->format_destroy(id);
        }
    }
    size_t pat_sz = (size_t)pat_stride * pat_slice * 3u / 2u;
    uint8_t *pats[ENC_INPUT_RING_SLOTS] = { NULL, NULL, NULL, NULL };
    for (uint32_t s = 0u; s < ENC_INPUT_RING_SLOTS; s++) {
        pats[s] = (uint8_t *)malloc(pat_sz);
        if (pats[s]) {
            dijun_bench_gen_yuv_frame(pats[s], sp->width, sp->height, pat_stride, pat_slice,
                                      sp->pixfmt, s * 5u);
        }
    }

    struct dijun_bridge_diag_snapshot d_before, d_after;
    dijun_bench_read_bridge_diag(opts->diag_log_path, &d_before);
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    uint64_t t_start = dijun_bench_now_ns();
    uint64_t t_first_out = 0ULL;
    uint64_t cpu_feed_ns = 0ULL;
    double *lat_ms = (double *)calloc(total_frames + 16u, sizeof(double));
    size_t lat_cnt = 0u;
    struct enc_saved_au saved[ENC_LOOPBACK_KEEP_FRAMES];
    memset(saved, 0, sizeof(saved));
    size_t saved_cnt = 0u;
    uint8_t *cfg_bytes = NULL;
    size_t cfg_len = 0u;

    uint32_t sent = 0u;
    int eos_sent = 0;
    int eos_received = 0;
    uint64_t deadline = dijun_bench_now_ns() +
                        (uint64_t)bench_wait_timeout_ms(sp->width, sp->height) * 1000000ULL;

    while (!eos_received && dijun_bench_now_ns() < deadline) {
        /* 1. Feed Surface input directly if in Surface mode */
        int surf_req_busy = 0;
        if (surface_mode && !eos_sent) {
            if (sent < total_frames) {
                OHNativeWindowBuffer *nwb = NULL;
                int fence_fd = -1;
                if (oh->nw_request_buf(enc_win, &nwb, &fence_fd) == 0 && nwb) {
                    if (fence_fd >= 0) {
                        if (oh->nf_wait) (void)oh->nf_wait(fence_fd, 1000u);
                        if (oh->nf_close) oh->nf_close(fence_fd);
                        else close(fence_fd);
                    }
                    uint64_t tc0 = dijun_bench_now_ns();
                    int nb_mapped_ok = 0;
                    OH_NativeBuffer *nb = NULL;
                    if (oh->nb_from_nw_buf(nwb, &nb) == 0 && nb) {
                        OH_NativeBuffer_Config cfg;
                        memset(&cfg, 0, sizeof(cfg));
                        if (oh->nb_get_config) oh->nb_get_config(nb, &cfg);
                        int sync_fd = lb_extract_nwb_dmabuf_fd(oh, nwb, nb);
                        void *va = NULL;
                        if (oh->nb_map && oh->nb_map(nb, &va) == 0 && va) {
                            uint32_t ns = (cfg.stride > 0) ? (uint32_t)cfg.stride : pat_stride;
                            uint32_t nh = (cfg.height > 0) ? (uint32_t)cfg.height : sp->height;
                            if (sync_fd >= 0) {
                                dmabuf_sync(sync_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                            }
                            if (ns == pat_stride && nh == pat_slice && pats[sent % ENC_INPUT_RING_SLOTS]) {
                                memcpy(va, pats[sent % ENC_INPUT_RING_SLOTS], pat_sz);
                            } else {
                                dijun_bench_gen_yuv_frame((uint8_t *)va, sp->width, sp->height,
                                                          ns, nh, sp->pixfmt,
                                                          (sent % ENC_INPUT_RING_SLOTS) * 5u);
                            }
                            if (sync_fd >= 0) {
                                dmabuf_sync(sync_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                            }
                            if (oh->nb_unmap) (void)oh->nb_unmap(nb);
                            nb_mapped_ok = 1;
                        }
                        /* F1-A: nb from OH_NativeBuffer_FromNativeWindowBuffer is borrowed;
                         * NEVER call oh->nb_unref(nb). */
                    }
                    cpu_feed_ns += (dijun_bench_now_ns() - tc0);
                    if (!nb_mapped_ok) {
                        /* P4: Abort uninitialized buffer and fail immediately; never Flush garbage */
                        if (oh->nw_abort_buf) (void)oh->nw_abort_buf(enc_win, nwb);
                        snprintf(r->fail_reason, sizeof(r->fail_reason),
                                 "surf_enc_nb_map_failed(frame=%u)", sent);
                        break;
                    }
                    (void)oh->nw_handle_opt(enc_win, OH_NW_OP_SET_UI_TIMESTAMP,
                                            (int64_t)sent * (1000000000LL / (int64_t)sp->fps));
                    OH_Region reg = { NULL, 0 };
                    (void)oh->nw_flush_buf(enc_win, nwb, -1, reg);
                    r->in_frames++;
                    r->zerocopy_frames++;
                    sent++;
                } else {
                    if (fence_fd >= 0) {
                        if (oh->nf_close) oh->nf_close(fence_fd);
                        else close(fence_fd);
                    }
                    surf_req_busy = 1;
                }
            } else {
                if (oh->venc_notify_eos) (void)oh->venc_notify_eos(enc);
                eos_sent = 1;
            }
        }

        /* 2. Drain output queue (and Buffer-mode input queue) */
        struct lb_buf_item it;
        int got_in = 0, got_out = 0;
        pthread_mutex_lock(&ctx.mu);
        if (ctx.out_cnt > 0u) {
            it = ctx.out_q[ctx.out_head];
            ctx.out_head = (ctx.out_head + 1u) % LB_QUEUE_CAP;
            ctx.out_cnt--;
            got_out = 1;
        } else if (!surface_mode && ctx.in_cnt > 0u && !eos_sent) {
            it = ctx.in_q[ctx.in_head];
            ctx.in_head = (ctx.in_head + 1u) % LB_QUEUE_CAP;
            ctx.in_cnt--;
            got_in = 1;
        } else if (ctx.has_err) {
            pthread_mutex_unlock(&ctx.mu);
            snprintf(r->fail_reason, sizeof(r->fail_reason), "oh_venc_async_err(%d)", ctx.last_err);
            break;
        } else if (!surface_mode || eos_sent) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 15000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
        } else if (surf_req_busy) {
            /* P4: Yield 5ms on condvar when nw_request_buf is busy and output queue is empty */
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 5000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&ctx.cv, &ctx.mu, &ts);
        }
        pthread_mutex_unlock(&ctx.mu);

        if (got_in) {
            if (sent < total_frames) {
                uint8_t *dst = oh->buf_get_addr(it.buffer);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : (int32_t)pat_sz;
                uint64_t tc0 = dijun_bench_now_ns();
                if (dst && pats[sent % ENC_INPUT_RING_SLOTS] && cap_b >= (int32_t)pat_sz) {
                    memcpy(dst, pats[sent % ENC_INPUT_RING_SLOTS], pat_sz);
                }
                cpu_feed_ns += (dijun_bench_now_ns() - tc0);
                OH_AVCodecBufferAttr a = { (int64_t)sent * (1000000LL / (int64_t)sp->fps),
                                           (int32_t)pat_sz, 0, 0u };
                (void)oh->buf_set_attr(it.buffer, &a);
                (void)oh->venc_push_in_buf(enc, it.index);
                r->in_frames++;
                sent++;
            } else {
                OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
                (void)oh->buf_set_attr(it.buffer, &a);
                (void)oh->venc_push_in_buf(enc, it.index);
                eos_sent = 1;
            }
        }

        if (got_out) {
            OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
            (void)oh->buf_get_attr(it.buffer, &a);
            int is_eos = (a.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
            uint8_t *addr = oh->buf_get_addr(it.buffer);
            enum dijun_oh_out_kind enc_kind = dijun_bench_classify_oh_enc_output(
                a.flags, OH_AVCODEC_BUFFER_FLAGS_EOS, OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA,
                a.size, (addr != NULL) ? 1 : 0, (cfg_bytes != NULL) ? 1 : 0);

            if (enc_kind == DIJUN_OH_OUT_CODEC_DATA) {
                cfg_bytes = (uint8_t *)malloc((size_t)a.size);
                if (cfg_bytes) {
                    memcpy(cfg_bytes, addr + a.offset, (size_t)a.size);
                    cfg_len = (size_t)a.size;
                }
            } else if (enc_kind == DIJUN_OH_OUT_FRAME) {
                uint64_t now = it.cb_ns ? it.cb_ns : dijun_bench_now_ns();
                if (t_first_out == 0ULL) t_first_out = now;
                if (lat_ms && lat_cnt < total_frames + 16u) {
                    size_t li = lat_cnt++;
                    lat_ms[li] = (double)(now - t_start) / 1e6 / (double)(li + 1u);
                }
                r->hw_frames++;
                r->total_out_bytes += (uint64_t)a.size;
                if (saved_cnt < ENC_LOOPBACK_KEEP_FRAMES) {
                    size_t extra = (saved_cnt == 0u && cfg_bytes) ? cfg_len : 0u;
                    saved[saved_cnt].data = (uint8_t *)malloc(extra + (size_t)a.size);
                    if (saved[saved_cnt].data) {
                        if (extra > 0u) memcpy(saved[saved_cnt].data, cfg_bytes, extra);
                        memcpy(saved[saved_cnt].data + extra, addr + a.offset, (size_t)a.size);
                        saved[saved_cnt].len = extra + (size_t)a.size;
                        saved[saved_cnt].src_slot = (uint32_t)(r->out_frames % ENC_INPUT_RING_SLOTS);
                        saved_cnt++;
                    }
                }
                r->out_frames++;
            } else if (enc_kind == DIJUN_OH_OUT_EOS_TAIL) {
                /* R3-1B: Count trailing 6-10B EOS NAL bytes without incrementing frame counters */
                r->total_out_bytes += (uint64_t)a.size;
            }
            (void)oh->venc_free_out_buf(enc, it.index);
            if (is_eos) eos_received = 1;
        }
    }

    uint64_t t_end = dijun_bench_now_ns();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    dijun_bench_read_bridge_diag(opts->diag_log_path, &d_after);
    if (d_before.readable && d_after.readable) {
        if (d_after.sw_fallback_frames > d_before.sw_fallback_frames) {
            r->sw_fallback_frames += (uint32_t)(d_after.sw_fallback_frames - d_before.sw_fallback_frames);
        }
        if (d_after.zerocopy_enc_frames > d_before.zerocopy_enc_frames && r->zerocopy_frames == 0u) {
            r->zerocopy_frames = (uint32_t)(d_after.zerocopy_enc_frames - d_before.zerocopy_enc_frames);
        }
    }

    uint64_t hw_ns = (t_end > t_start + cpu_feed_ns) ? (t_end - t_start - cpu_feed_ns)
                                                     : (t_end - t_start);
    r->elapsed_ms = (double)hw_ns / 1e6;
    if (r->elapsed_ms > 0.0 && r->out_frames > 0u) {
        r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
    }
    if (t_first_out > t_start) r->first_frame_ms = (double)(t_first_out - t_start) / 1e6;
    dijun_bench_compute_latency_stats(lat_ms, lat_cnt, &r->p50_ms, &r->p99_ms, NULL);

    /* P1: Strict teardown order BEFORE roundtrip decode:
     * venc_stop -> venc_destroy -> nw_destroy(enc_win) */
    if (enc_started && enc && oh->venc_stop) {
        (void)oh->venc_stop(enc);
        enc_started = 0;
    }
    if (enc && oh->venc_destroy) {
        (void)oh->venc_destroy(enc);
        enc = NULL;
    }
    if (enc_win && oh->nw_destroy) {
        oh->nw_destroy(enc_win);
        enc_win = NULL;
    }

    if (saved_cnt > 0u && r->fail_reason[0] == '\0') {
        size_t total_saved = 0u;
        for (size_t i = 0u; i < saved_cnt; i++) total_saved += saved[i].len;
        uint8_t *merged = (uint8_t *)malloc(total_saved);
        if (merged) {
            size_t pos = 0u;
            for (size_t i = 0u; i < saved_cnt; i++) {
                memcpy(merged + pos, saved[i].data, saved[i].len);
                pos += saved[i].len;
            }
            (void)dijun_bench_audit_bitstream_hdr(sp->bench_codec, merged, total_saved, &r->hdr_audit);
            free(merged);
        }
        if (r->psnr_required) {
            (void)verify_encoded_roundtrip_psnr(vdi, opts->socket_path, sp, saved, saved_cnt,
                                                pats, pat_sz, pat_stride, pat_slice, r);
        }
    }

    for (size_t i = 0u; i < saved_cnt; i++) free(saved[i].data);
    free(cfg_bytes);
    free(lat_ms);
    for (uint32_t s = 0u; s < ENC_INPUT_RING_SLOTS; s++) free(pats[s]);

cleanup_enc:
    if (enc_started && enc && oh->venc_stop) {
        (void)oh->venc_stop(enc);
        enc_started = 0;
    }
    if (enc && oh->venc_destroy) {
        (void)oh->venc_destroy(enc);
        enc = NULL;
    }
    if (enc_win && oh->nw_destroy) {
        oh->nw_destroy(enc_win);
        enc_win = NULL;
    }
    lb_ctx_destroy(&ctx);
    finish_and_eval_case(r, opts->strict_hw);
}

struct lb_venc_warmup_ctx {
    const struct dijun_ohos_media_api *oh;
    OH_AVCodec                        *enc;
    OHNativeWindow                    *enc_win;
    struct lb_async_ctx                async_ctx;
    uint32_t                           width;
    uint32_t                           height;
};

static int lb_w_prepare(void *vctx)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc || !wc->oh->venc_prepare) return 0;
    return (wc->oh->venc_prepare(wc->enc) == OH_AV_ERR_OK) ? 0 : -1;
}

static int lb_w_start(void *vctx)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc || !wc->oh->venc_start) return -1;
    return (wc->oh->venc_start(wc->enc) == OH_AV_ERR_OK) ? 0 : -1;
}

static int lb_w_request_buf(void *vctx, void **out_nwb, int *out_fence)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc_win || !wc->oh->nw_request_buf || !out_nwb || !out_fence) {
        return -1;
    }
    OHNativeWindowBuffer *nwb = NULL;
    int fence_fd = -1;
    int rc = wc->oh->nw_request_buf(wc->enc_win, &nwb, &fence_fd);
    *out_nwb = (void *)nwb;
    *out_fence = fence_fd;
    return (rc == 0 && nwb != NULL) ? 0 : -1;
}

static void lb_w_wait_close_fence(void *vctx, int fence_fd)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (fence_fd < 0) return;
    if (wc && wc->oh && wc->oh->nf_wait) (void)wc->oh->nf_wait(fence_fd, 1000u);
    if (wc && wc->oh && wc->oh->nf_close) wc->oh->nf_close(fence_fd);
    else (void)close(fence_fd);
}

static int lb_w_zero_fill_buf(void *vctx, void *nwb_v)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    OHNativeWindowBuffer *nwb = (OHNativeWindowBuffer *)nwb_v;
    if (!wc || !wc->oh || !nwb || !wc->oh->nb_from_nw_buf || !wc->oh->nb_map) return -1;
    OH_NativeBuffer *nb = NULL;
    if (wc->oh->nb_from_nw_buf(nwb, &nb) != 0 || !nb) return -1;
    OH_NativeBuffer_Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (wc->oh->nb_get_config) wc->oh->nb_get_config(nb, &cfg);
    int sync_fd = lb_extract_nwb_dmabuf_fd(wc->oh, nwb, nb);
    void *va = NULL;
    if (wc->oh->nb_map(nb, &va) != 0 || !va) return -1;

    uint32_t ws = (cfg.stride > 0) ? (uint32_t)cfg.stride : wc->width;
    uint32_t wh = (cfg.height > 0) ? (uint32_t)cfg.height : wc->height;
    size_t fill_sz = (size_t)ws * (size_t)wh * 3u / 2u;
    const OH_BufferHandle *bh = wc->oh->nw_get_buf_handle ? wc->oh->nw_get_buf_handle(nwb) : NULL;
    if (!bh && wc->oh->nb_get_buf_handle) bh = wc->oh->nb_get_buf_handle(nb);
    if (bh && bh->size > 0 && (size_t)bh->size < fill_sz) {
        fill_sz = (size_t)bh->size;
    }
    if (sync_fd >= 0) {
        dmabuf_sync(sync_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
    }
    memset(va, 0, fill_sz);
    if (sync_fd >= 0) {
        dmabuf_sync(sync_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    }
    if (wc->oh->nb_unmap) (void)wc->oh->nb_unmap(nb);
    /* Borrowed OH_NativeBuffer from nb_from_nw_buf: NEVER call nb_unref */
    return 0;
}

static int lb_w_flush_buf(void *vctx, void *nwb_v)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    OHNativeWindowBuffer *nwb = (OHNativeWindowBuffer *)nwb_v;
    if (!wc || !wc->oh || !wc->enc_win || !nwb || !wc->oh->nw_flush_buf) return -1;
    if (wc->oh->nw_handle_opt) {
        (void)wc->oh->nw_handle_opt(wc->enc_win, OH_NW_OP_SET_UI_TIMESTAMP, (int64_t)0);
    }
    OH_Region reg = { NULL, 0 };
    return (wc->oh->nw_flush_buf(wc->enc_win, nwb, -1, reg) == 0) ? 0 : -1;
}

static int lb_w_abort_buf(void *vctx, void *nwb_v)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    OHNativeWindowBuffer *nwb = (OHNativeWindowBuffer *)nwb_v;
    if (!wc || !wc->oh || !wc->enc_win || !nwb || !wc->oh->nw_abort_buf) return -1;
    return (wc->oh->nw_abort_buf(wc->enc_win, nwb) == 0) ? 0 : -1;
}

static int lb_w_notify_eos(void *vctx)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc || !wc->oh->venc_notify_eos) return -1;
    return (wc->oh->venc_notify_eos(wc->enc) == OH_AV_ERR_OK) ? 0 : -1;
}

static void lb_w_drain_eos(void *vctx, uint32_t timeout_ms,
                           uint32_t *out_freed, int *out_eos)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    uint32_t freed = 0u;
    int eos_seen = 0;
    if (!wc || !wc->oh || !wc->enc) {
        if (out_freed) *out_freed = 0u;
        if (out_eos) *out_eos = 0;
        return;
    }
    uint64_t deadline = dijun_bench_now_ns() + (uint64_t)timeout_ms * 1000000ULL;
    while (!eos_seen && dijun_bench_now_ns() < deadline) {
        struct lb_buf_item it;
        int got_out = 0;
        pthread_mutex_lock(&wc->async_ctx.mu);
        if (wc->async_ctx.out_cnt > 0u) {
            it = wc->async_ctx.out_q[wc->async_ctx.out_head];
            wc->async_ctx.out_head = (wc->async_ctx.out_head + 1u) % LB_QUEUE_CAP;
            wc->async_ctx.out_cnt--;
            got_out = 1;
        } else if (wc->async_ctx.has_err) {
            pthread_mutex_unlock(&wc->async_ctx.mu);
            break;
        } else {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 20000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            (void)pthread_cond_timedwait(&wc->async_ctx.cv, &wc->async_ctx.mu, &ts);
        }
        pthread_mutex_unlock(&wc->async_ctx.mu);

        if (got_out) {
            OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
            if (wc->oh->buf_get_attr) (void)wc->oh->buf_get_attr(it.buffer, &a);
            if (a.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) eos_seen = 1;
            if (wc->oh->venc_free_out_buf) {
                (void)wc->oh->venc_free_out_buf(wc->enc, it.index);
            }
            freed++;
        }
    }
    if (out_freed) *out_freed = freed;
    if (out_eos) *out_eos = eos_seen;
}

static int lb_w_stop(void *vctx)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc || !wc->oh->venc_stop) return -1;
    return (wc->oh->venc_stop(wc->enc) == OH_AV_ERR_OK) ? 0 : -1;
}

static void lb_w_destroy_enc(void *vctx)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc || !wc->oh->venc_destroy) return;
    (void)wc->oh->venc_destroy(wc->enc);
    wc->enc = NULL;
}

static void lb_w_destroy_win(void *vctx)
{
    struct lb_venc_warmup_ctx *wc = (struct lb_venc_warmup_ctx *)vctx;
    if (!wc || !wc->oh || !wc->enc_win || !wc->oh->nw_destroy) return;
    wc->oh->nw_destroy(wc->enc_win);
    wc->enc_win = NULL;
}

/* R3-1D + R3.1: Establish process-resident singletons (/dev/kmsg inside buffer_vdi,
 * gralloc/mapper allocator client, and remote encoder Surface Producer active-encode
 * singleton via a minimal 1-frame zero-data Surface encode + EOS drain cycle) strictly
 * before recording lb_fd_base so per-case fd_delta stays 0 (including 12_e) while
 * still catching every real per-frame or per-case FD leak. */
static void lb_warmup_process_singletons(const struct dijun_ohos_media_api *oh)
{
    if (!oh) return;
    fflush(stdout);

    /* 1. Pre-load libdisplay_buffer_vdi_impl.z.so (RTLD_NODELETE, never dlclose)
     * so its constructor opens the one-shot /dev/kmsg singleton FD now. */
    static const char *const k_buf_vdi_paths[] = {
        "/vendor/lib64/libdisplay_buffer_vdi_impl.z.so",
        "/vendor/lib64/passthrough/indirect/libdisplay_buffer_vdi_impl.z.so",
    };
    for (size_t i = 0u; i < 2u; i++) {
        void *h = dlopen(k_buf_vdi_paths[i], RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
        if (h) break;
    }

    /* 2. Local ConsumerSurface 64x64 RequestBuffer + Map/Unmap + AbortBuffer + Destroy */
    if (oh->native_image_ready && oh->surface_ready && oh->cs_create &&
        oh->ni_acquire_win && oh->ni_destroy && oh->nw_handle_opt &&
        oh->nw_request_buf && oh->nw_abort_buf) {
        OH_NativeImage *w_cs = oh->cs_create();
        if (w_cs) {
            if (oh->cs_set_def_size) (void)oh->cs_set_def_size(w_cs, 64, 64);
            if (oh->cs_set_def_usage) {
                (void)oh->cs_set_def_usage(
                    w_cs, OH_NB_USAGE_CPU_READ | OH_NB_USAGE_CPU_WRITE | OH_NB_USAGE_MEM_DMA);
            }
            OHNativeWindow *w_win = oh->ni_acquire_win(w_cs);
            if (w_win) {
                (void)oh->nw_handle_opt(w_win, OH_NW_OP_SET_BUFFER_GEOMETRY, 64, 64);
                (void)oh->nw_handle_opt(w_win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_420_SP);
                (void)oh->nw_handle_opt(
                    w_win, OH_NW_OP_SET_USAGE,
                    (uint64_t)(OH_NB_USAGE_CPU_READ | OH_NB_USAGE_CPU_WRITE | OH_NB_USAGE_MEM_DMA));
                OHNativeWindowBuffer *w_nwb = NULL;
                int w_fence = -1;
                if (oh->nw_request_buf(w_win, &w_nwb, &w_fence) == 0 && w_nwb) {
                    if (w_fence >= 0) {
                        if (oh->nf_close) oh->nf_close(w_fence);
                        else close(w_fence);
                    }
                    OH_NativeBuffer *w_nb = NULL;
                    if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(w_nwb, &w_nb) == 0 && w_nb) {
                        void *w_va = NULL;
                        if (oh->nb_map && oh->nb_map(w_nb, &w_va) == 0 && w_va) {
                            if (oh->nb_unmap) (void)oh->nb_unmap(w_nb);
                        }
                        /* Borrowed OH_NativeBuffer: never call nb_unref */
                    }
                    (void)oh->nw_abort_buf(w_win, w_nwb);
                } else if (w_fence >= 0) {
                    if (oh->nf_close) oh->nf_close(w_fence);
                    else close(w_fence);
                }
                /* Borrowed OHNativeWindow from ni_acquire_win: never call nw_destroy */
                w_win = NULL;
            }
            oh->ni_destroy(&w_cs);
        }
    }

    /* 3. R3.1: Complete 1-frame minimal Surface VideoEncoder cycle:
     *    configure -> get_surface -> prepare -> start -> request_buf -> zero-fill ->
     *    flush_buf -> notify_eos -> drain/free outputs until EOS -> stop -> destroy -> nw_destroy
     *    so the process-level Surface Producer/Encoder singleton FD is initialized strictly
     *    before lb_fd_base while releasing every temporary buffer & handle cleanly. */
    if (oh->core_ready && oh->surface_ready && oh->venc_register_cb &&
        oh->venc_configure && oh->venc_get_surface && oh->venc_start &&
        oh->venc_destroy && oh->format_create && oh->format_destroy && oh->nw_destroy) {
        OH_AVCodec *w_enc = NULL;
        const char *w_mimes[2] = { oh->mime_hevc, oh->mime_avc };
        if (oh->get_cap_by_cat && oh->cap_get_name && oh->venc_create_by_name) {
            for (size_t mi = 0u; mi < 2u && !w_enc; mi++) {
                if (!w_mimes[mi]) continue;
                OH_AVCapability *w_cap = oh->get_cap_by_cat(w_mimes[mi], true, OH_AVCODEC_CAT_HARDWARE);
                if (w_cap) {
                    const char *wn = oh->cap_get_name(w_cap);
                    if (wn) w_enc = oh->venc_create_by_name(wn);
                }
            }
        }
        if (!w_enc && oh->venc_create_by_mime) {
            for (size_t mi = 0u; mi < 2u && !w_enc; mi++) {
                if (w_mimes[mi]) w_enc = oh->venc_create_by_mime(w_mimes[mi]);
            }
        }
        if (w_enc) {
            struct lb_venc_warmup_ctx wctx;
            memset(&wctx, 0, sizeof(wctx));
            wctx.oh = oh;
            wctx.enc = w_enc;
            wctx.width = 256u;
            wctx.height = 256u;
            lb_ctx_init(&wctx.async_ctx, oh, 256, 256);

            OH_AVCodecCallback w_cb = {
                lb_on_error, lb_on_stream_changed,
                lb_on_need_input, lb_on_new_output
            };
            int surface_ready_to_run = 0;
            if (oh->venc_register_cb(wctx.enc, w_cb, &wctx.async_ctx) == OH_AV_ERR_OK) {
                OH_AVFormat *w_fmt = oh->format_create();
                if (w_fmt) {
                    (void)oh->format_set_int(w_fmt, oh->key_width, 256);
                    (void)oh->format_set_int(w_fmt, oh->key_height, 256);
                    (void)oh->format_set_double(w_fmt, oh->key_frame_rate, 30.0);
                    (void)oh->format_set_long(w_fmt, oh->key_bitrate, 500000LL);
                    (void)oh->format_set_int(w_fmt, oh->key_i_frame_interval, 1000);
                    (void)oh->format_set_int(w_fmt, oh->key_bitrate_mode, OH_BITRATE_MODE_VBR);
                    (void)oh->format_set_int(w_fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_SURFACE_FORMAT);
                    OH_AVErrCode w_err = oh->venc_configure(wctx.enc, w_fmt);
                    oh->format_destroy(w_fmt);
                    if (w_err == OH_AV_ERR_OK &&
                        oh->venc_get_surface(wctx.enc, &wctx.enc_win) == OH_AV_ERR_OK &&
                        wctx.enc_win) {
                        if (oh->nw_handle_opt) {
                            (void)oh->nw_handle_opt(wctx.enc_win, OH_NW_OP_SET_BUFFER_GEOMETRY, 256, 256);
                            (void)oh->nw_handle_opt(wctx.enc_win, OH_NW_OP_SET_FORMAT, OH_NB_FMT_YCBCR_420_SP);
                            (void)oh->nw_handle_opt(
                                wctx.enc_win, OH_NW_OP_SET_USAGE,
                                (uint64_t)(OH_NB_USAGE_CPU_WRITE | OH_NB_USAGE_CPU_READ | OH_NB_USAGE_MEM_DMA));
                        }
                        surface_ready_to_run = 1;
                    }
                }
            }

            if (surface_ready_to_run) {
                struct dijun_bench_venc_warmup_ops w_ops;
                memset(&w_ops, 0, sizeof(w_ops));
                w_ops.prepare_fn          = lb_w_prepare;
                w_ops.start_fn            = lb_w_start;
                w_ops.request_buf_fn      = lb_w_request_buf;
                w_ops.wait_close_fence_fn = lb_w_wait_close_fence;
                w_ops.zero_fill_buf_fn    = lb_w_zero_fill_buf;
                w_ops.flush_buf_fn        = lb_w_flush_buf;
                w_ops.abort_buf_fn        = lb_w_abort_buf;
                w_ops.notify_eos_fn       = lb_w_notify_eos;
                w_ops.drain_eos_fn        = lb_w_drain_eos;
                w_ops.stop_fn             = lb_w_stop;
                w_ops.destroy_enc_fn      = lb_w_destroy_enc;
                w_ops.destroy_win_fn      = lb_w_destroy_win;
                dijun_bench_run_venc_surface_warmup(&w_ops, &wctx, 2000u, NULL);
            } else {
                lb_w_destroy_enc(&wctx);
                lb_w_destroy_win(&wctx);
            }
            /* Destroy async mutex/condvar strictly after venc_destroy stops callbacks */
            lb_ctx_destroy(&wctx.async_ctx);
        }
    }
    fflush(stdout);
}

/* ============================================================================
 * Concurrent Stress Test: 4 VDEC + 2 VENC = 6 Parallel Workers + fd_delta == 0
 * ============================================================================ */

struct conc_worker_arg {
    uint32_t                      worker_id;
    int                           is_encoder;
    const struct bench_opts      *opts;
    const struct vdi_dl_api      *vdi;
    const struct dec_stream_spec *dec_sp;
    const struct enc_profile_spec *enc_sp;
    pthread_barrier_t            *barrier;
    struct dijun_concurrent_worker_stat *stat;
};

static void *concurrent_worker_fn(void *arg)
{
    struct conc_worker_arg *wa = (struct conc_worker_arg *)arg;
    struct dijun_concurrent_worker_stat *st = wa->stat;
    memset(st, 0, sizeof(*st));
    st->worker_id = wa->worker_id;

    if (!wa->is_encoder && wa->dec_sp) {
        snprintf(st->role, sizeof(st->role), "vdec_%u", wa->worker_id);
        snprintf(st->codec, sizeof(st->codec), "%s", wa->dec_sp->codec_str);
        st->width = wa->dec_sp->width;
        st->height = wa->dec_sp->height;
    } else if (wa->is_encoder && wa->enc_sp) {
        snprintf(st->role, sizeof(st->role), "venc_%u", wa->worker_id);
        snprintf(st->codec, sizeof(st->codec), "%s", wa->enc_sp->codec_str);
        st->width = wa->enc_sp->width;
        st->height = wa->enc_sp->height;
    }

    /* Synchronize all 6 workers before hammering VPU simultaneously */
    (void)pthread_barrier_wait(wa->barrier);

    struct dijun_vpu_client cli;
    memset(&cli, 0, sizeof(cli));
    cli.sock_fd = -1;
    if (wa->vdi->client_connect(&cli, wa->opts->socket_path) != 0) {
        st->error_code = -ECONNREFUSED;
        return NULL;
    }

    if (!wa->is_encoder && wa->dec_sp) {
        const struct dec_stream_spec *sp = wa->dec_sp;
        uint8_t *raw = NULL;
        size_t raw_len = 0u;
        struct dijun_bitstream_au_list aus;
        memset(&aus, 0, sizeof(aus));
        char ebuf[128];
        if (load_stream_and_ref(wa->opts->streams_dir, sp, &raw, &raw_len, &aus, NULL,
                                ebuf, sizeof(ebuf)) != 0) {
            st->error_code = -ENOENT;
            wa->vdi->client_close(&cli);
            return NULL;
        }

        struct dijun_vpu_create_req_v2 cr;
        struct dijun_vpu_create_resp_v2 cres;
        memset(&cr, 0, sizeof(cr));
        memset(&cres, 0, sizeof(cres));
        cr.codec_type   = sp->wire_codec;
        cr.is_encoder   = 0u;
        cr.width        = sp->width;
        cr.height       = sp->height;
        cr.fps          = sp->fps;
        cr.color_format = sp->wire_fmt;
        cr.bit_depth    = sp->bit_depth;

        if (wa->vdi->client_create_session_v2(&cli, &cr, &cres) != 0 || cres.session_id == 0u) {
            st->error_code = -EIO;
            dijun_bench_free_au_list(&aus);
            free(raw);
            wa->vdi->client_close(&cli);
            return NULL;
        }

        uint32_t stride = cres.stride ? cres.stride
                                      : dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
        uint32_t slice_h = cres.slice_height ? cres.slice_height : ((sp->height + 15u) & ~15u);
        uint32_t in_sz = 1048576u;
        uint32_t out_sz = cres.out_buf_size;
        if (out_sz < stride * slice_h * 3u / 2u + 4096u) out_sz = stride * slice_h * 3u / 2u + 4096u;

        int in_fd = -1, out_fd = -1;
        uint8_t *in_map = MAP_FAILED, *out_map = MAP_FAILED;
        if (bench_alloc_dmabuf(wa->vdi, &cli, in_sz, &in_fd) == 0 &&
            bench_alloc_dmabuf(wa->vdi, &cli, out_sz, &out_fd) == 0) {
            in_map = (uint8_t *)mmap(NULL, in_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            out_map = (uint8_t *)mmap(NULL, out_sz, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
        }
        if (in_map != MAP_FAILED && out_map != MAP_FAILED) {
            uint64_t t0 = dijun_bench_now_ns();
            for (size_t i = 0u; i < aus.count; i++) {
                const struct dijun_au_slice *au = &aus.items[i];
                if (au->length > in_sz) continue;
                dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                memcpy(in_map, raw + au->offset, au->length);
                dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);

                struct dijun_vpu_process_req_v2 pr;
                struct dijun_vpu_process_resp_v2 pres;
                memset(&pr, 0, sizeof(pr));
                memset(&pres, 0, sizeof(pres));
                pr.session_id = cres.session_id;
                pr.in_bytes_used = (uint32_t)au->length;
                pr.out_capacity = out_sz;
                pr.width = sp->width;
                pr.height = sp->height;
                pr.timestamp_us = au->pts_us;
                pr.flags = DIJUN_VPU_FLAG_CPU_TOUCHED_IN | (au->is_keyframe ? DIJUN_VPU_FLAG_KEYFRAME : 0u);
                st->in_frames++;
                if (wa->vdi->client_process_frame_v2(&cli, &pr, in_fd, out_fd, &pres, NULL, 0u) != 0) {
                    st->error_code = -EIO;
                    break;
                }
                if (pres.out_bytes_written > 0u) {
                    st->out_frames++;
                    if (pres.backend_used == DIJUN_VPU_BACKEND_OS4_HW) st->hw_frames++;
                    else if (pres.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) st->sw_fallback_frames++;
                    if (pres.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) st->zerocopy_frames++;
                    if (st->out_frames == 1u || st->out_frames == 30u) {
                        dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                        struct dijun_frame_quality q;
                        if (dijun_bench_check_frame_quality(
                                out_map, out_sz, sp->width, sp->height,
                                pres.out_stride_bytes ? pres.out_stride_bytes : stride,
                                pres.out_slice_height ? pres.out_slice_height : slice_h,
                                sp->pixfmt, &q) == 0) {
                            if (st->min_std_y == 0.0 || q.std_y < st->min_std_y) st->min_std_y = q.std_y;
                        }
                        dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                    }
                }
                /* F6-4: Drain intermediate MORE_OUTPUT pictures without setting EOS */
                uint32_t pending_flags = pres.out_flags;
                for (uint32_t m = 0u; m < 16u && (pending_flags & DIJUN_VPU_FLAG_MORE_OUTPUT); m++) {
                    struct dijun_vpu_process_req_v2 mpr;
                    struct dijun_vpu_process_resp_v2 mpres;
                    memset(&mpr, 0, sizeof(mpr));
                    memset(&mpres, 0, sizeof(mpres));
                    mpr.session_id   = cres.session_id;
                    mpr.out_capacity = out_sz;
                    mpr.width        = sp->width;
                    mpr.height       = sp->height;
                    mpr.flags        = 0u; /* NO EOS */
                    if (wa->vdi->client_drain_eos_v2(&cli, &mpr, out_fd, &mpres, NULL, 0u) != 0) break;
                    if (mpres.out_bytes_written == 0u) break;
                    st->out_frames++;
                    if (mpres.backend_used == DIJUN_VPU_BACKEND_OS4_HW) st->hw_frames++;
                    else if (mpres.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) st->sw_fallback_frames++;
                    if (mpres.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) st->zerocopy_frames++;
                    pending_flags = mpres.out_flags;
                }
            }
            for (uint32_t d = 0u; d < 32u && st->out_frames < st->in_frames && st->error_code == 0; d++) {
                struct dijun_vpu_process_req_v2 pr;
                struct dijun_vpu_process_resp_v2 pres;
                memset(&pr, 0, sizeof(pr));
                memset(&pres, 0, sizeof(pres));
                pr.session_id = cres.session_id;
                pr.out_capacity = out_sz;
                pr.width = sp->width;
                pr.height = sp->height;
                pr.flags = DIJUN_VPU_FLAG_EOS;
                if (wa->vdi->client_drain_eos_v2(&cli, &pr, out_fd, &pres, NULL, 0u) != 0) break;
                if (pres.out_bytes_written > 0u) {
                    st->out_frames++;
                    if (pres.backend_used == DIJUN_VPU_BACKEND_OS4_HW) st->hw_frames++;
                    else if (pres.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) st->sw_fallback_frames++;
                    if (pres.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) st->zerocopy_frames++;
                }
                if ((pres.out_flags & DIJUN_VPU_FLAG_EOS) && pres.out_bytes_written == 0u) break;
            }
            double ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
            if (ms > 0.0) st->fps = (double)st->out_frames * 1000.0 / ms;
            st->passed = (st->error_code == 0 && st->out_frames == st->in_frames &&
                          st->hw_frames > 0u && st->sw_fallback_frames == 0u &&
                          st->min_std_y >= DIJUN_BENCH_MIN_STD_Y_8BIT) ? 1 : 0;
        } else {
            st->error_code = -ENOMEM;
        }
        if (in_map != MAP_FAILED) munmap(in_map, in_sz);
        if (out_map != MAP_FAILED) munmap(out_map, out_sz);
        if (in_fd >= 0) close(in_fd);
        if (out_fd >= 0) close(out_fd);
        (void)wa->vdi->client_destroy_session(&cli, cres.session_id);
        dijun_bench_free_au_list(&aus);
        free(raw);
    } else if (wa->is_encoder && wa->enc_sp) {
        const struct enc_profile_spec *sp = wa->enc_sp;
        uint32_t frames = (wa->opts->max_enc_frames > 0u && wa->opts->max_enc_frames < sp->frames)
                              ? wa->opts->max_enc_frames
                              : sp->frames;

        struct dijun_vpu_create_req_v2 cr;
        struct dijun_vpu_create_resp_v2 cres;
        memset(&cr, 0, sizeof(cr));
        memset(&cres, 0, sizeof(cres));
        cr.codec_type   = sp->wire_codec;
        cr.is_encoder   = 1u;
        cr.width        = sp->width;
        cr.height       = sp->height;
        cr.bitrate      = sp->bitrate;
        cr.fps          = sp->fps;
        cr.color_format = sp->wire_fmt;
        cr.bit_depth    = sp->bit_depth;

        if (wa->vdi->client_create_session_v2(&cli, &cr, &cres) != 0 || cres.session_id == 0u) {
            st->error_code = -EIO;
            wa->vdi->client_close(&cli);
            return NULL;
        }

        uint32_t in_stride = dijun_vpu_aligned_stride_bytes(sp->width, sp->wire_fmt);
        uint32_t in_sz = in_stride * sp->height * 3u / 2u + 4096u;
        uint32_t out_sz = DIJUN_VPU_MAX_PKT_BYTES_V2;
        int in_fd = -1, out_fd = -1;
        uint8_t *in_map = MAP_FAILED, *out_map = MAP_FAILED;
        if (bench_alloc_dmabuf(wa->vdi, &cli, in_sz, &in_fd) == 0 &&
            bench_alloc_dmabuf(wa->vdi, &cli, out_sz, &out_fd) == 0) {
            in_map = (uint8_t *)mmap(NULL, in_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            out_map = (uint8_t *)mmap(NULL, out_sz, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
        }
        if (in_map != MAP_FAILED && out_map != MAP_FAILED) {
            dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
            dijun_bench_gen_yuv_frame(in_map, sp->width, sp->height, in_stride, sp->height,
                                      sp->pixfmt, wa->worker_id * 7u);
            dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);

            uint32_t enc_res = 0x80000000u | ((sp->wire_fmt & 0x7Fu) << 24) | (in_stride & 0xFFFFFFu);
            uint64_t t0 = dijun_bench_now_ns();
            for (uint32_t f = 0u; f < frames; f++) {
                struct dijun_vpu_process_req_v2 pr;
                struct dijun_vpu_process_resp_v2 pres;
                memset(&pr, 0, sizeof(pr));
                memset(&pres, 0, sizeof(pres));
                pr.session_id = cres.session_id;
                pr.in_bytes_used = in_stride * sp->height * 3u / 2u;
                pr.out_capacity = out_sz;
                pr.width = sp->width;
                pr.height = sp->height;
                pr.reserved = enc_res;
                pr.timestamp_us = (int64_t)f * 16666LL;
                pr.flags = DIJUN_VPU_FLAG_TIGHT_PLANE_H | DIJUN_VPU_FLAG_CPU_TOUCHED_IN |
                           ((f == 0u) ? DIJUN_VPU_FLAG_FORCE_IDR : 0u);
                st->in_frames++;
                if (wa->vdi->client_process_frame_v2(&cli, &pr, in_fd, out_fd, &pres, NULL, 0u) != 0) {
                    st->error_code = -EIO;
                    break;
                }
                if (pres.out_bytes_written > 0u) {
                    st->out_frames++;
                    if (pres.backend_used == DIJUN_VPU_BACKEND_OS4_HW) st->hw_frames++;
                    else if (pres.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC) st->sw_fallback_frames++;
                    if (pres.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) st->zerocopy_frames++;
                }
            }
            double ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
            if (ms > 0.0) st->fps = (double)st->out_frames * 1000.0 / ms;
            st->passed = (st->error_code == 0 && st->out_frames == st->in_frames &&
                          st->hw_frames > 0u && st->sw_fallback_frames == 0u) ? 1 : 0;
        } else {
            st->error_code = -ENOMEM;
        }
        if (in_map != MAP_FAILED) munmap(in_map, in_sz);
        if (out_map != MAP_FAILED) munmap(out_map, out_sz);
        if (in_fd >= 0) close(in_fd);
        if (out_fd >= 0) close(out_fd);
        (void)wa->vdi->client_destroy_session(&cli, cres.session_id);
    }

    wa->vdi->client_close(&cli);
    return NULL;
}

static void run_concurrent_stress(const struct bench_opts *opts,
                                  const struct vdi_dl_api *vdi,
                                  struct dijun_bench_report *rep)
{
    struct dijun_concurrent_summary *cs = &rep->concurrent;
    memset(cs, 0, sizeof(*cs));
    cs->executed = 1;
    cs->vdec_workers = 4u;
    cs->venc_workers = 2u;
    cs->fd_before = dijun_bench_count_open_fds();

    if (!vdi->loaded || !rep->vpu_probe_ok) {
        cs->fd_after = dijun_bench_count_open_fds();
        cs->fd_delta = cs->fd_after - cs->fd_before;
        cs->passed = 0;
        snprintf(cs->fail_reason, sizeof(cs->fail_reason), "vdi_or_bridge_unavailable");
        return;
    }

    const struct dec_stream_spec *dec_specs[4] = {
        find_dec_spec("1080p60_h264"),
        find_dec_spec("1080p60_hevc"),
        find_dec_spec("1080p60_vp9"),
        find_dec_spec("1080p60_av1"),
    };
    const struct enc_profile_spec *enc_specs[2] = {
        &g_enc_profiles[2], /* 1080p60_h264 */
        &g_enc_profiles[3], /* 1080p60_hevc */
    };

    uint64_t irq_before = 0ULL, irq_after = 0ULL;
    (void)dijun_bench_read_vpu_irqs(&irq_before, NULL);

    pthread_barrier_t barrier;
    pthread_barrier_init(&barrier, NULL, 6u);
    pthread_t tids[6];
    struct conc_worker_arg args[6];

    uint64_t t0 = dijun_bench_now_ns();
    for (uint32_t i = 0u; i < 6u; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].worker_id  = i;
        args[i].is_encoder = (i >= 4u) ? 1 : 0;
        args[i].opts       = opts;
        args[i].vdi        = vdi;
        args[i].dec_sp     = (i < 4u) ? dec_specs[i] : NULL;
        args[i].enc_sp     = (i >= 4u) ? enc_specs[i - 4u] : NULL;
        args[i].barrier    = &barrier;
        args[i].stat       = &cs->workers[i];
        (void)pthread_create(&tids[i], NULL, concurrent_worker_fn, &args[i]);
    }
    for (uint32_t i = 0u; i < 6u; i++) {
        (void)pthread_join(tids[i], NULL);
    }
    uint64_t t1 = dijun_bench_now_ns();
    pthread_barrier_destroy(&barrier);

    (void)dijun_bench_read_vpu_irqs(&irq_after, NULL);
    cs->wall_ms = (double)(t1 - t0) / 1e6;
    cs->vpu_irq_delta = (irq_after >= irq_before) ? (irq_after - irq_before) : 0ULL;
    cs->fd_after = dijun_bench_count_open_fds();
    cs->fd_delta = cs->fd_after - cs->fd_before;

    uint32_t total_out = 0u;
    uint32_t failed_w = 0u;
    for (uint32_t i = 0u; i < 6u; i++) {
        total_out += cs->workers[i].out_frames;
        if (!cs->workers[i].passed) failed_w++;
    }
    if (cs->wall_ms > 0.0) cs->aggregate_fps = (double)total_out * 1000.0 / cs->wall_ms;

    if (failed_w > 0u) {
        snprintf(cs->fail_reason, sizeof(cs->fail_reason), "%u/6_workers_failed", failed_w);
    } else if (cs->fd_delta != 0) {
        snprintf(cs->fail_reason, sizeof(cs->fail_reason), "fd_leak_delta=%d", cs->fd_delta);
    } else if (rep->vpu_irq_lines_found > 0u && cs->vpu_irq_delta == 0ULL) {
        snprintf(cs->fail_reason, sizeof(cs->fail_reason), "vpu_irq_delta=0");
    } else {
        cs->passed = 1;
    }
}

/* ============================================================================
 * Module #04 Extensions (04.1 / 04.5):
 *   1. Extended --real-player Non-128 Stride Suite (rp8c..rp8f):
 *      HEVC 8-bit, HEVC 10-bit P010, VP9, AV1 at 1440x810 & 1080x1920
 *      (real dijun_buffer_vdi BufferHandles + Mali-G925 GLES OES FBO readback
 *      + CPU Y/UV dual vertical edge drift & correlation check).
 *   2. Silent --venc-screencap Suite:
 *      - Bit-exact NEON vs scalar BT.709 RGB32->NV12 self-check (max_diff == 0)
 *      - 1440x3200 RGBA/BGRA/RGBX/BGRX 60f HEVC + RGBX AVC throughput, PSNR,
 *        and SPS VUI (1/1/1/0) byte check
 *      - Fail-Closed negative probes: AFBC 0x71 dyn handle, RGBA_1010102 (34),
 *        RGB_565 (3) -> OMX_ErrorUnsupportedSetting (0x80001019), zero fd leak.
 * ============================================================================ */

static void m4_json_escape(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '"' || *p == '\\') { fputc('\\', fp); fputc((int)*p, fp); }
            else if (*p == '\n') fputs("\\n", fp);
            else if (*p == '\r') fputs("\\r", fp);
            else if (*p == '\t') fputs("\\t", fp);
            else if (*p >= 0x20u) fputc((int)*p, fp);
        }
    }
    fputc('"', fp);
}

static void m4_append_reason(char *buf, size_t cap, const char *msg)
{
    if (!buf || cap == 0u || !msg || !msg[0]) return;
    size_t cur = strlen(buf);
    if (cur + 2u >= cap) return;
    if (cur > 0u) {
        buf[cur++] = ';';
        buf[cur] = '\0';
    }
    snprintf(buf + cur, cap - cur, "%s", msg);
}

static void m4_make_rt_deadline(struct timespec *ts, uint32_t add_ms)
{
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)((add_ms % 1000u) * 1000000u);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

/* ---- Minimal EGL/GLES OES loader for rp8c..rp8f (isolated inside this TU) ---- */
typedef int32_t  M4_EGLint;
typedef uint32_t M4_EGLBoolean;
typedef uint32_t M4_EGLenum;
typedef void    *M4_EGLDisplay;
typedef void    *M4_EGLConfig;
typedef void    *M4_EGLSurface;
typedef void    *M4_EGLContext;
typedef void    *M4_EGLImageKHR;
typedef void    *M4_EGLClientBuffer;
typedef void    *M4_EGLNativeDisplayType;
typedef uint32_t M4_GLenum;
typedef uint8_t  M4_GLboolean;
typedef uint32_t M4_GLbitfield;
typedef int32_t  M4_GLint;
typedef int32_t  M4_GLsizei;
typedef uint32_t M4_GLuint;
typedef float    M4_GLfloat;
typedef uint8_t  M4_GLubyte;
typedef char     M4_GLchar;

struct m4_egl_gles_api {
    void *dl_egl;
    void *dl_gles;
    int   ready;
    char  err[192];
    M4_EGLDisplay  (*eglGetDisplay)(M4_EGLNativeDisplayType);
    M4_EGLBoolean  (*eglInitialize)(M4_EGLDisplay, M4_EGLint *, M4_EGLint *);
    M4_EGLBoolean  (*eglTerminate)(M4_EGLDisplay);
    M4_EGLBoolean  (*eglChooseConfig)(M4_EGLDisplay, const M4_EGLint *, M4_EGLConfig *, M4_EGLint, M4_EGLint *);
    M4_EGLSurface  (*eglCreatePbufferSurface)(M4_EGLDisplay, M4_EGLConfig, const M4_EGLint *);
    M4_EGLBoolean  (*eglDestroySurface)(M4_EGLDisplay, M4_EGLSurface);
    M4_EGLContext  (*eglCreateContext)(M4_EGLDisplay, M4_EGLConfig, M4_EGLContext, const M4_EGLint *);
    M4_EGLBoolean  (*eglDestroyContext)(M4_EGLDisplay, M4_EGLContext);
    M4_EGLBoolean  (*eglMakeCurrent)(M4_EGLDisplay, M4_EGLSurface, M4_EGLSurface, M4_EGLContext);
    M4_EGLBoolean  (*eglReleaseThread)(void);
    M4_EGLint      (*eglGetError)(void);
    void          *(*eglGetProcAddress)(const char *);
    M4_EGLImageKHR (*eglCreateImageKHR)(M4_EGLDisplay, M4_EGLContext, M4_EGLenum,
                                        M4_EGLClientBuffer, const M4_EGLint *);
    M4_EGLBoolean  (*eglDestroyImageKHR)(M4_EGLDisplay, M4_EGLImageKHR);
    const M4_GLubyte *(*glGetString)(M4_GLenum);
    M4_GLenum (*glGetError)(void);
    void (*glViewport)(M4_GLint, M4_GLint, M4_GLsizei, M4_GLsizei);
    void (*glClearColor)(M4_GLfloat, M4_GLfloat, M4_GLfloat, M4_GLfloat);
    void (*glClear)(M4_GLbitfield);
    void (*glFinish)(void);
    void (*glPixelStorei)(M4_GLenum, M4_GLint);
    void (*glGenTextures)(M4_GLsizei, M4_GLuint *);
    void (*glDeleteTextures)(M4_GLsizei, const M4_GLuint *);
    void (*glBindTexture)(M4_GLenum, M4_GLuint);
    void (*glTexParameteri)(M4_GLenum, M4_GLenum, M4_GLint);
    void (*glTexImage2D)(M4_GLenum, M4_GLint, M4_GLint, M4_GLsizei, M4_GLsizei,
                         M4_GLint, M4_GLenum, M4_GLenum, const void *);
    void (*glActiveTexture)(M4_GLenum);
    void (*glEGLImageTargetTexture2DOES)(M4_GLenum, M4_EGLImageKHR);
    void (*glGenFramebuffers)(M4_GLsizei, M4_GLuint *);
    void (*glDeleteFramebuffers)(M4_GLsizei, const M4_GLuint *);
    void (*glBindFramebuffer)(M4_GLenum, M4_GLuint);
    void (*glFramebufferTexture2D)(M4_GLenum, M4_GLenum, M4_GLenum, M4_GLuint, M4_GLint);
    M4_GLenum (*glCheckFramebufferStatus)(M4_GLenum);
    void (*glReadPixels)(M4_GLint, M4_GLint, M4_GLsizei, M4_GLsizei, M4_GLenum, M4_GLenum, void *);
    M4_GLuint (*glCreateShader)(M4_GLenum);
    void (*glDeleteShader)(M4_GLuint);
    void (*glShaderSource)(M4_GLuint, M4_GLsizei, const M4_GLchar *const *, const M4_GLint *);
    void (*glCompileShader)(M4_GLuint);
    void (*glGetShaderiv)(M4_GLuint, M4_GLenum, M4_GLint *);
    M4_GLuint (*glCreateProgram)(void);
    void (*glDeleteProgram)(M4_GLuint);
    void (*glAttachShader)(M4_GLuint, M4_GLuint);
    void (*glLinkProgram)(M4_GLuint);
    void (*glGetProgramiv)(M4_GLuint, M4_GLenum, M4_GLint *);
    void (*glUseProgram)(M4_GLuint);
    M4_GLint (*glGetAttribLocation)(M4_GLuint, const M4_GLchar *);
    M4_GLint (*glGetUniformLocation)(M4_GLuint, const M4_GLchar *);
    void (*glEnableVertexAttribArray)(M4_GLuint);
    void (*glDisableVertexAttribArray)(M4_GLuint);
    void (*glVertexAttribPointer)(M4_GLuint, M4_GLint, M4_GLenum, M4_GLboolean, M4_GLsizei, const void *);
    void (*glUniform1i)(M4_GLint, M4_GLint);
    void (*glUniformMatrix4fv)(M4_GLint, M4_GLsizei, M4_GLboolean, const M4_GLfloat *);
    void (*glDrawArrays)(M4_GLenum, M4_GLint, M4_GLsizei);
    void (*glGenBuffers)(M4_GLsizei, M4_GLuint *);
    void (*glDeleteBuffers)(M4_GLsizei, const M4_GLuint *);
    void (*glBindBuffer)(M4_GLenum, M4_GLuint);
    void (*glBufferData)(M4_GLenum, intptr_t, const void *, M4_GLenum);
};

static int m4_load_egl_gles(struct m4_egl_gles_api *g)
{
    memset(g, 0, sizeof(*g));
    static const char *const k_egl[] = {
        "/system/lib64/libEGL.so", "/system/lib64/platformsdk/libEGL.so", "libEGL.so"
    };
    static const char *const k_gles[] = {
        "/system/lib64/libGLESv3.so", "/system/lib64/ndk/libGLESv2.so",
        "/system/lib64/libGLESv2.so", "libGLESv3.so"
    };
    for (size_t i = 0u; i < 3u && !g->dl_egl; i++) {
        g->dl_egl = dlopen(k_egl[i], RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    }
    for (size_t i = 0u; i < 4u && !g->dl_gles; i++) {
        g->dl_gles = dlopen(k_gles[i], RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    }
    if (!g->dl_egl || !g->dl_gles) {
        snprintf(g->err, sizeof(g->err), "dlopen_egl_or_gles_failed");
        return -1;
    }
#define M4_LOAD_E(f) do { *(void **)(&g->f) = dlsym(g->dl_egl, #f); } while (0)
    M4_LOAD_E(eglGetDisplay); M4_LOAD_E(eglInitialize); M4_LOAD_E(eglTerminate);
    M4_LOAD_E(eglChooseConfig); M4_LOAD_E(eglCreatePbufferSurface); M4_LOAD_E(eglDestroySurface);
    M4_LOAD_E(eglCreateContext); M4_LOAD_E(eglDestroyContext); M4_LOAD_E(eglMakeCurrent);
    M4_LOAD_E(eglReleaseThread); M4_LOAD_E(eglGetError); M4_LOAD_E(eglGetProcAddress);
    M4_LOAD_E(eglCreateImageKHR); M4_LOAD_E(eglDestroyImageKHR);
#undef M4_LOAD_E
    if (!g->eglCreateImageKHR && g->eglGetProcAddress) {
        *(void **)(&g->eglCreateImageKHR) = g->eglGetProcAddress("eglCreateImageKHR");
    }
    if (!g->eglDestroyImageKHR && g->eglGetProcAddress) {
        *(void **)(&g->eglDestroyImageKHR) = g->eglGetProcAddress("eglDestroyImageKHR");
    }
    if (!g->eglGetDisplay || !g->eglInitialize || !g->eglChooseConfig ||
        !g->eglCreatePbufferSurface || !g->eglCreateContext || !g->eglMakeCurrent ||
        !g->eglCreateImageKHR || !g->eglDestroyImageKHR) {
        snprintf(g->err, sizeof(g->err), "missing_egl_symbols");
        return -1;
    }
#define M4_LOAD_G(f) do { \
    *(void **)(&g->f) = dlsym(g->dl_gles, #f); \
    if (!g->f && g->eglGetProcAddress) *(void **)(&g->f) = g->eglGetProcAddress(#f); \
} while (0)
    M4_LOAD_G(glGetString); M4_LOAD_G(glGetError); M4_LOAD_G(glViewport);
    M4_LOAD_G(glClearColor); M4_LOAD_G(glClear); M4_LOAD_G(glFinish); M4_LOAD_G(glPixelStorei);
    M4_LOAD_G(glGenTextures); M4_LOAD_G(glDeleteTextures); M4_LOAD_G(glBindTexture);
    M4_LOAD_G(glTexParameteri); M4_LOAD_G(glTexImage2D); M4_LOAD_G(glActiveTexture);
    M4_LOAD_G(glEGLImageTargetTexture2DOES); M4_LOAD_G(glGenFramebuffers);
    M4_LOAD_G(glDeleteFramebuffers); M4_LOAD_G(glBindFramebuffer);
    M4_LOAD_G(glFramebufferTexture2D); M4_LOAD_G(glCheckFramebufferStatus);
    M4_LOAD_G(glReadPixels); M4_LOAD_G(glCreateShader); M4_LOAD_G(glDeleteShader);
    M4_LOAD_G(glShaderSource); M4_LOAD_G(glCompileShader); M4_LOAD_G(glGetShaderiv);
    M4_LOAD_G(glCreateProgram); M4_LOAD_G(glDeleteProgram); M4_LOAD_G(glAttachShader);
    M4_LOAD_G(glLinkProgram); M4_LOAD_G(glGetProgramiv); M4_LOAD_G(glUseProgram);
    M4_LOAD_G(glGetAttribLocation); M4_LOAD_G(glGetUniformLocation);
    M4_LOAD_G(glEnableVertexAttribArray); M4_LOAD_G(glDisableVertexAttribArray);
    M4_LOAD_G(glVertexAttribPointer); M4_LOAD_G(glUniform1i); M4_LOAD_G(glUniformMatrix4fv);
    M4_LOAD_G(glDrawArrays); M4_LOAD_G(glGenBuffers); M4_LOAD_G(glDeleteBuffers);
    M4_LOAD_G(glBindBuffer); M4_LOAD_G(glBufferData);
#undef M4_LOAD_G
    if (!g->glGenTextures || !g->glGenFramebuffers || !g->glReadPixels ||
        !g->glCreateProgram || !g->glDrawArrays || !g->glTexImage2D ||
        !g->glUniformMatrix4fv || !g->glGenBuffers || !g->glEGLImageTargetTexture2DOES) {
        snprintf(g->err, sizeof(g->err), "missing_gles_oes_symbols");
        return -1;
    }
    g->ready = 1;
    return 0;
}

static M4_GLuint m4_compile_oes_program(const struct m4_egl_gles_api *g, int es3)
{
    static const char *vs3 =
        "#version 300 es\n"
        "in vec2 aPos;\n"
        "in vec2 aTex;\n"
        "uniform mat4 uTexMatrix;\n"
        "out vec2 vUV;\n"
        "void main() {\n"
        "  vUV = (uTexMatrix * vec4(aTex, 0.0, 1.0)).xy;\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char *fs3 =
        "#version 300 es\n"
        "#extension GL_OES_EGL_image_external_essl3 : require\n"
        "precision mediump float;\n"
        "in vec2 vUV;\n"
        "uniform samplerExternalOES uTex;\n"
        "out vec4 fragColor;\n"
        "void main() { fragColor = texture(uTex, vUV); }\n";
    static const char *vs2 =
        "attribute vec2 aPos;\n"
        "attribute vec2 aTex;\n"
        "uniform mat4 uTexMatrix;\n"
        "varying vec2 vUV;\n"
        "void main() {\n"
        "  vUV = (uTexMatrix * vec4(aTex, 0.0, 1.0)).xy;\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char *fs2 =
        "#extension GL_OES_EGL_image_external : require\n"
        "precision mediump float;\n"
        "varying vec2 vUV;\n"
        "uniform samplerExternalOES uTex;\n"
        "void main() { gl_FragColor = texture2D(uTex, vUV); }\n";

    const char *vs_src = es3 ? vs3 : vs2;
    const char *fs_src = es3 ? fs3 : fs2;
    M4_GLuint vs = g->glCreateShader(0x8B31u);
    M4_GLuint fs = g->glCreateShader(0x8B30u);
    if (!vs || !fs) {
        if (vs) g->glDeleteShader(vs);
        if (fs) g->glDeleteShader(fs);
        return 0u;
    }
    g->glShaderSource(vs, 1, &vs_src, NULL);
    g->glCompileShader(vs);
    M4_GLint ok = 0;
    g->glGetShaderiv(vs, 0x8B81u, &ok);
    if (!ok) { g->glDeleteShader(vs); g->glDeleteShader(fs); return 0u; }
    g->glShaderSource(fs, 1, &fs_src, NULL);
    g->glCompileShader(fs);
    ok = 0;
    g->glGetShaderiv(fs, 0x8B81u, &ok);
    if (!ok) { g->glDeleteShader(vs); g->glDeleteShader(fs); return 0u; }
    M4_GLuint p = g->glCreateProgram();
    g->glAttachShader(p, vs);
    g->glAttachShader(p, fs);
    g->glLinkProgram(p);
    g->glDeleteShader(vs);
    g->glDeleteShader(fs);
    ok = 0;
    g->glGetProgramiv(p, 0x8B82u, &ok);
    if (!ok) { g->glDeleteProgram(p); return 0u; }
    return p;
}

static int m4_analyze_p010_cpu_stride(const uint8_t *p010, size_t p010_len,
                                      uint32_t w, uint32_t h,
                                      uint32_t stride_bytes, uint32_t slice_h,
                                      struct dijun_rp8_nv12_stride_metrics *out)
{
    if (!p010 || !out || w < 16u || h < 16u || stride_bytes < w * 2u || (stride_bytes & 1u)) {
        return -EINVAL;
    }
    uint32_t eff_sh = (slice_h >= h) ? slice_h : h;
    size_t need = (size_t)stride_bytes * ((size_t)eff_sh + (size_t)(h / 2u));
    if (p010_len < need) return -EINVAL;
    uint32_t s8 = stride_bytes / 2u;
    size_t nv12_sz = (size_t)s8 * ((size_t)eff_sh + (size_t)(h / 2u));
    uint8_t *nv12 = (uint8_t *)calloc(nv12_sz, 1u);
    if (!nv12) return -ENOMEM;
    for (uint32_t y = 0u; y < h; y++) {
        const uint8_t *sr = p010 + (size_t)y * stride_bytes;
        uint8_t *dr = nv12 + (size_t)y * s8;
        for (uint32_t x = 0u; x < s8; x++) {
            dr[x] = sr[x * 2u + 1u];
        }
    }
    const uint8_t *suv = p010 + (size_t)eff_sh * stride_bytes;
    uint8_t *duv = nv12 + (size_t)eff_sh * s8;
    for (uint32_t cy = 0u; cy < h / 2u; cy++) {
        const uint8_t *sr = suv + (size_t)cy * stride_bytes;
        uint8_t *dr = duv + (size_t)cy * s8;
        for (uint32_t x = 0u; x < s8; x++) {
            dr[x] = sr[x * 2u + 1u];
        }
    }
    int rc = dijun_rp8_analyze_nv12_cpu_stride(nv12, nv12_sz, w, h, s8, eff_sh, out);
    free(nv12);
    if (rc == 0) out->stride_bytes = stride_bytes;
    return rc;
}

static void m4_merge_rgba_worst(struct dijun_rp8_rgba_stride_metrics *dst, int *have,
                                const struct dijun_rp8_rgba_stride_metrics *rm)
{
    if (!*have) { *dst = *rm; *have = 1; return; }
    if (rm->corr_full < dst->corr_full) dst->corr_full = rm->corr_full;
    if (rm->corr_top  < dst->corr_top)  dst->corr_top  = rm->corr_top;
    if (rm->corr_mid  < dst->corr_mid)  dst->corr_mid  = rm->corr_mid;
    if (rm->corr_bot  < dst->corr_bot)  dst->corr_bot  = rm->corr_bot;
    if (rm->missing_edges > dst->missing_edges) dst->missing_edges = rm->missing_edges;
    if (rm->max_row_drift_px > dst->max_row_drift_px) dst->max_row_drift_px = rm->max_row_drift_px;
    if (rm->max_exp_err_px > dst->max_exp_err_px) dst->max_exp_err_px = rm->max_exp_err_px;
    if (rm->bot15_green_pct > dst->bot15_green_pct) dst->bot15_green_pct = rm->bot15_green_pct;
    if (rm->bot15_green_px > dst->bot15_green_px) dst->bot15_green_px = rm->bot15_green_px;
    if (rm->bot15_black_pct > dst->bot15_black_pct) dst->bot15_black_pct = rm->bot15_black_pct;
}

static void m4_merge_cpu_worst(struct dijun_rp8_nv12_stride_metrics *dst, int *have,
                               const struct dijun_rp8_nv12_stride_metrics *cm)
{
    if (!*have) { *dst = *cm; *have = 1; return; }
    if (cm->y_missing_edges > dst->y_missing_edges) dst->y_missing_edges = cm->y_missing_edges;
    if (cm->uv_missing_edges > dst->uv_missing_edges) dst->uv_missing_edges = cm->uv_missing_edges;
    if (cm->y_max_row_drift_px > dst->y_max_row_drift_px) dst->y_max_row_drift_px = cm->y_max_row_drift_px;
    if (cm->y_max_exp_err_px > dst->y_max_exp_err_px) dst->y_max_exp_err_px = cm->y_max_exp_err_px;
    if (cm->uv_max_row_drift_px > dst->uv_max_row_drift_px) dst->uv_max_row_drift_px = cm->uv_max_row_drift_px;
    if (cm->uv_max_exp_err_px > dst->uv_max_exp_err_px) dst->uv_max_exp_err_px = cm->uv_max_exp_err_px;
    if (cm->uv_vert_shift_luma_px > dst->uv_vert_shift_luma_px) dst->uv_vert_shift_luma_px = cm->uv_vert_shift_luma_px;
    if (cm->uv_vert_edges_missing > dst->uv_vert_edges_missing) dst->uv_vert_edges_missing = cm->uv_vert_edges_missing;
    if (cm->uv_vert_edges_checked > dst->uv_vert_edges_checked) dst->uv_vert_edges_checked = cm->uv_vert_edges_checked;
    if (cm->bot15_zero_px > dst->bot15_zero_px) dst->bot15_zero_px = cm->bot15_zero_px;
    if (cm->bot15_zero_pct > dst->bot15_zero_pct) dst->bot15_zero_pct = cm->bot15_zero_pct;
}

static int m4_gl_sample_nwb_oes(const struct m4_egl_gles_api *g, M4_EGLDisplay dpy,
                                M4_GLuint prog, M4_GLuint vbo, M4_GLuint fbo, M4_GLuint oes_tex,
                                OHNativeWindowBuffer *nwb, const OH_BufferHandle *bh,
                                uint32_t w, uint32_t h, uint8_t *rgba_buf,
                                uint32_t *io_gl_errs, uint32_t *io_egl_fails)
{
    M4_EGLImageKHR eimg = g->eglCreateImageKHR(dpy, NULL, 0x34E1u, (M4_EGLClientBuffer)nwb, NULL);
    if (!eimg) {
        const M4_EGLint iattrs[] = { 0x30D2, 1, 0x3038 };
        eimg = g->eglCreateImageKHR(dpy, NULL, 0x34E1u, (M4_EGLClientBuffer)nwb, iattrs);
    }
    if (!eimg) {
        (*io_egl_fails)++;
        return -1;
    }
    if (g->glGetError) { while (g->glGetError() != 0u) { } }
    g->glActiveTexture(0x84C0u);
    g->glBindTexture(0x8D65u, oes_tex);
    g->glEGLImageTargetTexture2DOES(0x8D65u, eimg);
    g->glTexParameteri(0x8D65u, 0x2801u, 0x2600);
    g->glTexParameteri(0x8D65u, 0x2800u, 0x2600);
    g->glTexParameteri(0x8D65u, 0x2802u, 0x812F);
    g->glTexParameteri(0x8D65u, 0x2803u, 0x812F);
    float u_scale = (bh && bh->width > 0 && (uint32_t)bh->width > w)
                        ? ((float)w / (float)bh->width) : 1.0f;
    float v_scale = (bh && bh->height > 0 && (uint32_t)bh->height > h)
                        ? ((float)h / (float)bh->height) : 1.0f;
    /* Match R3.7 hardware-verified rp8 identity-Y OES tex matrix (+v_scale, bottom_up=0) */
    float mtx[16] = {
        u_scale, 0.0f,    0.0f, 0.0f,
        0.0f,    v_scale, 0.0f, 0.0f,
        0.0f,    0.0f,    1.0f, 0.0f,
        0.0f,    0.0f,    0.0f, 1.0f
    };
    g->glBindFramebuffer(0x8D40u, fbo);
    g->glViewport(0, 0, (M4_GLsizei)w, (M4_GLsizei)h);
    g->glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    g->glClear(0x00004000u);
    g->glUseProgram(prog);
    M4_GLint loc_pos = g->glGetAttribLocation(prog, "aPos");
    M4_GLint loc_tex = g->glGetAttribLocation(prog, "aTex");
    M4_GLint loc_sam = g->glGetUniformLocation(prog, "uTex");
    M4_GLint loc_mtx = g->glGetUniformLocation(prog, "uTexMatrix");
    if (loc_sam >= 0) g->glUniform1i(loc_sam, 0);
    if (loc_mtx >= 0) g->glUniformMatrix4fv(loc_mtx, 1, 0, mtx);
    g->glBindBuffer(0x8892u, vbo);
    if (loc_pos >= 0) {
        g->glEnableVertexAttribArray((M4_GLuint)loc_pos);
        g->glVertexAttribPointer((M4_GLuint)loc_pos, 2, 0x1406u, 0, 16, (const void *)0);
    }
    if (loc_tex >= 0) {
        g->glEnableVertexAttribArray((M4_GLuint)loc_tex);
        g->glVertexAttribPointer((M4_GLuint)loc_tex, 2, 0x1406u, 0, 16, (const void *)(uintptr_t)8);
    }
    g->glDrawArrays(0x0004u, 0, 6);
    if (loc_pos >= 0) g->glDisableVertexAttribArray((M4_GLuint)loc_pos);
    if (loc_tex >= 0) g->glDisableVertexAttribArray((M4_GLuint)loc_tex);
    g->glBindBuffer(0x8892u, 0u);
    g->glFinish();
    g->glPixelStorei(0x0D05u, 1);
    g->glReadPixels(0, 0, (M4_GLsizei)w, (M4_GLsizei)h, 0x1908u, 0x1401u, rgba_buf);
    g->glBindFramebuffer(0x8D40u, 0u);
    g->glBindTexture(0x8D65u, 0u);
    g->eglDestroyImageKHR(dpy, eimg);
    if (g->glGetError) {
        while (g->glGetError() != 0u) (*io_gl_errs)++;
    }
    return 0;
}

struct m4_rp8_ext_spec {
    const char                 *case_id;
    const char                 *file_name;
    const char                 *codec_str;
    const char                 *omx_comp;
    enum dijun_bench_codec      bench_codec;
    enum dijun_bench_container  container;
    uint32_t                    width;
    uint32_t                    height;
    uint32_t                    fps;
    uint32_t                    bit_depth;
    int32_t                     exp_bh_stride;
    int32_t                     bad_stride;
};

static const struct m4_rp8_ext_spec g_rp8_ext_specs[8] = {
    { "rp8c_hevc8_1440x810",   "rp8c_aimax_1440x810_hevc8.h265",   "hevc", "OMX.xring.video.decoder.hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 1440u,  810u, 25u,  8u, 1536, 1472 },
    { "rp8c_hevc8_1080x1920",  "rp8c_portrait_1080x1920_hevc8.h265","hevc","OMX.xring.video.decoder.hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 1080u, 1920u, 25u,  8u, 1152, 1088 },
    { "rp8d_hevc10_1440x810",  "rp8d_aimax_1440x810_hevc10.h265",  "hevc", "OMX.xring.video.decoder.hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 1440u,  810u, 25u, 10u, 2944, 2880 },
    { "rp8d_hevc10_1080x1920", "rp8d_portrait_1080x1920_hevc10.h265","hevc","OMX.xring.video.decoder.hevc",
      DIJUN_BENCH_CODEC_HEVC, DIJUN_BENCH_CONT_ANNEXB, 1080u, 1920u, 25u, 10u, 2176, 2160 },
    { "rp8e_vp9_1440x810",     "rp8e_aimax_1440x810_vp9.ivf",      "vp9",  "OMX.xring.video.decoder.vp9",
      DIJUN_BENCH_CODEC_VP9,  DIJUN_BENCH_CONT_IVF,    1440u,  810u, 25u,  8u, 1536, 1472 },
    { "rp8e_vp9_1080x1920",    "rp8e_portrait_1080x1920_vp9.ivf",  "vp9",  "OMX.xring.video.decoder.vp9",
      DIJUN_BENCH_CODEC_VP9,  DIJUN_BENCH_CONT_IVF,    1080u, 1920u, 25u,  8u, 1152, 1088 },
    { "rp8f_av1_1440x810",     "rp8f_aimax_1440x810_av1.ivf",      "av1",  "OMX.dijun.video.decoder.av1",
      DIJUN_BENCH_CODEC_AV1,  DIJUN_BENCH_CONT_IVF,    1440u,  810u, 25u,  8u, 1536, 1472 },
    { "rp8f_av1_1080x1920",    "rp8f_portrait_1080x1920_av1.ivf",  "av1",  "OMX.dijun.video.decoder.av1",
      DIJUN_BENCH_CODEC_AV1,  DIJUN_BENCH_CONT_IVF,    1080u, 1920u, 25u,  8u, 1152, 1088 },
};

struct m4_rp8_ext_res {
    char     case_id[64];
    char     file_name[96];
    char     codec[16];
    char     path_kind[32];
    char     component_name[96];
    uint32_t width, height, bit_depth;
    int32_t  expected_bh_stride, bad_stride, bh_stride, bh_height, bh_format;
    uint64_t bh_modifier;
    uint32_t frames_rendered, frames_acquired, frames_analyzed;
    uint32_t async_err_count, gl_err_count, diag_fatal_errors;
    uint32_t omx_pool_bufs, omx_pool_consumers, omx_max_req_per_cons, omx_reconfig_count;
    uint64_t vpu_irq_delta;
    int      fd_delta;
    struct dijun_rp8_rgba_stride_metrics rgba;
    struct dijun_rp8_nv12_stride_metrics cpu;
    double   wall_ms;
    int      passed;
    char     fail_reason[256];
};

struct m4_oh_dec_q {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    const struct dijun_ohos_media_api *oh;
    uint32_t in_idx[128], in_h, in_t, in_c;
    OH_AVBuffer *in_buf[128];
    uint32_t out_idx[128], out_flags[128], out_h, out_t, out_c;
    int32_t  out_size[128];
    int64_t  out_pts[128];
    uint32_t surf_avail, err_cnt;
    int      has_err;
    int32_t  last_err;
};

static void m4_oh_on_err(OH_AVCodec *c, int32_t err, void *ud)
{
    (void)c;
    struct m4_oh_dec_q *q = (struct m4_oh_dec_q *)ud;
    pthread_mutex_lock(&q->mu);
    q->has_err = 1; q->last_err = err; q->err_cnt++;
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->mu);
}
static void m4_oh_on_sc(OH_AVCodec *c, OH_AVFormat *f, void *ud)
{ (void)c; (void)f; (void)ud; }
static void m4_oh_on_in(OH_AVCodec *c, uint32_t idx, OH_AVBuffer *b, void *ud)
{
    (void)c;
    struct m4_oh_dec_q *q = (struct m4_oh_dec_q *)ud;
    pthread_mutex_lock(&q->mu);
    if (q->in_c < 128u) {
        q->in_idx[q->in_t] = idx; q->in_buf[q->in_t] = b;
        q->in_t = (q->in_t + 1u) & 127u; q->in_c++;
    }
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->mu);
}
static void m4_oh_on_out(OH_AVCodec *c, uint32_t idx, OH_AVBuffer *b, void *ud)
{
    (void)c;
    struct m4_oh_dec_q *q = (struct m4_oh_dec_q *)ud;
    OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
    if (b && q->oh && q->oh->buf_get_attr) (void)q->oh->buf_get_attr(b, &a);
    pthread_mutex_lock(&q->mu);
    if (q->out_c < 128u) {
        q->out_idx[q->out_t] = idx; q->out_pts[q->out_t] = a.pts;
        q->out_flags[q->out_t] = a.flags; q->out_size[q->out_t] = a.size;
        q->out_t = (q->out_t + 1u) & 127u; q->out_c++;
    }
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->mu);
}
static void m4_oh_on_fa(void *ud)
{
    struct m4_oh_dec_q *q = (struct m4_oh_dec_q *)ud;
    pthread_mutex_lock(&q->mu);
    q->surf_avail++;
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->mu);
}

struct m4_rp8_omx_ctx {
    struct omx_sync_ctx base; /* MUST remain first member for omx_cb_ebd / omx_cb_fbd */
    uint32_t port1_chg_cnt;
    uint32_t port1_dis_cnt;
    uint32_t port1_en_cnt;
};

static OMX_U32 m4_rp8_omx_cb_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                                   OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct m4_rp8_omx_ctx *rc = (struct m4_rp8_omx_ctx *)pAppData;
    if (!rc) return OMX_ErrorNone;
    pthread_mutex_lock(&rc->base.mu);
    if (eEvent == OMX_EventCmdComplete) {
        if (nData1 == OMX_CommandStateSet) rc->base.cur_state = nData2;
        else if (nData1 == OMX_CommandPortDisable && nData2 == 1u) rc->port1_dis_cnt++;
        else if (nData1 == OMX_CommandPortEnable && nData2 == 1u) rc->port1_en_cnt++;
    } else if (eEvent == OMX_EventPortSettingsChanged && nData1 == 1u) {
        rc->port1_chg_cnt++;
    } else if (eEvent == OMX_EventError) {
        rc->base.has_err = 1;
        rc->base.err_code = nData1;
    }
    pthread_cond_broadcast(&rc->base.cv);
    pthread_mutex_unlock(&rc->base.mu);
    return OMX_ErrorNone;
}

static int m4_rp8_wait_counter(struct m4_rp8_omx_ctx *rc, const uint32_t *ctr,
                               uint32_t target, uint32_t timeout_ms)
{
    struct timespec ts;
    m4_make_rt_deadline(&ts, timeout_ms);
    pthread_mutex_lock(&rc->base.mu);
    while (*ctr < target && !rc->base.has_err) {
        if (pthread_cond_timedwait(&rc->base.cv, &rc->base.mu, &ts) == ETIMEDOUT) break;
    }
    int ok = (*ctr >= target && !rc->base.has_err) ? 0 : -1;
    pthread_mutex_unlock(&rc->base.mu);
    return ok;
}

static void *m4_rp8_pool_cs_create(void *uctx)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    return (oh && oh->cs_create) ? (void *)oh->cs_create() : NULL;
}

static void m4_rp8_pool_cs_set_def_size(void *uctx, void *cons, int32_t w, int32_t h)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (oh && oh->cs_set_def_size && cons) (void)oh->cs_set_def_size((OH_NativeImage *)cons, w, h);
}

static void m4_rp8_pool_cs_set_def_usage(void *uctx, void *cons, uint64_t usage)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (oh && oh->cs_set_def_usage && cons) (void)oh->cs_set_def_usage((OH_NativeImage *)cons, usage);
}

static void *m4_rp8_pool_ni_acquire_win(void *uctx, void *cons)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    return (oh && oh->ni_acquire_win && cons) ? (void *)oh->ni_acquire_win((OH_NativeImage *)cons) : NULL;
}

static void m4_rp8_pool_nw_config(void *uctx, void *win, int32_t w, int32_t h, uint64_t usage, int32_t fmt)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (oh && oh->nw_handle_opt && win) {
        (void)oh->nw_handle_opt((OHNativeWindow *)win, OH_NW_OP_SET_BUFFER_GEOMETRY, w, h);
        (void)oh->nw_handle_opt((OHNativeWindow *)win, OH_NW_OP_SET_USAGE, usage);
        (void)oh->nw_handle_opt((OHNativeWindow *)win, OH_NW_OP_SET_FORMAT, fmt);
    }
}

static int m4_rp8_pool_nw_request_buf(void *uctx, void *win, void **out_nwb, int *out_fence_fd)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (!oh || !oh->nw_request_buf || !win || !out_nwb || !out_fence_fd) return -1;
    OHNativeWindowBuffer *nbw = NULL;
    int rc = oh->nw_request_buf((OHNativeWindow *)win, &nbw, out_fence_fd);
    *out_nwb = (void *)nbw;
    return rc;
}

static const void *m4_rp8_pool_nw_get_buf_handle(void *uctx, void *nwb)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    return (oh && oh->nw_get_buf_handle && nwb)
               ? (const void *)oh->nw_get_buf_handle((OHNativeWindowBuffer *)nwb)
               : NULL;
}

static int m4_rp8_pool_bh_get_meta(void *uctx, const void *bh_p, struct dijun_rp8_omx_bh_meta *out)
{
    (void)uctx;
    const OH_BufferHandle *bh = (const OH_BufferHandle *)bh_p;
    if (!bh || !out) return -1;
    out->width  = bh->width;
    out->height = bh->height;
    out->stride = bh->stride;
    out->size   = bh->size;
    out->format = bh->format;
    return 0;
}

static void m4_rp8_pool_nw_abort_buf(void *uctx, void *win, void *nwb)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (oh && oh->nw_abort_buf && win && nwb) {
        (void)oh->nw_abort_buf((OHNativeWindow *)win, (OHNativeWindowBuffer *)nwb);
    }
}

static void m4_rp8_pool_ni_destroy(void *uctx, void **pcons)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (oh && oh->ni_destroy && pcons && *pcons) {
        OH_NativeImage *ni = (OH_NativeImage *)(*pcons);
        oh->ni_destroy(&ni);
        *pcons = (void *)ni;
    }
}

static void m4_rp8_pool_close_fence(void *uctx, int ffd)
{
    const struct dijun_ohos_media_api *oh = (const struct dijun_ohos_media_api *)uctx;
    if (ffd < 0) return;
    if (oh && oh->nf_close) oh->nf_close(ffd);
    else close(ffd);
}

static void m4_rp8_record_bh0(struct m4_rp8_ext_res *res, const OH_BufferHandle *bh0)
{
    if (!res || !bh0) return;
    res->bh_stride = bh0->stride;
    res->bh_height = bh0->height;
    res->bh_format = bh0->format;
    uint64_t mod = 0ULL;
    uint32_t hb = 0u;
    (void)dijun_bench_extract_bh_modifier(bh0, sizeof(*bh0), bh0->reserveFds,
                                          bh0->reserveInts, &mod, &hb);
    res->bh_modifier = mod;
}

static void m4_eval_rp8_ext_one(const struct m4_rp8_ext_spec *sp,
                                const struct bench_opts *opts,
                                const struct dijun_ohos_media_api *oh,
                                const struct omx_dl_api *omx,
                                const struct m4_egl_gles_api *g,
                                M4_EGLDisplay dpy, M4_GLuint prog, M4_GLuint vbo,
                                struct m4_rp8_ext_res *res)
{
    memset(res, 0, sizeof(*res));
    snprintf(res->case_id, sizeof(res->case_id), "%s", sp->case_id);
    snprintf(res->file_name, sizeof(res->file_name), "%s", sp->file_name);
    snprintf(res->codec, sizeof(res->codec), "%s", sp->codec_str);
    res->width = sp->width; res->height = sp->height; res->bit_depth = sp->bit_depth;
    res->expected_bh_stride = sp->exp_bh_stride; res->bad_stride = sp->bad_stride;
    uint64_t t0 = dijun_bench_now_ns();
    uint64_t irq0 = 0ULL, irq1 = 0ULL;
    (void)dijun_bench_read_vpu_irqs(&irq0, NULL);
    int fd0 = dijun_bench_count_open_fds();

    struct dijun_rp_diag_cursor dcur;
    dijun_rp_diag_cursor_begin(opts ? opts->diag_log_path : NULL, NULL, &dcur);

    char bs_path[512];
    snprintf(bs_path, sizeof(bs_path), "%s/%s",
             (opts && opts->streams_dir) ? opts->streams_dir : DEFAULT_STREAMS_DIR, sp->file_name);
    uint8_t *raw = NULL; size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    memset(&aus, 0, sizeof(aus));
    if (dijun_bench_read_entire_file(bs_path, &raw, &raw_len) != 0 || !raw || raw_len < 64u) {
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "stream_file_missing");
        goto done;
    }
    int prc = (sp->container == DIJUN_BENCH_CONT_IVF)
                  ? dijun_bench_parse_ivf(raw, raw_len, &aus)
                  : dijun_bench_parse_annexb(raw, raw_len, sp->bench_codec, sp->fps, &aus);
    if (prc != 0 || aus.count < 4u) {
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "parse_stream_failed");
        goto cleanup_bs;
    }
    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready || !g || !g->ready) {
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "ohos_or_egl_unavailable");
        goto cleanup_bs;
    }

    const uint32_t w = sp->width, h = sp->height;
    uint8_t *rgba_buf = (uint8_t *)calloc((size_t)w * (size_t)h * 4u, 1u);
    M4_GLuint fbo = 0u, fbo_tex = 0u, oes_tex = 0u;
    if (!rgba_buf) {
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "oom_rgba");
        goto cleanup_bs;
    }
    g->glGenTextures(1, &fbo_tex);
    g->glBindTexture(0x0DE1u, fbo_tex);
    g->glTexParameteri(0x0DE1u, 0x2801u, 0x2600);
    g->glTexParameteri(0x0DE1u, 0x2800u, 0x2600);
    g->glTexParameteri(0x0DE1u, 0x2802u, 0x812F);
    g->glTexParameteri(0x0DE1u, 0x2803u, 0x812F);
    g->glTexImage2D(0x0DE1u, 0, 0x1908, (M4_GLsizei)w, (M4_GLsizei)h, 0, 0x1908u, 0x1401u, NULL);
    g->glGenFramebuffers(1, &fbo);
    g->glBindFramebuffer(0x8D40u, fbo);
    g->glFramebufferTexture2D(0x8D40u, 0x8CE0u, 0x0DE1u, fbo_tex, 0);
    M4_GLenum fb_st = g->glCheckFramebufferStatus(0x8D40u);
    g->glBindFramebuffer(0x8D40u, 0u);
    if (fb_st != 0x8CD5u) {
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "fbo_incomplete");
        goto cleanup_gl;
    }
    g->glGenTextures(1, &oes_tex);

    const char *mime = codec_to_oh_mime(oh, sp->bench_codec);
    OH_AVCapability *hw_cap = (oh->get_cap_by_cat && mime)
                                  ? oh->get_cap_by_cat(mime, false, OH_AVCODEC_CAT_HARDWARE)
                                  : NULL;
    int use_oh = (hw_cap && oh->cap_is_hw && oh->cap_is_hw(hw_cap)) ? 1 : 0;
    int32_t nb_fmt = (sp->bit_depth == 10u) ? OH_NB_FMT_YCBCR_P010 : OH_NB_FMT_YCBCR_420_SP;
    uint64_t surf_usage = DIJUN_BENCH_USAGE_VIDEO_DECODER | DIJUN_BENCH_USAGE_HW_TEXTURE |
                          DIJUN_BENCH_USAGE_CPU_READ | DIJUN_BENCH_USAGE_MEM_DMA;
    int have_rgba = 0, have_cpu = 0;
    uint32_t gl_errs = 0u, egl_fails = 0u;

    if (use_oh) {
        snprintf(res->path_kind, sizeof(res->path_kind), "oh_avcodec_hw");
        const char *cname = oh->cap_get_name(hw_cap);
        snprintf(res->component_name, sizeof(res->component_name), "%s", cname ? cname : "");
        struct m4_oh_dec_q q;
        memset(&q, 0, sizeof(q));
        q.oh = oh;
        pthread_mutex_init(&q.mu, NULL);
        pthread_cond_init(&q.cv, NULL);
        OH_NativeImage *consumer = oh->cs_create();
        OH_AVCodec *dec = NULL;
        int dec_started = 0, lis_ok = 0;
        if (!consumer) { m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "cs_create_failed"); goto oh_clean; }
        if (oh->cs_set_def_size) (void)oh->cs_set_def_size(consumer, (int32_t)w, (int32_t)h);
        if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(consumer, surf_usage);
        if (oh->ni_set_listener) {
            OH_OnFrameAvailableListener l = { &q, m4_oh_on_fa };
            if (oh->ni_set_listener(consumer, l) == 0) lis_ok = 1;
        }
        OHNativeWindow *win = oh->ni_acquire_win(consumer);
        if (!win) { m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "ni_acquire_win_failed"); goto oh_clean; }
        if (oh->nw_handle_opt) {
            (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, (int32_t)w, (int32_t)h);
            (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, surf_usage);
            (void)oh->nw_handle_opt(win, OH_NW_OP_SET_FORMAT, nb_fmt);
        }
        dec = oh->vdec_create_by_name(cname);
        if (!dec) { m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "vdec_create_failed"); goto oh_clean; }
        OH_AVCodecCallback cb = { m4_oh_on_err, m4_oh_on_sc, m4_oh_on_in, m4_oh_on_out };
        if (oh->vdec_register_cb(dec, cb, &q) != OH_AV_ERR_OK) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "vdec_reg_cb_failed");
            goto oh_clean;
        }
        OH_AVFormat *fmt = oh->format_create();
        (void)oh->format_set_int(fmt, oh->key_width, (int32_t)w);
        (void)oh->format_set_int(fmt, oh->key_height, (int32_t)h);
        (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)sp->fps);
        if (sp->bit_depth == 8u) {
            (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_NV12);
        } else if (oh->key_native_buf_format) {
            (void)oh->format_set_int(fmt, oh->key_native_buf_format, OH_NB_FMT_YCBCR_P010);
        }
        OH_AVErrCode err = oh->vdec_configure(dec, fmt);
        oh->format_destroy(fmt);
        if (err != OH_AV_ERR_OK || oh->vdec_set_surface(dec, win) != OH_AV_ERR_OK) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "vdec_cfg_or_surf_failed");
            goto oh_clean;
        }
        if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
        if (oh->vdec_start(dec) != OH_AV_ERR_OK) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "vdec_start_failed");
            goto oh_clean;
        }
        dec_started = 1;
        size_t next_au = 0u;
        int eos_sent = 0, eos_recv = 0;
        uint64_t dl = dijun_bench_now_ns() + 15000000000ULL;
        while (!eos_recv && dijun_bench_now_ns() < dl) {
            uint32_t idx = 0u, fl = 0u; int32_t sz = 0; int64_t pts = 0; OH_AVBuffer *b = NULL;
            int gi = 0, go = 0;
            pthread_mutex_lock(&q.mu);
            if (q.has_err) { pthread_mutex_unlock(&q.mu); break; }
            if (q.out_c > 0u) {
                idx = q.out_idx[q.out_h]; pts = q.out_pts[q.out_h];
                fl = q.out_flags[q.out_h]; sz = q.out_size[q.out_h];
                q.out_h = (q.out_h + 1u) & 127u; q.out_c--; go = 1;
            } else if (q.in_c > 0u && !eos_sent) {
                idx = q.in_idx[q.in_h]; b = q.in_buf[q.in_h];
                q.in_h = (q.in_h + 1u) & 127u; q.in_c--; gi = 1;
            } else {
                struct timespec ts; m4_make_rt_deadline(&ts, 15u);
                (void)pthread_cond_timedwait(&q.cv, &q.mu, &ts);
            }
            pthread_mutex_unlock(&q.mu);
            if (gi) {
                if (next_au < aus.count) {
                    const struct dijun_au_slice *au = &aus.items[next_au];
                    uint8_t *dst = oh->buf_get_addr(b);
                    int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(b) : (int32_t)au->length;
                    if (dst && cap_b >= (int32_t)au->length) {
                        memcpy(dst, raw + au->offset, au->length);
                        int64_t fpts = (int64_t)((next_au * 1000000ULL + sp->fps / 2u) / sp->fps);
                        OH_AVCodecBufferAttr a = { fpts, (int32_t)au->length, 0,
                            au->is_keyframe ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u };
                        (void)oh->buf_set_attr(b, &a);
                        (void)oh->vdec_push_in_buf(dec, idx);
                        next_au++;
                    } else {
                        char m[64];
                        snprintf(m, sizeof(m), "oh_in_buf_too_small(%d<%zu)", cap_b, au->length);
                        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
                        break;
                    }
                } else {
                    OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
                    (void)oh->buf_set_attr(b, &a);
                    (void)oh->vdec_push_in_buf(dec, idx);
                    eos_sent = 1;
                }
            }
            if (go) {
                int is_eos = (fl & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
                if (!is_eos && dijun_bench_classify_oh_dec_output(fl, OH_AVCODEC_BUFFER_FLAGS_EOS, sz) == DIJUN_OH_OUT_FRAME) {
                    if (oh->vdec_render_out_buf(dec, idx) == OH_AV_ERR_OK) {
                        res->frames_rendered++;
                        OHNativeWindowBuffer *nwb = NULL; int ffd = -1;
                        uint64_t adl = dijun_bench_now_ns() + 500000000ULL;
                        while (dijun_bench_now_ns() < adl) {
                            if (oh->ni_acquire_buf(consumer, &nwb, &ffd) == 0 && nwb) break;
                            if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); ffd = -1; }
                            if (lis_ok) {
                                pthread_mutex_lock(&q.mu);
                                if (q.surf_avail > 0u) q.surf_avail--;
                                else { struct timespec ts; m4_make_rt_deadline(&ts, 15u); (void)pthread_cond_timedwait(&q.cv, &q.mu, &ts); }
                                pthread_mutex_unlock(&q.mu);
                            } else { struct timespec sl = { 0, 2000000L }; (void)nanosleep(&sl, NULL); }
                        }
                        if (nwb) {
                            res->frames_acquired++;
                            if (ffd >= 0) {
                                if (oh->nf_wait) (void)oh->nf_wait(ffd, 1000u);
                                if (oh->nf_close) oh->nf_close(ffd); else close(ffd);
                            }
                            const OH_BufferHandle *bh = oh->nw_get_buf_handle ? oh->nw_get_buf_handle(nwb) : NULL;
                            OH_NativeBuffer *nb = NULL;
                            if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(nwb, &nb) == 0 && nb && !bh && oh->nb_get_buf_handle) {
                                bh = oh->nb_get_buf_handle(nb);
                            }
                            if (bh) {
                                m4_rp8_record_bh0(res, bh);
                            }
                            uint32_t fi = res->frames_acquired - 1u;
                            uint32_t dfi = (sp->fps > 0u && pts >= 0)
                                               ? (uint32_t)((pts * (int64_t)sp->fps + 500000LL) / 1000000LL) : fi;
                            if (bh && (fi == 0u || (fi % 3u) == 0u || res->frames_acquired == aus.count)) {
                                if (m4_gl_sample_nwb_oes(g, dpy, prog, vbo, fbo, oes_tex, nwb, bh, w, h, rgba_buf, &gl_errs, &egl_fails) == 0) {
                                    struct dijun_rp8_rgba_stride_metrics rm;
                                    if (dijun_rp8_analyze_rgba_stride(rgba_buf, w, h, w * 4u, 0, dfi, &rm) == 0 && rm.valid) {
                                        m4_merge_rgba_worst(&res->rgba, &have_rgba, &rm);
                                        res->frames_analyzed++;
                                    }
                                }
                                if (nb && oh->nb_map) {
                                    uint32_t sb = (bh->stride > 0) ? (uint32_t)bh->stride : w * (sp->bit_depth == 10u ? 2u : 1u);
                                    uint32_t sh = (bh->height > 0) ? (uint32_t)bh->height : h;
                                    size_t mlen = (bh->size > 0) ? (size_t)bh->size : ((size_t)sb * sh * 3u / 2u);
                                    void *va = NULL;
                                    if (oh->nb_map(nb, &va) == 0 && va) {
                                        struct dijun_bench_lb_read_sync_guard rsg;
                                        dijun_bench_lb_read_sync_begin_fd(&rsg, NULL, bh->fd);
                                        struct dijun_rp8_nv12_stride_metrics cm;
                                        int arc = (sp->bit_depth == 10u)
                                                      ? m4_analyze_p010_cpu_stride((const uint8_t *)va, mlen, w, h, sb, sh, &cm)
                                                      : dijun_rp8_analyze_nv12_cpu_stride((const uint8_t *)va, mlen, w, h, sb, sh, &cm);
                                        if (arc == 0 && cm.valid) m4_merge_cpu_worst(&res->cpu, &have_cpu, &cm);
                                        dijun_bench_lb_read_sync_end(&rsg);
                                        if (oh->nb_unmap) (void)oh->nb_unmap(nb);
                                    }
                                }
                            }
                            (void)oh->ni_release_buf(consumer, nwb, -1);
                        }
                    }
                } else {
                    (void)oh->vdec_free_out_buf(dec, idx);
                }
                if (is_eos) eos_recv = 1;
            }
        }
        pthread_mutex_lock(&q.mu);
        res->async_err_count = q.err_cnt;
        pthread_mutex_unlock(&q.mu);
oh_clean:
        if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
        if (dec && oh->vdec_destroy) (void)oh->vdec_destroy(dec);
        if (consumer) {
            for (int k = 0; k < 32; k++) {
                OHNativeWindowBuffer *nwb = NULL; int ffd = -1;
                if (oh->ni_acquire_buf(consumer, &nwb, &ffd) != 0 || !nwb) {
                    if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
                    break;
                }
                if (ffd >= 0) { if (oh->nf_close) oh->nf_close(ffd); else close(ffd); }
                (void)oh->ni_release_buf(consumer, nwb, -1);
            }
            if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
            oh->ni_destroy(&consumer);
        }
        pthread_cond_destroy(&q.cv);
        pthread_mutex_destroy(&q.mu);
    } else if (omx && omx->loaded) {
        /* Real HW OMX VP9/AV1 ext_pool backed by real dijun_buffer_vdi OH_ConsumerSurface handles.
         * OHOS OH_ConsumerSurface default queueSize is 3 (no public C SetQueueSize API), so cap
         * nw_request_buf() to strictly <= 3 per consumer (eliminating ~3,000ms blocking timeouts)
         * and pool across up to DIJUN_RP8_OMX_MAX_CONS (12) consumers / MAX_BUFS (32) slots so
         * PortSettingsChanged(1) headroom_expand (VP9=17, AV1=18, up to 32) expands cleanly. */
        snprintf(res->path_kind, sizeof(res->path_kind), "omx_hw_real_buffer_vdi");
        snprintf(res->component_name, sizeof(res->component_name), "%s", sp->omx_comp);
        static const struct dijun_rp8_omx_pool_ops k_pool_ops = {
            m4_rp8_pool_cs_create,
            m4_rp8_pool_cs_set_def_size,
            m4_rp8_pool_cs_set_def_usage,
            m4_rp8_pool_ni_acquire_win,
            m4_rp8_pool_nw_config,
            m4_rp8_pool_nw_request_buf,
            m4_rp8_pool_nw_get_buf_handle,
            m4_rp8_pool_bh_get_meta,
            m4_rp8_pool_nw_abort_buf,
            m4_rp8_pool_ni_destroy,
            m4_rp8_pool_close_fence,
        };
        struct dijun_rp8_omx_pool pool;
        dijun_rp8_omx_pool_init(&pool);
        OMX_BUFFERHEADERTYPE *in_hdrs[4] = { NULL, NULL, NULL, NULL };
        OMX_BUFFERHEADERTYPE *out_hdrs[DIJUN_RP8_OMX_MAX_BUFS];
        memset(out_hdrs, 0, sizeof(out_hdrs));
        struct m4_rp8_omx_ctx rctx;
        memset(&rctx, 0, sizeof(rctx));
        pthread_mutex_init(&rctx.base.mu, NULL);
        pthread_cond_init(&rctx.base.cv, NULL);
        rctx.base.cur_state = OMX_StateLoaded;
        OMX_HANDLETYPE hcomp = NULL;
        OMX_COMPONENTTYPE *comp = NULL;
        uint32_t pool_w = w;
        uint32_t pool_h = h;
        int32_t  pool_fmt = nb_fmt;
        uint32_t nbuf = dijun_rp8_omx_pool_grow(&pool, &k_pool_ops, (void *)oh,
                                                12u, pool_w, pool_h, surf_usage, pool_fmt);
        res->omx_pool_bufs = pool.nbuf;
        res->omx_pool_consumers = pool.ncons;
        res->omx_max_req_per_cons = pool.max_req_per_cons;
        if (pool.ncons == 0u) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "cs_create_failed");
            goto omx_clean;
        }
        if (nbuf < 10u) {
            char m[48];
            snprintf(m, sizeof(m), "nw_request_buf_lt10(%u)", nbuf);
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
            goto omx_clean;
        }
        const OH_BufferHandle *bh0 = (const OH_BufferHandle *)pool.bhs[0];
        m4_rp8_record_bh0(res, bh0);
        OMX_CALLBACKTYPE cbs = { m4_rp8_omx_cb_event, omx_cb_ebd, omx_cb_fbd };
        if (omx->get_handle(&hcomp, (OMX_STRING)sp->omx_comp, &rctx, &cbs) != OMX_ErrorNone || !hcomp) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "omx_get_handle_failed");
            goto omx_clean;
        }
        comp = (OMX_COMPONENTTYPE *)hcomp;
        OMX_EXT_USE_BUFFER_TYPE ubt = { (OMX_U32)sizeof(ubt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        (void)comp->SetParameter(hcomp, OMX_IndexExtUseBufferType, &ubt);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = (OMX_U32)sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = w; pd.video.nFrameHeight = h;
            pd.video.xFramerate = sp->fps << 16;
            pd.nBufferCountActual = (pidx == 0u) ? 4u : nbuf;
            if (pidx == 1u) {
                pd.video.eColorFormat = (OMX_U32)pool_fmt;
                pd.video.nStride = bh0->stride;
                pd.video.nSliceHeight = (OMX_U32)bh0->height;
            }
            (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
        }
        (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
        int ok_a = 1;
        for (uint32_t i = 0u; i < 4u; i++) {
            if (comp->AllocateBuffer(hcomp, &in_hdrs[i], 0u, NULL, 1048576u) != OMX_ErrorNone) ok_a = 0;
        }
        for (uint32_t i = 0u; i < nbuf; i++) {
            const OH_BufferHandle *bhi = (const OH_BufferHandle *)pool.bhs[i];
            OMX_U32 bh_tot = (OMX_U32)(sizeof(OH_BufferHandle) +
                                       ((size_t)bhi->reserveFds + (size_t)bhi->reserveInts) * 4u);
            /* MUST pass NULL for pAppPrivate (libomx_core_vpu treats non-NULL as int32_t* fd) */
            if (comp->UseBuffer(hcomp, &out_hdrs[i], 1u, NULL, bh_tot,
                                (OMX_U8 *)(uintptr_t)bhi) != OMX_ErrorNone) ok_a = 0;
        }
        if (!ok_a || omx_wait_state(&rctx.base, OMX_StateIdle, 5000u) != 0) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "omx_idle_failed");
            goto omx_clean;
        }
        (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        if (omx_wait_state(&rctx.base, OMX_StateExecuting, 5000u) != 0) {
            m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "omx_exec_failed");
            goto omx_clean;
        }
        pthread_mutex_lock(&rctx.base.mu);
        for (uint32_t i = 0u; i < 4u; i++) rctx.base.in_free[rctx.base.in_free_cnt++] = in_hdrs[i];
        pthread_mutex_unlock(&rctx.base.mu);
        uint8_t out_in_flight[DIJUN_RP8_OMX_MAX_BUFS];
        memset(out_in_flight, 0, sizeof(out_in_flight));
        uint32_t out_in_flight_cnt = 0u;
        for (uint32_t i = 0u; i < nbuf; i++) {
            if (comp->FillThisBuffer(hcomp, out_hdrs[i]) == OMX_ErrorNone) {
                out_in_flight[i] = 1u;
                out_in_flight_cnt++;
            }
        }

        size_t next_au = 0u; int eos_sent = 0;
        uint32_t handled_chg = 0u;
        uint64_t dl = dijun_bench_now_ns() + 15000000000ULL;
        while (dijun_bench_now_ns() < dl) {
            OMX_BUFFERHEADERTYPE *inb = NULL, *outb = NULL;
            int do_reconfig = 0;
            pthread_mutex_lock(&rctx.base.mu);
            if (rctx.port1_chg_cnt > handled_chg) {
                handled_chg = rctx.port1_chg_cnt;
                do_reconfig = 1;
            } else if (rctx.base.out_ready_cnt > 0u) {
                outb = rctx.base.out_ready[0];
                memmove(&rctx.base.out_ready[0], &rctx.base.out_ready[1], (--rctx.base.out_ready_cnt) * sizeof(outb));
            } else if (rctx.base.in_free_cnt > 0u && !eos_sent) {
                inb = rctx.base.in_free[0];
                memmove(&rctx.base.in_free[0], &rctx.base.in_free[1], (--rctx.base.in_free_cnt) * sizeof(inb));
            } else if (rctx.base.eos_seen || rctx.base.has_err || (eos_sent && res->frames_acquired >= aus.count)) {
                pthread_mutex_unlock(&rctx.base.mu);
                break;
            } else {
                struct timespec ts; m4_make_rt_deadline(&ts, 15u);
                (void)pthread_cond_timedwait(&rctx.base.cv, &rctx.base.mu, &ts);
            }
            pthread_mutex_unlock(&rctx.base.mu);
            if (do_reconfig) {
                res->omx_reconfig_count++;
                pthread_mutex_lock(&rctx.base.mu);
                uint32_t dis_tgt = rctx.port1_dis_cnt + 1u;
                uint32_t en_tgt  = rctx.port1_en_cnt + 1u;
                pthread_mutex_unlock(&rctx.base.mu);
                (void)comp->SendCommand(hcomp, OMX_CommandPortDisable, 1u, NULL);
                /* Allow async OMX worker to return flushed in-flight Port 1 headers via
                 * FillBufferDone before calling FreeBuffer (eliminates worker/FreeBuffer race). */
                if (out_in_flight_cnt > 0u) {
                    struct timespec fts;
                    m4_make_rt_deadline(&fts, 100u);
                    pthread_mutex_lock(&rctx.base.mu);
                    while (rctx.base.out_ready_cnt < out_in_flight_cnt &&
                           rctx.port1_dis_cnt < dis_tgt &&
                           !rctx.base.has_err) {
                        if (pthread_cond_timedwait(&rctx.base.cv, &rctx.base.mu, &fts) == ETIMEDOUT) break;
                    }
                    pthread_mutex_unlock(&rctx.base.mu);
                }
                for (uint32_t i = 0u; i < DIJUN_RP8_OMX_MAX_BUFS; i++) {
                    if (out_hdrs[i]) {
                        (void)comp->FreeBuffer(hcomp, 1u, out_hdrs[i]);
                        out_hdrs[i] = NULL;
                    }
                }
                memset(out_in_flight, 0, sizeof(out_in_flight));
                out_in_flight_cnt = 0u;
                if (m4_rp8_wait_counter(&rctx, &rctx.port1_dis_cnt, dis_tgt, 2000u) != 0) {
                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "omx_port1_disable_timeout");
                    break;
                }
                pthread_mutex_lock(&rctx.base.mu);
                rctx.base.out_ready_cnt = 0u;
                pthread_mutex_unlock(&rctx.base.mu);
                memset(&pd, 0, sizeof(pd));
                pd.nSize = (OMX_U32)sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
                OMX_U32 gp_rc = comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
                if (gp_rc != OMX_ErrorNone) {
                    char m[64];
                    snprintf(m, sizeof(m), "omx_port1_getparam_failed(0x%08x)", gp_rc);
                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
                    break;
                }

                if (pd.nBufferCountMin > DIJUN_RP8_OMX_MAX_BUFS) {
                    char m[64];
                    snprintf(m, sizeof(m), "omx_port1_min_gt_max(%u>%u)",
                             pd.nBufferCountMin, DIJUN_RP8_OMX_MAX_BUFS);
                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
                    break;
                }
                uint32_t req_cnt = (pd.nBufferCountActual >= pd.nBufferCountMin)
                                       ? pd.nBufferCountActual : pd.nBufferCountMin;
                if (req_cnt == 0u) req_cnt = nbuf;
                if (req_cnt > DIJUN_RP8_OMX_MAX_BUFS) req_cnt = DIJUN_RP8_OMX_MAX_BUFS;

                uint32_t req_w = (pd.video.nFrameWidth >= 16u && pd.video.nFrameWidth <= 8192u)
                                     ? pd.video.nFrameWidth : w;
                uint32_t req_h = (pd.video.nFrameHeight >= 16u && pd.video.nFrameHeight <= 8192u)
                                     ? pd.video.nFrameHeight : h;
                int32_t eff_fmt = pool_fmt;
                if (pd.video.eColorFormat == (OMX_U32)OH_NB_FMT_YCBCR_P010 ||
                    pd.video.eColorFormat == (OMX_U32)OH_NB_FMT_YCRCB_P010 ||
                    pd.video.eColorFormat == (OMX_U32)OH_NB_FMT_YCBCR_420_SP ||
                    pd.video.eColorFormat == (OMX_U32)OH_NB_FMT_YCRCB_420_SP) {
                    eff_fmt = (int32_t)pd.video.eColorFormat;
                }
                uint32_t eff_bd = (eff_fmt == OH_NB_FMT_YCBCR_P010 || eff_fmt == OH_NB_FMT_YCRCB_P010)
                                      ? 10u : sp->bit_depth;
                uint32_t min_sb = (pd.video.nStride > 0) ? (uint32_t)pd.video.nStride : 0u;
                uint32_t req_sh = pd.video.nSliceHeight;
                uint32_t req_sz = pd.nBufferSize;
                int compat = dijun_rp8_omx_pool_is_compat(&pool, &k_pool_ops, (void *)oh,
                                                          req_w, req_h, h, min_sb, req_sh,
                                                          req_sz, eff_fmt, eff_bd);
                if (compat) {
                    if (req_cnt > pool.nbuf) {
                        nbuf = dijun_rp8_omx_pool_grow(&pool, &k_pool_ops, (void *)oh,
                                                       req_cnt, pool_w, pool_h, surf_usage, pool_fmt);
                    }
                    compat = dijun_rp8_omx_pool_is_compat(&pool, &k_pool_ops, (void *)oh,
                                                          req_w, req_h, h, min_sb, req_sh,
                                                          req_sz, eff_fmt, eff_bd);
                }
                if (!compat) {
                    dijun_rp8_omx_pool_cleanup(&pool, &k_pool_ops, (void *)oh);
                    pool_w = (req_w < w) ? w : req_w;
                    pool_h = (req_sh > req_h && req_sh <= 8192u) ? req_sh : req_h;
                    if (pool_h < h) pool_h = h;
                    pool_fmt = eff_fmt;
                    nbuf = dijun_rp8_omx_pool_grow(&pool, &k_pool_ops, (void *)oh,
                                                   req_cnt, pool_w, pool_h, surf_usage, pool_fmt);
                }
                res->omx_pool_bufs = pool.nbuf;
                res->omx_pool_consumers = pool.ncons;
                if (pool.max_req_per_cons > res->omx_max_req_per_cons) {
                    res->omx_max_req_per_cons = pool.max_req_per_cons;
                }
                if (nbuf == 0u || nbuf < pd.nBufferCountMin) {
                    char m[64];
                    snprintf(m, sizeof(m), "omx_port1_expand_short(%u<%u)", nbuf, pd.nBufferCountMin);
                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
                    break;
                }
                if (!dijun_rp8_omx_pool_is_compat(&pool, &k_pool_ops, (void *)oh,
                                                  req_w, req_h, h, min_sb, req_sh,
                                                  req_sz, eff_fmt, eff_bd)) {
                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "omx_port1_pool_incompat");
                    break;
                }
                bh0 = (const OH_BufferHandle *)pool.bhs[0];
                m4_rp8_record_bh0(res, bh0);
                pd.nBufferCountActual = nbuf;
                pd.video.eColorFormat = (OMX_U32)pool_fmt;
                if (bh0->stride > pd.video.nStride) pd.video.nStride = bh0->stride;
                if (bh0->height > 0 && (OMX_U32)bh0->height > pd.video.nSliceHeight) {
                    pd.video.nSliceHeight = (OMX_U32)bh0->height;
                }
                (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
                (void)comp->SendCommand(hcomp, OMX_CommandPortEnable, 1u, NULL);
                int ok_re = 1;
                for (uint32_t i = 0u; i < nbuf; i++) {
                    const OH_BufferHandle *bhi = (const OH_BufferHandle *)pool.bhs[i];
                    OMX_U32 bh_tot = (OMX_U32)(sizeof(OH_BufferHandle) +
                                               ((size_t)bhi->reserveFds + (size_t)bhi->reserveInts) * 4u);
                    if (comp->UseBuffer(hcomp, &out_hdrs[i], 1u, NULL, bh_tot,
                                        (OMX_U8 *)(uintptr_t)bhi) != OMX_ErrorNone) ok_re = 0;
                }
                if (!ok_re || m4_rp8_wait_counter(&rctx, &rctx.port1_en_cnt, en_tgt, 2000u) != 0) {
                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "omx_port1_enable_timeout");
                    break;
                }
                for (uint32_t i = 0u; i < nbuf; i++) {
                    if (comp->FillThisBuffer(hcomp, out_hdrs[i]) == OMX_ErrorNone) {
                        out_in_flight[i] = 1u;
                        out_in_flight_cnt++;
                    }
                }
                continue;
            }
            if (inb) {
                if (next_au < aus.count) {
                    const struct dijun_au_slice *au = &aus.items[next_au];
                    if (au->length <= inb->nAllocLen) {
                        memcpy(inb->pBuffer, raw + au->offset, au->length);
                        inb->nOffset = 0u; inb->nFilledLen = (OMX_U32)au->length;
                        inb->nTimeStamp = (OMX_TICKS)((next_au * 1000000ULL + sp->fps / 2u) / sp->fps);
                        inb->nFlags = au->is_keyframe ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
                        (void)comp->EmptyThisBuffer(hcomp, inb);
                        next_au++;
                    } else {
                        char m[64];
                        snprintf(m, sizeof(m), "omx_in_buf_too_small(%u<%zu)", inb->nAllocLen, au->length);
                        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
                        break;
                    }
                } else {
                    inb->nOffset = 0u; inb->nFilledLen = 0u; inb->nFlags = OMX_BUFFERFLAG_EOS;
                    (void)comp->EmptyThisBuffer(hcomp, inb);
                    eos_sent = 1;
                }
            }
            if (outb) {
                uint32_t si = 0u;
                int found_slot = 0;
                for (uint32_t k = 0u; k < nbuf; k++) {
                    if (out_hdrs[k] == outb) { si = k; found_slot = 1; break; }
                }
                if (found_slot && out_in_flight[si]) {
                    out_in_flight[si] = 0u;
                    if (out_in_flight_cnt > 0u) out_in_flight_cnt--;
                    if (outb->nFilledLen > 0u) {
                        res->frames_rendered++;
                        res->frames_acquired++;
                        uint32_t fi = res->frames_acquired - 1u;
                        uint32_t dfi = (sp->fps > 0u && outb->nTimeStamp >= 0)
                                           ? (uint32_t)((outb->nTimeStamp * (int64_t)sp->fps + 500000LL) / 1000000LL) : fi;
                        if (fi == 0u || (fi % 3u) == 0u || res->frames_acquired == aus.count) {
                            OHNativeWindowBuffer *nwb_s = (OHNativeWindowBuffer *)pool.nwbs[si];
                            const OH_BufferHandle *bh_s = (const OH_BufferHandle *)pool.bhs[si];
                            if (m4_gl_sample_nwb_oes(g, dpy, prog, vbo, fbo, oes_tex, nwb_s, bh_s,
                                                     w, h, rgba_buf, &gl_errs, &egl_fails) == 0) {
                                struct dijun_rp8_rgba_stride_metrics rm;
                                if (dijun_rp8_analyze_rgba_stride(rgba_buf, w, h, w * 4u, 0, dfi, &rm) == 0 && rm.valid) {
                                    m4_merge_rgba_worst(&res->rgba, &have_rgba, &rm);
                                    res->frames_analyzed++;
                                }
                            }
                            OH_NativeBuffer *nb = NULL;
                            if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(nwb_s, &nb) == 0 && nb && oh->nb_map) {
                                uint32_t sb = (bh_s->stride > 0) ? (uint32_t)bh_s->stride
                                                                 : (w * (sp->bit_depth == 10u ? 2u : 1u));
                                uint32_t sh = (bh_s->height > 0) ? (uint32_t)bh_s->height : h;
                                size_t mlen = (bh_s->size > 0) ? (size_t)bh_s->size
                                                               : ((size_t)sb * sh * 3u / 2u);
                                OMX_PARAM_PORTDEFINITIONTYPE pd_cur;
                                memset(&pd_cur, 0, sizeof(pd_cur));
                                pd_cur.nSize = (OMX_U32)sizeof(pd_cur);
                                pd_cur.nVersion = 0x01010002u;
                                pd_cur.nPortIndex = 1u;
                                if (comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd_cur) == OMX_ErrorNone &&
                                    pd_cur.video.nSliceHeight != h) {
                                    char sm[64];
                                    snprintf(sm, sizeof(sm), "omx_slice_h_not_compact(got=%u,exp=%u)",
                                             (unsigned int)pd_cur.video.nSliceHeight, h);
                                    m4_append_reason(res->fail_reason, sizeof(res->fail_reason), sm);
                                }
                                void *va = NULL;
                                if (oh->nb_map(nb, &va) == 0 && va) {
                                    struct dijun_bench_lb_read_sync_guard rsg;
                                    dijun_bench_lb_read_sync_begin_fd(&rsg, NULL, bh_s->fd);
                                    struct dijun_rp8_nv12_stride_metrics cm;
                                    int arc = (sp->bit_depth == 10u)
                                                  ? m4_analyze_p010_cpu_stride((const uint8_t *)va, mlen, w, h, sb, sh, &cm)
                                                  : dijun_rp8_analyze_nv12_cpu_stride((const uint8_t *)va, mlen, w, h, sb, sh, &cm);
                                    if (arc == 0 && cm.valid) {
                                        m4_merge_cpu_worst(&res->cpu, &have_cpu, &cm);
                                    }
                                    dijun_bench_lb_read_sync_end(&rsg);
                                    if (oh->nb_unmap) (void)oh->nb_unmap(nb);
                                }
                            }
                        }
                    }
                    if (!(outb->nFlags & OMX_BUFFERFLAG_EOS)) {
                        outb->nFilledLen = 0u; outb->nFlags = 0u;
                        if (comp->FillThisBuffer(hcomp, outb) == OMX_ErrorNone) {
                            out_in_flight[si] = 1u;
                            out_in_flight_cnt++;
                        }
                    }
                }
            }
        }
        pthread_mutex_lock(&rctx.base.mu);
        if (rctx.base.has_err) res->async_err_count++;
        pthread_mutex_unlock(&rctx.base.mu);
omx_clean:
        if (comp && hcomp) {
            (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
            (void)omx_wait_state(&rctx.base, OMX_StateIdle, 2000u);
            (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            for (uint32_t i = 0u; i < 4u; i++) if (in_hdrs[i]) (void)comp->FreeBuffer(hcomp, 0u, in_hdrs[i]);
            for (uint32_t i = 0u; i < DIJUN_RP8_OMX_MAX_BUFS; i++) {
                if (out_hdrs[i]) (void)comp->FreeBuffer(hcomp, 1u, out_hdrs[i]);
            }
            (void)omx_wait_state(&rctx.base, OMX_StateLoaded, 2000u);
            (void)omx->free_handle(hcomp);
        }
        dijun_rp8_omx_pool_cleanup(&pool, &k_pool_ops, (void *)oh);
        pthread_cond_destroy(&rctx.base.cv);
        pthread_mutex_destroy(&rctx.base.mu);
    } else {
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), "no_hw_oh_or_omx_decoder");
    }

    res->gl_err_count = gl_errs + egl_fails;

cleanup_gl:
    if (oes_tex) g->glDeleteTextures(1, &oes_tex);
    if (fbo) g->glDeleteFramebuffers(1, &fbo);
    if (fbo_tex) g->glDeleteTextures(1, &fbo_tex);
    free(rgba_buf);
cleanup_bs:
    dijun_bench_free_au_list(&aus);
    free(raw);
done:
    res->wall_ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
    (void)dijun_bench_read_vpu_irqs(&irq1, NULL);
    res->vpu_irq_delta = (irq1 >= irq0) ? (irq1 - irq0) : 0ULL;
    struct dijun_rp_seek_diag_audit sdiag;
    dijun_rp_diag_cursor_finish_seek(&dcur, &sdiag);
    res->diag_fatal_errors = sdiag.readable ? sdiag.fatal_error_total : 0u;
    int fd1 = dijun_bench_count_open_fds();
    res->fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    if (res->fd_delta != 0) {
        char m[48]; snprintf(m, sizeof(m), "fd_leak(%d)", res->fd_delta);
        m4_append_reason(res->fail_reason, sizeof(res->fail_reason), m);
    }
    if (res->fail_reason[0] == '\0') {
        struct dijun_rp8_stride_gate_input gin;
        memset(&gin, 0, sizeof(gin));
        gin.width = sp->width; gin.height = sp->height;
        gin.expected_bh_stride = sp->exp_bh_stride; gin.bad_align64_stride = sp->bad_stride;
        gin.actual_bh_stride = res->bh_stride;
        gin.actual_bh_height = res->bh_height;
        if (sp->bit_depth == 10u) {
            /* dijun_rp8_eval_stride_subcase() only checks 8-bit NV12/NV21 (24/25); validate P010 (35/36)
             * explicitly here while keeping res->bh_format intact for stdout/JSON reporting. */
            if (res->bh_format != OH_NB_FMT_YCBCR_P010 && res->bh_format != OH_NB_FMT_YCRCB_P010) {
                char fm[48];
                snprintf(fm, sizeof(fm), "bh_fmt_not_p010(%d)", res->bh_format);
                m4_append_reason(res->fail_reason, sizeof(res->fail_reason), fm);
            }
            gin.actual_bh_format = OH_NB_FMT_YCBCR_420_SP;
        } else {
            gin.actual_bh_format = res->bh_format;
        }
        gin.actual_bh_modifier = res->bh_modifier;
        gin.frames_rendered = res->frames_rendered; gin.frames_analyzed = res->frames_analyzed;
        gin.async_err_count = res->async_err_count; gin.gl_err_count = res->gl_err_count;
        gin.vpu_irq_delta = res->vpu_irq_delta; gin.diag_fatal_errors = res->diag_fatal_errors;
        gin.strict_hw = (opts && opts->strict_hw) ? 1 : 0;
        gin.rgba = res->rgba; gin.cpu_nv12 = res->cpu;
        (void)dijun_rp8_eval_stride_subcase(&gin, res->fail_reason, sizeof(res->fail_reason));
    }
    res->passed = (res->fail_reason[0] == '\0') ? 1 : 0;
    printf("[RP8-EXT] %-22s %-4s %ux%u %ub path=%-22s stride=%d(exp=%d) corr=%.4f "
           "drift_gl=%d drift_y=%d drift_uv=%d bot15_g=%.3f%% irq=%llu fd=%+d %s %s\n",
           res->case_id, res->codec, res->width, res->height, res->bit_depth,
           res->path_kind[0] ? res->path_kind : "none",
           res->bh_stride, res->expected_bh_stride, res->rgba.corr_full,
           res->rgba.max_row_drift_px, res->cpu.y_max_row_drift_px, res->cpu.uv_max_row_drift_px,
           res->rgba.bot15_green_pct, (unsigned long long)res->vpu_irq_delta, res->fd_delta,
           res->passed ? "PASS" : "FAIL", res->fail_reason);
}

static uint32_t m4_count_matching_rp8_ext(const struct bench_opts *opts)
{
    uint32_t m = 0u;
    for (size_t i = 0u; i < 8u; i++) {
        if (case_matches_filter(opts, g_rp8_ext_specs[i].case_id)) m++;
    }
    return m;
}

static int m4_should_run_rp8_ext(const struct bench_opts *opts)
{
    if (!opts) return 0;
    if (opts->case_filter && opts->case_filter[0]) {
        /* Never run (and fail with cnt==0) when --case targets legacy rp1..rp8b only! */
        return (m4_count_matching_rp8_ext(opts) > 0u) ? 1 : 0;
    }
    if (opts->run_rp8_ext) return 1;
    const char *sdir = opts->streams_dir ? opts->streams_dir : DEFAULT_STREAMS_DIR;
    for (size_t i = 0u; i < 8u; i++) {
        char p[512];
        struct stat st;
        snprintf(p, sizeof(p), "%s/%s", sdir, g_rp8_ext_specs[i].file_name);
        if (stat(p, &st) == 0 && st.st_size > 64) return 1;
    }
    return 0;
}

static void m4_write_rp8_ext_json_array(FILE *fp, const struct m4_rp8_ext_res *arr, uint32_t cnt)
{
    fprintf(fp, "[\n");
    for (uint32_t i = 0u; i < cnt; i++) {
        const struct m4_rp8_ext_res *r = &arr[i];
        fprintf(fp, "    {\"case_id\": "); m4_json_escape(fp, r->case_id);
        fprintf(fp, ", \"file_name\": "); m4_json_escape(fp, r->file_name);
        fprintf(fp, ", \"codec\": "); m4_json_escape(fp, r->codec);
        fprintf(fp, ", \"path\": "); m4_json_escape(fp, r->path_kind);
        fprintf(fp, ", \"component_name\": "); m4_json_escape(fp, r->component_name);
        fprintf(fp, ", \"width\": %u, \"height\": %u, \"bit_depth\": %u"
                    ", \"expected_bh_stride\": %d, \"bh_stride\": %d, \"bh_height\": %d, \"bh_format\": %d"
                    ", \"bh_modifier\": \"0x%016llx\""
                    ", \"frames_rendered\": %u, \"frames_acquired\": %u, \"frames_analyzed\": %u"
                    ", \"corr_full\": %.6f, \"corr_top\": %.6f, \"corr_mid\": %.6f, \"corr_bot\": %.6f"
                    ", \"rgba_max_row_drift_px\": %d, \"bot15_green_pct\": %.4f"
                    ", \"cpu_y_max_row_drift_px\": %d, \"cpu_uv_max_row_drift_px\": %d"
                    ", \"cpu_uv_vert_shift_px\": %d"
                    ", \"cpu_bot15_zero_pct\": %.4f, \"vpu_irq_delta\": %llu, \"fd_delta\": %d"
                    ", \"omx_pool_bufs\": %u, \"omx_pool_consumers\": %u"
                    ", \"omx_max_req_per_cons\": %u, \"omx_reconfig_count\": %u"
                    ", \"wall_ms\": %.2f, \"passed\": %s, \"fail_reason\": ",
                r->width, r->height, r->bit_depth, r->expected_bh_stride, r->bh_stride, r->bh_height, r->bh_format,
                (unsigned long long)r->bh_modifier, r->frames_rendered, r->frames_acquired,
                r->frames_analyzed, r->rgba.corr_full, r->rgba.corr_top, r->rgba.corr_mid,
                r->rgba.corr_bot, r->rgba.max_row_drift_px, r->rgba.bot15_green_pct,
                r->cpu.y_max_row_drift_px, r->cpu.uv_max_row_drift_px, r->cpu.uv_vert_shift_luma_px, r->cpu.bot15_zero_pct,
                (unsigned long long)r->vpu_irq_delta, r->fd_delta,
                r->omx_pool_bufs, r->omx_pool_consumers,
                r->omx_max_req_per_cons, r->omx_reconfig_count, r->wall_ms,
                r->passed ? "true" : "false");
        m4_json_escape(fp, r->fail_reason);
        fprintf(fp, "}%s\n", (i + 1u < cnt) ? "," : "");
    }
    fprintf(fp, "  ]");
}

static int run_rp8_ext_suite(const struct bench_opts *opts, int merge_into_rp_json,
                             uint32_t *out_passed, uint32_t *out_failed)
{
    struct m4_rp8_ext_res res[8];
    uint32_t cnt = 0u, pass = 0u, fail = 0u;
    struct dijun_ohos_media_api oh;
    memset(&oh, 0, sizeof(oh));
    int oh_ok = (dijun_ohos_media_api_load(&oh) == 0);
    struct omx_dl_api omx;
    (void)load_omx_api(&omx, opts->omx_so_path);
    int omx_inited = (omx.loaded && omx.init() == OMX_ErrorNone) ? 1 : 0;
    struct m4_egl_gles_api g;
    int gl_ok = (m4_load_egl_gles(&g) == 0);
    M4_EGLDisplay dpy = NULL; M4_EGLSurface pbuf = NULL; M4_EGLContext ectx = NULL;
    M4_GLuint prog = 0u, vbo = 0u;
    if (gl_ok) {
        M4_EGLint maj = 0, min = 0, ncfg = 0; M4_EGLConfig cfg = NULL;
        dpy = g.eglGetDisplay(NULL);
        const M4_EGLint c3[] = { 0x3033, 1, 0x3040, 0x40, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3038 };
        const M4_EGLint c2[] = { 0x3033, 1, 0x3040, 0x04, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3038 };
        int esv = 3;
        if (dpy && g.eglInitialize(dpy, &maj, &min)) {
            if (!g.eglChooseConfig(dpy, c3, &cfg, 1, &ncfg) || ncfg < 1) {
                esv = 2;
                (void)g.eglChooseConfig(dpy, c2, &cfg, 1, &ncfg);
            }
            if (ncfg >= 1) {
                const M4_EGLint pa[] = { 0x3057, 16, 0x3056, 16, 0x3038 };
                const M4_EGLint ca[] = { 0x3098, esv, 0x3038 };
                pbuf = g.eglCreatePbufferSurface(dpy, cfg, pa);
                ectx = g.eglCreateContext(dpy, cfg, NULL, ca);
                if (pbuf && ectx && g.eglMakeCurrent(dpy, pbuf, pbuf, ectx)) {
                    prog = (esv >= 3) ? m4_compile_oes_program(&g, 1) : 0u;
                    if (!prog) prog = m4_compile_oes_program(&g, 0);
                    if (prog) {
                        const float qv[24] = {
                            -1.f,-1.f,0.f,0.f, 1.f,-1.f,1.f,0.f, -1.f,1.f,0.f,1.f,
                            -1.f, 1.f,0.f,1.f, 1.f,-1.f,1.f,0.f,  1.f,1.f,1.f,1.f
                        };
                        g.glGenBuffers(1, &vbo);
                        g.glBindBuffer(0x8892u, vbo);
                        g.glBufferData(0x8892u, (intptr_t)sizeof(qv), qv, 0x88E4u);
                        g.glBindBuffer(0x8892u, 0u);
                    }
                }
            }
        }
        if (!prog) g.ready = 0;
    }

    for (size_t i = 0u; i < 8u; i++) {
        if (!case_matches_filter(opts, g_rp8_ext_specs[i].case_id)) continue;
        m4_eval_rp8_ext_one(&g_rp8_ext_specs[i], opts, oh_ok ? &oh : NULL,
                            omx_inited ? &omx : NULL, &g, dpy, prog, vbo, &res[cnt]);
        if (res[cnt].passed) pass++; else fail++;
        cnt++;
    }

    if (gl_ok && dpy) {
        if (vbo) g.glDeleteBuffers(1, &vbo);
        if (prog) g.glDeleteProgram(prog);
        g.eglMakeCurrent(dpy, NULL, NULL, NULL);
        if (ectx && g.eglDestroyContext) g.eglDestroyContext(dpy, ectx);
        if (pbuf && g.eglDestroySurface) g.eglDestroySurface(dpy, pbuf);
        if (g.eglTerminate) g.eglTerminate(dpy);
        if (g.eglReleaseThread) (void)g.eglReleaseThread();
    }
    if (omx_inited) (void)omx.deinit();
    unload_omx_api(&omx);
    if (oh_ok) dijun_ohos_media_api_unload(&oh);

    printf("[RP8-EXT SUMMARY] total=%u passed=%u failed=%u\n", cnt, pass, fail);
    if (out_passed) *out_passed = pass;
    if (out_failed) *out_failed = fail;

    if (opts->report_json && opts->report_json[0]) {
        if (merge_into_rp_json) {
            uint8_t *orig = NULL; size_t olen = 0u;
            if (dijun_bench_read_entire_file(opts->report_json, &orig, &olen) == 0 && orig && olen > 2u) {
                size_t close_pos = olen;
                while (close_pos > 0u && orig[close_pos - 1u] != '}') close_pos--;
                if (close_pos > 1u) {
                    size_t trim = close_pos - 1u;
                    while (trim > 0u && (orig[trim - 1u] == '\n' || orig[trim - 1u] == '\r' || orig[trim - 1u] == ' ')) trim--;
                    FILE *fp = fopen(opts->report_json, "wb");
                    if (fp) {
                        const char *find_tok = NULL;
                        const char *repl_tok = NULL;
                        if (fail > 0u || cnt == 0u) {
                            /* Downgrade overall_pass to false if rp8_ext failed */
                            find_tok = "\"overall_pass\": true";
                            repl_tok = "\"overall_pass\": false";
                        } else if (merge_into_rp_json == 2 && cnt > 0u && fail == 0u) {
                            /* ext-only --case filter: legacy suite ran 0 cases -> upgrade overall_pass to true */
                            find_tok = "\"overall_pass\": false";
                            repl_tok = "\"overall_pass\": true";
                        }
                        if (find_tok && repl_tok) {
                            const size_t k_op_len = strlen(find_tok);
                            size_t hit_pos = trim;
                            for (size_t pi = 0u; pi + k_op_len <= trim; pi++) {
                                if (memcmp(orig + pi, find_tok, k_op_len) == 0) {
                                    hit_pos = pi;
                                    break;
                                }
                            }
                            if (hit_pos < trim) {
                                fwrite(orig, 1u, hit_pos, fp);
                                fputs(repl_tok, fp);
                                fwrite(orig + hit_pos + k_op_len, 1u, trim - (hit_pos + k_op_len), fp);
                            } else {
                                fwrite(orig, 1u, trim, fp);
                            }
                        } else {
                            fwrite(orig, 1u, trim, fp);
                        }
                        fprintf(fp, ",\n  \"rp8_ext_total\": %u,\n  \"rp8_ext_passed\": %u,\n  \"rp8_ext_failed\": %u,\n  \"rp8_ext_cases\": ",
                                cnt, pass, fail);
                        m4_write_rp8_ext_json_array(fp, res, cnt);
                        fprintf(fp, "\n}\n");
                        fclose(fp);
                    }
                }
                free(orig);
            }
        } else {
            FILE *fp = fopen(opts->report_json, "wb");
            if (fp) {
                fprintf(fp, "{\n  \"rp8_ext_mode\": true,\n  \"strict_hw\": %s,\n"
                            "  \"rp8_ext_total\": %u,\n  \"rp8_ext_passed\": %u,\n  \"rp8_ext_failed\": %u,\n"
                            "  \"overall_pass\": %s,\n  \"rp8_ext_cases\": ",
                        opts->strict_hw ? "true" : "false", cnt, pass, fail,
                        (fail == 0u && cnt > 0u) ? "true" : "false");
                m4_write_rp8_ext_json_array(fp, res, cnt);
                fprintf(fp, "\n}\n");
                fclose(fp);
            }
        }
    }
    return (fail == 0u && cnt > 0u) ? 0 : 1;
}

/* ---- Standalone Silent --venc-screencap Suite (C4 + C5 + C6) ---- */
static void m4_rgb32_to_nv12_bt709_scalar(const uint8_t *src, uint32_t src_sb, int is_bgra,
                                          uint32_t w, uint32_t h, uint8_t *dy, uint8_t *duv, uint32_t dst_sb)
{
    uint32_t ro = is_bgra ? 2u : 0u, bo = is_bgra ? 0u : 2u;
    for (uint32_t y = 0u; y < h; y++) {
        const uint8_t *sr = src + (size_t)y * src_sb;
        uint8_t *dr = dy + (size_t)y * dst_sb;
        for (uint32_t x = 0u; x < w; x++) {
            const uint8_t *p = sr + (size_t)x * 4u;
            uint32_t yv = ((47u * p[ro] + 157u * p[1] + 16u * p[bo] + 128u) >> 8) + 16u;
            dr[x] = (uint8_t)(yv > 235u ? 235u : yv);
        }
    }
    for (uint32_t cy = 0u; cy < h / 2u; cy++) {
        const uint8_t *r0 = src + (size_t)(cy * 2u) * src_sb;
        const uint8_t *r1 = r0 + src_sb;
        uint8_t *dr = duv + (size_t)cy * dst_sb;
        for (uint32_t cx = 0u; cx < w / 2u; cx++) {
            const uint8_t *p00 = r0 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p01 = p00 + 4u;
            const uint8_t *p10 = r1 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p11 = p10 + 4u;
            uint32_t r = ((uint32_t)p00[ro] + p01[ro] + p10[ro] + p11[ro] + 2u) >> 2;
            uint32_t g = ((uint32_t)p00[1]  + p01[1]  + p10[1]  + p11[1]  + 2u) >> 2;
            uint32_t b = ((uint32_t)p00[bo] + p01[bo] + p10[bo] + p11[bo] + 2u) >> 2;
            uint32_t u = (32896u + 112u * b - 26u * r - 86u * g) >> 8;
            uint32_t v = (32896u + 112u * r - 102u * g - 10u * b) >> 8;
            dr[cx * 2u]      = (uint8_t)(u < 16u ? 16u : (u > 240u ? 240u : u));
            dr[cx * 2u + 1u] = (uint8_t)(v < 16u ? 16u : (v > 240u ? 240u : v));
        }
    }
}

#if defined(__aarch64__)
static inline void m4_copy_64b_burst(uint8_t *restrict dst, const uint8_t *restrict src)
{
    uint8x16_t v0 = vld1q_u8(src + 0u);
    uint8x16_t v1 = vld1q_u8(src + 16u);
    uint8x16_t v2 = vld1q_u8(src + 32u);
    uint8x16_t v3 = vld1q_u8(src + 48u);
    vst1q_u8(dst + 0u, v0);
    vst1q_u8(dst + 16u, v1);
    vst1q_u8(dst + 32u, v2);
    vst1q_u8(dst + 48u, v3);
}

static inline void m4_rgb32_16px_bt709_neon(const uint8_t *restrict s0, const uint8_t *restrict s1,
                                            int is_bgra, uint8_t *restrict oy0,
                                            uint8_t *restrict oy1, uint8_t *restrict ouv,
                                            uint8x8_t wr8, uint8x8_t wg8, uint8x8_t wb8,
                                            uint8x16_t wr16, uint8x16_t wg16, uint8x16_t wb16,
                                            uint8x8_t yoff, uint16x8_t bias)
{
    uint8x16x4_t top = vld4q_u8(s0);
    uint8x16x4_t bot = vld4q_u8(s1);
    uint8x16_t rt = is_bgra ? top.val[2] : top.val[0], gt = top.val[1], bt = is_bgra ? top.val[0] : top.val[2];
    uint8x16_t rb = is_bgra ? bot.val[2] : bot.val[0], gb = bot.val[1], bb = is_bgra ? bot.val[0] : bot.val[2];
    uint16x8_t y0l = vmlal_u8(vmlal_u8(vmull_u8(vget_low_u8(rt), wr8), vget_low_u8(gt), wg8), vget_low_u8(bt), wb8);
    uint16x8_t y0h = vmlal_high_u8(vmlal_high_u8(vmull_high_u8(rt, wr16), gt, wg16), bt, wb16);
    vst1q_u8(oy0, vcombine_u8(vadd_u8(vrshrn_n_u16(y0l, 8), yoff), vadd_u8(vrshrn_n_u16(y0h, 8), yoff)));
    uint16x8_t y1l = vmlal_u8(vmlal_u8(vmull_u8(vget_low_u8(rb), wr8), vget_low_u8(gb), wg8), vget_low_u8(bb), wb8);
    uint16x8_t y1h = vmlal_high_u8(vmlal_high_u8(vmull_high_u8(rb, wr16), gb, wg16), bb, wb16);
    vst1q_u8(oy1, vcombine_u8(vadd_u8(vrshrn_n_u16(y1l, 8), yoff), vadd_u8(vrshrn_n_u16(y1h, 8), yoff)));
    uint16x8_t ra = vrshrq_n_u16(vpadalq_u8(vpaddlq_u8(rt), rb), 2);
    uint16x8_t ga = vrshrq_n_u16(vpadalq_u8(vpaddlq_u8(gt), gb), 2);
    uint16x8_t ba = vrshrq_n_u16(vpadalq_u8(vpaddlq_u8(bt), bb), 2);
    uint16x8_t ua = vmlsq_n_u16(vmlsq_n_u16(vmlaq_n_u16(bias, ba, 112u), ra, 26u), ga, 86u);
    uint16x8_t va = vmlsq_n_u16(vmlsq_n_u16(vmlaq_n_u16(bias, ra, 112u), ga, 102u), ba, 10u);
    uint8x8x2_t p; p.val[0] = vshrn_n_u16(ua, 8); p.val[1] = vshrn_n_u16(va, 8);
    vst2_u8(ouv, p);
}

static inline __attribute__((always_inline)) void m4_rgb32_to_nv12_bt709_fast_impl(const uint8_t *restrict src, uint32_t src_sb,
                                                    int is_bgra, uint32_t w, uint32_t h,
                                                    uint8_t *restrict dy, uint8_t *restrict duv,
                                                    uint32_t dst_sb)
{
    const uint32_t ro = is_bgra ? 2u : 0u, bo = is_bgra ? 0u : 2u;
    const uint32_t cw = w / 2u, ch = h / 2u;
    const uint8x8_t  wr8 = vdup_n_u8(47u), wg8 = vdup_n_u8(157u), wb8 = vdup_n_u8(16u), yoff = vdup_n_u8(16u);
    const uint8x16_t wr16 = vdupq_n_u8(47u), wg16 = vdupq_n_u8(157u), wb16 = vdupq_n_u8(16u);
    const uint16x8_t bias = vdupq_n_u16(32896u);
    /* Mirror dijun_vpu_hw_enc.c 256B burst-staged L1 cache-line path 1:1 */
    __attribute__((aligned(64))) uint8_t tmp0[256];
    __attribute__((aligned(64))) uint8_t tmp1[256];
    __attribute__((aligned(64))) uint8_t oy0[64];
    __attribute__((aligned(64))) uint8_t oy1[64];
    __attribute__((aligned(64))) uint8_t ouv[64];
    for (uint32_t cy = 0u; cy < ch; cy++) {
        const uint8_t *restrict r0 = src + (size_t)(cy * 2u) * src_sb;
        const uint8_t *restrict r1 = r0 + src_sb;
        uint8_t *restrict dy0 = dy + (size_t)(cy * 2u) * dst_sb;
        uint8_t *restrict dy1 = dy0 + dst_sb;
        uint8_t *restrict uv = duv + (size_t)cy * dst_sb;
        uint32_t x = 0u;
        for (; x + 64u <= w; x += 64u) {
            const uint8_t *p0 = r0 + (size_t)x * 4u;
            const uint8_t *p1 = r1 + (size_t)x * 4u;
            for (uint32_t b = 0u; b < 256u; b += 64u) m4_copy_64b_burst(tmp0 + b, p0 + b);
            for (uint32_t b = 0u; b < 256u; b += 64u) m4_copy_64b_burst(tmp1 + b, p1 + b);
            __asm__ volatile("" : "+m"(tmp0), "+m"(tmp1) : : "memory");
            for (uint32_t k = 0u; k < 64u; k += 16u) {
                m4_rgb32_16px_bt709_neon(tmp0 + k * 4u, tmp1 + k * 4u, is_bgra,
                                         oy0 + k, oy1 + k, ouv + k,
                                         wr8, wg8, wb8, wr16, wg16, wb16, yoff, bias);
            }
            __asm__ volatile("" : "+m"(oy0), "+m"(oy1), "+m"(ouv) : : "memory");
            m4_copy_64b_burst(dy0 + x, oy0);
            m4_copy_64b_burst(dy1 + x, oy1);
            m4_copy_64b_burst(uv + x, ouv);
        }
        for (; x + 16u <= w; x += 16u) {
            m4_copy_64b_burst(tmp0, r0 + (size_t)x * 4u);
            m4_copy_64b_burst(tmp1, r1 + (size_t)x * 4u);
            __asm__ volatile("" : "+m"(tmp0), "+m"(tmp1) : : "memory");
            m4_rgb32_16px_bt709_neon(tmp0, tmp1, is_bgra, oy0, oy1, ouv,
                                     wr8, wg8, wb8, wr16, wg16, wb16, yoff, bias);
            __asm__ volatile("" : "+m"(oy0), "+m"(oy1), "+m"(ouv) : : "memory");
            vst1q_u8(dy0 + x, vld1q_u8(oy0));
            vst1q_u8(dy1 + x, vld1q_u8(oy1));
            vst1q_u8(uv + x, vld1q_u8(ouv));
        }
#if defined(__clang__)
#pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (uint32_t cx = x / 2u; cx < cw; cx++) {
            const uint8_t *p00 = r0 + (size_t)(cx * 2u) * 4u, *p01 = p00 + 4u;
            const uint8_t *p10 = r1 + (size_t)(cx * 2u) * 4u, *p11 = p10 + 4u;
            dy0[cx * 2u]      = (uint8_t)(((47u * p00[ro] + 157u * p00[1] + 16u * p00[bo] + 128u) >> 8) + 16u);
            dy0[cx * 2u + 1u] = (uint8_t)(((47u * p01[ro] + 157u * p01[1] + 16u * p01[bo] + 128u) >> 8) + 16u);
            dy1[cx * 2u]      = (uint8_t)(((47u * p10[ro] + 157u * p10[1] + 16u * p10[bo] + 128u) >> 8) + 16u);
            dy1[cx * 2u + 1u] = (uint8_t)(((47u * p11[ro] + 157u * p11[1] + 16u * p11[bo] + 128u) >> 8) + 16u);
            uint32_t r = ((uint32_t)p00[ro] + p01[ro] + p10[ro] + p11[ro] + 2u) >> 2;
            uint32_t g = ((uint32_t)p00[1]  + p01[1]  + p10[1]  + p11[1]  + 2u) >> 2;
            uint32_t b = ((uint32_t)p00[bo] + p01[bo] + p10[bo] + p11[bo] + 2u) >> 2;
            uv[cx * 2u]      = (uint8_t)((32896u + 112u * b - 26u * r - 86u * g) >> 8);
            uv[cx * 2u + 1u] = (uint8_t)((32896u + 112u * r - 102u * g - 10u * b) >> 8);
        }
        if ((w & 1u) != 0u) {
            uint32_t lx = w - 1u;
            dy0[lx] = (uint8_t)(((47u * r0[lx*4u+ro] + 157u * r0[lx*4u+1u] + 16u * r0[lx*4u+bo] + 128u) >> 8) + 16u);
            dy1[lx] = (uint8_t)(((47u * r1[lx*4u+ro] + 157u * r1[lx*4u+1u] + 16u * r1[lx*4u+bo] + 128u) >> 8) + 16u);
        }
    }
    if ((h & 1u) != 0u) {
        const uint8_t *restrict sr = src + (size_t)(h - 1u) * src_sb;
        uint8_t *restrict dr = dy + (size_t)(h - 1u) * dst_sb;
        uint32_t x = 0u;
        /* Mirror dijun_vpu_hw_enc.c odd-height 16px burst-staged NEON path 1:1 */
        for (; x + 16u <= w; x += 16u) {
            m4_copy_64b_burst(tmp0, sr + (size_t)x * 4u);
            __asm__ volatile("" : "+m"(tmp0) : : "memory");
            uint8x16x4_t px = vld4q_u8(tmp0);
            uint8x16_t r = is_bgra ? px.val[2] : px.val[0], g = px.val[1], b = is_bgra ? px.val[0] : px.val[2];
            uint16x8_t yl = vmlal_u8(vmlal_u8(vmull_u8(vget_low_u8(r), wr8), vget_low_u8(g), wg8), vget_low_u8(b), wb8);
            uint16x8_t yh = vmlal_high_u8(vmlal_high_u8(vmull_high_u8(r, wr16), g, wg16), b, wb16);
            vst1q_u8(dr + x, vcombine_u8(vadd_u8(vrshrn_n_u16(yl, 8), yoff), vadd_u8(vrshrn_n_u16(yh, 8), yoff)));
        }
#if defined(__clang__)
#pragma clang loop vectorize(disable) interleave(disable)
#endif
        for (; x < w; x++) {
            dr[x] = (uint8_t)(((47u * sr[x*4u+ro] + 157u * sr[x*4u+1u] + 16u * sr[x*4u+bo] + 128u) >> 8) + 16u);
        }
    }
}
static __attribute__((noinline)) void m4_rgb32_to_nv12_bt709_fast_rgba(const uint8_t *src, uint32_t src_sb,
                                                                        uint32_t w, uint32_t h,
                                                                        uint8_t *dy, uint8_t *duv, uint32_t dst_sb)
{
    m4_rgb32_to_nv12_bt709_fast_impl(src, src_sb, 0, w, h, dy, duv, dst_sb);
}

static __attribute__((noinline)) void m4_rgb32_to_nv12_bt709_fast_bgra(const uint8_t *src, uint32_t src_sb,
                                                                        uint32_t w, uint32_t h,
                                                                        uint8_t *dy, uint8_t *duv, uint32_t dst_sb)
{
    m4_rgb32_to_nv12_bt709_fast_impl(src, src_sb, 1, w, h, dy, duv, dst_sb);
}
#endif

static void m4_rgb32_to_nv12_bt709_fast(const uint8_t *src, uint32_t src_sb, int is_bgra,
                                        uint32_t w, uint32_t h, uint8_t *dy, uint8_t *duv, uint32_t dst_sb)
{
#if defined(__aarch64__)
    if (is_bgra) m4_rgb32_to_nv12_bt709_fast_bgra(src, src_sb, w, h, dy, duv, dst_sb);
    else         m4_rgb32_to_nv12_bt709_fast_rgba(src, src_sb, w, h, dy, duv, dst_sb);
#else
    m4_rgb32_to_nv12_bt709_scalar(src, src_sb, is_bgra, w, h, dy, duv, dst_sb);
#endif
}

struct m4_venc_sc_res {
    char     case_id[64];
    char     codec[16];
    char     alloc_src[32];
    int32_t  ohos_format;
    uint32_t width, height, in_frames, out_frames;
    uint32_t bitrate_bps, eos_tail_skipped;
    uint64_t total_out_bytes;
    double   elapsed_ms, encode_frames_ms, eos_drain_ms;
    double   first_frame_ms, p50_ms, p99_ms, etb_avg_ms, dmabuf_1f_csc_ms;
    double   fps, actual_mbps, min_psnr_db, avg_psnr_db, neon_frame_ms;
    /* MOD04-R3 additive steady-state RC telemetry (does NOT alter first-2-frame min_psnr_db gate) */
    uint32_t f0_bytes, f1_bytes;
    uint32_t steady_mid_frame, steady_mid_bytes;
    uint32_t steady_tail_frame, steady_tail_bytes;
    uint32_t steady_samples;
    double   steady_mid_psnr_db, steady_tail_psnr_db;
    int      vui_ok;
    uint8_t  vui_p, vui_t, vui_m, vui_fr;
    /* MOD04-R3B: Real Annex-B GOP NAL counts & SPS DPB/level machine audit */
    uint32_t sps_cnt, idr_cnt, p_cnt;
    uint8_t  sps_level_idc;
    int      bitstream_restriction_flag;
    uint32_t max_num_reorder_frames;
    uint32_t max_dec_frame_buffering;
    uint32_t omx_err_code;
    uint64_t vpu_irq_delta;
    uint32_t max_diff;
    int      fd_delta;
    int      passed;
    char     fail_reason[192];
};

static void m4_fill_screencap_rgb32(uint8_t *dst, uint32_t w, uint32_t h, uint32_t stride_b,
                                    int is_bgra, uint32_t fidx, uint8_t alpha_byte)
{
    uint32_t ro = is_bgra ? 2u : 0u, bo = is_bgra ? 0u : 2u;
    for (uint32_t y = 0u; y < h; y++) {
        uint8_t *row = dst + (size_t)y * stride_b;
        uint32_t band = (y * 8u) / h;
        for (uint32_t x = 0u; x < w; x++) {
            uint32_t diag = ((x + y + fidx * 17u) >> 6) & 7u;
            uint8_t r = (uint8_t)(24u + ((x * 200u) / w) + ((diag & 1u) ? 24u : 0u));
            uint8_t g = (uint8_t)(28u + ((band * 26u) & 0xFFu) + ((diag & 2u) ? 20u : 0u));
            uint8_t b = (uint8_t)(32u + (((w - 1u - x) * 190u) / w) + ((diag & 4u) ? 20u : 0u));
            if (r > 245u) r = 245u;
            if (g > 245u) g = 245u;
            if (b > 245u) b = 245u;
            row[x * 4u + ro] = r;
            row[x * 4u + 1u] = g;
            row[x * 4u + bo] = b;
            row[x * 4u + 3u] = (uint8_t)(alpha_byte ^ (uint8_t)((x + y) & 0x3Fu));
        }
    }
}

static int m4_alloc_buf_fd_ex(const struct vdi_dl_api *vdi, const char *sock_path,
                              uint32_t sz, int *out_fd, char *out_src, size_t out_src_sz)
{
    *out_fd = -1;
    if (out_src && out_src_sz > 0u) snprintf(out_src, out_src_sz, "unknown");
    if (vdi && vdi->loaded && vdi->client_alloc_dmabuf) {
        struct dijun_vpu_client cli;
        memset(&cli, 0, sizeof(cli)); cli.sock_fd = -1;
        if (vdi->client_connect(&cli, sock_path) == 0) {
            int rc = vdi->client_alloc_dmabuf(&cli, sz, out_fd);
            vdi->client_close(&cli);
            if (rc == 0 && *out_fd >= 0) {
                if (out_src && out_src_sz > 0u) snprintf(out_src, out_src_sz, "vdi_ipc_uncached_first");
                return 0;
            }
        }
    }
    uint32_t hkind = DIJUN_BENCH_HEAP_NONE;
    int lrc = dijun_bench_alloc_dmabuf_with_ops(NULL, sz, out_fd, &hkind);
    if (lrc == 0 && out_src && out_src_sz > 0u) {
        const char *hn = (hkind == DIJUN_BENCH_HEAP_SYSTEM_UNCACHED) ? "local_system_uncached"
                         : ((hkind == DIJUN_BENCH_HEAP_SYSTEM_CACHED) ? "local_system_cached" : "local_other");
        snprintf(out_src, out_src_sz, "%s", hn);
    }
    return lrc;
}

static int m4_alloc_buf_fd(const struct vdi_dl_api *vdi, const char *sock_path, uint32_t sz, int *out_fd)
{
    return m4_alloc_buf_fd_ex(vdi, sock_path, sz, out_fd, NULL, 0u);
}

static int run_venc_screencap_suite(const struct bench_opts *opts)
{
    struct m4_venc_sc_res results[12];
    uint32_t cnt = 0u, passed = 0u, failed = 0u;
    int fd_start = dijun_bench_count_open_fds();

    /* 1. Self-check NEON vs Scalar BT.709 RGB32->NV12 exact match (max_diff == 0) */
    if (case_matches_filter(opts, "sc_neon_vs_scalar_exact")) {
        struct m4_venc_sc_res *r = &results[cnt++];
        memset(r, 0, sizeof(*r));
        snprintf(r->case_id, sizeof(r->case_id), "sc_neon_vs_scalar_exact");
        snprintf(r->codec, sizeof(r->codec), "bt709");
        r->width = 1440u; r->height = 3200u;
        const struct { uint32_t w, h, s_pad, d_pad; } dims[] = {
            { 1u, 1u, 0u, 0u }, { 2u, 2u, 4u, 6u }, { 15u, 17u, 12u, 17u },
            { 16u, 16u, 0u, 0u }, { 17u, 18u, 20u, 47u }, { 31u, 33u, 8u, 33u },
            { 32u, 32u, 64u, 64u }, { 63u, 19u, 16u, 1u }, { 65u, 65u, 4u, 63u },
            { 96u, 5u, 8u, 32u }, { 115u, 7u, 4u, 13u }, { 130u, 34u, 24u, 126u },
        };
        uint32_t max_d = 0u;
        uint32_t seed = 0x20261204u;
        for (size_t di = 0u; di < sizeof(dims) / sizeof(dims[0]); di++) {
            uint32_t w = dims[di].w, h = dims[di].h;
            uint32_t ssb = w * 4u + dims[di].s_pad;
            uint32_t dsb = w + dims[di].d_pad;
            uint8_t *src = (uint8_t *)malloc((size_t)ssb * h);
            uint8_t *ya = (uint8_t *)malloc((size_t)dsb * h + 16u);
            uint8_t *uva = (uint8_t *)malloc((size_t)dsb * (h / 2u + 1u) + 16u);
            uint8_t *yb = (uint8_t *)malloc((size_t)dsb * h + 16u);
            uint8_t *uvb = (uint8_t *)malloc((size_t)dsb * (h / 2u + 1u) + 16u);
            if (!src || !ya || !uva || !yb || !uvb) {
                free(src); free(ya); free(uva); free(yb); free(uvb);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "oom");
                break;
            }
            static const uint8_t k_alphas[4] = { 0x00u, 0x37u, 0xA5u, 0xFFu };
            for (size_t k = 0u; k < (size_t)ssb * h; k++) {
                size_t px_i = k >> 2;
                size_t ch_i = k & 3u;
                if (px_i < 32u) {
                    /* Cover all 8 (0/255)^3 RGB corners across 4 Alpha/X values */
                    if (ch_i == 3u) src[k] = k_alphas[(px_i >> 3) & 3u];
                    else src[k] = ((px_i >> ch_i) & 1u) ? 255u : 0u;
                } else {
                    seed = seed * 1664525u + 1013904223u;
                    src[k] = (uint8_t)(seed >> 24);
                }
            }
            for (int bgra = 0; bgra <= 1; bgra++) {
                memset(ya, 0xA5, (size_t)dsb * h + 16u);
                memset(yb, 0xA5, (size_t)dsb * h + 16u);
                memset(uva, 0x80, (size_t)dsb * (h / 2u + 1u) + 16u);
                memset(uvb, 0x80, (size_t)dsb * (h / 2u + 1u) + 16u);
                m4_rgb32_to_nv12_bt709_scalar(src, ssb, bgra, w, h, ya, uva, dsb);
                m4_rgb32_to_nv12_bt709_fast(src, ssb, bgra, w, h, yb, uvb, dsb);
                for (size_t k = 0u; k < (size_t)dsb * h + 16u; k++) {
                    uint32_t d = (ya[k] > yb[k]) ? (uint32_t)(ya[k] - yb[k]) : (uint32_t)(yb[k] - ya[k]);
                    if (d > max_d) max_d = d;
                }
                for (size_t k = 0u; k < (size_t)dsb * (h / 2u + 1u) + 16u; k++) {
                    uint32_t d = (uva[k] > uvb[k]) ? (uint32_t)(uva[k] - uvb[k]) : (uint32_t)(uvb[k] - uva[k]);
                    if (d > max_d) max_d = d;
                }
            }
            free(src); free(ya); free(uva); free(yb); free(uvb);
        }
        /* Time 1440x3200 RGBA->NV12 conversion (1 frame, touched physical pages to avoid zero-page illusion) */
        uint32_t bw = 1440u, bh = 3200u, bssb = 5760u, bdsb = 1536u;
        uint8_t *bs = (uint8_t *)malloc((size_t)bssb * bh);
        uint8_t *by = (uint8_t *)malloc((size_t)bdsb * bh);
        uint8_t *buv = (uint8_t *)malloc((size_t)bdsb * (bh / 2u));
        if (bs && by && buv) {
            memset(bs, 0x5A, (size_t)bssb * bh);
            memset(by, 0x00, (size_t)bdsb * bh);
            memset(buv, 0x80, (size_t)bdsb * (bh / 2u));
            uint64_t t0 = dijun_bench_now_ns();
            m4_rgb32_to_nv12_bt709_fast(bs, bssb, 0, bw, bh, by, buv, bdsb);
            r->neon_frame_ms = (double)(dijun_bench_now_ns() - t0) / 1e6;
            r->elapsed_ms = r->neon_frame_ms;
        }
        free(bs); free(by); free(buv);
        r->max_diff = max_d;
        if (max_d != 0u) m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "neon_scalar_mismatch");
        r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
        if (r->passed) passed++; else failed++;
        printf("[VENC-SC] %-28s max_diff=%u 1440x3200_ms=%.2f %s\n",
               r->case_id, r->max_diff, r->neon_frame_ms, r->passed ? "PASS" : "FAIL");
    }

    struct vdi_dl_api vdi;
    struct omx_dl_api omx;
    (void)load_vdi_api(&vdi, opts->vdi_so_path);
    (void)load_omx_api(&omx, opts->omx_so_path);
    if (vdi.loaded && vdi.set_socket_override && opts->socket_path) {
        vdi.set_socket_override(opts->socket_path);
    }
    int omx_inited = (omx.loaded && omx.init() == OMX_ErrorNone) ? 1 : 0;
    uint32_t target_frames = (opts->max_enc_frames > 0u) ? opts->max_enc_frames : 60u;

    /* 2. 1440x3200 RGBA/BGRA/RGBX/BGRX (HEVC) + RGBX (AVC) 60-frame dynamic BufferHandle encode */
    const struct {
        const char *id;
        const char *comp;
        const char *codec_str;
        enum dijun_bench_codec bcodec;
        uint32_t wcodec;
        int32_t ohos_fmt;
        int is_bgra;
        uint8_t alpha_seed;
    } pos_cases[5] = {
        { "sc_hevc_1440x3200_rgba", "OMX.xring.video.encoder.hevc", "hevc",
          DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, OHOS_PIXEL_FMT_RGBA_8888, 0, 0xFFu },
        { "sc_hevc_1440x3200_bgra", "OMX.xring.video.encoder.hevc", "hevc",
          DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, OHOS_PIXEL_FMT_BGRA_8888, 1, 0xAAu },
        { "sc_hevc_1440x3200_rgbx", "OMX.xring.video.encoder.hevc", "hevc",
          DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, OHOS_PIXEL_FMT_RGBX_8888, 0, 0x37u },
        { "sc_hevc_1440x3200_bgrx", "OMX.xring.video.encoder.hevc", "hevc",
          DIJUN_BENCH_CODEC_HEVC, DIJUN_VPU_CODEC_HEVC, OHOS_PIXEL_FMT_BGRX_8888, 1, 0xC4u },
        { "sc_avc_1440x3200_rgbx",  "OMX.xring.video.encoder.avc",  "h264",
          DIJUN_BENCH_CODEC_AVC,  DIJUN_VPU_CODEC_AVC,  OHOS_PIXEL_FMT_RGBX_8888, 0, 0x55u },
    };

    for (size_t ci = 0u; ci < 5u; ci++) {
        if (!case_matches_filter(opts, pos_cases[ci].id)) continue;
        struct m4_venc_sc_res *r = &results[cnt++];
        memset(r, 0, sizeof(*r));
        snprintf(r->case_id, sizeof(r->case_id), "%s", pos_cases[ci].id);
        snprintf(r->codec, sizeof(r->codec), "%s", pos_cases[ci].codec_str);
        r->ohos_format = pos_cases[ci].ohos_fmt;
        r->width = 1440u; r->height = 3200u;
        int fd0 = dijun_bench_count_open_fds();
        uint64_t irq0 = 0ULL, irq1 = 0ULL;
        (void)dijun_bench_read_vpu_irqs(&irq0, NULL);
        struct dijun_bridge_diag_snapshot d0, d1;
        dijun_bench_read_bridge_diag(opts->diag_log_path, &d0);

        if (!omx_inited) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_unavailable");
            goto pos_done;
        }
        const uint32_t w = 1440u, h = 3200u;
        const uint32_t rgb_sb = (w * 4u + 63u) & ~63u;
        const uint32_t rgb_sz = rgb_sb * h;
        const uint32_t out_sz = 2097152u;
        uint32_t case_bitrate = 24000000u;
        if (pos_cases[ci].bcodec == DIJUN_BENCH_CODEC_AVC && opts->avc_sc_bitrate >= 100000u) {
            case_bitrate = (opts->avc_sc_bitrate <= 240000000u) ? opts->avc_sc_bitrate : 240000000u;
        }
        r->bitrate_bps = case_bitrate;
        int in_fds[2] = { -1, -1 };
        uint8_t *in_maps[2] = { NULL, NULL };
        uint8_t *ref_nv12[2] = { NULL, NULL };
        uint32_t ref_sb = (w + 127u) & ~127u;
        size_t ref_len = (size_t)ref_sb * h * 3u / 2u;
        for (int s = 0; s < 2; s++) {
            if (m4_alloc_buf_fd_ex(&vdi, opts->socket_path, rgb_sz, &in_fds[s],
                                   (s == 0) ? r->alloc_src : NULL,
                                   (s == 0) ? sizeof(r->alloc_src) : 0u) != 0) {
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "alloc_in_dmabuf_failed");
                goto pos_clean_fds;
            }
            void *mp = mmap(NULL, rgb_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[s], 0);
            if (mp == MAP_FAILED) {
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "mmap_in_failed");
                goto pos_clean_fds;
            }
            in_maps[s] = (uint8_t *)mp;
            dijun_bench_dmabuf_sync(in_fds[s], DIJUN_BENCH_DMA_BUF_SYNC_START | DIJUN_BENCH_DMA_BUF_SYNC_WRITE);
            m4_fill_screencap_rgb32(in_maps[s], w, h, rgb_sb, pos_cases[ci].is_bgra,
                                    (uint32_t)s * 7u, pos_cases[ci].alpha_seed);
            ref_nv12[s] = (uint8_t *)malloc(ref_len);
            if (ref_nv12[s]) {
                /* Pre-touch both Y and UV pages so dmabuf_1f_csc_ms excludes demand-paging faults */
                memset(ref_nv12[s], 0x00, (size_t)ref_sb * h);
                memset(ref_nv12[s] + (size_t)ref_sb * h, 0x80, (size_t)ref_sb * (h / 2u));
                uint64_t tc0 = (s == 0) ? dijun_bench_now_ns() : 0ULL;
                m4_rgb32_to_nv12_bt709_fast(in_maps[s], rgb_sb, pos_cases[ci].is_bgra, w, h,
                                            ref_nv12[s], ref_nv12[s] + (size_t)ref_sb * h, ref_sb);
                if (s == 0) {
                    r->dmabuf_1f_csc_ms = (double)(dijun_bench_now_ns() - tc0) / 1e6;
                }
            }
            dijun_bench_dmabuf_sync(in_fds[s], DIJUN_BENCH_DMA_BUF_SYNC_END | DIJUN_BENCH_DMA_BUF_SYNC_WRITE);
        }

        struct {
            ohos_buffer_handle_full bh;
            int32_t reserve[6];
        } dyn_bhs[2];
        memset(dyn_bhs, 0, sizeof(dyn_bhs));
        for (int s = 0; s < 2; s++) {
            dyn_bhs[s].bh.fd = in_fds[s];
            dyn_bhs[s].bh.width = (int32_t)w;
            dyn_bhs[s].bh.height = (int32_t)h;
            dyn_bhs[s].bh.stride = (int32_t)rgb_sb;
            dyn_bhs[s].bh.size = (int32_t)rgb_sz;
            dyn_bhs[s].bh.format = pos_cases[ci].ohos_fmt;
            dyn_bhs[s].bh.usage = DIJUN_BENCH_USAGE_CPU_WRITE | DIJUN_BENCH_USAGE_MEM_DMA | DIJUN_BENCH_USAGE_VIDEO_ENCODER;
            dyn_bhs[s].bh.reserveInts = 3u;
            dyn_bhs[s].reserve[0] = (int32_t)0x444A4D44u; /* 'DJMD' linear modifier = 0 */
            dyn_bhs[s].reserve[1] = 0;
            dyn_bhs[s].reserve[2] = 0;
        }
        uint8_t dyn_slots[4][32];
        memset(dyn_slots, 0, sizeof(dyn_slots));

        struct omx_sync_ctx octx;
        memset(&octx, 0, sizeof(octx));
        pthread_mutex_init(&octx.mu, NULL);
        pthread_cond_init(&octx.cv, NULL);
        octx.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { omx_cb_event, omx_cb_ebd, omx_cb_fbd };
        OMX_HANDLETYPE hcomp = NULL;
        OMX_COMPONENTTYPE *comp = NULL;
        OMX_BUFFERHEADERTYPE *in_h[4] = { NULL, NULL, NULL, NULL };
        OMX_BUFFERHEADERTYPE *out_h[4] = { NULL, NULL, NULL, NULL };
        /* MOD04-R3: Retain contiguous prefix up to 64 frames (<=24 MiB past first 2 frames)
         * so steady-state P-frame PSNR (e.g. frame 30/59) can be decoded without touching the
         * existing first-2-frame min_psnr_db / avg_psnr_db gate. */
        const size_t k_saved_cap = 64u;
        const size_t k_saved_max_bytes = 24u * 1024u * 1024u;
        struct enc_saved_au *saved = (struct enc_saved_au *)calloc(k_saved_cap, sizeof(*saved));
        size_t saved_cap = saved ? k_saved_cap : 0u;
        size_t saved_cnt = 0u;
        size_t saved_total_bytes = 0u;
        uint32_t want_mid = 0u, want_tail = 0u;
        if (target_frames >= 4u) {
            uint32_t span = (target_frames <= (uint32_t)k_saved_cap) ? target_frames : 60u;
            want_mid = span / 2u;
            want_tail = span - 1u;
            r->steady_mid_frame = want_mid;
            r->steady_tail_frame = want_tail;
        }
        uint8_t *csd_buf = NULL;
        size_t csd_len = 0u;
        int vui_checked = 0;

        if (omx.get_handle(&hcomp, (OMX_STRING)pos_cases[ci].comp, &octx, &cbs) != OMX_ErrorNone || !hcomp) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_get_handle_failed");
            goto pos_clean_omx;
        }
        comp = (OMX_COMPONENTTYPE *)hcomp;
        OMX_EXT_USE_BUFFER_TYPE ubt = { (OMX_U32)sizeof(ubt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_DYN_HDL };
        (void)comp->SetParameter(hcomp, OMX_IndexExtUseBufferType, &ubt);
        OMX_EXT_CODEC_VIDEO_PORT_FORMAT cf = {
            (OMX_U32)sizeof(cf), 0x01010002u, 0u, 0u, 0u, pos_cases[ci].ohos_fmt, (60u << 16)
        };
        if (comp->SetParameter(hcomp, OMX_IndexExtCodecVideoPortFormat, &cf) != OMX_ErrorNone) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "setparam_ext_pixfmt_failed");
            goto pos_clean_omx;
        }
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = (OMX_U32)sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = w; pd.video.nFrameHeight = h;
            pd.video.xFramerate = (60u << 16);
            pd.video.nBitrate = case_bitrate;
            pd.nBufferCountActual = 4u;
            if (pidx == 0u) {
                pd.video.eColorFormat = (OMX_U32)pos_cases[ci].ohos_fmt;
                pd.video.nStride = (OMX_S32)rgb_sb;
                pd.video.nSliceHeight = h;
            } else {
                pd.nBufferSize = out_sz;
            }
            if (comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd) != OMX_ErrorNone) {
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "setparam_portdef_failed");
                goto pos_clean_omx;
            }
        }
        (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
        int ok_a = 1;
        for (uint32_t i = 0u; i < 4u; i++) {
            if (comp->UseBuffer(hcomp, &in_h[i], 0u, NULL, 32u, dyn_slots[i]) != OMX_ErrorNone) ok_a = 0;
            if (comp->AllocateBuffer(hcomp, &out_h[i], 1u, NULL, out_sz) != OMX_ErrorNone) ok_a = 0;
        }
        if (!ok_a || omx_wait_state(&octx, OMX_StateIdle, 5000u) != 0) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_idle_failed");
            goto pos_clean_omx;
        }
        (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        if (omx_wait_state(&octx, OMX_StateExecuting, 5000u) != 0) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_exec_failed");
            goto pos_clean_omx;
        }
        pthread_mutex_lock(&octx.mu);
        for (uint32_t i = 0u; i < 4u; i++) octx.in_free[octx.in_free_cnt++] = in_h[i];
        pthread_mutex_unlock(&octx.mu);
        for (uint32_t i = 0u; i < 4u; i++) (void)comp->FillThisBuffer(hcomp, out_h[i]);

        double *sc_lat_ms = (double *)calloc((size_t)target_frames + 8u, sizeof(double));
        size_t sc_lat_cnt = 0u;
        uint64_t t_s = dijun_bench_now_ns();
        uint64_t t_prev_out = t_s;
        uint64_t t_last_frame = 0ULL;
        uint64_t etb_total_ns = 0ULL;
        uint64_t dl = t_s + 30000000000ULL;
        uint64_t eos_wait_dl = 0ULL;
        int eos_sent = 0;
        while (dijun_bench_now_ns() < dl) {
            OMX_BUFFERHEADERTYPE *inb = NULL, *outb = NULL;
            pthread_mutex_lock(&octx.mu);
            if (octx.out_ready_cnt > 0u) {
                outb = octx.out_ready[0];
                memmove(&octx.out_ready[0], &octx.out_ready[1], (--octx.out_ready_cnt) * sizeof(outb));
            } else if (octx.in_free_cnt > 0u && !eos_sent) {
                inb = octx.in_free[0];
                memmove(&octx.in_free[0], &octx.in_free[1], (--octx.in_free_cnt) * sizeof(inb));
            } else if (octx.eos_seen || octx.has_err) {
                pthread_mutex_unlock(&octx.mu);
                break;
            } else if (eos_sent && r->out_frames >= r->in_frames) {
                uint64_t now_w = dijun_bench_now_ns();
                if (eos_wait_dl == 0ULL) eos_wait_dl = now_w + 2000000000ULL;
                if (now_w >= eos_wait_dl) {
                    pthread_mutex_unlock(&octx.mu);
                    break;
                }
                struct timespec ts; m4_make_rt_deadline(&ts, 20u);
                (void)pthread_cond_timedwait(&octx.cv, &octx.mu, &ts);
            } else {
                struct timespec ts; m4_make_rt_deadline(&ts, 20u);
                (void)pthread_cond_timedwait(&octx.cv, &octx.mu, &ts);
            }
            pthread_mutex_unlock(&octx.mu);
            if (inb) {
                if (r->in_frames < target_frames) {
                    uint32_t sidx = r->in_frames & 1u;
                    uintptr_t pval = (uintptr_t)&dyn_bhs[sidx].bh;
                    memset(inb->pBuffer, 0, 32u);
                    memcpy(inb->pBuffer + 8u, &pval, sizeof(pval));
                    inb->nOffset = 0u; inb->nFilledLen = 32u;
                    inb->nTimeStamp = (OMX_TICKS)((uint64_t)r->in_frames * 16666ULL);
                    inb->nFlags = (r->in_frames == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
                    uint64_t te0 = dijun_bench_now_ns();
                    OMX_U32 etb_rc = comp->EmptyThisBuffer(hcomp, inb);
                    uint64_t te1 = dijun_bench_now_ns();
                    if (te1 >= te0) etb_total_ns += (te1 - te0);
                    if (etb_rc == OMX_ErrorNone) {
                        r->in_frames++;
                    } else {
                        char m[48]; snprintf(m, sizeof(m), "etb_err(0x%08x)", etb_rc);
                        m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                        break;
                    }
                } else {
                    inb->nOffset = 0u; inb->nFilledLen = 0u; inb->nFlags = OMX_BUFFERFLAG_EOS;
                    (void)comp->EmptyThisBuffer(hcomp, inb);
                    eos_sent = 1;
                }
            }
            if (outb) {
                uint64_t t_now = dijun_bench_now_ns();
                if (outb->nFilledLen > 0u && outb->pBuffer) {
                    if (outb->nAllocLen > 0u &&
                        ((uint64_t)outb->nOffset + (uint64_t)outb->nFilledLen > (uint64_t)outb->nAllocLen)) {
                        char m[64];
                        snprintf(m, sizeof(m), "omx_out_oob(off=%u,len=%u,cap=%u)",
                                 outb->nOffset, outb->nFilledLen, outb->nAllocLen);
                        m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                        break;
                    }
                    const uint8_t *bs = outb->pBuffer + outb->nOffset;
                    int is_csd = (outb->nFlags & OMX_BUFFERFLAG_CODECCONFIG) ? 1 : 0;
                    int is_eos_tail = dijun_bench_is_eos_only_bitstream(
                        pos_cases[ci].bcodec, bs, outb->nFilledLen,
                        outb->nFlags, OMX_BUFFERFLAG_EOS);
                    if (!is_eos_tail) {
                        uint32_t pkt_sps = 0u, pkt_idr = 0u, pkt_p = 0u;
                        if (dijun_bench_count_annexb_nals(pos_cases[ci].bcodec, bs, outb->nFilledLen,
                                                          &pkt_sps, &pkt_idr, &pkt_p) == 0) {
                            r->sps_cnt += pkt_sps;
                            r->idr_cnt += pkt_idr;
                            r->p_cnt += pkt_p;
                        }
                    }
                    if (!vui_checked && !is_eos_tail) {
                        struct dijun_bs_hdr_audit ha;
                        if (dijun_bench_audit_bitstream_hdr(pos_cases[ci].bcodec, bs, outb->nFilledLen, &ha) == 0 && ha.has_sps) {
                            vui_checked = 1;
                            r->vui_p = ha.color_primaries;
                            r->vui_t = ha.transfer_characteristics;
                            r->vui_m = ha.matrix_coeffs;
                            r->vui_fr = ha.video_full_range;
                            r->sps_level_idc = ha.sps_level_idc;
                            r->bitstream_restriction_flag = ha.bitstream_restriction_flag;
                            r->max_num_reorder_frames = ha.max_num_reorder_frames;
                            r->max_dec_frame_buffering = ha.max_dec_frame_buffering;
                            r->vui_ok = (ha.vui_present && ha.color_primaries == 1u &&
                                         ha.transfer_characteristics == 1u && ha.matrix_coeffs == 1u &&
                                         ha.video_full_range == 0u) ? 1 : 0;
                        }
                    }
                    if (is_eos_tail) {
                        /* Exclude standalone EndOfSequence / EndOfBitstream / filler EOS tail NALs
                         * emitted by vcenc_strm_end() so out_frames & fps are never inflated (+1.67%). */
                        r->eos_tail_skipped++;
                    } else if (is_csd) {
                        if (!csd_buf && outb->nFilledLen <= 4096u) {
                            csd_buf = (uint8_t *)malloc(outb->nFilledLen);
                            if (csd_buf) { memcpy(csd_buf, bs, outb->nFilledLen); csd_len = outb->nFilledLen; }
                        }
                    } else {
                        if (r->out_frames == 0u && t_now >= t_s) {
                            r->first_frame_ms = (double)(t_now - t_s) / 1e6;
                        }
                        if (sc_lat_ms && sc_lat_cnt < (size_t)target_frames + 8u && t_now >= t_prev_out) {
                            sc_lat_ms[sc_lat_cnt++] = (double)(t_now - t_prev_out) / 1e6;
                        }
                        t_prev_out = t_now;
                        t_last_frame = t_now;
                        r->total_out_bytes += (uint64_t)outb->nFilledLen;
                        if (r->out_frames == 0u) r->f0_bytes = outb->nFilledLen;
                        else if (r->out_frames == 1u) r->f1_bytes = outb->nFilledLen;
                        if (want_mid >= 2u && r->out_frames == want_mid) {
                            r->steady_mid_bytes = outb->nFilledLen;
                        }
                        if (want_tail > want_mid && r->out_frames == want_tail) {
                            r->steady_tail_bytes = outb->nFilledLen;
                        }
                        if (saved && saved_cnt < saved_cap && saved_cnt == r->out_frames) {
                            size_t pre = (saved_cnt == 0u && csd_buf && csd_len > 0u) ? csd_len : 0u;
                            size_t need_len = pre + (size_t)outb->nFilledLen;
                            if (saved_cnt < 2u ||
                                (need_len <= k_saved_max_bytes &&
                                 saved_total_bytes <= k_saved_max_bytes - need_len)) {
                                saved[saved_cnt].data = (uint8_t *)malloc(need_len);
                                if (saved[saved_cnt].data) {
                                    if (pre > 0u) memcpy(saved[saved_cnt].data, csd_buf, pre);
                                    memcpy(saved[saved_cnt].data + pre, bs, outb->nFilledLen);
                                    saved[saved_cnt].len = need_len;
                                    saved[saved_cnt].src_slot = r->out_frames & 1u;
                                    saved_total_bytes += need_len;
                                    saved_cnt++;
                                }
                            }
                        }
                        r->out_frames++;
                    }
                }
                if (!(outb->nFlags & OMX_BUFFERFLAG_EOS)) {
                    outb->nFilledLen = 0u; outb->nFlags = 0u;
                    (void)comp->FillThisBuffer(hcomp, outb);
                }
            }
        }
        uint64_t t_end = dijun_bench_now_ns();
        r->elapsed_ms = (t_end >= t_s) ? ((double)(t_end - t_s) / 1e6) : 0.0;
        if (t_last_frame >= t_s && r->out_frames > 0u) {
            r->encode_frames_ms = (double)(t_last_frame - t_s) / 1e6;
            r->eos_drain_ms = (t_end >= t_last_frame) ? ((double)(t_end - t_last_frame) / 1e6) : 0.0;
        }
        if (r->in_frames > 0u) {
            r->etb_avg_ms = ((double)etb_total_ns / 1e6) / (double)r->in_frames;
        }
        if (sc_lat_ms && sc_lat_cnt > 0u) {
            dijun_bench_compute_latency_stats(sc_lat_ms, sc_lat_cnt, &r->p50_ms, &r->p99_ms, NULL);
        }
        free(sc_lat_ms);
        if (r->elapsed_ms > 0.0) r->fps = (double)r->out_frames * 1000.0 / r->elapsed_ms;
        if (r->out_frames > 0u) {
            r->actual_mbps = ((double)r->total_out_bytes * 8.0 * 60.0) / ((double)r->out_frames * 1e6);
        }
        pthread_mutex_lock(&octx.mu);
        if (octx.has_err) {
            r->omx_err_code = octx.err_code;
            char m[64]; snprintf(m, sizeof(m), "omx_err(0x%08x)", octx.err_code);
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
        pthread_mutex_unlock(&octx.mu);
pos_clean_omx:
        if (comp && hcomp) {
            (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
            (void)omx_wait_state(&octx, OMX_StateIdle, 2000u);
            (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            for (uint32_t i = 0u; i < 4u; i++) if (in_h[i]) (void)comp->FreeBuffer(hcomp, 0u, in_h[i]);
            for (uint32_t i = 0u; i < 4u; i++) if (out_h[i]) (void)comp->FreeBuffer(hcomp, 1u, out_h[i]);
            (void)omx_wait_state(&octx, OMX_StateLoaded, 2000u);
            (void)omx.free_handle(hcomp);
        }
        pthread_cond_destroy(&octx.cv);
        pthread_mutex_destroy(&octx.mu);

        if (r->fail_reason[0] == '\0') {
            if (saved_cnt == 0u || !ref_nv12[0] || !ref_nv12[1]) {
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "roundtrip_psnr_missing_buf");
            } else {
                struct enc_profile_spec esp = {
                    pos_cases[ci].id, pos_cases[ci].codec_str, pos_cases[ci].bcodec, pos_cases[ci].wcodec,
                    DIJUN_BENCH_FMT_NV12, DIJUN_VPU_FMT_NV12, w, h, 60u, target_frames, case_bitrate, 8u, 0
                };
                struct dijun_bench_case_result tmp;
                memset(&tmp, 0, sizeof(tmp));
                struct enc_steady_psnr_telemetry st;
                memset(&st, 0, sizeof(st));
                if (want_mid >= 2u && saved_cnt > (size_t)want_mid) {
                    st.mid_frame = want_mid;
                    r->steady_mid_frame = st.mid_frame;
                    if (want_tail > st.mid_frame && saved_cnt > (size_t)want_tail) {
                        st.tail_frame = want_tail;
                    } else if (saved_cnt > (size_t)st.mid_frame + 1u) {
                        st.tail_frame = (uint32_t)(saved_cnt - 1u);
                        r->steady_tail_bytes = (uint32_t)saved[st.tail_frame].len;
                    }
                    r->steady_tail_frame = st.tail_frame;
                    if (st.tail_frame == 0u) r->steady_tail_bytes = 0u;
                } else {
                    r->steady_mid_frame = 0u;
                    r->steady_mid_bytes = 0u;
                    r->steady_tail_frame = 0u;
                    r->steady_tail_bytes = 0u;
                }
                int psnr_rc = verify_encoded_roundtrip_psnr_ex(&vdi, opts->socket_path, &esp,
                                                               saved, saved_cnt,
                                                               ref_nv12, ref_len, ref_sb, h,
                                                               &tmp, &st);
                if (psnr_rc != 0 || tmp.psnr_samples == 0u) {
                    char m[64];
                    snprintf(m, sizeof(m), "roundtrip_psnr_failed(rc=%d,samples=%u)", psnr_rc, tmp.psnr_samples);
                    m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                } else {
                    r->min_psnr_db = tmp.min_psnr_db;
                    r->avg_psnr_db = tmp.avg_psnr_db;
                    r->steady_samples = st.samples;
                    r->steady_mid_psnr_db = st.mid_psnr_db;
                    r->steady_tail_psnr_db = st.tail_psnr_db;
                    if (r->min_psnr_db < 32.0) {
                        char m[48]; snprintf(m, sizeof(m), "low_psnr(%.2f)", r->min_psnr_db);
                        m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                    }
                }
            }
        }
        free(csd_buf);
        if (saved) {
            for (size_t k = 0u; k < saved_cnt; k++) free(saved[k].data);
            free(saved);
        }
pos_clean_fds:
        for (int s = 0; s < 2; s++) {
            free(ref_nv12[s]);
            if (in_maps[s]) munmap(in_maps[s], rgb_sz);
            if (in_fds[s] >= 0) close(in_fds[s]);
        }
        if (r->fail_reason[0] == '\0') {
            if (r->out_frames < target_frames) {
                char m[64]; snprintf(m, sizeof(m), "short_out(%u/%u)", r->out_frames, target_frames);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            } else if (r->out_frames > target_frames) {
                char m[64]; snprintf(m, sizeof(m), "extra_out(%u/%u)", r->out_frames, target_frames);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            }
            if (!r->vui_ok) {
                char m[64]; snprintf(m, sizeof(m), "bad_vui(%u/%u/%u/%u)", r->vui_p, r->vui_t, r->vui_m, r->vui_fr);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            }
            if (r->sps_cnt == 0u || r->idr_cnt == 0u) {
                char m[64]; snprintf(m, sizeof(m), "missing_sps_or_idr(sps=%u,idr=%u)", r->sps_cnt, r->idr_cnt);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            }
            if (target_frames >= 2u && r->p_cnt == 0u) {
                char m[64]; snprintf(m, sizeof(m), "all_idr_zero_p(idr=%u,p=%u)", r->idr_cnt, r->p_cnt);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            } else if (target_frames >= 10u && r->idr_cnt > r->p_cnt) {
                char m[64]; snprintf(m, sizeof(m), "excess_idr_gop_broken(idr=%u,p=%u)", r->idr_cnt, r->p_cnt);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            }
            if (pos_cases[ci].bcodec == DIJUN_BENCH_CODEC_AVC) {
                if (!r->bitstream_restriction_flag || r->max_num_reorder_frames != 0u ||
                    r->max_dec_frame_buffering < 1u || r->max_dec_frame_buffering > 4u ||
                    r->sps_level_idc == 0u) {
                    char m[96];
                    snprintf(m, sizeof(m), "bad_avc_sps_dpb(lvl=%u,br=%d,reord=%u,dpb=%u)",
                             (unsigned)r->sps_level_idc, r->bitstream_restriction_flag,
                             r->max_num_reorder_frames, r->max_dec_frame_buffering);
                    m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                }
            }
        }
pos_done:
        (void)dijun_bench_read_vpu_irqs(&irq1, NULL);
        r->vpu_irq_delta = (irq1 >= irq0) ? (irq1 - irq0) : 0ULL;
        dijun_bench_read_bridge_diag(opts->diag_log_path, &d1);
        if (opts->strict_hw && r->fail_reason[0] == '\0') {
            uint32_t ql = 0u; uint64_t qt = 0ULL;
            (void)dijun_bench_read_vpu_irqs(&qt, &ql);
            if (ql > 0u && r->vpu_irq_delta == 0ULL) {
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "strict_hw_no_vpu_irq");
            }
            if (d0.readable && d1.readable && d1.sw_fallback_frames > d0.sw_fallback_frames) {
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "sw_fallback_detected");
            }
        }
        int fd1 = dijun_bench_count_open_fds();
        r->fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
        if (r->fd_delta != 0) {
            char m[48]; snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
        r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
        if (r->passed) passed++; else failed++;
        printf("[VENC-SC] %-28s fmt=%2d out=%u/%u(eos_skip=%u) fps=%.1f p50=%.2fms csc1f=%.2fms "
               "br=%u(act=%.1fM) psnr=%.2f/%.2fdB f0=%uB f1=%uB steady(f%u=%.2fdB/%uB,f%u=%.2fdB/%uB,n=%u) "
               "gop(sps=%u,idr=%u,p=%u) lvl=%u dpb(br=%d,reord=%u,buf=%u) "
               "vui=%u/%u/%u/%u(%s) irq=%llu fd=%+d %s %s\n",
               r->case_id, r->ohos_format, r->out_frames, target_frames, r->eos_tail_skipped,
               r->fps, r->p50_ms, r->dmabuf_1f_csc_ms, r->bitrate_bps, r->actual_mbps,
               r->min_psnr_db, r->avg_psnr_db, r->f0_bytes, r->f1_bytes,
               r->steady_mid_frame, r->steady_mid_psnr_db, r->steady_mid_bytes,
               r->steady_tail_frame, r->steady_tail_psnr_db, r->steady_tail_bytes,
               r->steady_samples,
               r->sps_cnt, r->idr_cnt, r->p_cnt, (unsigned)r->sps_level_idc,
               r->bitstream_restriction_flag, r->max_num_reorder_frames, r->max_dec_frame_buffering,
               r->vui_p, r->vui_t, r->vui_m, r->vui_fr, r->vui_ok ? "ok" : "bad",
               (unsigned long long)r->vpu_irq_delta, r->fd_delta, r->passed ? "PASS" : "FAIL", r->fail_reason);
    }

    /* 3. Negative Fail-Closed probes: AFBC 0x71 dyn handle, RGBA_1010102 (34), RGB_565 (3) */
    const struct {
        const char *id;
        int32_t     fmt;
        uint64_t    modifier;
        int         check_setparam;
    } neg_cases[3] = {
        { "sc_neg_afbc_0x71_dyn_handle", OHOS_PIXEL_FMT_RGBA_8888,    0x0800000000000071ULL, 0 },
        { "sc_neg_rgba_1010102",         OHOS_PIXEL_FMT_RGBA_1010102, 0ULL,                  1 },
        { "sc_neg_rgb565_fmt3",          OHOS_PIXEL_FMT_RGB_565,      0ULL,                  1 },
    };
    for (size_t ni = 0u; ni < 3u; ni++) {
        if (!case_matches_filter(opts, neg_cases[ni].id)) continue;
        struct m4_venc_sc_res *r = &results[cnt++];
        memset(r, 0, sizeof(*r));
        snprintf(r->case_id, sizeof(r->case_id), "%s", neg_cases[ni].id);
        snprintf(r->codec, sizeof(r->codec), "hevc");
        r->ohos_format = neg_cases[ni].fmt;
        r->width = 320u; r->height = 192u;
        int fd0 = dijun_bench_count_open_fds();
        if (!omx_inited) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_unavailable");
            goto neg_done;
        }
        int in_fd = -1;
        uint32_t rgb_sb = (320u * 4u + 63u) & ~63u;
        uint32_t rgb_sz = rgb_sb * 192u;
        if (m4_alloc_buf_fd(&vdi, opts->socket_path, rgb_sz, &in_fd) != 0) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "alloc_in_fd_failed");
            goto neg_done;
        }
        struct omx_sync_ctx octx;
        memset(&octx, 0, sizeof(octx));
        pthread_mutex_init(&octx.mu, NULL);
        pthread_cond_init(&octx.cv, NULL);
        octx.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { omx_cb_event, omx_cb_ebd, omx_cb_fbd };
        OMX_HANDLETYPE hcomp = NULL;
        OMX_COMPONENTTYPE *comp = NULL;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h = NULL;
        uint8_t dyn_slot[32];
        memset(dyn_slot, 0, sizeof(dyn_slot));
        if (omx.get_handle(&hcomp, (OMX_STRING)"OMX.xring.video.encoder.hevc", &octx, &cbs) != OMX_ErrorNone || !hcomp) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_get_handle_failed");
            goto neg_clean;
        }
        comp = (OMX_COMPONENTTYPE *)hcomp;
        if (neg_cases[ni].check_setparam) {
            OMX_EXT_CODEC_VIDEO_PORT_FORMAT cf = {
                (OMX_U32)sizeof(cf), 0x01010002u, 0u, 0u, 0u, neg_cases[ni].fmt, (30u << 16)
            };
            OMX_U32 sp_rc = comp->SetParameter(hcomp, OMX_IndexExtCodecVideoPortFormat, &cf);
            if (sp_rc != OMX_ErrorUnsupportedSetting) {
                char m[64]; snprintf(m, sizeof(m), "setparam_ext_not_rejected(0x%08x)", sp_rc);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            }
        }
        OMX_EXT_USE_BUFFER_TYPE ubt = { (OMX_U32)sizeof(ubt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_DYN_HDL };
        (void)comp->SetParameter(hcomp, OMX_IndexExtUseBufferType, &ubt);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = (OMX_U32)sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            (void)comp->GetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = 320u; pd.video.nFrameHeight = 192u;
            pd.nBufferCountActual = 1u;
            if (pidx == 0u) pd.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_RGBA_8888;
            else pd.nBufferSize = 262144u;
            (void)comp->SetParameter(hcomp, OMX_IndexParamPortDefinition, &pd);
        }
        (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
        if (comp->UseBuffer(hcomp, &in_h, 0u, NULL, 32u, dyn_slot) != OMX_ErrorNone ||
            comp->AllocateBuffer(hcomp, &out_h, 1u, NULL, 262144u) != OMX_ErrorNone ||
            omx_wait_state(&octx, OMX_StateIdle, 3000u) != 0) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_idle_failed");
            goto neg_clean;
        }
        (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        if (omx_wait_state(&octx, OMX_StateExecuting, 3000u) != 0) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "omx_exec_failed");
            goto neg_clean;
        }
        struct {
            ohos_buffer_handle_full bh;
            uint32_t reserve[6];
        } bad_bh;
        memset(&bad_bh, 0, sizeof(bad_bh));
        bad_bh.bh.fd = in_fd; bad_bh.bh.width = 320; bad_bh.bh.height = 192;
        bad_bh.bh.stride = (int32_t)rgb_sb; bad_bh.bh.size = (int32_t)rgb_sz;
        bad_bh.bh.format = neg_cases[ni].fmt;
        bad_bh.bh.reserveInts = 5u;
        bad_bh.reserve[0] = 0x444A4D44u;
        bad_bh.reserve[1] = (uint32_t)(neg_cases[ni].modifier & 0xFFFFFFFFULL);
        bad_bh.reserve[2] = (uint32_t)(neg_cases[ni].modifier >> 32);
        uintptr_t pval = (uintptr_t)&bad_bh.bh;
        memcpy(dyn_slot + 8u, &pval, sizeof(pval));
        (void)comp->FillThisBuffer(hcomp, out_h);
        in_h->nOffset = 0u; in_h->nFilledLen = 32u; in_h->nFlags = 0u;
        OMX_U32 etb_rc = comp->EmptyThisBuffer(hcomp, in_h);
        if (etb_rc == OMX_ErrorUnsupportedSetting) {
            r->omx_err_code = etb_rc;
        } else {
            uint64_t dl = dijun_bench_now_ns() + 3000000000ULL;
            pthread_mutex_lock(&octx.mu);
            while (!octx.has_err && octx.fbd_count == 0u && dijun_bench_now_ns() < dl) {
                struct timespec ts; m4_make_rt_deadline(&ts, 20u);
                (void)pthread_cond_timedwait(&octx.cv, &octx.mu, &ts);
            }
            r->omx_err_code = octx.has_err ? octx.err_code : 0u;
            r->out_frames = octx.fbd_count;
            pthread_mutex_unlock(&octx.mu);
        }
        if (r->omx_err_code != OMX_ErrorUnsupportedSetting) {
            char m[64]; snprintf(m, sizeof(m), "expected_0x80001019_got_0x%08x", r->omx_err_code);
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
        if (r->out_frames != 0u) {
            m4_append_reason(r->fail_reason, sizeof(r->fail_reason), "unexpected_output_frame");
        }
neg_clean:
        if (comp && hcomp) {
            (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateIdle, NULL);
            (void)omx_wait_state(&octx, OMX_StateIdle, 1500u);
            (void)comp->SendCommand(hcomp, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            if (in_h) (void)comp->FreeBuffer(hcomp, 0u, in_h);
            if (out_h) (void)comp->FreeBuffer(hcomp, 1u, out_h);
            (void)omx_wait_state(&octx, OMX_StateLoaded, 1500u);
            (void)omx.free_handle(hcomp);
        }
        pthread_cond_destroy(&octx.cv);
        pthread_mutex_destroy(&octx.mu);
        if (in_fd >= 0) close(in_fd);
neg_done:
        {
            int fd1 = dijun_bench_count_open_fds();
            r->fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
            if (r->fd_delta != 0) {
                char m[48]; snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
                m4_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
            }
        }
        r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
        if (r->passed) passed++; else failed++;
        printf("[VENC-SC] %-28s err=0x%08x out=%u fd=%+d %s %s\n",
               r->case_id, r->omx_err_code, r->out_frames, r->fd_delta,
               r->passed ? "PASS" : "FAIL", r->fail_reason);
    }

    if (omx_inited) (void)omx.deinit();
    unload_omx_api(&omx);
    unload_vdi_api(&vdi);
    int fd_end = dijun_bench_count_open_fds();
    int total_fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : 0;
    int overall = (failed == 0u && passed > 0u && total_fd_delta == 0) ? 1 : 0;
    printf("[VENC-SC SUMMARY] total=%u passed=%u failed=%u fd_delta=%+d verdict=%s\n",
           cnt, passed, failed, total_fd_delta, overall ? "PASS" : "FAIL");

    if (opts->report_json && opts->report_json[0]) {
        FILE *fp = fopen(opts->report_json, "wb");
        if (fp) {
            fprintf(fp, "{\n  \"venc_screencap_mode\": true,\n  \"strict_hw\": %s,\n"
                        "  \"total\": %u,\n  \"passed\": %u,\n  \"failed\": %u,\n"
                        "  \"fd_delta\": %d,\n  \"overall_pass\": %s,\n  \"cases\": [\n",
                    opts->strict_hw ? "true" : "false", cnt, passed, failed,
                    total_fd_delta, overall ? "true" : "false");
            for (uint32_t i = 0u; i < cnt; i++) {
                const struct m4_venc_sc_res *r = &results[i];
                fprintf(fp, "    {\"case_id\": "); m4_json_escape(fp, r->case_id);
                fprintf(fp, ", \"codec\": "); m4_json_escape(fp, r->codec);
                fprintf(fp, ", \"ohos_format\": %d, \"width\": %u, \"height\": %u"
                            ", \"in_frames\": %u, \"out_frames\": %u, \"eos_tail_skipped\": %u"
                            ", \"bitrate_bps\": %u, \"total_out_bytes\": %llu, \"actual_mbps\": %.2f"
                            ", \"elapsed_ms\": %.2f, \"encode_frames_ms\": %.2f, \"eos_drain_ms\": %.2f"
                            ", \"first_frame_ms\": %.2f, \"p50_ms\": %.2f, \"p99_ms\": %.2f"
                            ", \"etb_avg_ms\": %.3f, \"dmabuf_1f_csc_ms\": %.2f"
                            ", \"fps\": %.2f, \"min_psnr_db\": %.2f, \"avg_psnr_db\": %.2f"
                            ", \"f0_bytes\": %u, \"f1_bytes\": %u"
                            ", \"steady_mid_frame\": %u, \"steady_mid_bytes\": %u, \"steady_mid_psnr_db\": %.2f"
                            ", \"steady_tail_frame\": %u, \"steady_tail_bytes\": %u, \"steady_tail_psnr_db\": %.2f"
                            ", \"steady_samples\": %u"
                            ", \"neon_frame_ms\": %.2f, \"max_diff\": %u, \"alloc_src\": ",
                        r->ohos_format, r->width, r->height, r->in_frames, r->out_frames,
                        r->eos_tail_skipped, r->bitrate_bps, (unsigned long long)r->total_out_bytes,
                        r->actual_mbps, r->elapsed_ms, r->encode_frames_ms, r->eos_drain_ms,
                        r->first_frame_ms, r->p50_ms, r->p99_ms, r->etb_avg_ms, r->dmabuf_1f_csc_ms,
                        r->fps, r->min_psnr_db, r->avg_psnr_db,
                        r->f0_bytes, r->f1_bytes,
                        r->steady_mid_frame, r->steady_mid_bytes, r->steady_mid_psnr_db,
                        r->steady_tail_frame, r->steady_tail_bytes, r->steady_tail_psnr_db,
                        r->steady_samples,
                        r->neon_frame_ms, r->max_diff);
                m4_json_escape(fp, r->alloc_src[0] ? r->alloc_src : "n/a");
                fprintf(fp, ", \"vui_ok\": %s, \"vui\": \"%u/%u/%u/%u\""
                            ", \"sps_cnt\": %u, \"idr_cnt\": %u, \"p_cnt\": %u"
                            ", \"sps_level_idc\": %u, \"bitstream_restriction_flag\": %d"
                            ", \"max_num_reorder_frames\": %u, \"max_dec_frame_buffering\": %u"
                            ", \"omx_err_code\": \"0x%08x\", \"vpu_irq_delta\": %llu"
                            ", \"fd_delta\": %d, \"passed\": %s, \"fail_reason\": ",
                        r->vui_ok ? "true" : "false", r->vui_p, r->vui_t, r->vui_m, r->vui_fr,
                        r->sps_cnt, r->idr_cnt, r->p_cnt,
                        (unsigned)r->sps_level_idc, r->bitstream_restriction_flag,
                        r->max_num_reorder_frames, r->max_dec_frame_buffering,
                        r->omx_err_code, (unsigned long long)r->vpu_irq_delta, r->fd_delta,
                        r->passed ? "true" : "false");
                m4_json_escape(fp, r->fail_reason);
                fprintf(fp, "}%s\n", (i + 1u < cnt) ? "," : "");
            }
            fprintf(fp, "  ]\n}\n");
            fclose(fp);
        }
    }
    return overall ? 0 : 1;
}

/* ============================================================================
 * CLI Parsing & Main Entrypoint
 * ============================================================================ */

static void print_usage(const char *prog)
{
    printf("Usage: %s [options]\n"
           "  --layer-a              Run Layer A (VDI v2 Zero-Copy + OMX IL direct tests)\n"
           "  --layer-b              Run Layer B (OH_AVCodec northbound C-API tests)\n"
           "  --concurrent           Run 4 VDEC + 2 VENC concurrent stress & fd_delta==0 test\n"
           "  --all                  Run Layer A + Layer B + Concurrent (34 cases, default)\n"
           "  --afbc-hw-surf         Run 4 pure-HW AFBC Surface OH_AVCodec decode probes (no CPU_READ)\n"
           "  --real-player          Run 9-case real video player acceptance suite (Imgo/536/AiMax/GLES/AVPlayer/Seek/Non128Stride)\n"
           "                         (auto-runs rp8c..rp8f HEVC8/HEVC10/VP9/AV1 non-128 checks when streams exist in --streams-dir)\n"
           "  --rp8-ext              Run standalone rp8c..rp8f non-128 stride Mali OES + CPU check (HEVC8/HEVC10/VP9/AV1)\n"
           "  --venc-screencap       Run silent 1440x3200 RGB32 screencap encode + VUI + AFBC/RGBA1010102 negative probes\n"
           "  --streams-dir <dir>    Directory containing test streams & .ref files\n"
           "                         (default: %s)\n"
           "  --report-json <path>   Structured JSON output path\n"
           "                         (default: %s)\n"
           "  --json <path>          Alias for --report-json <path>\n"
           "  --strict-hw            Enforce DIJUN_VPU_STRICT_HW_ENC=1 & zero SW fallback (default)\n"
           "  --no-strict-hw         Relax strict hardware-only enforcement\n"
           "  --socket <path>        Override VPU bridge socket (default: %s)\n"
           "  --vdi-so <path>        Override libdijun_vpu_codec_vdi.z.so path\n"
           "  --omx-so <path>        Override libOMX_Core.z.so path\n"
           "  --diag-log <path>      Override bridge diag log path\n"
           "  --frames <N>           Cap per-profile encode frame count\n"
           "  --avc-bitrate <bps>    Override AVC bitrate for --venc-screencap comparison (default: 24000000)\n"
           "  --case <substr>        Only run cases whose case_id contains <substr>\n"
           "  --help                 Show this help\n\n"
           "Recommended device shell invocation (uid=2000):\n"
           "  LD_LIBRARY_PATH=/system/lib64:/system/lib64/platformsdk:/system/lib64/chipset-sdk-sp:"
           "/system/lib64/chipset-pub-sdk:/system/lib64/ndk:/vendor/lib64:/vendor/lib64/chipsetsdk \\\n"
           "    /data/local/tmp/vpu_bench/dijun_vpu_ondevice_test --all --strict-hw \\\n"
           "    --streams-dir /data/local/tmp/vpu_bench/streams \\\n"
           "    --report-json /data/local/tmp/vpu_bench/vpu_bench_report.json\n",
           prog, DEFAULT_STREAMS_DIR, DEFAULT_REPORT_JSON, DIJUN_VPU_SOCKET_PATH);
}

int main(int argc, char **argv)
{
    struct bench_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.strict_hw     = 1;
    opts.streams_dir   = DEFAULT_STREAMS_DIR;
    opts.report_json   = DEFAULT_REPORT_JSON;
    opts.socket_path   = DIJUN_VPU_SOCKET_PATH;
    opts.vdi_so_path   = DEFAULT_VDI_SO;
    opts.omx_so_path   = DEFAULT_OMX_SO;
    opts.diag_log_path = DEFAULT_DIAG_LOG;

    int explicit_mode = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--layer-a") == 0) {
            opts.run_layer_a = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--layer-b") == 0) {
            opts.run_layer_b = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--concurrent") == 0) {
            opts.run_concurrent = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--all") == 0) {
            opts.run_layer_a = opts.run_layer_b = opts.run_concurrent = 1;
            explicit_mode = 1;
        } else if (strcmp(argv[i], "--afbc-hw-surf") == 0) {
            opts.run_afbc_hw_surf = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--real-player") == 0) {
            opts.run_real_player = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--rp8-ext") == 0) {
            opts.run_rp8_ext = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--venc-screencap") == 0) {
            opts.run_venc_screencap = 1; explicit_mode = 1;
        } else if (strcmp(argv[i], "--strict-hw") == 0) {
            opts.strict_hw = 1;
        } else if (strcmp(argv[i], "--no-strict-hw") == 0) {
            opts.strict_hw = 0;
        } else if (strcmp(argv[i], "--streams-dir") == 0 && i + 1 < argc) {
            opts.streams_dir = argv[++i];
        } else if ((strcmp(argv[i], "--report-json") == 0 ||
                    strcmp(argv[i], "--json") == 0) && i + 1 < argc) {
            opts.report_json = argv[++i];
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            opts.socket_path = argv[++i];
        } else if (strcmp(argv[i], "--vdi-so") == 0 && i + 1 < argc) {
            opts.vdi_so_path = argv[++i];
        } else if (strcmp(argv[i], "--omx-so") == 0 && i + 1 < argc) {
            opts.omx_so_path = argv[++i];
        } else if (strcmp(argv[i], "--diag-log") == 0 && i + 1 < argc) {
            opts.diag_log_path = argv[++i];
        } else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            opts.max_enc_frames = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--avc-bitrate") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            if (!arg[0] || arg[0] < '0' || arg[0] > '9') {
                fprintf(stderr, "Invalid --avc-bitrate value: %s (expected 0 or 100000..240000000)\n", arg);
                return 2;
            }
            errno = 0;
            char *endp = NULL;
            unsigned long long bv = strtoull(arg, &endp, 10);
            if (errno == ERANGE || !endp || *endp != '\0' ||
                (bv != 0ULL && (bv < 100000ULL || bv > 240000000ULL))) {
                fprintf(stderr, "Invalid --avc-bitrate value: %s (expected 0 or 100000..240000000)\n", arg);
                return 2;
            }
            opts.avc_sc_bitrate = (uint32_t)bv;
        } else if (strcmp(argv[i], "--case") == 0 && i + 1 < argc) {
            opts.case_filter = argv[++i];
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }
    if (!explicit_mode) {
        opts.run_layer_a = opts.run_layer_b = opts.run_concurrent = 1;
    }

    if (opts.strict_hw) {
        (void)setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);
    }

    if (opts.run_venc_screencap && !opts.run_layer_a && !opts.run_layer_b &&
        !opts.run_concurrent && !opts.run_afbc_hw_surf && !opts.run_real_player && !opts.run_rp8_ext) {
        return run_venc_screencap_suite(&opts);
    }

    if (opts.run_rp8_ext && !opts.run_real_player && !opts.run_layer_a && !opts.run_layer_b &&
        !opts.run_concurrent && !opts.run_afbc_hw_surf && !opts.run_venc_screencap) {
        return run_rp8_ext_suite(&opts, 0, NULL, NULL);
    }

    if (opts.run_real_player && !opts.run_layer_a && !opts.run_layer_b &&
        !opts.run_concurrent && !opts.run_afbc_hw_surf && !opts.run_venc_screencap) {
        struct dijun_rp_run_opts rp_opts;
        memset(&rp_opts, 0, sizeof(rp_opts));
        rp_opts.streams_dir = opts.streams_dir;
        rp_opts.report_json = opts.report_json;
        rp_opts.diag_log_path = opts.diag_log_path;
        rp_opts.case_filter = opts.case_filter;
        rp_opts.strict_hw = opts.strict_hw;
        int rp_rc = dijun_rp_run_suite(&rp_opts);
        if (m4_should_run_rp8_ext(&opts)) {
            int ext_only_filter = (opts.case_filter && opts.case_filter[0] &&
                                   (strstr(opts.case_filter, "rp8c") || strstr(opts.case_filter, "rp8d") ||
                                    strstr(opts.case_filter, "rp8e") || strstr(opts.case_filter, "rp8f"))) ? 1 : 0;
            uint32_t ep = 0u, ef = 0u;
            int ext_rc = run_rp8_ext_suite(&opts, ext_only_filter ? 2 : 1, &ep, &ef);
            if (ext_only_filter) return ext_rc;
            if (ext_rc != 0) rp_rc = 1;
        }
        return rp_rc;
    }

    struct dijun_bench_report *rep = (struct dijun_bench_report *)calloc(1u, sizeof(*rep));
    if (!rep) return 1;
    snprintf(rep->suite_version, sizeof(rep->suite_version), "%s", SUITE_VERSION_STR);
    snprintf(rep->streams_dir, sizeof(rep->streams_dir), "%s", opts.streams_dir);
    rep->strict_hw = opts.strict_hw;
    rep->afbc_hw_surf_mode = opts.run_afbc_hw_surf;
    rep->fd_start = dijun_bench_count_open_fds();
    rep->lb_fd_base = -1;
    rep->lb_fd_after = -1;
    rep->lb_fd_delta = 0;
    rep->lb_warmup_fds = 0;
    (void)dijun_bench_read_vpu_irqs(&rep->total_vpu_irq_before, &rep->vpu_irq_lines_found);
    dijun_bench_read_bridge_diag(opts.diag_log_path, &rep->diag_before);

    /* Load VDI + OMX libraries (used by Layer A, Concurrent, and Layer B roundtrip PSNR) */
    struct vdi_dl_api vdi;
    struct omx_dl_api omx;
    (void)load_vdi_api(&vdi, opts.vdi_so_path);
    (void)load_omx_api(&omx, opts.omx_so_path);

    if (vdi.loaded) {
        if (vdi.set_socket_override && opts.socket_path) {
            vdi.set_socket_override(opts.socket_path);
        }
        struct dijun_vpu_client cli;
        memset(&cli, 0, sizeof(cli));
        cli.sock_fd = -1;
        if (vdi.client_connect(&cli, opts.socket_path) == 0) {
            struct dijun_vpu_probe_resp_v2 pv2;
            memset(&pv2, 0, sizeof(pv2));
            if (vdi.client_query_caps && vdi.client_query_caps(&cli, &pv2) == 0) {
                rep->vpu_probe_ok     = 1;
                rep->dec_caps_mask    = pv2.dec_caps_mask;
                rep->enc_caps_mask    = pv2.enc_caps_mask;
                rep->dec_max_width    = pv2.dec_max_width;
                rep->dec_max_height   = pv2.dec_max_height;
                rep->enc_max_width    = pv2.enc_max_width;
                rep->enc_max_height   = pv2.enc_max_height;
                rep->os4_vpusdk_ready = pv2.base.os4_vpusdk_ready;
                rep->max_ext_out_bufs = pv2.max_ext_out_bufs;
                snprintf(rep->backend_desc, sizeof(rep->backend_desc), "%s", pv2.base.backend_desc);
            } else if (vdi.client_probe && vdi.client_probe(&cli, &pv2.base) == 0) {
                rep->vpu_probe_ok     = 1;
                rep->os4_vpusdk_ready = pv2.base.os4_vpusdk_ready;
                snprintf(rep->backend_desc, sizeof(rep->backend_desc), "%s", pv2.base.backend_desc);
            }
            vdi.client_close(&cli);
        }
    }

    if (omx.loaded && omx.init() == OMX_ErrorNone) {
        for (OMX_U32 idx = 0u; idx < 24u; idx++) {
            char name[64];
            memset(name, 0, sizeof(name));
            if (omx.comp_name_enum(name, (OMX_U32)sizeof(name), idx) != OMX_ErrorNone) break;
            snprintf(rep->omx_components[rep->omx_component_count++], 64u, "%s", name);
        }
    }

    printf("[DIJUN-VPU-BENCH] version=%s strict_hw=%d vdi_loaded=%d omx_loaded=%d bridge_ok=%d "
           "dec_caps=0x%x enc_caps=0x%x max_dec=%ux%u max_enc=%ux%u omx_comps=%u vpu_irq_lines=%u\n",
           rep->suite_version, rep->strict_hw, vdi.loaded, omx.loaded, rep->vpu_probe_ok,
           rep->dec_caps_mask, rep->enc_caps_mask,
           rep->dec_max_width, rep->dec_max_height, rep->enc_max_width, rep->enc_max_height,
           rep->omx_component_count, rep->vpu_irq_lines_found);

    /* ---- Layer A ---- */
    if (opts.run_layer_a) {
        for (size_t i = 0u; i < g_dec_stream_cnt; i++) {
            run_layer_a_vdi_decode_case(&opts, &vdi, &g_dec_streams[i], rep);
        }
        const struct dec_stream_spec *sp_hevc = find_dec_spec("1080p60_hevc");
        const struct dec_stream_spec *sp_av1  = find_dec_spec("1080p60_av1");
        if (sp_hevc) run_layer_a_omx_dec_case(&opts, &omx, "OMX.xring.video.decoder.hevc", sp_hevc, rep);
        if (sp_av1)  run_layer_a_omx_dec_case(&opts, &omx, "OMX.dijun.video.decoder.av1",  sp_av1,  rep);
        run_layer_a_omx_enc_case(&opts, &omx, "OMX.xring.video.encoder.hevc", &g_enc_profiles[3], rep);

        for (size_t i = 0u; i < g_enc_profile_cnt; i++) {
            run_layer_a_vdi_encode_case(&opts, &vdi, &g_enc_profiles[i], rep);
        }
    }

    /* ---- Layer B & Pure-HW AFBC Surface Probe ---- */
    if (opts.run_layer_b || opts.run_afbc_hw_surf) {
        int fd_pre_lb = dijun_bench_count_open_fds();
        struct dijun_ohos_media_api oh;
        if (dijun_ohos_media_api_load(&oh) == 0) {
            /* P6 + R3-1D: Warm up OHOS NDK/IPC capabilities, buffer_vdi /dev/kmsg
             * singleton, and gralloc/encoder surface producer client singletons
             * before recording lb_fd_base. */
            if (oh.get_cap) {
                (void)oh.get_cap(oh.mime_hevc, false);
            }
            enumerate_oh_capabilities(&oh, rep);
            uint64_t irq_w0 = 0ULL, irq_w1 = 0ULL;
            (void)dijun_bench_read_vpu_irqs(&irq_w0, NULL);
            lb_warmup_process_singletons(&oh);
            (void)dijun_bench_read_vpu_irqs(&irq_w1, NULL);
            /* Exclude warmup 1-frame Surface encode IRQs from total business IRQ ledger */
            if (irq_w1 > irq_w0) {
                rep->total_vpu_irq_before += (irq_w1 - irq_w0);
            }
            rep->lb_fd_base = dijun_bench_count_open_fds();
            if (fd_pre_lb >= 0 && rep->lb_fd_base > fd_pre_lb) {
                rep->lb_warmup_fds = rep->lb_fd_base - fd_pre_lb;
            }
            printf("[Layer B] IPC warmup FD baseline: pre=%d base=%d (resident_ipc_fds=%d)\n",
                   fd_pre_lb, rep->lb_fd_base, rep->lb_warmup_fds);

            if (opts.run_layer_b) {
                const struct dec_stream_spec *s_h264_1080 = find_dec_spec("1080p60_h264");
                const struct dec_stream_spec *s_hevc_1080 = find_dec_spec("1080p60_hevc");
                const struct dec_stream_spec *s_vp9_1080  = find_dec_spec("1080p60_vp9");
                const struct dec_stream_spec *s_av1_1080  = find_dec_spec("1080p60_av1");
                const struct dec_stream_spec *s_4k_8bit   = find_dec_spec("4k60_hevc_8bit");
                const struct dec_stream_spec *s_4k_p010   = find_dec_spec("4k60_hevc_p010");
                const struct dec_stream_spec *s_8k_hevc   = find_dec_spec("8k30_hevc");

                if (s_h264_1080) run_layer_b_decode_case(&opts, &oh, s_h264_1080, 0, 0, rep);
                if (s_hevc_1080) {
                    run_layer_b_decode_case(&opts, &oh, s_hevc_1080, 0, 0, rep);
                    run_layer_b_decode_case(&opts, &oh, s_hevc_1080, 1, 0, rep);
                    run_layer_b_decode_case(&opts, &oh, s_hevc_1080, 0, 1, rep);
                }
                if (s_vp9_1080) run_layer_b_decode_case(&opts, &oh, s_vp9_1080, 0, 0, rep);
                if (s_av1_1080) run_layer_b_decode_case(&opts, &oh, s_av1_1080, 0, 0, rep);
                if (s_4k_8bit)  run_layer_b_decode_case(&opts, &oh, s_4k_8bit,  1, 0, rep);
                if (s_4k_p010)  run_layer_b_decode_case(&opts, &oh, s_4k_p010,  1, 0, rep);
                if (s_8k_hevc)  run_layer_b_decode_case(&opts, &oh, s_8k_hevc,  1, 0, rep);

                /* Layer B Encoders: 1080p60 H264/HEVC Buffer + 4K60 P010 HDR Vivid Surface + 8K24 HEVC Surface */
                run_layer_b_encode_case(&opts, &oh, &vdi, &g_enc_profiles[2], 0, rep); /* 1080p60 h264 */
                run_layer_b_encode_case(&opts, &oh, &vdi, &g_enc_profiles[3], 0, rep); /* 1080p60 hevc */
                run_layer_b_encode_case(&opts, &oh, &vdi, &g_enc_profiles[5], 1, rep); /* 4k60 p010 hdrvivid */
                run_layer_b_encode_case(&opts, &oh, &vdi, &g_enc_profiles[6], 1, rep); /* 8k24 hevc */
            }

            if (opts.run_afbc_hw_surf) {
                size_t afbc_cnt = 0u;
                const struct dijun_afbc_hw_surf_case_spec *afbc_specs =
                    dijun_bench_afbc_hw_surf_specs(&afbc_cnt);
                for (size_t i = 0u; i < afbc_cnt; i++) {
                    run_afbc_hw_surf_decode_case(&opts, &oh, &afbc_specs[i], rep);
                }
            }

            dijun_ohos_media_api_unload(&oh);
            rep->lb_fd_after = dijun_bench_count_open_fds();
            if (rep->lb_fd_after >= 0 && rep->lb_fd_base >= 0) {
                rep->lb_fd_delta = rep->lb_fd_after - rep->lb_fd_base;
            }
        } else {
            fprintf(stderr, "[Layer B] OHOS media API dlopen failed: %s\n", oh.load_error);
            struct dijun_bench_case_result *r = alloc_report_case(rep);
            if (r) {
                snprintf(r->case_id, sizeof(r->case_id), "lb_api_load");
                snprintf(r->layer, sizeof(r->layer), "layer_b");
                snprintf(r->direction, sizeof(r->direction), "init");
                snprintf(r->mode, sizeof(r->mode), "dlopen");
                snprintf(r->codec, sizeof(r->codec), "all");
                snprintf(r->fail_reason, sizeof(r->fail_reason), "%s", oh.load_error);
                dijun_bench_evaluate_case(r, opts.strict_hw);
            }
        }
    }

    /* ---- Concurrent Stress ---- */
    if (opts.run_concurrent) {
        run_concurrent_stress(&opts, &vdi, rep);
    }

    if (omx.loaded) {
        (void)omx.deinit();
        unload_omx_api(&omx);
    }
    unload_vdi_api(&vdi);

    /* Final telemetry & summary accounting */
    (void)dijun_bench_read_vpu_irqs(&rep->total_vpu_irq_after, NULL);
    dijun_bench_read_bridge_diag(opts.diag_log_path, &rep->diag_after);
    rep->fd_end = dijun_bench_count_open_fds();
    if (rep->fd_end >= 0 && rep->fd_start >= 0) {
        rep->fd_delta = (rep->fd_end - rep->fd_start) - rep->lb_warmup_fds;
    }

    for (uint32_t i = 0u; i < rep->case_count; i++) {
        if (rep->cases[i].skipped) rep->total_skipped++;
        else if (rep->cases[i].passed) rep->total_passed++;
        else rep->total_failed++;
    }
    int conc_ok = (!rep->concurrent.executed || rep->concurrent.passed) ? 1 : 0;
    rep->overall_pass = (rep->total_failed == 0u && conc_ok &&
                         (rep->total_passed > 0u || rep->concurrent.executed)) ? 1 : 0;

    dijun_bench_print_table(rep);
    if (opts.report_json && opts.report_json[0]) {
        int jrc = dijun_bench_write_json_report(opts.report_json, rep);
        if (jrc == 0) {
            printf("[DIJUN-VPU-BENCH] JSON report written: %s\n", opts.report_json);
        } else {
            fprintf(stderr, "[DIJUN-VPU-BENCH] Failed to write JSON report %s (%d)\n",
                    opts.report_json, jrc);
        }
    }

    int exit_rc = rep->overall_pass ? 0 : 1;
    free(rep);
    if (opts.run_real_player) {
        struct dijun_rp_run_opts rp_opts;
        memset(&rp_opts, 0, sizeof(rp_opts));
        rp_opts.streams_dir = opts.streams_dir;
        rp_opts.report_json = NULL;
        rp_opts.diag_log_path = opts.diag_log_path;
        rp_opts.case_filter = opts.case_filter;
        rp_opts.strict_hw = opts.strict_hw;
        if (dijun_rp_run_suite(&rp_opts) != 0) exit_rc = 1;
        if (m4_should_run_rp8_ext(&opts)) {
            struct bench_opts ext_opts = opts;
            ext_opts.report_json = NULL;
            if (run_rp8_ext_suite(&ext_opts, 0, NULL, NULL) != 0) exit_rc = 1;
        }
    } else if (opts.run_rp8_ext) {
        struct bench_opts ext_opts = opts;
        ext_opts.report_json = NULL;
        if (run_rp8_ext_suite(&ext_opts, 0, NULL, NULL) != 0) exit_rc = 1;
    }
    if (opts.run_venc_screencap) {
        struct bench_opts sc_opts = opts;
        sc_opts.report_json = NULL;
        if (run_venc_screencap_suite(&sc_opts) != 0) exit_rc = 1;
    }
    return exit_rc;
}
