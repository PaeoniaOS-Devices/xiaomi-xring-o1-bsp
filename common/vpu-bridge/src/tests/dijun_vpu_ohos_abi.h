/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_ohos_abi.h - Empirically Verified HarmonyOS NEXT 7.0 (API 26)
 * Northbound C-API Dynamic Loader (dlopen/dlsym) for Layer B VPU Benchmark
 *
 * Every library path, exported symbol, struct layout, enum value, and key string
 * has been verified directly against active device images:
 *   - system_b_mod02_fit.img:
 *       /system/lib64/libnative_media_core.so        (OH_AVBuffer_*, OH_AVFormat_*)
 *       /system/lib64/libnative_media_codecbase.so   (OH_AVCapability_*, OH_MD_KEY_*)
 *       /system/lib64/libnative_media_vdec.so        (OH_VideoDecoder_*)
 *       /system/lib64/libnative_media_venc.so        (OH_VideoEncoder_*)
 *       /system/lib64/chipset-sdk-sp/libsurface.z.so (OH_NativeWindow_*, OH_NativeBuffer_*)
 *       /system/lib64/libnative_image.so             (OH_ConsumerSurface_*, OH_NativeImage_*)
 *   - Note: NO standalone libnative_media_avbuffer.so exists on device; all
 *     OH_AVBuffer_* and OH_AVFormat_* symbols live in libnative_media_core.so!
 * ============================================================================ */

#ifndef DIJUN_VPU_OHOS_ABI_H
#define DIJUN_VPU_OHOS_ABI_H

#include <dlfcn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef RTLD_NODELETE
#define RTLD_NODELETE 0x1000
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque OHOS C-API handle types */
typedef struct OH_AVCodec          OH_AVCodec;
typedef struct OH_AVFormat         OH_AVFormat;
typedef struct OH_AVBuffer         OH_AVBuffer;
typedef struct OH_AVCapability     OH_AVCapability;
typedef struct NativeWindow        OHNativeWindow;
typedef struct NativeWindowBuffer  OHNativeWindowBuffer;
typedef struct OH_NativeBuffer     OH_NativeBuffer;
typedef struct OH_NativeImage      OH_NativeImage;

/* Verified OH_AVErrCode values (native_averrors.h) */
typedef int32_t OH_AVErrCode;
#define OH_AV_ERR_OK                     0
#define OH_AV_ERR_NO_MEMORY              1
#define OH_AV_ERR_OPERATE_NOT_PERMIT     2
#define OH_AV_ERR_INVALID_VAL            3
#define OH_AV_ERR_IO                     4
#define OH_AV_ERR_TIMEOUT                5
#define OH_AV_ERR_UNKNOWN                6
#define OH_AV_ERR_SERVICE_DIED           7
#define OH_AV_ERR_INVALID_STATE          8
#define OH_AV_ERR_UNSUPPORT              9
#define OH_AV_ERR_INPUT_DATA_ERROR      10
#define OH_AV_ERR_UNSUPPORTED_FORMAT    11

/* Verified OH_AVCodecCategory (native_avcapability.h) */
typedef enum OH_AVCodecCategory {
    OH_AVCODEC_CAT_HARDWARE = 0,
    OH_AVCODEC_CAT_SOFTWARE = 1,
} OH_AVCodecCategory;

/* Verified OH_AVCodecType (native_avcapability.h, API 24+) */
typedef enum OH_AVCodecType {
    OH_AVCODEC_TYPE_VIDEO_ENCODER = 0,
    OH_AVCODEC_TYPE_VIDEO_DECODER = 1,
    OH_AVCODEC_TYPE_AUDIO_ENCODER = 2,
    OH_AVCODEC_TYPE_AUDIO_DECODER = 3,
} OH_AVCodecType;

/* Verified OH_AVPixelFormat (native_avformat.h) */
#define OH_AV_PIXEL_FORMAT_YUVI420        1
#define OH_AV_PIXEL_FORMAT_NV12           2
#define OH_AV_PIXEL_FORMAT_NV21           3
#define OH_AV_PIXEL_FORMAT_SURFACE_FORMAT 4
#define OH_AV_PIXEL_FORMAT_RGBA           5

/* Verified OH_NativeBuffer_Format (buffer_common.h) */
#define OH_NB_FMT_RGBA_8888              12
#define OH_NB_FMT_YCBCR_420_SP           24
#define OH_NB_FMT_YCRCB_420_SP           25
#define OH_NB_FMT_YCBCR_P010             35
#define OH_NB_FMT_YCRCB_P010             36

/* Verified OH_NativeBuffer_Usage (native_buffer.h) */
#define OH_NB_USAGE_CPU_READ             (1ULL << 0)
#define OH_NB_USAGE_CPU_WRITE            (1ULL << 1)
#define OH_NB_USAGE_MEM_DMA              (1ULL << 3)
#define OH_NB_USAGE_HW_RENDER            (1ULL << 8)
#define OH_NB_USAGE_HW_TEXTURE           (1ULL << 9)
#define OH_NB_USAGE_CPU_READ_OFTEN       (1ULL << 16)

/* Verified NativeWindowOperation (external_window.h) */
#define OH_NW_OP_SET_BUFFER_GEOMETRY     0
#define OH_NW_OP_GET_BUFFER_GEOMETRY     1
#define OH_NW_OP_GET_FORMAT              2
#define OH_NW_OP_SET_FORMAT              3
#define OH_NW_OP_GET_USAGE               4
#define OH_NW_OP_SET_USAGE               5
#define OH_NW_OP_SET_UI_TIMESTAMP       16

/* Verified OH_AVCodecBufferFlags (native_avbuffer_info.h) */
#define OH_AVCODEC_BUFFER_FLAGS_NONE             0u
#define OH_AVCODEC_BUFFER_FLAGS_EOS              (1u << 0)
#define OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME       (1u << 1)
#define OH_AVCODEC_BUFFER_FLAGS_INCOMPLETE_FRAME (1u << 2)
#define OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA       (1u << 3)

/* Verified Profile / ColorSpace / BitrateMode enums (native_avcodec_base.h) */
#define OH_AVC_PROFILE_HIGH              4
#define OH_HEVC_PROFILE_MAIN             0
#define OH_HEVC_PROFILE_MAIN_10          1
#define OH_COLOR_PRIMARY_BT709           1
#define OH_COLOR_PRIMARY_BT2020          9
#define OH_TRANSFER_BT709                1
#define OH_TRANSFER_PQ                  16
#define OH_TRANSFER_HLG                 18
#define OH_MATRIX_BT709                  1
#define OH_MATRIX_BT2020_NCL             9
#define OH_BITRATE_MODE_CBR              0
#define OH_BITRATE_MODE_VBR              1

/* Verified against libnative_media_core.so::OH_AVBuffer_GetBufferAttr @ 0x10870
 * and OH_AVBuffer_SetBufferAttr @ 0x10a34:
 *   +0x00 int64_t  pts
 *   +0x08 int32_t  size
 *   +0x0c int32_t  offset
 *   +0x10 uint32_t flags
 */
typedef struct OH_AVCodecBufferAttr {
    int64_t  pts;
    int32_t  size;
    int32_t  offset;
    uint32_t flags;
} OH_AVCodecBufferAttr;

typedef struct OH_AVRange {
    int32_t minVal;
    int32_t maxVal;
} OH_AVRange;

typedef void (*OH_AVCodecOnError)(OH_AVCodec *codec, int32_t errorCode, void *userData);
typedef void (*OH_AVCodecOnStreamChanged)(OH_AVCodec *codec, OH_AVFormat *format, void *userData);
typedef void (*OH_AVCodecOnNeedInputBuffer)(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buffer, void *userData);
typedef void (*OH_AVCodecOnNewOutputBuffer)(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buffer, void *userData);

/* Verified against libnative_media_vdec.so::OH_VideoDecoder_RegisterCallback @ 0xa5e8 */
typedef struct OH_AVCodecCallback {
    OH_AVCodecOnError           onError;
    OH_AVCodecOnStreamChanged   onStreamChanged;
    OH_AVCodecOnNeedInputBuffer onNeedInputBuffer;
    OH_AVCodecOnNewOutputBuffer onNewOutputBuffer;
} OH_AVCodecCallback;

typedef struct OH_NativeBuffer_Config {
    int32_t width;
    int32_t height;
    int32_t format;
    int32_t usage;
    int32_t stride;
} OH_NativeBuffer_Config;

/* Verified OpenHarmony 56-byte BufferHandle (native_window/buffer_handle.h) */
typedef struct OH_BufferHandle {
    int32_t  fd;
    int32_t  width;
    int32_t  stride;
    int32_t  height;
    int32_t  size;
    int32_t  format;
    uint64_t usage;
    void    *virAddr;
    uint64_t phyAddr;
    uint32_t reserveFds;
    uint32_t reserveInts;
} OH_BufferHandle;

typedef void (*OH_OnFrameAvailable)(void *context);
typedef struct OH_OnFrameAvailableListener {
    void               *context;
    OH_OnFrameAvailable onFrameAvailable;
} OH_OnFrameAvailableListener;

typedef struct OH_RegionRect {
    int32_t x;
    int32_t y;
    uint32_t w;
    uint32_t h;
} OH_RegionRect;

typedef struct OH_Region {
    const OH_RegionRect *rects;
    int32_t rectNumber;
} OH_Region;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(OH_AVCodecBufferAttr) == 24u, "OH_AVCodecBufferAttr must be 24B");
_Static_assert(offsetof(OH_AVCodecBufferAttr, pts)    == 0x00u, "pts @ +0x00");
_Static_assert(offsetof(OH_AVCodecBufferAttr, size)   == 0x08u, "size @ +0x08");
_Static_assert(offsetof(OH_AVCodecBufferAttr, offset) == 0x0cu, "offset @ +0x0c");
_Static_assert(offsetof(OH_AVCodecBufferAttr, flags)  == 0x10u, "flags @ +0x10");
_Static_assert(sizeof(OH_AVCodecCallback) == 32u, "OH_AVCodecCallback must be 32B");
_Static_assert(sizeof(OH_AVRange) == 8u, "OH_AVRange must be 8B");
_Static_assert(sizeof(OH_NativeBuffer_Config) == 20u, "OH_NativeBuffer_Config must be 20B");
_Static_assert(sizeof(OH_BufferHandle) == 56u, "OH_BufferHandle must be 56B");
_Static_assert(offsetof(OH_BufferHandle, fd) == 0x00u, "OH_BufferHandle.fd @ +0x00");
_Static_assert(offsetof(OH_BufferHandle, size) == 0x10u, "OH_BufferHandle.size @ +0x10");
_Static_assert(offsetof(OH_BufferHandle, virAddr) == 0x20u, "OH_BufferHandle.virAddr @ +0x20");
_Static_assert(sizeof(OH_OnFrameAvailableListener) == 16u, "OH_OnFrameAvailableListener must be 16B");
#endif

struct dijun_ohos_media_api {
    void *dl_core;
    void *dl_codecbase;
    void *dl_vdec;
    void *dl_venc;
    void *dl_surface;
    void *dl_native_image;

    int core_ready;
    int surface_ready;
    int native_image_ready;
    char load_error[256];

    /* Resolved key strings from libnative_media_codecbase.so (or verified fallbacks) */
    const char *mime_avc;
    const char *mime_hevc;
    const char *mime_vp9;
    const char *mime_av1;
    const char *key_width;
    const char *key_height;
    const char *key_pixel_format;
    const char *key_frame_rate;
    const char *key_bitrate;
    const char *key_profile;
    const char *key_i_frame_interval;
    const char *key_bitrate_mode;
    const char *key_range_flag;
    const char *key_color_primaries;
    const char *key_transfer_char;
    const char *key_matrix_coeffs;
    const char *key_is_hdr_vivid;
    const char *key_video_stride;
    const char *key_video_slice_height;
    const char *key_video_pic_width;
    const char *key_video_pic_height;
    const char *key_max_input_size;
    const char *key_native_buf_format;

    /* libnative_media_core.so */
    OH_AVFormat *(*format_create)(void);
    OH_AVFormat *(*format_create_video)(const char *mime, int32_t w, int32_t h);
    void         (*format_destroy)(OH_AVFormat *fmt);
    bool         (*format_set_int)(OH_AVFormat *fmt, const char *key, int32_t val);
    bool         (*format_set_long)(OH_AVFormat *fmt, const char *key, int64_t val);
    bool         (*format_set_double)(OH_AVFormat *fmt, const char *key, double val);
    bool         (*format_get_int)(OH_AVFormat *fmt, const char *key, int32_t *out);
    bool         (*format_get_long)(OH_AVFormat *fmt, const char *key, int64_t *out);
    const char  *(*format_dump_info)(OH_AVFormat *fmt);

    uint8_t     *(*buf_get_addr)(OH_AVBuffer *buf);
    int32_t      (*buf_get_capacity)(OH_AVBuffer *buf);
    OH_AVErrCode (*buf_get_attr)(OH_AVBuffer *buf, OH_AVCodecBufferAttr *attr);
    OH_AVErrCode (*buf_set_attr)(OH_AVBuffer *buf, const OH_AVCodecBufferAttr *attr);
    OH_NativeBuffer *(*buf_get_native_buffer)(OH_AVBuffer *buf);

    /* libnative_media_codecbase.so */
    OH_AVCapability  *(*get_cap)(const char *mime, bool is_encoder);
    OH_AVCapability  *(*get_cap_by_cat)(const char *mime, bool is_encoder, OH_AVCodecCategory cat);
    OH_AVCapability **(*get_cap_list)(OH_AVCodecType type, uint32_t *count);
    const char       *(*cap_get_name)(OH_AVCapability *cap);
    const char       *(*cap_get_mime)(OH_AVCapability *cap);
    bool              (*cap_is_hw)(OH_AVCapability *cap);
    bool              (*cap_is_secure)(OH_AVCapability *cap);
    int32_t           (*cap_get_max_inst)(OH_AVCapability *cap);
    OH_AVErrCode      (*cap_get_w_range)(OH_AVCapability *cap, OH_AVRange *range);
    OH_AVErrCode      (*cap_get_h_range)(OH_AVCapability *cap, OH_AVRange *range);
    OH_AVErrCode      (*cap_get_fps_range)(OH_AVCapability *cap, OH_AVRange *range);
    OH_AVErrCode      (*cap_get_br_range)(OH_AVCapability *cap, OH_AVRange *range);
    OH_AVErrCode      (*cap_get_pix_fmts)(OH_AVCapability *cap, const int32_t **fmts, uint32_t *num);
    OH_AVErrCode      (*cap_get_nb_fmts)(OH_AVCapability *cap, const int32_t **fmts, uint32_t *num);

    /* libnative_media_vdec.so */
    OH_AVCodec  *(*vdec_create_by_mime)(const char *mime);
    OH_AVCodec  *(*vdec_create_by_name)(const char *name);
    OH_AVErrCode (*vdec_destroy)(OH_AVCodec *codec);
    OH_AVErrCode (*vdec_register_cb)(OH_AVCodec *codec, OH_AVCodecCallback cb, void *ud);
    OH_AVErrCode (*vdec_set_surface)(OH_AVCodec *codec, OHNativeWindow *win);
    OH_AVErrCode (*vdec_configure)(OH_AVCodec *codec, OH_AVFormat *fmt);
    OH_AVErrCode (*vdec_prepare)(OH_AVCodec *codec);
    OH_AVErrCode (*vdec_start)(OH_AVCodec *codec);
    OH_AVErrCode (*vdec_stop)(OH_AVCodec *codec);
    OH_AVErrCode (*vdec_flush)(OH_AVCodec *codec);
    OH_AVErrCode (*vdec_reset)(OH_AVCodec *codec);
    OH_AVFormat *(*vdec_get_out_desc)(OH_AVCodec *codec);
    OH_AVErrCode (*vdec_push_in_buf)(OH_AVCodec *codec, uint32_t index);
    OH_AVErrCode (*vdec_render_out_buf)(OH_AVCodec *codec, uint32_t index);
    OH_AVErrCode (*vdec_free_out_buf)(OH_AVCodec *codec, uint32_t index);

    /* libnative_media_venc.so */
    OH_AVCodec  *(*venc_create_by_mime)(const char *mime);
    OH_AVCodec  *(*venc_create_by_name)(const char *name);
    OH_AVErrCode (*venc_destroy)(OH_AVCodec *codec);
    OH_AVErrCode (*venc_register_cb)(OH_AVCodec *codec, OH_AVCodecCallback cb, void *ud);
    OH_AVErrCode (*venc_configure)(OH_AVCodec *codec, OH_AVFormat *fmt);
    OH_AVErrCode (*venc_get_surface)(OH_AVCodec *codec, OHNativeWindow **win);
    OH_AVErrCode (*venc_prepare)(OH_AVCodec *codec);
    OH_AVErrCode (*venc_start)(OH_AVCodec *codec);
    OH_AVErrCode (*venc_stop)(OH_AVCodec *codec);
    OH_AVErrCode (*venc_flush)(OH_AVCodec *codec);
    OH_AVErrCode (*venc_reset)(OH_AVCodec *codec);
    OH_AVFormat *(*venc_get_in_desc)(OH_AVCodec *codec);
    OH_AVErrCode (*venc_push_in_buf)(OH_AVCodec *codec, uint32_t index);
    OH_AVErrCode (*venc_free_out_buf)(OH_AVCodec *codec, uint32_t index);
    OH_AVErrCode (*venc_notify_eos)(OH_AVCodec *codec);

    /* libsurface.z.so */
    void    (*nw_destroy)(OHNativeWindow *win);
    int32_t (*nw_handle_opt)(OHNativeWindow *win, int code, ...);
    int32_t (*nw_request_buf)(OHNativeWindow *win, OHNativeWindowBuffer **buf, int *fence_fd);
    int32_t (*nw_flush_buf)(OHNativeWindow *win, OHNativeWindowBuffer *buf, int fence_fd, OH_Region region);
    int32_t (*nw_abort_buf)(OHNativeWindow *win, OHNativeWindowBuffer *buf);
    const OH_BufferHandle *(*nw_get_buf_handle)(OHNativeWindowBuffer *buf);
    int32_t (*nw_obj_ref)(void *obj);
    int32_t (*nw_obj_unref)(void *obj);
    int32_t (*nb_from_nw_buf)(OHNativeWindowBuffer *nw_buf, OH_NativeBuffer **out_nb);
    OH_NativeBuffer *(*nb_alloc)(const OH_NativeBuffer_Config *config);
    void    (*nb_get_config)(OH_NativeBuffer *nb, OH_NativeBuffer_Config *cfg);
    const OH_BufferHandle *(*nb_get_buf_handle)(OH_NativeBuffer *nb);
    int32_t (*nb_map)(OH_NativeBuffer *nb, void **vir_addr);
    int32_t (*nb_unmap)(OH_NativeBuffer *nb);
    int32_t (*nb_unref)(OH_NativeBuffer *nb);
    bool    (*nf_wait)(int fence_fd, uint32_t timeout_ms);
    void    (*nf_close)(int fence_fd);

    /* libnative_image.so */
    OH_NativeImage *(*cs_create)(void);
    int32_t         (*cs_set_def_size)(OH_NativeImage *img, int32_t w, int32_t h);
    int32_t         (*cs_set_def_usage)(OH_NativeImage *img, uint64_t usage);
    OHNativeWindow *(*ni_acquire_win)(OH_NativeImage *img);
    int32_t         (*ni_set_listener)(OH_NativeImage *img, OH_OnFrameAvailableListener l);
    int32_t         (*ni_unset_listener)(OH_NativeImage *img);
    int32_t         (*ni_acquire_buf)(OH_NativeImage *img, OHNativeWindowBuffer **buf, int *fence_fd);
    int32_t         (*ni_release_buf)(OH_NativeImage *img, OHNativeWindowBuffer *buf, int fence_fd);
    void            (*ni_destroy)(OH_NativeImage **img);
};

static inline const char *dijun_ohos_resolve_key_str(void *dl, const char *sym, const char *fallback)
{
    if (!dl || !sym) return fallback;
    const char *const *p = (const char *const *)dlsym(dl, sym);
    if (p && *p && (*p)[0] != '\0') return *p;
    return fallback;
}

static inline void *dijun_ohos_dlopen_first(const char *const *paths, size_t n, int flags,
                                            char *err_buf, size_t err_cap)
{
    const char *last_err = "unknown";
    for (size_t i = 0u; i < n; i++) {
        void *h = dlopen(paths[i], flags);
        if (h) return h;
        const char *e = dlerror();
        if (e) last_err = e;
    }
    if (err_buf && err_cap > 0u) {
        snprintf(err_buf, err_cap, "dlopen(%s) failed: %s", n ? paths[0] : "", last_err);
    }
    return NULL;
}

static inline int dijun_ohos_media_api_load(struct dijun_ohos_media_api *api)
{
    if (!api) return -1;
    memset(api, 0, sizeof(*api));

    static const char *const k_core[] = {
        "/system/lib64/libnative_media_core.so",
        "libnative_media_core.so",
    };
    static const char *const k_cbase[] = {
        "/system/lib64/libnative_media_codecbase.so",
        "libnative_media_codecbase.so",
    };
    static const char *const k_vdec[] = {
        "/system/lib64/libnative_media_vdec.so",
        "libnative_media_vdec.so",
    };
    static const char *const k_venc[] = {
        "/system/lib64/libnative_media_venc.so",
        "libnative_media_venc.so",
    };
    static const char *const k_surf[] = {
        "/system/lib64/chipset-sdk-sp/libsurface.z.so",
        "/system/lib64/chipset-pub-sdk/libsurface.z.so",
        "libsurface.z.so",
    };
    static const char *const k_nimg[] = {
        "/system/lib64/libnative_image.so",
        "libnative_image.so",
    };

    /* Load core & codecbase with RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE so sibling
     * libs resolve cleanly and C++ __cxa_atexit destructors never jump to unmapped pages */
    api->dl_core = dijun_ohos_dlopen_first(k_core, 2u, RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE,
                                           api->load_error, sizeof(api->load_error));
    if (!api->dl_core) return -1;

    api->dl_codecbase = dijun_ohos_dlopen_first(k_cbase, 2u, RTLD_NOW | RTLD_GLOBAL | RTLD_NODELETE,
                                                api->load_error, sizeof(api->load_error));
    if (!api->dl_codecbase) return -1;

    api->dl_vdec = dijun_ohos_dlopen_first(k_vdec, 2u, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE,
                                           api->load_error, sizeof(api->load_error));
    if (!api->dl_vdec) return -1;

    api->dl_venc = dijun_ohos_dlopen_first(k_venc, 2u, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE,
                                           api->load_error, sizeof(api->load_error));
    if (!api->dl_venc) return -1;

    /* Resolve authoritative const char * key variables exported by libnative_media_codecbase.so */
    api->mime_avc              = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_AVCODEC_MIMETYPE_VIDEO_AVC",  "video/avc");
    api->mime_hevc             = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_AVCODEC_MIMETYPE_VIDEO_HEVC", "video/hevc");
    api->mime_vp9              = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_AVCODEC_MIMETYPE_VIDEO_VP9",  "video/vp9");
    api->mime_av1              = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_AVCODEC_MIMETYPE_VIDEO_AV1",  "video/av1");
    api->key_width             = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_WIDTH",                "width");
    api->key_height            = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_HEIGHT",               "height");
    api->key_pixel_format      = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_PIXEL_FORMAT",         "pixel_format");
    api->key_frame_rate        = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_FRAME_RATE",           "frame_rate");
    api->key_bitrate           = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_BITRATE",              "bitrate");
    api->key_profile           = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_PROFILE",              "codec_profile");
    api->key_i_frame_interval  = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_I_FRAME_INTERVAL",     "i_frame_interval");
    api->key_bitrate_mode      = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_ENCODE_BITRATE_MODE", "video_encode_bitrate_mode");
    api->key_range_flag        = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_RANGE_FLAG",           "range_flag");
    api->key_color_primaries   = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_COLOR_PRIMARIES",      "color_primaries");
    api->key_transfer_char     = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_TRANSFER_CHARACTERISTICS", "transfer_characteristics");
    api->key_matrix_coeffs     = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_MATRIX_COEFFICIENTS",  "matrix_coefficients");
    api->key_is_hdr_vivid      = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_IS_HDR_VIVID",   "video_is_hdr_vivid");
    api->key_video_stride      = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_STRIDE",         "stride");
    api->key_video_slice_height= dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_SLICE_HEIGHT",   "video_slice_height");
    api->key_video_pic_width   = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_PIC_WIDTH",      "video_picture_width");
    api->key_video_pic_height  = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_PIC_HEIGHT",     "video_picture_height");
    api->key_max_input_size    = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_MAX_INPUT_SIZE",       "max_input_size");
    api->key_native_buf_format = dijun_ohos_resolve_key_str(api->dl_codecbase, "OH_MD_KEY_VIDEO_NATIVE_BUFFER_FORMAT", "video_graphic_pixel_format");

#define DIJUN_DLSYM(field, dl, sym) \
    do { *(void **)(&(api->field)) = dlsym((dl), (sym)); } while (0)

    DIJUN_DLSYM(format_create,       api->dl_core, "OH_AVFormat_Create");
    DIJUN_DLSYM(format_create_video, api->dl_core, "OH_AVFormat_CreateVideoFormat");
    DIJUN_DLSYM(format_destroy,      api->dl_core, "OH_AVFormat_Destroy");
    DIJUN_DLSYM(format_set_int,      api->dl_core, "OH_AVFormat_SetIntValue");
    DIJUN_DLSYM(format_set_long,     api->dl_core, "OH_AVFormat_SetLongValue");
    DIJUN_DLSYM(format_set_double,   api->dl_core, "OH_AVFormat_SetDoubleValue");
    DIJUN_DLSYM(format_get_int,      api->dl_core, "OH_AVFormat_GetIntValue");
    DIJUN_DLSYM(format_get_long,     api->dl_core, "OH_AVFormat_GetLongValue");
    DIJUN_DLSYM(format_dump_info,    api->dl_core, "OH_AVFormat_DumpInfo");

    DIJUN_DLSYM(buf_get_addr,          api->dl_core, "OH_AVBuffer_GetAddr");
    DIJUN_DLSYM(buf_get_capacity,      api->dl_core, "OH_AVBuffer_GetCapacity");
    DIJUN_DLSYM(buf_get_attr,          api->dl_core, "OH_AVBuffer_GetBufferAttr");
    DIJUN_DLSYM(buf_set_attr,          api->dl_core, "OH_AVBuffer_SetBufferAttr");
    DIJUN_DLSYM(buf_get_native_buffer, api->dl_core, "OH_AVBuffer_GetNativeBuffer");

    DIJUN_DLSYM(get_cap,          api->dl_codecbase, "OH_AVCodec_GetCapability");
    DIJUN_DLSYM(get_cap_by_cat,   api->dl_codecbase, "OH_AVCodec_GetCapabilityByCategory");
    DIJUN_DLSYM(get_cap_list,     api->dl_codecbase, "OH_AVCodec_GetCapabilityList");
    DIJUN_DLSYM(cap_get_name,     api->dl_codecbase, "OH_AVCapability_GetName");
    DIJUN_DLSYM(cap_get_mime,     api->dl_codecbase, "OH_AVCapability_GetMimeType");
    DIJUN_DLSYM(cap_is_hw,        api->dl_codecbase, "OH_AVCapability_IsHardware");
    DIJUN_DLSYM(cap_is_secure,    api->dl_codecbase, "OH_AVCapability_IsSecure");
    DIJUN_DLSYM(cap_get_max_inst, api->dl_codecbase, "OH_AVCapability_GetMaxSupportedInstances");
    DIJUN_DLSYM(cap_get_w_range,  api->dl_codecbase, "OH_AVCapability_GetVideoWidthRange");
    DIJUN_DLSYM(cap_get_h_range,  api->dl_codecbase, "OH_AVCapability_GetVideoHeightRange");
    DIJUN_DLSYM(cap_get_fps_range,api->dl_codecbase, "OH_AVCapability_GetVideoFrameRateRange");
    DIJUN_DLSYM(cap_get_br_range, api->dl_codecbase, "OH_AVCapability_GetEncoderBitrateRange");
    DIJUN_DLSYM(cap_get_pix_fmts, api->dl_codecbase, "OH_AVCapability_GetVideoSupportedPixelFormats");
    DIJUN_DLSYM(cap_get_nb_fmts,  api->dl_codecbase, "OH_AVCapability_GetVideoSupportedNativeBufferFormats");

    DIJUN_DLSYM(vdec_create_by_mime, api->dl_vdec, "OH_VideoDecoder_CreateByMime");
    DIJUN_DLSYM(vdec_create_by_name, api->dl_vdec, "OH_VideoDecoder_CreateByName");
    DIJUN_DLSYM(vdec_destroy,        api->dl_vdec, "OH_VideoDecoder_Destroy");
    DIJUN_DLSYM(vdec_register_cb,    api->dl_vdec, "OH_VideoDecoder_RegisterCallback");
    DIJUN_DLSYM(vdec_set_surface,    api->dl_vdec, "OH_VideoDecoder_SetSurface");
    DIJUN_DLSYM(vdec_configure,      api->dl_vdec, "OH_VideoDecoder_Configure");
    DIJUN_DLSYM(vdec_prepare,        api->dl_vdec, "OH_VideoDecoder_Prepare");
    DIJUN_DLSYM(vdec_start,          api->dl_vdec, "OH_VideoDecoder_Start");
    DIJUN_DLSYM(vdec_stop,           api->dl_vdec, "OH_VideoDecoder_Stop");
    DIJUN_DLSYM(vdec_flush,          api->dl_vdec, "OH_VideoDecoder_Flush");
    DIJUN_DLSYM(vdec_reset,          api->dl_vdec, "OH_VideoDecoder_Reset");
    DIJUN_DLSYM(vdec_get_out_desc,   api->dl_vdec, "OH_VideoDecoder_GetOutputDescription");
    DIJUN_DLSYM(vdec_push_in_buf,    api->dl_vdec, "OH_VideoDecoder_PushInputBuffer");
    DIJUN_DLSYM(vdec_render_out_buf, api->dl_vdec, "OH_VideoDecoder_RenderOutputBuffer");
    DIJUN_DLSYM(vdec_free_out_buf,   api->dl_vdec, "OH_VideoDecoder_FreeOutputBuffer");

    DIJUN_DLSYM(venc_create_by_mime, api->dl_venc, "OH_VideoEncoder_CreateByMime");
    DIJUN_DLSYM(venc_create_by_name, api->dl_venc, "OH_VideoEncoder_CreateByName");
    DIJUN_DLSYM(venc_destroy,        api->dl_venc, "OH_VideoEncoder_Destroy");
    DIJUN_DLSYM(venc_register_cb,    api->dl_venc, "OH_VideoEncoder_RegisterCallback");
    DIJUN_DLSYM(venc_configure,      api->dl_venc, "OH_VideoEncoder_Configure");
    DIJUN_DLSYM(venc_get_surface,    api->dl_venc, "OH_VideoEncoder_GetSurface");
    DIJUN_DLSYM(venc_prepare,        api->dl_venc, "OH_VideoEncoder_Prepare");
    DIJUN_DLSYM(venc_start,          api->dl_venc, "OH_VideoEncoder_Start");
    DIJUN_DLSYM(venc_stop,           api->dl_venc, "OH_VideoEncoder_Stop");
    DIJUN_DLSYM(venc_flush,          api->dl_venc, "OH_VideoEncoder_Flush");
    DIJUN_DLSYM(venc_reset,          api->dl_venc, "OH_VideoEncoder_Reset");
    DIJUN_DLSYM(venc_get_in_desc,    api->dl_venc, "OH_VideoEncoder_GetInputDescription");
    DIJUN_DLSYM(venc_push_in_buf,    api->dl_venc, "OH_VideoEncoder_PushInputBuffer");
    DIJUN_DLSYM(venc_free_out_buf,   api->dl_venc, "OH_VideoEncoder_FreeOutputBuffer");
    DIJUN_DLSYM(venc_notify_eos,     api->dl_venc, "OH_VideoEncoder_NotifyEndOfStream");

    if (!api->format_create || !api->format_destroy || !api->buf_get_addr ||
        !api->buf_get_attr || !api->buf_set_attr || !api->get_cap_by_cat ||
        !api->cap_is_hw || !api->cap_get_name || !api->vdec_create_by_name ||
        !api->vdec_register_cb || !api->vdec_configure || !api->vdec_start ||
        !api->venc_create_by_name || !api->venc_register_cb || !api->venc_configure) {
        snprintf(api->load_error, sizeof(api->load_error),
                 "missing required OH_AVCodec / OH_AVBuffer / OH_AVCapability symbols");
        return -1;
    }
    api->core_ready = 1;

    /* Optional surface & native_image libs for Surface Zero-Copy mode */
    char sub_err[128];
    api->dl_surface = dijun_ohos_dlopen_first(k_surf, 3u, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE, sub_err, sizeof(sub_err));
    if (api->dl_surface) {
        DIJUN_DLSYM(nw_destroy,       api->dl_surface, "OH_NativeWindow_DestroyNativeWindow");
        DIJUN_DLSYM(nw_handle_opt,    api->dl_surface, "OH_NativeWindow_NativeWindowHandleOpt");
        DIJUN_DLSYM(nw_request_buf,   api->dl_surface, "OH_NativeWindow_NativeWindowRequestBuffer");
        DIJUN_DLSYM(nw_flush_buf,     api->dl_surface, "OH_NativeWindow_NativeWindowFlushBuffer");
        DIJUN_DLSYM(nw_abort_buf,     api->dl_surface, "OH_NativeWindow_NativeWindowAbortBuffer");
        DIJUN_DLSYM(nw_get_buf_handle,api->dl_surface, "OH_NativeWindow_GetBufferHandleFromNative");
        DIJUN_DLSYM(nw_obj_ref,       api->dl_surface, "OH_NativeWindow_NativeObjectReference");
        DIJUN_DLSYM(nw_obj_unref,     api->dl_surface, "OH_NativeWindow_NativeObjectUnreference");
        DIJUN_DLSYM(nb_from_nw_buf,   api->dl_surface, "OH_NativeBuffer_FromNativeWindowBuffer");
        DIJUN_DLSYM(nb_alloc,         api->dl_surface, "OH_NativeBuffer_Alloc");
        DIJUN_DLSYM(nb_get_config,    api->dl_surface, "OH_NativeBuffer_GetConfig");
        DIJUN_DLSYM(nb_get_buf_handle,api->dl_surface, "OH_NativeBuffer_GetBufferHandle");
        DIJUN_DLSYM(nb_map,           api->dl_surface, "OH_NativeBuffer_Map");
        DIJUN_DLSYM(nb_unmap,         api->dl_surface, "OH_NativeBuffer_Unmap");
        DIJUN_DLSYM(nb_unref,         api->dl_surface, "OH_NativeBuffer_Unreference");
        DIJUN_DLSYM(nf_wait,          api->dl_surface, "OH_NativeFence_Wait");
        DIJUN_DLSYM(nf_close,         api->dl_surface, "OH_NativeFence_Close");
        if (api->nw_handle_opt && api->nw_request_buf && api->nw_flush_buf && api->nb_from_nw_buf) {
            api->surface_ready = 1;
        }
    }

    api->dl_native_image = dijun_ohos_dlopen_first(k_nimg, 2u, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE, sub_err, sizeof(sub_err));
    if (api->dl_native_image) {
        DIJUN_DLSYM(cs_create,        api->dl_native_image, "OH_ConsumerSurface_Create");
        DIJUN_DLSYM(cs_set_def_size,  api->dl_native_image, "OH_ConsumerSurface_SetDefaultSize");
        DIJUN_DLSYM(cs_set_def_usage, api->dl_native_image, "OH_ConsumerSurface_SetDefaultUsage");
        DIJUN_DLSYM(ni_acquire_win,   api->dl_native_image, "OH_NativeImage_AcquireNativeWindow");
        DIJUN_DLSYM(ni_set_listener,  api->dl_native_image, "OH_NativeImage_SetOnFrameAvailableListener");
        DIJUN_DLSYM(ni_unset_listener,api->dl_native_image, "OH_NativeImage_UnsetOnFrameAvailableListener");
        DIJUN_DLSYM(ni_acquire_buf,   api->dl_native_image, "OH_NativeImage_AcquireNativeWindowBuffer");
        DIJUN_DLSYM(ni_release_buf,   api->dl_native_image, "OH_NativeImage_ReleaseNativeWindowBuffer");
        DIJUN_DLSYM(ni_destroy,       api->dl_native_image, "OH_NativeImage_Destroy");
        if (api->cs_create && api->ni_acquire_win && api->ni_acquire_buf &&
            api->ni_release_buf && api->ni_destroy) {
            api->native_image_ready = 1;
        }
    }

#undef DIJUN_DLSYM
    return 0;
}

static inline void dijun_ohos_media_api_unload(struct dijun_ohos_media_api *api)
{
    if (!api) return;
    /* F1-B: Do NOT dlclose() OHOS C++ NDK libraries. They register __cxa_atexit
     * destructors invoked inside __funcs_on_exit() at process termination; unmapping
     * them causes a jump-to-unmapped-page crash. Handles use RTLD_NODELETE; only
     * clear local pointers and ready flags here. */
    api->dl_native_image = NULL;
    api->dl_surface      = NULL;
    api->dl_venc         = NULL;
    api->dl_vdec         = NULL;
    api->dl_codecbase    = NULL;
    api->dl_core         = NULL;
    api->core_ready = 0;
    api->surface_ready = 0;
    api->native_image_ready = 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_OHOS_ABI_H */
