/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P10-W3: Pure Userspace Native Huawei AOD Bridge (Route A) ABI definitions.
 *
 * Binary-grounded in .130 SP10 system/lib64/libaod_service.z.so
 * (SHA-256 61daf65c4aba10d67e4eab6d2afb9bcbe8691002b094068bed30503e26ddb689),
 * system/lib64/libaod_common.z.so, and chipset-sdk-sp/libdmabufheap.z.so.
 */
#ifndef DIJUN_AOD_BRIDGE_H
#define DIJUN_AOD_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "dijun_native_aod_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_AOD_DEV_PATH              "/dev/aod"
#define DIJUN_AOD_FDSAN_OWNER_TAG       0x0d004700ull
#define DIJUN_AOD_IOC_MAGIC             0xB2u

/* All 24 /dev/aod ioctl command numbers (magic 0xb2, size 8) */
#define DIJUN_AOD_NR_START              0x01u /* 0x4008b201 DoIoctlAodStart */
#define DIJUN_AOD_NR_RESUME             0x04u /* 0x4008b204 DoIoctlAodResume */
#define DIJUN_AOD_NR_BEGIN_UPDATE       0x05u /* 0x8008b205 DoIoctlAodBeginUpdate */
#define DIJUN_AOD_NR_END_UPDATE         0x06u /* 0x4008b206 DoIoctlAodEndUpdate */
#define DIJUN_AOD_NR_SET_TIME_INFO      0x07u /* 0x4008b207 DoIoctlSetTimeInfo */
#define DIJUN_AOD_NR_SET_TIME_DATA_SIZE 0x08u /* 0x4008b208 DoIoctlSetTimeDataSize */
#define DIJUN_AOD_NR_SET_TIME_RECT      0x09u /* 0x4008b209 DoIoctlSetTimeRect */
#define DIJUN_AOD_NR_GENERAL_OR_TRECT   0x15u /* 0x4008b215 cmd_type=42 GeneralCommonInfo, 45 UpdateTimeRect */
#define DIJUN_AOD_NR_SET_DYNAMIC_FB     0x16u /* 0x4008b216 DoIoctlSetDynamicFB */
#define DIJUN_AOD_NR_RELEASE_ION_BMP    0x17u /* 0x4008b217 DoIoctlAodReleaseIonBitmapBuffer */
#define DIJUN_AOD_NR_SET_FOLD_INFO      0x18u /* 0x4008b218 DoIoctlSetFoldInfo */
#define DIJUN_AOD_NR_PAUSE              0x19u /* 0x8008b219 DoIoctlAodPause */
#define DIJUN_AOD_NR_GET_POS            0x1Au /* 0x4008b21a / 0x8008b21a DoIoctlGetPos */
#define DIJUN_AOD_NR_GET_BACKLIGHT      0x1Du /* 0x4008b21d / 0x8008b21d DoIoctlGetAodBackLight */
#define DIJUN_AOD_NR_SET_DISPLAY_PARAM  0x1Eu /* 0x4008b21e DoIoctlAodSetDisplayParam */
#define DIJUN_AOD_NR_SET_VIVOBUS_LEVEL  0x20u /* 0x4008b220 DoIoctlSetVivobusLevel */
#define DIJUN_AOD_NR_GET_SHOW_STATUS    0x21u /* 0x4008b221 / 0x8008b221 DoIoctlGetAodShowStatus */
#define DIJUN_AOD_NR_SET_RENDER_BUFFER  0x22u /* 0x4008b222 DoIoctlSetRenderBuffer */
#define DIJUN_AOD_NR_PUSH_MODEL_DATA    0x24u /* 0x4008b224 DoIoctlAodPushModelData */
#define DIJUN_AOD_NR_FONT_LIST          0x25u /* 0x4008b225 DoIoctlAodFontList */
#define DIJUN_AOD_NR_SET_MAP_DATA       0x26u /* 0x4008b226 DoIoctlSetAodMapData */
#define DIJUN_AOD_NR_PCM_DATA           0x27u /* 0x4008b227 DoIoctlAodPcmData */
#define DIJUN_AOD_NR_RELEASE_RENDER_BUF 0x28u /* 0x4008b228 DoIoctlReleaseRenderBuffer */

/* Exact binary command codes */
#define DIJUN_AOD_CMD_IOCTL_START              0x4008B201u
#define DIJUN_AOD_CMD_IOCTL_RESUME             0x4008B204u
#define DIJUN_AOD_CMD_IOCTL_BEGIN_UPDATE       0x8008B205u
#define DIJUN_AOD_CMD_IOCTL_END_UPDATE         0x4008B206u
#define DIJUN_AOD_CMD_IOCTL_SET_TIME_INFO      0x4008B207u
#define DIJUN_AOD_CMD_IOCTL_SET_TIME_DATA_SIZE 0x4008B208u
#define DIJUN_AOD_CMD_IOCTL_SET_TIME_RECT      0x4008B209u
#define DIJUN_AOD_CMD_IOCTL_GENERAL_COMMON     0x4008B215u
#define DIJUN_AOD_CMD_IOCTL_SET_DYNAMIC_FB     0x4008B216u
#define DIJUN_AOD_CMD_IOCTL_RELEASE_ION_BMP    0x4008B217u
#define DIJUN_AOD_CMD_IOCTL_SET_FOLD_INFO      0x4008B218u
#define DIJUN_AOD_CMD_IOCTL_PAUSE              0x8008B219u
#define DIJUN_AOD_CMD_IOCTL_GET_POS_BIN        0x4008B21Au
#define DIJUN_AOD_CMD_IOCTL_GET_POS_IOR        0x8008B21Au
#define DIJUN_AOD_CMD_IOCTL_GET_BL_BIN         0x4008B21Du
#define DIJUN_AOD_CMD_IOCTL_GET_BL_IOR         0x8008B21Du
#define DIJUN_AOD_CMD_IOCTL_SET_DISPLAY_PARAM  0x4008B21Eu
#define DIJUN_AOD_CMD_IOCTL_SET_VIVOBUS_LEVEL  0x4008B220u
#define DIJUN_AOD_CMD_IOCTL_GET_SHOW_BIN       0x4008B221u
#define DIJUN_AOD_CMD_IOCTL_GET_SHOW_IOR       0x8008B221u
#define DIJUN_AOD_CMD_IOCTL_SET_RENDER_BUFFER  0x4008B222u
#define DIJUN_AOD_CMD_IOCTL_PUSH_MODEL_DATA    0x4008B224u
#define DIJUN_AOD_CMD_IOCTL_FONT_LIST          0x4008B225u
#define DIJUN_AOD_CMD_IOCTL_SET_MAP_DATA       0x4008B226u
#define DIJUN_AOD_CMD_IOCTL_PCM_DATA           0x4008B227u
#define DIJUN_AOD_CMD_IOCTL_RELEASE_RENDER_BUF 0x4008B228u

/* Shared cmd_type discriminators */
#define DIJUN_AOD_CMDTYPE_PAUSE                33u /* 0x21 */
#define DIJUN_AOD_CMDTYPE_GET_POS_FIXED        34u /* 0x22 */
#define DIJUN_AOD_CMDTYPE_GENERAL_COMMON_INFO  42u /* 0x2a */
#define DIJUN_AOD_CMDTYPE_SET_DYNAMIC_FB       43u /* 0x2b */
#define DIJUN_AOD_CMDTYPE_SET_FOLD_INFO        44u /* 0x2c */
#define DIJUN_AOD_CMDTYPE_UPDATE_TIME_RECT     45u /* 0x2d */
#define DIJUN_AOD_CMDTYPE_GET_POS_LIST         48u /* 0x30 */
#define DIJUN_AOD_CMDTYPE_GET_BACKLIGHT        52u /* 0x34 */
#define DIJUN_AOD_CMDTYPE_SET_DISPLAY_PARAM    54u /* 0x36 */
#define DIJUN_AOD_CMDTYPE_SET_VIVOBUS_LEVEL    57u /* 0x39 */
#define DIJUN_AOD_CMDTYPE_GET_SHOW_STATUS      58u /* 0x3a */
#define DIJUN_AOD_CMDTYPE_SET_RENDER_BUFFER    59u /* 0x3b */
#define DIJUN_AOD_CMDTYPE_PUSH_MODEL_DATA      64u /* 0x40 */
#define DIJUN_AOD_CMDTYPE_FONT_LIST            65u /* 0x41 */
#define DIJUN_AOD_CMDTYPE_SET_MAP_DATA         66u /* 0x42 */
#define DIJUN_AOD_CMDTYPE_PCM_DATA             67u /* 0x43 */

/*
 * Pixel format constants matching Huawei /dev/aod ABI + OHOS::Media::PixelFormat + RGBA_4444.
 * Binary-verified against .130 SP10 libaod_service.z.so (AddDynamicFB @ 0x363a4):
 * libaod_service ALWAYS sets DynamicFB.pixel_format = 1 for both 4 B/px RGBA_8888 and
 * 2 B/px ConvertRGBA8888ToRGBA4444 buffers (never OHOS ARGB_8888).
 */
enum dijun_aod_pixel_format {
	DIJUN_AOD_FMT_AUTO               = 0u,   /* Infer from buf_size / (w * h) */
	DIJUN_AOD_FMT_HUAWEI_DEFAULT     = 1u,   /* Huawei /dev/aod default (=1): infer RGBA_8888 (4 B/px) vs RGBA_4444 (2 B/px) */
	DIJUN_AOD_FMT_RGBA_565           = 2u,   /* RGB_565 / RGBA_565 (2 B/px) */
	DIJUN_AOD_FMT_RGBA_8888          = 3u,   /* Primary SceneBoard PixelMap (4 B/px) */
	DIJUN_AOD_FMT_BGRA_8888          = 4u,
	DIJUN_AOD_FMT_RGBA_4444          = 101u, /* Huawei libaod_common ConvertRGBA8888ToRGBA4444 (2 B/px) */
	DIJUN_AOD_FMT_EXPLICIT_ARGB_8888 = 102u  /* Explicit ARGB_8888 (disjoint from Huawei /dev/aod value 1) */
};

/* Binary-verified libdmabufheap.z.so DmabufHeapBuffer layout (24 B on LP64) */
struct dijun_dmabuf_heap_buffer {
	int      fd;
	int      reserved;
	size_t   size;
	uint64_t heap_flags;
};

/* Common 8-byte /dev/aod ioctl payload header */
struct dijun_aod_ioctl_hdr {
	uint32_t size;
	uint32_t cmd_type;
};

/* Binary-verified 28-byte entry in DoIoctlSetDynamicFB (0x2f270..0x2f324) */
struct dijun_aod_dynamic_fb_entry {
	uint32_t buf_size;
	int32_t  ion_buf_fd;
	uint32_t offset;
	uint32_t bitmap_type;
	uint32_t pixel_format; /* OHOS PixelFormat or 0/1 -> auto/RGBA8888 */
	uint32_t src_xres;
	uint32_t src_yres;
};

/* Binary-verified 28-byte AodLayer TLV-3 record in DoIoctlSetGeneralCommonInfo (0x1e5e8..0x1e768, 0x264f0) */
struct dijun_aod_layer_tlv_entry {
	uint16_t x;
	uint16_t y;
	uint16_t w;
	uint16_t h;
	uint8_t  pixel_format;   /* 0=inherit DynamicFB, 2=RGB565, 3=RGBA8888, 101=RGBA4444 */
	uint8_t  z_order;        /* Draw order ascending (0 = back, 255 = front) */
	uint8_t  visible;        /* 0 = hidden (or default visible if visibility_mask==0), nonzero = visible */
	uint8_t  flags;          /* bit0 = explicit visibility valid, bit1 = alpha in extra_x */
	uint16_t fb_index_start; /* Index into DoIoctlSetDynamicFB entries[] */
	uint16_t fb_index_count; /* Frame count for this layer */
	uint8_t  meta[8];
	uint16_t extra_x;
	uint16_t extra_y;
};

#define DIJUN_AOD_TLV_ENVELOPE   1u
#define DIJUN_AOD_TLV_GLOBAL     2u
#define DIJUN_AOD_TLV_LAYERS     3u
#define DIJUN_AOD_TLV_TRIGGERS   4u
#define DIJUN_AOD_TLV_ACTIONS    5u

#define DIJUN_AOD_MAX_DYNAMIC_FBS 64u
#define DIJUN_AOD_MAX_LAYERS      64u
#define DIJUN_AOD_MAX_TRACKED_FDS 128u
#define DIJUN_AOD_MAX_ALLOC_BYTES (64u * 1024u * 1024u)

#ifdef __cplusplus
#define DIJUN_BRIDGE_SA(cond, msg) static_assert((cond), msg)
#else
#define DIJUN_BRIDGE_SA(cond, msg) _Static_assert((cond), msg)
#endif

DIJUN_BRIDGE_SA(sizeof(struct dijun_dmabuf_heap_buffer) == 24u,
	"dijun_dmabuf_heap_buffer must be 24 bytes on LP64");
DIJUN_BRIDGE_SA(sizeof(struct dijun_aod_ioctl_hdr) == 8u,
	"dijun_aod_ioctl_hdr must be 8 bytes");
DIJUN_BRIDGE_SA(sizeof(struct dijun_aod_dynamic_fb_entry) == 28u,
	"dijun_aod_dynamic_fb_entry must be 28 bytes");
DIJUN_BRIDGE_SA(sizeof(struct dijun_aod_layer_tlv_entry) == 28u,
	"dijun_aod_layer_tlv_entry must be 28 bytes");

#undef DIJUN_BRIDGE_SA

#if defined(__GNUC__) || defined(__clang__)
#define DIJUN_BRIDGE_EXPORT __attribute__((visibility("default")))
#else
#define DIJUN_BRIDGE_EXPORT
#endif

/* Exported interposed DMA-BUF heap ABI matching chipset-sdk-sp/libdmabufheap.z.so */
DIJUN_BRIDGE_EXPORT int  DmabufHeapOpen(const char *heap_name);
DIJUN_BRIDGE_EXPORT void DmabufHeapClose(unsigned int fd);
DIJUN_BRIDGE_EXPORT int  DmabufHeapBufferAlloc(unsigned int fd, struct dijun_dmabuf_heap_buffer *buffer);
DIJUN_BRIDGE_EXPORT int  DmabufHeapBufferFree(struct dijun_dmabuf_heap_buffer *buffer);
DIJUN_BRIDGE_EXPORT int  DmabufHeapBufferSyncStart(unsigned int fd, unsigned int sync_type);
DIJUN_BRIDGE_EXPORT int  DmabufHeapBufferSyncEnd(unsigned int fd, unsigned int sync_type);

#ifdef DIJUN_HOST_TEST
/* Host-only introspection telemetry (excluded from ARM64 exports.map) */
struct dijun_aod_bridge_stats {
	uint32_t open_aod_hits;
	uint32_t close_aod_hits;
	uint32_t ioctl_total_hits;
	uint32_t ioctl_nr_hits[48];
	uint32_t heap_aod_opens;
	uint32_t heap_sec_opens;
	uint32_t buf_aod_allocs;
	uint32_t buf_sec_stub_allocs;
	uint64_t sec_saved_bytes;
	uint32_t frames_published;
	uint32_t frames_rejected_opr;
	uint32_t frames_rejected_empty;
	uint32_t ipc_sent_ok;
	uint32_t ipc_sent_err;
	uint32_t last_frame_seq;
	uint32_t last_opr_ppm;
	uint32_t last_lit_pixels;
	uint32_t active_aod_fds;
	uint32_t active_heap_fds;
	uint32_t active_buf_fds;
	uint32_t stale_fd_evictions;
	uint32_t generic_ioctl_forwards;
	int32_t  last_publish_rc;
	int32_t  last_ipc_rc;
	uint32_t last_publish_event;
	uint32_t diag_writes;
	uint32_t frames_autodimmed;
	uint32_t last_raw_opr_ppm;
	uint32_t last_autodim_scale_permil;
	uint32_t last_fb_fmt;
	uint32_t last_layer_fmt;
	uint32_t last_resolved_fmt;
};

DIJUN_BRIDGE_EXPORT void dijun_aod_bridge_test_reset(void);
DIJUN_BRIDGE_EXPORT void dijun_aod_bridge_test_get_stats(struct dijun_aod_bridge_stats *out);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AOD_BRIDGE_H */
