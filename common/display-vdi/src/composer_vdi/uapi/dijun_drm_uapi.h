/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun DRM composer VDI 使用的 DRM + XRing DPU/DP OS4 6.18 UAPI 子集（自包含，不依赖 libdrm）。
 *
 * 来源：include/uapi/drm/{drm.h,drm_mode.h,drm_fourcc.h} 与 XRing DPU 内核 UAPI
 * （xring_dpu_drm.h / xring_dpu_color.h / dpu_hw_parser.h / mi_disp.h），
 * 并按 OS4.0.5.0 Linux 6.18 xring-drm.ko 反汇编完成字节级校准（Stage D1+）。
 */
#ifndef DIJUN_DRM_UAPI_H
#define DIJUN_DRM_UAPI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#define DRM_DISPLAY_MODE_LEN 32
#define DRM_PROP_NAME_LEN 32

/* drm.h: enum drm_connector_status */
#define DRM_MODE_CONNECTED 1
#define DRM_MODE_DISCONNECTED 2

/* drm_mode.h */
#define DRM_MODE_TYPE_PREFERRED (1u << 3)
#define DRM_MODE_CONNECTOR_DisplayPort 10u
#define DRM_MODE_CONNECTOR_HDMIA 11u
#define DRM_MODE_CONNECTOR_eDP 14u
#define DRM_MODE_CONNECTOR_DSI 16u
#define DRM_MODE_CONNECTOR_WRITEBACK 18u

#define DRM_PLANE_TYPE_OVERLAY 0u
#define DRM_PLANE_TYPE_PRIMARY 1u
#define DRM_PLANE_TYPE_CURSOR 2u

#define DRM_MODE_OBJECT_CRTC 0xccccccccu
#define DRM_MODE_OBJECT_CONNECTOR 0xc0c0c0c0u
#define DRM_MODE_OBJECT_ENCODER 0xe0e0e0e0u
#define DRM_MODE_OBJECT_PROPERTY 0xb0b0b0b0u
#define DRM_MODE_OBJECT_FB 0xfbfbfbfbu
#define DRM_MODE_OBJECT_BLOB 0xbbbbbbbbu
#define DRM_MODE_OBJECT_PLANE 0xeeeeeeeeu

#define DRM_MODE_ATOMIC_TEST_ONLY 0x0100u
#define DRM_MODE_ATOMIC_NONBLOCK 0x0200u
#define DRM_MODE_ATOMIC_ALLOW_MODESET 0x0400u

#define DRM_MODE_FB_MODIFIERS (1u << 1)

/* drm.h: capabilities */
#define DRM_CAP_TIMESTAMP_MONOTONIC 0x6ull
#define DRM_CAP_ADDFB2_MODIFIERS 0x10ull
#define DRM_CAP_CRTC_IN_VBLANK_EVENT 0x12ull
#define DRM_CLIENT_CAP_STEREO_3D 1ull
#define DRM_CLIENT_CAP_UNIVERSAL_PLANES 2ull
#define DRM_CLIENT_CAP_ATOMIC 3ull
#define DRM_CLIENT_CAP_ASPECT_RATIO 4ull
#define DRM_CLIENT_CAP_WRITEBACK_CONNECTORS 5ull

/* drm.h: crtc queue sequence & events */
#define DRM_CRTC_SEQUENCE_RELATIVE 0x00000001u
#define DRM_CRTC_SEQUENCE_NEXT_ON_MISS 0x00000002u
#define DRM_EVENT_VBLANK 0x01u
#define DRM_EVENT_FLIP_COMPLETE 0x02u
#define DRM_EVENT_CRTC_SEQUENCE 0x03u
#define DRM_PRIVATE_EVENT_HISTOGRAM       0xE0000001u
#define DRM_PRIVATE_EVENT_VCHN0_HISTOGRAM 0xE0000002u
#define DRM_PRIVATE_EVENT_VSYNC_OS4    0xE0000006u
#define DRM_PRIVATE_EVENT_VSYNC_LEGACY 0xE0000003u
#define DRM_PRIVATE_EVENT_VSYNC        DRM_PRIVATE_EVENT_VSYNC_OS4

/* drm_mode.h / drm_blend.h: blend & rotation */
#define DRM_MODE_BLEND_PREMULTI 0u
#define DRM_MODE_BLEND_COVERAGE 1u
#define DRM_MODE_BLEND_PIXEL_NONE 2u

#define DRM_MODE_ROTATE_0 (1u << 0)
#define DRM_MODE_ROTATE_90 (1u << 1)
#define DRM_MODE_ROTATE_180 (1u << 2)
#define DRM_MODE_ROTATE_270 (1u << 3)
#define DRM_MODE_REFLECT_X (1u << 4)
#define DRM_MODE_REFLECT_Y (1u << 5)
#define DRM_MODE_PROP_BLOB (1u << 4)
#define DRM_MODE_PROP_BITMASK (1u << 5)

#define DIJUN_FOURCC(a, b, c, d) \
	((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

/* drm_fourcc.h: RGB formats */
#define DRM_FORMAT_XRGB4444 DIJUN_FOURCC('X', 'R', '1', '2')
#define DRM_FORMAT_ARGB4444 DIJUN_FOURCC('A', 'R', '1', '2')
#define DRM_FORMAT_XBGR4444 DIJUN_FOURCC('X', 'B', '1', '2')
#define DRM_FORMAT_ABGR4444 DIJUN_FOURCC('A', 'B', '1', '2')
#define DRM_FORMAT_RGBX4444 DIJUN_FOURCC('R', 'X', '1', '2')
#define DRM_FORMAT_RGBA4444 DIJUN_FOURCC('R', 'A', '1', '2')
#define DRM_FORMAT_BGRX4444 DIJUN_FOURCC('B', 'X', '1', '2')
#define DRM_FORMAT_BGRA4444 DIJUN_FOURCC('B', 'A', '1', '2')

#define DRM_FORMAT_XRGB1555 DIJUN_FOURCC('X', 'R', '1', '5')
#define DRM_FORMAT_ARGB1555 DIJUN_FOURCC('A', 'R', '1', '5')
#define DRM_FORMAT_XBGR1555 DIJUN_FOURCC('X', 'B', '1', '5')
#define DRM_FORMAT_ABGR1555 DIJUN_FOURCC('A', 'B', '1', '5')
#define DRM_FORMAT_RGBX5551 DIJUN_FOURCC('R', 'X', '1', '5')
#define DRM_FORMAT_RGBA5551 DIJUN_FOURCC('R', 'A', '1', '5')
#define DRM_FORMAT_BGRX5551 DIJUN_FOURCC('B', 'X', '1', '5')
#define DRM_FORMAT_BGRA5551 DIJUN_FOURCC('B', 'A', '1', '5')

#define DRM_FORMAT_RGB565 0x36314752u          /* 'RG16' */
#define DRM_FORMAT_BGR565 0x36314742u          /* 'BG16' */
#define DRM_FORMAT_RGB888 0x34324752u          /* 'RG24' */
#define DRM_FORMAT_BGR888 0x34324742u          /* 'BG24' */

#define DRM_FORMAT_XRGB8888 0x34325258u        /* 'XR24' */
#define DRM_FORMAT_ARGB8888 0x34325241u        /* 'AR24' */
#define DRM_FORMAT_XBGR8888 0x34324258u        /* 'XB24' */
#define DRM_FORMAT_ABGR8888 0x34324241u        /* 'AB24' */
#define DRM_FORMAT_RGBX8888 DIJUN_FOURCC('R', 'X', '2', '4')
#define DRM_FORMAT_RGBA8888 DIJUN_FOURCC('R', 'A', '2', '4')
#define DRM_FORMAT_BGRX8888 DIJUN_FOURCC('B', 'X', '2', '4')
#define DRM_FORMAT_BGRA8888 DIJUN_FOURCC('B', 'A', '2', '4')

#define DRM_FORMAT_XRGB2101010 0x30335258u     /* 'XR30' */
#define DRM_FORMAT_XBGR2101010 0x30334258u     /* 'XB30' */
#define DRM_FORMAT_ARGB2101010 0x30335241u     /* 'AR30' */
#define DRM_FORMAT_ABGR2101010 0x30334241u     /* 'AB30' */
#define DRM_FORMAT_RGBX1010102 DIJUN_FOURCC('R', 'X', '3', '0')
#define DRM_FORMAT_RGBA1010102 0x30334152u     /* 'RA30' */
#define DRM_FORMAT_BGRX1010102 DIJUN_FOURCC('B', 'X', '3', '0')
#define DRM_FORMAT_BGRA1010102 0x30334142u     /* 'BA30' */
#define DRM_FORMAT_ABGR16161616F 0x48344241u   /* 'AB4H' */

/* drm_fourcc.h: YUV formats */
#define DRM_FORMAT_YUYV DIJUN_FOURCC('Y', 'U', 'Y', 'V')
#define DRM_FORMAT_UYVY DIJUN_FOURCC('U', 'Y', 'V', 'Y')
#define DRM_FORMAT_XYUV8888 DIJUN_FOURCC('X', 'Y', 'U', 'V')
#define DRM_FORMAT_NV12 0x3231564eu            /* 'NV12' */
#define DRM_FORMAT_NV21 0x3132564eu            /* 'NV21' */
#define DRM_FORMAT_NV16 DIJUN_FOURCC('N', 'V', '1', '6')
#define DRM_FORMAT_NV61 DIJUN_FOURCC('N', 'V', '6', '1')
#define DRM_FORMAT_YUV420 0x32315559u          /* 'YU12' */
#define DRM_FORMAT_YVU420 0x32315659u          /* 'YV12' */
#define DRM_FORMAT_P010 0x30313050u            /* 'P010' */
#define DRM_FORMAT_P016 0x36313050u            /* 'P016' */

/* Vendor OHOS 10-bit pixel format aliases (under PIXEL_FMT_VENDER_MASK 0x7FFF0000) */
#define DIJUN_PIXEL_FMT_ARGB_2101010 0x7FFF0001
#define DIJUN_PIXEL_FMT_BGRA_1010102 0x7FFF0002
#define DIJUN_PIXEL_FMT_RGBX_1010102 0x7FFF0003
#define DIJUN_PIXEL_FMT_BGRX_1010102 0x7FFF0004

/* ARM AFBC / AFRC modifiers & BufferHandle reserve contract (SPEC §4) */
#ifndef DRM_FORMAT_MOD_LINEAR
#define DRM_FORMAT_MOD_LINEAR 0ull
#endif
#define DRM_FORMAT_MOD_INVALID 0x00ffffffffffffffull
#define DRM_FORMAT_MOD_VENDOR_ARM 0x08ull
#define DRM_FORMAT_MOD_ARM_TYPE_AFBC 0x00ull
#define DRM_FORMAT_MOD_ARM_TYPE_AFRC 0x02ull
#define DRM_FORMAT_MOD_ARM_AFBC(__afbc_mode) \
	((DRM_FORMAT_MOD_VENDOR_ARM << 56) | \
	 ((DRM_FORMAT_MOD_ARM_TYPE_AFBC) << 52) | \
	 ((uint64_t)(__afbc_mode) & 0x000fffffffffffffull))
#define DRM_FORMAT_MOD_ARM_AFRC(__afrc_mode) \
	((DRM_FORMAT_MOD_VENDOR_ARM << 56) | \
	 ((DRM_FORMAT_MOD_ARM_TYPE_AFRC) << 52) | \
	 ((uint64_t)(__afrc_mode) & 0x000fffffffffffffull))

#define AFBC_FORMAT_MOD_BLOCK_SIZE_MASK 0xfull
#define AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 1ull
#define AFBC_FORMAT_MOD_BLOCK_SIZE_32x8 2ull
#define AFBC_FORMAT_MOD_BLOCK_SIZE_64x4 3ull /* Forbidden on O1 DPU */
#define AFBC_FORMAT_MOD_YTR (1ull << 4)
#define AFBC_FORMAT_MOD_SPLIT (1ull << 5)
#define AFBC_FORMAT_MOD_SPARSE (1ull << 6)   /* Forbidden on O1 DPU */
#define AFBC_FORMAT_MOD_CBR (1ull << 7)
#define AFBC_FORMAT_MOD_TILED (1ull << 8)
#define AFBC_FORMAT_MOD_SC (1ull << 9)

#define DIJUN_MOD_AFBC_16x16_SPLIT_YTR        0x0800000000000031ull
#define DIJUN_MOD_AFBC_16x16_SPLIT            0x0800000000000021ull
#define DIJUN_MOD_AFBC_16x16_SPLIT_YTR_SPARSE 0x0800000000000071ull
#define DIJUN_MOD_AFBC_16x16_SPLIT_SPARSE     0x0800000000000061ull
#define DIJUN_MOD_AFBC_16x16_TILED_YTR        0x0800000000000111ull
#define DIJUN_MOD_AFBC_16x16_TILED            0x0800000000000101ull

#define DIJUN_BH_RESERVE_MOD_MAGIC 0x444A4D44u /* 'DJMD' */
#define DIJUN_BH_RESERVE_INTS      4u

/* XRing DPU power_mode */
#define DPU_POWER_MODE_ON 0u
#define DPU_POWER_MODE_DOZE 1u
#define DPU_POWER_MODE_DOZE_SUSPEND 2u
#define DPU_POWER_MODE_OFF 3u

/* XRing DPU crtc_ext_state.mixer_type (OS4 6.18 xring-drm.ko) */
enum dijun_dpu_mixer_type_618 {
	DIJUN_MIXER_INVALID = 0,
	DIJUN_MIXER_PRIMARY = 1,   /* CRTC-0: DSI-1 */
	DIJUN_MIXER_SECONDARY = 2, /* CRTC-1: DP-1 */
	DIJUN_MIXER_THIRD = 3,     /* CRTC-2: Offline Writeback WB1 */
};

#define DPU_CRTC_NONE      DIJUN_MIXER_INVALID
#define DPU_CRTC_PRIMARY   DIJUN_MIXER_PRIMARY
#define DPU_CRTC_SECONDARY DIJUN_MIXER_SECONDARY
#define DPU_CRTC_THIRD     DIJUN_MIXER_THIRD

/*
 * Calibrated OS4 6.18 10-RCH Topology (SPEC §1.1 & §2.1):
 *   Video RCH   = {1, 3, 7, 8}  -> 0x018a (RCH_V_0=1 full<=3000, RCH_V_1/2/3={3,7,8} lite<=1500)
 *   Graphic RCH = {0,2,4,5,6,9} -> 0x0275
 */
#define DIJUN_RCH_G_0 0u
#define DIJUN_RCH_V_0 1u
#define DIJUN_RCH_G_1 2u
#define DIJUN_RCH_V_1 3u
#define DIJUN_RCH_G_2 4u
#define DIJUN_RCH_G_3 5u
#define DIJUN_RCH_G_4 6u
#define DIJUN_RCH_V_2 7u
#define DIJUN_RCH_V_3 8u
#define DIJUN_RCH_G_5 9u
#define DIJUN_RCH_COUNT 10u

#define DIJUN_DPU_VIDEO_RCH_MASK   0x018Au
#define DIJUN_DPU_GRAPHIC_RCH_MASK 0x0275u
#define DIJUN_DPU_ALL_RCH_MASK     0x03FFu

static inline uint64_t dijun_dpu_encode_rch_cmdlist_prop(uint8_t rch_id)
{
	return ((uint64_t)rch_id) << 32;
}

/* Xiaomi mi_disp /dev/mi_display/disp_feature UAPI (kernel mi_disp.h verified) */
#define DIJUN_MI_DISP_DEV_PATH "/dev/mi_display/disp_feature"
#define DIJUN_MI_DISP_PRIMARY 0
#define DIJUN_MI_DISP_FLAG_BLOCK 0u
#define DIJUN_DISP_FEATURE_DIMMING       0u
#define DIJUN_DISP_FEATURE_HBM           1u
#define DIJUN_DISP_FEATURE_DOZE_BL       3u
#define DIJUN_DISP_FEATURE_FLAT_MODE     6u
#define DIJUN_DISP_FEATURE_DC            8u  /* dc_mode: 0=off, 1=on */
#define DIJUN_DISP_FEATURE_SENSOR_LUX    10u
#define DIJUN_DISP_FEATURE_DC_BACKLIGHT  18u /* dc_backlight: 0..16383 */
#define DIJUN_DISP_FEATURE_GIR           19u /* gir: enum gir_mode {0=OFF, 1=ON} */
#define DIJUN_DISP_FEATURE_DBI           20u /* dbi: 0=off or 20..52 degC (O2S_PANEL_PA) */
#define DIJUN_DISP_FEATURE_PEAK_HDR_MODE 27u
#define DIJUN_DISP_FEATURE_GAMUT         32u /* kernel unhandled: silent/single-latch */
#define DIJUN_DISP_FEATURE_COLORMODE_NOTIFY 33u /* kernel unhandled: silent/single-latch */
#define DIJUN_DISP_FEATURE_SPATIAL_DAP_STATUS  34u /* kernel unhandled: silent/single-latch */
#define DIJUN_DISP_FEATURE_FULLSCREEN_AOD 35u
#define DIJUN_DISP_FEATURE_APL_DIMMING   36u /* 0..254 (0=ON, 254=OFF), 16ms step */

/* Kernel mi_disp.h enum gir_mode, DBI temperature bounds & APL dimming bounds */
#define DIJUN_MI_DISP_GIR_OFF 0u
#define DIJUN_MI_DISP_GIR_ON  1u
#define DIJUN_MI_DISP_DBI_OFF 0u
#define DIJUN_MI_DISP_DBI_TEMP_MIN 20u
#define DIJUN_MI_DISP_DBI_TEMP_MAX 52u
#define DIJUN_MI_DISP_APL_ON  0u
#define DIJUN_MI_DISP_APL_OFF 254u

/* ITU-T T.35 country & provider codes for HDR Vivid (CUVA 005) & HDR10+ (ST 2094-40) */
#define DIJUN_ITUT_T35_COUNTRY_CHINA      0x26u
#define DIJUN_ITUT_T35_PROVIDER_CUVA      0x0004u
#define DIJUN_ITUT_T35_COUNTRY_USA        0xB5u
#define DIJUN_ITUT_T35_PROVIDER_HDR10PLUS 0x003Cu

struct dijun_mi_disp_base {
	uint32_t flag;
	int32_t disp_id;
};

struct dijun_mi_disp_feature_req {
	struct dijun_mi_disp_base base; /* +0x00 (8 B) */
	uint32_t feature_id;            /* +0x08 */
	int32_t feature_val;            /* +0x0c */
	uint32_t tx_len;                /* +0x10 */
	uint32_t reserved_14;           /* +0x14 */
	uint64_t tx_ptr;                /* +0x18 */
	uint32_t rx_len;                /* +0x20 */
	uint32_t reserved_24;           /* +0x24 */
	uint64_t rx_ptr;                /* +0x28 */
};

#define DIJUN_MI_DISP_IOCTL_SET_FEATURE _IOWR('D', 0x01, struct dijun_mi_disp_feature_req)

/* CTA-861-G EOTF codes for standard Linux struct hdr_metadata_infoframe */
#define DIJUN_CTA861_EOTF_SDR 0u
#define DIJUN_CTA861_EOTF_HDR_GAMMA 1u
#define DIJUN_CTA861_EOTF_SMPTE_ST2084 2u
#define DIJUN_CTA861_EOTF_HLG 3u

/* XRing DP EOTF / colorimetry / metadata_type (xring_dpu_color.h:529-661) */
#define DIJUN_DP_EOTF_SDR (1u << 0)
#define DIJUN_DP_EOTF_HDR_GAMMA (1u << 1)
#define DIJUN_DP_EOTF_PQ (1u << 2)
#define DIJUN_DP_EOTF_HLG (1u << 3)
#define DIJUN_DP_STATIC_METADATA_TYPE_1 (1u << 0)
#define DIJUN_DP_COLORIMETRY_BT601 (1u << 0)
#define DIJUN_DP_COLORIMETRY_BT709 (1u << 1)
#define DIJUN_DP_COLORIMETRY_BT2020 (1u << 2)
#define DIJUN_DP_COLORIMETRY_ADOBE_RGB (1u << 3)
#define DIJUN_DP_COLORIMETRY_DCIP3 (1u << 4)
#define DIJUN_DP_METADATA_STATIC 0u
#define DIJUN_DP_METADATA_DYNAMIC_HDR10_PLUS 1u
#define DIJUN_DP_MAX_METADATA_SIZE 128u

struct drm_get_cap {
	uint64_t capability;
	uint64_t value;
};

struct drm_set_client_cap {
	uint64_t capability;
	uint64_t value;
};

struct drm_gem_close {
	uint32_t handle;
	uint32_t pad;
};

struct drm_prime_handle {
	uint32_t handle;
	uint32_t flags;
	int32_t fd;
};

struct drm_crtc_queue_sequence {
	uint32_t crtc_id;
	uint32_t flags;
	uint64_t sequence;
	uint64_t user_data;
};

struct drm_event {
	uint32_t type;
	uint32_t length;
};

struct drm_event_crtc_sequence {
	struct drm_event base;
	uint64_t user_data;
	int64_t time_ns;
	uint64_t sequence;
};

struct drm_mode_modeinfo {
	uint32_t clock;
	uint16_t hdisplay;
	uint16_t hsync_start;
	uint16_t hsync_end;
	uint16_t htotal;
	uint16_t hskew;
	uint16_t vdisplay;
	uint16_t vsync_start;
	uint16_t vsync_end;
	uint16_t vtotal;
	uint16_t vscan;
	uint32_t vrefresh;
	uint32_t flags;
	uint32_t type;
	char name[DRM_DISPLAY_MODE_LEN];
};

struct drm_mode_card_res {
	uint64_t fb_id_ptr;
	uint64_t crtc_id_ptr;
	uint64_t connector_id_ptr;
	uint64_t encoder_id_ptr;
	uint32_t count_fbs;
	uint32_t count_crtcs;
	uint32_t count_connectors;
	uint32_t count_encoders;
	uint32_t min_width;
	uint32_t max_width;
	uint32_t min_height;
	uint32_t max_height;
};

struct drm_mode_get_encoder {
	uint32_t encoder_id;
	uint32_t encoder_type;
	uint32_t crtc_id;
	uint32_t possible_crtcs;
	uint32_t possible_clones;
};

struct drm_mode_get_connector {
	uint64_t encoders_ptr;
	uint64_t modes_ptr;
	uint64_t props_ptr;
	uint64_t prop_values_ptr;
	uint32_t count_modes;
	uint32_t count_props;
	uint32_t count_encoders;
	uint32_t encoder_id;
	uint32_t connector_id;
	uint32_t connector_type;
	uint32_t connector_type_id;
	uint32_t connection;
	uint32_t mm_width;
	uint32_t mm_height;
	uint32_t subpixel;
	uint32_t pad;
};

struct drm_mode_get_plane_res {
	uint64_t plane_id_ptr;
	uint32_t count_planes;
};

struct drm_mode_get_plane {
	uint32_t plane_id;
	uint32_t crtc_id;
	uint32_t fb_id;
	uint32_t possible_crtcs;
	uint32_t gamma_size;
	uint32_t count_format_types;
	uint64_t format_type_ptr;
};

struct drm_mode_property_enum {
	uint64_t value;
	char name[DRM_PROP_NAME_LEN];
};

struct drm_mode_get_property {
	uint64_t values_ptr;
	uint64_t enum_blob_ptr;
	uint32_t prop_id;
	uint32_t flags;
	char name[DRM_PROP_NAME_LEN];
	uint32_t count_values;
	uint32_t count_enum_blobs;
};

struct drm_mode_obj_get_properties {
	uint64_t props_ptr;
	uint64_t prop_values_ptr;
	uint32_t count_props;
	uint32_t obj_id;
	uint32_t obj_type;
};

struct drm_mode_atomic {
	uint32_t flags;
	uint32_t count_objs;
	uint64_t objs_ptr;
	uint64_t count_props_ptr;
	uint64_t props_ptr;
	uint64_t prop_values_ptr;
	uint64_t reserved;
	uint64_t user_data;
};

struct drm_mode_create_blob {
	uint64_t data;
	uint32_t length;
	uint32_t blob_id;
};

struct drm_mode_get_blob {
	uint32_t blob_id;
	uint32_t length;
	uint64_t data;
};

struct drm_mode_destroy_blob {
	uint32_t blob_id;
};

struct drm_mode_fb_cmd2 {
	uint32_t fb_id;
	uint32_t width;
	uint32_t height;
	uint32_t pixel_format;
	uint32_t flags;
	uint32_t handles[4];
	uint32_t pitches[4];
	uint32_t offsets[4];
	uint64_t modifier[4];
};

struct drm_mode_create_dumb {
	uint32_t height;
	uint32_t width;
	uint32_t bpp;
	uint32_t flags;
	uint32_t handle;
	uint32_t pitch;
	uint64_t size;
};

struct drm_mode_map_dumb {
	uint32_t handle;
	uint32_t pad;
	uint64_t offset;
};

struct drm_mode_destroy_dumb {
	uint32_t handle;
};

/* drm_mode.h: standard HDR_OUTPUT_METADATA blob payload */
struct hdr_metadata_infoframe {
	uint8_t eotf;
	uint8_t metadata_type;
	struct {
		uint16_t x, y;
	} display_primaries[3];
	struct {
		uint16_t x, y;
	} white_point;
	uint16_t max_display_mastering_luminance;
	uint16_t min_display_mastering_luminance;
	uint16_t max_cll;
	uint16_t max_fall;
};

struct hdr_output_metadata {
	uint32_t metadata_type;
	union {
		struct hdr_metadata_infoframe hdmi_metadata_type1;
	};
};

/* XRing DPU SRAM parameter (xring_dpu_drm.h:125-131) */
struct dijun_dpu_sram_param {
	uint16_t total_sram_size;
	uint16_t left_sram_size;
	uint16_t right_sram_size;
	uint16_t sram_base_addr;
	uint16_t sram_mem_map;
};

/* XRing DP HDR capabilities & metadata (xring_dpu_color.h:569-661) */
struct dijun_dp_hdr_caps_sink {
	uint8_t caps_valid;
	uint8_t eotf_supported;
	uint8_t static_metadata_type_supported;
	uint8_t max_cll;
	uint8_t max_fall;
	uint8_t min_cll;
	uint8_t hdr_spatial_dap_supported;
	uint8_t hdr_spatial_dap_metadata_version;
	uint8_t hdr10_plus_supported;
	uint8_t hdr10_plus_metadata_version;
	uint8_t colorimetry_supported;
	uint8_t pad0;
	uint32_t max_metadata_size;
} __attribute__((aligned(8)));

struct dijun_dp_hdr_static_metadata {
	uint32_t eotf;
	uint32_t static_metadata_type;
	uint16_t display_primaries_red_x;
	uint16_t display_primaries_red_y;
	uint16_t display_primaries_green_x;
	uint16_t display_primaries_green_y;
	uint16_t display_primaries_blue_x;
	uint16_t display_primaries_blue_y;
	uint16_t white_point_x;
	uint16_t white_point_y;
	uint16_t max_display_luminance;
	uint16_t min_display_luminance;
	uint16_t max_cll;
	uint16_t max_fall;
} __attribute__((aligned(8)));

struct dijun_dp_hdr_dynamic_metadata {
	uint8_t data[DIJUN_DP_MAX_METADATA_SIZE];
	uint32_t size;
} __attribute__((aligned(8)));

struct dijun_dp_hdr_metadata {
	uint32_t colorimetry;
	uint32_t type;
	void *buffer;
	uint32_t size;
} __attribute__((aligned(8)));

/* XRing DPU PANEL_CAPS */
struct dijun_dsi_panel_hdr_caps {
	uint8_t hdr_enabled;
	uint8_t pad[3];
	uint32_t color_primaries[8];
	uint32_t peak_brightness;
	uint32_t blackness_level;
};

/*
 * XRing DPU PrePQ & PostPQ Color UAPI (xring_dpu_color.h + 6.18 ko verified sizes):
 *   - dpu_csc_matrix_cfg      : 24 B  (PLANE_COLOR_Y2R)
 *   - dpu_2d_scaler_cfg       : 1392 B (0x570, PLANE_COLOR_SCALER)
 *   - dpu_tm_cfg              : 1176 B (PLANE_COLOR_TM)
 *   - dpu_post_matrix_3x4_cfg : 48 B  (0x30, DPU_CRTC_POSTPQ_MUL_MATRIX / COLOR_MATRIX)
 */
struct dijun_dpu_csc_matrix_cfg {
	int16_t matrix[12];
} __attribute__((aligned(8)));

enum dijun_dpu_tm_transfer_mode {
	DIJUN_TM_PQ = 0,
	DIJUN_TM_HLG = 1,
	DIJUN_TM_SRGB = 2,
	DIJUN_TM_BT709 = 3,
	DIJUN_TM_GAMMA22 = 4,
	DIJUN_TM_GAMMA26 = 5,
};

enum dijun_dpu_tm_ootf_rgb_mode {
	DIJUN_TM_OOTF_RGB_MODE_ONLY_Y = 0,
	DIJUN_TM_OOTF_RGB_MODE_MAX_XYZ = 1,
	DIJUN_TM_OOTF_RGB_MODE_SEPRATE = 2,
};

struct dijun_dpu_tm_transfer {
	enum dijun_dpu_tm_transfer_mode eotf_mode;
	enum dijun_dpu_tm_transfer_mode oetf_mode;
	uint16_t oetf_max;
	uint8_t eotf_tbl_size;
	uint8_t oetf_tbl_size;
	uint32_t eotf_user_tbl[71];
	uint32_t oetf_user_tbl[71];
} __attribute__((aligned(8)));

struct dijun_dpu_tm_matrix {
	int16_t matrix[9];
	int32_t offset_tbl[3];
} __attribute__((aligned(8)));

struct dijun_dpu_tm_end_ootf {
	uint16_t gain_tbl[257];
	uint16_t tbl_length;
	uint8_t shift_bits;
	enum dijun_dpu_tm_ootf_rgb_mode rgb_mode;
	uint16_t y_weight[3];
} __attribute__((aligned(8)));

struct dijun_dpu_tm_cfg {
	bool transfer_en;
	struct dijun_dpu_tm_transfer transfer;
	bool gain_to_full_en;
	uint16_t gain_to_full;
	bool matrix_en;
	struct dijun_dpu_tm_matrix matrix;
	bool end_ootf_en;
	struct dijun_dpu_tm_end_ootf end_ootf;
} __attribute__((aligned(8)));

enum dijun_dpu_scaler_interp_mode {
	DIJUN_SCALER_2D_LANCZOS3 = 0,
	DIJUN_SCALER_2D_EDGE_DIRECTED = 1,
};

struct dijun_dpu_2d_scaler_gauss_kernel {
	uint16_t gauss_kernel_5x5[6];
	uint16_t gauss_kernel_9x9[15];
} __attribute__((aligned(8)));

struct dijun_dpu_2d_scaler_lanczos3_kernel {
	int16_t lanczos3_kernel_0_5[129];
	int16_t lanczos3_kernel_1_4[129];
	uint16_t lanczos3_kernel_2_3[129];
} __attribute__((aligned(8)));

struct dijun_dpu_2d_scaler_bicubic_kernel {
	int16_t bicubic_kernel_0_3[129];
	int16_t bicubic_kernel_1_2[129];
} __attribute__((aligned(8)));

struct dijun_dpu_2d_scaler_cfg {
	bool alpha_disable;
	bool detail_enhance_enable;
	bool outlier_remove_enable;
	enum dijun_dpu_scaler_interp_mode interp_method;
	uint16_t stripe_height_in;
	uint16_t stripe_width_in;
	uint16_t stripe_height_out;
	uint16_t stripe_width_out;
	uint32_t y_step;
	uint32_t x_step;
	uint32_t base_threshold;
	uint8_t sigmoid_val0;
	uint8_t sigmoid_val1;
	uint8_t sigmoid_val2;
	uint8_t outlier_threshold1;
	uint8_t outlier_threshold2;
	uint8_t threshold_number;
	uint16_t gradient_threshold;
	uint32_t stripe_init_phase;
	uint32_t crop_width_out_phase;
	uint32_t crop_height_out_phase;
	struct dijun_dpu_2d_scaler_gauss_kernel gauss_kernel;
	struct dijun_dpu_2d_scaler_lanczos3_kernel lanczos3_kernel;
	struct dijun_dpu_2d_scaler_bicubic_kernel bicubic_kernel;
} __attribute__((aligned(8)));

struct dijun_dpu_post_matrix_3x4_cfg {
	int32_t matrix[9];     /* Q12 fixed-point (4096 = 1.0) */
	int32_t offset_tbl[3]; /* 12-bit signed offset */
} __attribute__((aligned(8)));

/*
 * Calibrated OS4.0.5.0 Linux 6.18 xring-drm.ko KMS ext_state structures (SPEC §2.3 & §2.4):
 *   - dijun_dpu_plane_ext_state_618: exact 16 B (0x10)
 *   - dijun_dpu_crtc_ext_state_618 : exact 72 B (0x48)
 */
struct dijun_dpu_plane_ext_state_618 {
	uint32_t layer_side;    /* +0x00: 0 = LAYER_SIDE_LEFT */
	uint32_t extender_mode; /* +0x04: 0 = EXTENDER_MODE_NONE */
	uint16_t axi_id;        /* +0x08: 0 = AXI0 (DSI-1), 1 = AXI1 (DP-1/4K/WB) */
	uint16_t reserved_0a;   /* +0x0a */
	uint16_t stripe_count;  /* +0x0c: 0 (non-cmdlist) */
	uint8_t source_split_en;/* +0x0e: 0 */
	uint8_t protected_en;   /* +0x0f: 0 */
};

struct dijun_dpu_pu_cfg_618 {
	uint16_t x;
	uint16_t y;
	uint16_t w;
	uint16_t h;
};

struct dijun_dpu_wb_reserve_info_618 {
	int32_t wb_id; /* -1 when unused, 0 = WB0 (CRTC-1 clone), 1 = WB1 (CRTC-2 offline) */
	uint16_t wb_scaler_hint_w;
	uint16_t wb_crop_hint_h;
};

struct dijun_dpu_crtc_ext_state_618 {
	uint64_t bg_color;                                    /* +0x00 */
	struct dijun_dpu_pu_cfg_618 pu_cfg;                   /* +0x08 */
	struct dijun_dpu_wb_reserve_info_618 wb_reserve_info; /* +0x10 */
	uint64_t expect_present_time;                         /* +0x18 */
	uint32_t mixer_type;                                  /* +0x20 */
	uint32_t keep_power_on;                               /* +0x24 */
	uint16_t lm_width;                                    /* +0x28 */
	uint16_t lm_height;                                   /* +0x2a */
	uint8_t reserved_2c[28];                              /* +0x2c..+0x47 */
};

/* Preserve type aliases for existing W44 callers/tests */
#define dijun_xring_plane_ext_state dijun_dpu_plane_ext_state_618
#define dijun_xring_crtc_ext_state  dijun_dpu_crtc_ext_state_618

#if defined(__cplusplus)
#define DIJUN_UAPI_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define DIJUN_UAPI_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define DIJUN_UAPI_ASSERT(cond, msg)
#endif

DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_plane_ext_state_618) == 0x10u,
	"dijun_dpu_plane_ext_state_618 must be 16 bytes");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_plane_ext_state_618, axi_id) == 0x08u,
	"plane_ext_state_618.axi_id must be at +0x08");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_plane_ext_state_618, stripe_count) == 0x0cu,
	"plane_ext_state_618.stripe_count must be at +0x0c");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_plane_ext_state_618, protected_en) == 0x0fu,
	"plane_ext_state_618.protected_en must be at +0x0f");

DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_crtc_ext_state_618) == 0x48u,
	"dijun_dpu_crtc_ext_state_618 must be 72 bytes");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_crtc_ext_state_618, pu_cfg) == 0x08u,
	"crtc_ext_state_618.pu_cfg must be at +0x08");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_crtc_ext_state_618, wb_reserve_info) == 0x10u,
	"crtc_ext_state_618.wb_reserve_info must be at +0x10");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_crtc_ext_state_618, expect_present_time) == 0x18u,
	"crtc_ext_state_618.expect_present_time must be at +0x18");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_crtc_ext_state_618, mixer_type) == 0x20u,
	"crtc_ext_state_618.mixer_type must be at +0x20");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_crtc_ext_state_618, lm_width) == 0x28u,
	"crtc_ext_state_618.lm_width must be at +0x28");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_crtc_ext_state_618, lm_height) == 0x2au,
	"crtc_ext_state_618.lm_height must be at +0x2a");

DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_sram_param) == 10u,
	"dijun_dpu_sram_param must be 10 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dp_hdr_caps_sink) == 16u,
	"dijun_dp_hdr_caps_sink must be 16 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dp_hdr_static_metadata) == 32u,
	"dijun_dp_hdr_static_metadata must be 32 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dp_hdr_dynamic_metadata) == 136u,
	"dijun_dp_hdr_dynamic_metadata must be 136 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dp_hdr_metadata) == 24u,
	"dijun_dp_hdr_metadata must be 24 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_csc_matrix_cfg) == 24u,
	"dijun_dpu_csc_matrix_cfg must be 24 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_2d_scaler_cfg) == 1392u,
	"dijun_dpu_2d_scaler_cfg must be 1392 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_tm_cfg) == 1176u,
	"dijun_dpu_tm_cfg must be 1176 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_post_matrix_3x4_cfg) == 48u,
	"dijun_dpu_post_matrix_3x4_cfg must be 48 bytes");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_mi_disp_feature_req) == 48u,
	"dijun_mi_disp_feature_req must be 48 bytes");

/*
 * XRing O1 DPU PrePQ blk_pre_3dlut UAPI (calibrated from OS4.0.5.0 xring-drm.ko
 * dpu_hw_pre_3dlut_set @ 0x11ebf0 & libcolormanager.so getLut3dRegTbl @ 0x3ac80):
 *   - Logical 17x17x17x3 = 14,739 12-bit entries (0..4095)
 *   - Packed hardware register table: 289 rows x (51 active + 3 zero pad) = 15,606 u16 (31,212 B)
 *   - 8-byte aligned kernel struct length check: hw_cfg->len == 0x79f0 (31,216 B)
 */
#define DIJUN_DPU_LUT_3D_GRID_SIZE  17u
#define DIJUN_DPU_LUT_3D_IN_COUNT   (17u * 17u * 17u * 3u) /* 14739 */
#define DIJUN_DPU_LUT_3D_ROW_ACTIVE (17u * 3u)             /* 51 */
#define DIJUN_DPU_LUT_3D_ROW_PAD    3u
#define DIJUN_DPU_LUT_3D_ROW_STRIDE (DIJUN_DPU_LUT_3D_ROW_ACTIVE + DIJUN_DPU_LUT_3D_ROW_PAD) /* 54 */
#define DIJUN_DPU_LUT_3D_ROWS       (17u * 17u)            /* 289 */
#define DIJUN_DPU_LUT_3D_REG_SIZE   (DIJUN_DPU_LUT_3D_ROWS * DIJUN_DPU_LUT_3D_ROW_STRIDE)    /* 15606 */
#define DIJUN_DPU_LUT_3D_MAX_VAL    4095u

struct dijun_dpu_lut_3d_cfg {
	uint16_t lut_3d[DIJUN_DPU_LUT_3D_REG_SIZE];
} __attribute__((aligned(8)));

DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_lut_3d_cfg) == 31216u,
	"dijun_dpu_lut_3d_cfg must be 31216 bytes (0x79f0)");

/*
 * XRing O1 DPU PostPQ User Gamma & 100ms Hardware Histogram UAPI
 * (calibrated against kernel xring_dpu_color.h:47-84 & dpu_post_color.c:167-172):
 *   - struct dijun_dpu_gamma_cfg: exact field order r[257], b[257], g[257] (1544 B)
 *   - struct dijun_dpu_hist_data: 256 x u32 bin counts (1024 B)
 */
#define DIJUN_GAMMA_CURVE_SIZE 257u
#define DIJUN_HIST_DATA_SIZE   256u

struct dijun_dpu_gamma_cfg {
	uint16_t r[DIJUN_GAMMA_CURVE_SIZE];
	uint16_t b[DIJUN_GAMMA_CURVE_SIZE];
	uint16_t g[DIJUN_GAMMA_CURVE_SIZE];
} __attribute__((aligned(8)));

enum dijun_dpu_hist_bit_type {
	DIJUN_HIST_BIT_TYPE_10 = 0,
	DIJUN_HIST_BIT_TYPE_8  = 1,
	DIJUN_HIST_BIT_TYPE_6  = 2,
};

enum dijun_dpu_hist_chnl_type {
	DIJUN_HIST_CHNL_TYPE_SINGLE = 0,
	DIJUN_HIST_CHNL_TYPE_FOUR   = 1,
};

enum dijun_dpu_hist_calc_mode {
	DIJUN_HIST_CALC_MODE_MAXRGB = 0,
	DIJUN_HIST_CALC_MODE_WEIGHT = 1,
};

enum dijun_dpu_hist_read_mode {
	DIJUN_HIST_READ_DISABLE = 0,
	DIJUN_HIST_READ_ALWAYS  = 1,
	DIJUN_HIST_READ_ONCE    = 2,
};

enum dijun_dpu_hist_update_mode {
	DIJUN_HIST_UPDATE_EACH_FRAME     = 0,
	DIJUN_HIST_UPDATE_WHEN_READ_DONE = 1,
};

/* Byte-exact mirror of kernel xring-uapi/display/xring_dpu_color.h:259-390 */
struct dijun_dpu_hist_region {
	uint16_t x_begin;
	uint16_t x_end;
	uint16_t y_begin;
	uint16_t y_end;
} __attribute__((aligned(8)));

struct dijun_dpu_hist_mode {
	uint32_t hist_chnl;          /* enum dpu_hist_chnl_type */
	uint32_t hist_cal_mode;      /* enum dpu_hist_calc_mode */
	uint16_t hist_cal_weight[3]; /* R/G/B weights */
} __attribute__((aligned(8)));

struct dijun_dpu_hist_data {
	uint32_t data[DIJUN_HIST_DATA_SIZE];
} __attribute__((aligned(8)));

struct dijun_dpu_hist_cfg {
	uint8_t  hist_pos;           /* +0x00: postpq 0=after mixer, 1=after dpp */
	uint32_t read_mode;          /* +0x04: enum dpu_hist_update_mode */
	uint32_t hist_input_bit;     /* +0x08: enum dpu_hist_bit_type */
	uint8_t  roi_enable;         /* +0x0c: bool */
	struct dijun_dpu_hist_region roi_region;    /* +0x10 */
	uint8_t  blk_enable;         /* +0x18: bool */
	struct dijun_dpu_hist_region blk_region;    /* +0x20 */
	uint8_t  roi_se_enable;      /* +0x28: bool */
	struct dijun_dpu_hist_region roi_se_region; /* +0x30 */
	struct dijun_dpu_hist_mode   mode_cfg;      /* +0x38 */
	uint8_t  hist_left;          /* +0x48: bool (1 in postpq) */
} __attribute__((aligned(8)));

DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_gamma_cfg) == 1544u,
	"dijun_dpu_gamma_cfg must be 1544 bytes (r[257], b[257], g[257])");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_hist_region) == 8u,
	"dijun_dpu_hist_region must be 8 bytes (align 8)");
DIJUN_UAPI_ASSERT(__alignof__(struct dijun_dpu_hist_region) == 8u,
	"dijun_dpu_hist_region align must be 8");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_hist_mode) == 16u,
	"dijun_dpu_hist_mode must be 16 bytes (align 8)");
DIJUN_UAPI_ASSERT(__alignof__(struct dijun_dpu_hist_mode) == 8u,
	"dijun_dpu_hist_mode align must be 8");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_hist_data) == 1024u,
	"dijun_dpu_hist_data must be 1024 bytes (align 8)");
DIJUN_UAPI_ASSERT(__alignof__(struct dijun_dpu_hist_data) == 8u,
	"dijun_dpu_hist_data align must be 8");
DIJUN_UAPI_ASSERT(sizeof(struct dijun_dpu_hist_cfg) == 80u,
	"dijun_dpu_hist_cfg must be exact 80 bytes matching xring_dpu_color.h");
DIJUN_UAPI_ASSERT(__alignof__(struct dijun_dpu_hist_cfg) == 8u,
	"dijun_dpu_hist_cfg align must be 8");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, hist_pos) == 0u, "hist_pos +0x00");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, read_mode) == 4u, "read_mode +0x04");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, hist_input_bit) == 8u, "hist_input_bit +0x08");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, roi_enable) == 12u, "roi_enable +0x0c");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, roi_region) == 16u, "roi_region +0x10");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, blk_enable) == 24u, "blk_enable +0x18");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, blk_region) == 32u, "blk_region +0x20");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, roi_se_enable) == 40u, "roi_se_enable +0x28");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, roi_se_region) == 48u, "roi_se_region +0x30");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, mode_cfg) == 56u, "mode_cfg +0x38");
DIJUN_UAPI_ASSERT(offsetof(struct dijun_dpu_hist_cfg, hist_left) == 72u, "hist_left +0x48");

#define DRM_IOCTL_BASE 'd'
#define DRM_IOWR(nr, type) _IOWR(DRM_IOCTL_BASE, nr, type)
#define DRM_IOW(nr, type) _IOW(DRM_IOCTL_BASE, nr, type)
#define DRM_IO(nr) _IO(DRM_IOCTL_BASE, nr)

#define DRM_IOCTL_GEM_CLOSE DRM_IOW(0x09, struct drm_gem_close)
#define DRM_IOCTL_GET_CAP DRM_IOWR(0x0c, struct drm_get_cap)
#define DRM_IOCTL_SET_CLIENT_CAP DRM_IOW(0x0d, struct drm_set_client_cap)
#define DRM_IOCTL_SET_MASTER DRM_IO(0x1e)
#define DRM_IOCTL_DROP_MASTER DRM_IO(0x1f)
#define DRM_IOCTL_PRIME_FD_TO_HANDLE DRM_IOWR(0x2e, struct drm_prime_handle)
#define DRM_IOCTL_CRTC_QUEUE_SEQUENCE DRM_IOWR(0x3c, struct drm_crtc_queue_sequence)
struct dpu_drm_event_req {
	uint32_t object_id;
	uint32_t object_type;
	uint32_t event_type;
};
struct dpu_drm_event_res {
	struct drm_event base;
	uint8_t data[8];
};
#define DRM_IOCTL_DPU_REGISTER_EVENT   DRM_IOW(0x40, struct dpu_drm_event_req)
#define DRM_IOCTL_DPU_UNREGISTER_EVENT DRM_IOW(0x41, struct dpu_drm_event_req)
#define DRM_IOCTL_DPU_BANDWIDTH DRM_IOW(0x42, uint32_t)
#define DRM_IOCTL_DPU_CLK_LEVEL DRM_IOW(0x43, uint32_t)
#define DRM_IOCTL_MODE_GETRESOURCES DRM_IOWR(0xA0, struct drm_mode_card_res)
#define DRM_IOCTL_MODE_GETENCODER DRM_IOWR(0xA6, struct drm_mode_get_encoder)
#define DRM_IOCTL_MODE_GETCONNECTOR DRM_IOWR(0xA7, struct drm_mode_get_connector)
#define DRM_IOCTL_MODE_GETPROPERTY DRM_IOWR(0xAA, struct drm_mode_get_property)
#define DRM_IOCTL_MODE_GETPROPBLOB DRM_IOWR(0xAC, struct drm_mode_get_blob)
#define DRM_IOCTL_MODE_RMFB DRM_IOWR(0xAF, uint32_t)
#define DRM_IOCTL_MODE_CREATEDUMB DRM_IOWR(0xB2, struct drm_mode_create_dumb)
#define DRM_IOCTL_MODE_MAP_DUMB DRM_IOWR(0xB3, struct drm_mode_map_dumb)
#define DRM_IOCTL_MODE_DESTROYDUMB DRM_IOWR(0xB4, struct drm_mode_destroy_dumb)
#define DRM_IOCTL_MODE_GETPLANERESOURCES DRM_IOWR(0xB5, struct drm_mode_get_plane_res)
#define DRM_IOCTL_MODE_GETPLANE DRM_IOWR(0xB6, struct drm_mode_get_plane)
#define DRM_IOCTL_MODE_ADDFB2 DRM_IOWR(0xB8, struct drm_mode_fb_cmd2)
#define DRM_IOCTL_MODE_OBJ_GETPROPERTIES DRM_IOWR(0xB9, struct drm_mode_obj_get_properties)
#define DRM_IOCTL_MODE_ATOMIC DRM_IOWR(0xBC, struct drm_mode_atomic)
#define DRM_IOCTL_MODE_CREATEPROPBLOB DRM_IOWR(0xBD, struct drm_mode_create_blob)
#define DRM_IOCTL_MODE_DESTROYPROPBLOB DRM_IOWR(0xBE, struct drm_mode_destroy_blob)

#endif /* DIJUN_DRM_UAPI_H */
