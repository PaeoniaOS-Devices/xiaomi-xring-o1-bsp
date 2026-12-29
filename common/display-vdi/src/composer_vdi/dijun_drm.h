/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun DRM composer VDI —— KMS 核心接口（Stage D1+ / OS4 6.18 满血版）。
 *
 * 覆盖：
 *   1. 首帧 + 4 帧交接、单 /dev/dri/card0 FD（运行期零 close(card0)）、GEM/FB/Blob 零泄漏；
 *   2. 校准版 16B plane_ext_state + 72B crtc_ext_state、"cmdlist_node_id" = (rch_id<<32)
 *      动态 10-RCH 池化分配器（Video RCH {1,3,7,8}=0x18a，Graphic RCH {0,2,4,5,6,9}=0x275）；
 *   3. BufferHandle reserve[] (0x444A4D44u) + RGB 16 / YUV 8 无 YTR AFBC 6.18 白名单与
 *      ADDFB2 DRM_MODE_FB_MODIFIERS（区分 AFBC 单平面与线性多平面 YUV）；
 *   4. DRM_CLIENT_CAP_WRITEBACK_CONNECTORS=5 + WB0（CRTC-1 在线克隆）/ WB1（CRTC-2 离线回写）；
 *   5. 10-bit P010/AB30、PrePQ (Y2R/SCALER/TM)、PostPQ 3x4 单级组合色彩矩阵 (M_transform * M_gamut,
 *      Q12 有符号二补码)、DP-1 hdr_metadata、dp_extended.conf 镜像/扩展热切
 *      与 DP-1 EDID 音频状态文件通知（供 MI2S0 路由切换）；OS4 无效 mi_disp feat 27/34 已无条件停发。
 */
#ifndef DIJUN_DRM_H
#define DIJUN_DRM_H

#include <stdbool.h>
#include <stdint.h>

#include "dijun_als_cwb_roi.h"
#include "dijun_aod_ipc.h"
#include "dijun_aod_renderer.h"
#include "dijun_b6_assets.h"
#include "dijun_cb1_bridge.h"
#include "dijun_cie2015_3dlut.h"
#include "dijun_dyn_hdr_3dlut.h"
#include "dijun_eyecare_sre_3dlut.h"
#include "dijun_frame_telemetry.h"
#include "dijun_hist_sdr2hdr.h"
#include "dijun_mi_disp_ctrl.h"
#include "dijun_truetone_rhythm.h"
#include "dijun_veu_offload.h"
#include "../aod_bridge/dijun_native_aod_frame.h"
#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VDI_MAX_MODES 24
#define DIJUN_VDI_MAX_FB 2
#define DIJUN_VDI_MAX_SOLID_FBS 4
#define DIJUN_VDI_SOLID_RING    2
#define DIJUN_VDI_SOLID_FB_DIM 512u
#define DIJUN_VDI_MAX_PLANES 10
#define DIJUN_VDI_REQ_OBJ 32
#define DIJUN_VDI_REQ_PROP 384
#define DIJUN_VDI_CARD_PATH "/dev/dri/card0"
#define DIJUN_VDI_MAX_CONNECTORS 16
#define DIJUN_VDI_MAX_WB_CONNECTORS 2

#define DIJUN_OVERLAY_CONF_PATH "/data/vendor/dijun/dpu_overlay.conf"
#define DIJUN_OVERLAY_CONF_FALLBACK_PATH "/data/local/tmp/dpu_overlay.conf"

#define DIJUN_DP_EXTENDED_CONF_PATH "/data/vendor/dijun/dp_extended.conf"
#define DIJUN_DP_EXTENDED_CONF_FALLBACK_PATH "/data/local/tmp/dp_extended.conf"
#define DIJUN_DP_MIRROR_MODE_PARAM "persist.dijun.dp_mirror_mode"
#define DIJUN_DP_MIRROR_MODE_CONF_PATH "/data/vendor/dijun/dp_mirror_mode.conf"
#define DIJUN_DP_DIAG_THROTTLE_MS 2000u

enum dijun_dp_mirror_mode {
	DIJUN_DP_MIRROR_RS_HOTPLUG = 0,       /* W44-P1 default: OnHotPlug(1, CONNECTED) + RS 1:1 zero-scale */
	DIJUN_DP_MIRROR_VDI_NOSCALE_1TO1 = 1, /* VDI mirror 1:1 center-crop/place, prepq_scaler_en=0 */
	DIJUN_DP_MIRROR_VDI_SCALER_LINEAR = 2,/* VDI mirror letterbox+2D scaler, linear-only (AFBC -> 1:1) */
	DIJUN_DP_MIRROR_VDI_SCALER_AFBC = 3,  /* VDI mirror letterbox+2D scaler, AFBC allowed (R3.5.7) */
};

#define DIJUN_DP_AUDIO_STATE_PATH "/data/vendor/dijun/dp_audio.state"
#define DIJUN_DP_AUDIO_STATE_FALLBACK_PATH "/data/vendor/dijun/dp_audio.state.fallback"

#define DIJUN_LTPO_MODES_CONF_PATH "/data/vendor/dijun/ltpo_modes.conf"
#define DIJUN_LTPO_MODES_RO_CONF_PATH "/vendor/etc/display/ltpo_modes.conf"
#define DIJUN_LTPO_PHASEB_STATE_PATH "/data/vendor/dijun/ltpo_phaseb.state"
#define DIJUN_PERF_STATUS_PATH "/data/vendor/dijun/perf_daemon.status"

#define DIJUN_BOOT_SPLASH_DATA_PATH "/data/vendor/dijun/boot_splash.uobp"
#define DIJUN_BOOT_SPLASH_RO_PATH "/vendor/etc/dijun/boot_splash.uobp"
#define DIJUN_BOOT_SPLASH_MAX_BYTES 262144u

/* LTPO Phase B DDIC self-refresh & 32ms hardware fuse constants */
#define DIJUN_VDI_MAX_DDIC_MODES 8
#define DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ 0x5e0au
#define DIJUN_LTPO_HSKEW_IDLE_60_TO_1HZ  0x5e01u
#define DIJUN_LTPO_HSKEW_AUTO_60_TO_10HZ 0x9e0au
#define DIJUN_LTPO_HSKEW_AUTO_120_TO_30HZ 0xbc1eu
#define DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD 411u /* o2s_phone_overlay.dts: 0x19b */
#define DIJUN_LTPO_PHASEB_DEFAULT_IDLE_MS 1500u
#define DIJUN_LTPO_PHASEB_MIN_IDLE_MS 100u
#define DIJUN_LTPO_PHASEB_MAX_IDLE_MS 60000u
#define DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS 32u
#define DIJUN_LTPO_PHASEB_MAX_FUSE_MS 64u
#define DIJUN_LTPO_PHASEB_DEFAULT_MAX_ERRORS 3u
#define DIJUN_LTPO_PERF_STATUS_MAX_AGE_MS 15000u
#define DIJUN_LTPO_PHASEB_DEFAULT_POLL_MS 250u

enum dijun_phaseb_action {
	DIJUN_PHASEB_ACTION_NONE = 0,
	DIJUN_PHASEB_ACTION_ENTER = 1,
	DIJUN_PHASEB_ACTION_LEAVE = 2,
};

enum dijun_phaseb_fuse_reason {
	DIJUN_PHASEB_FUSE_NONE = 0,
	DIJUN_PHASEB_FUSE_LATENCY = 1,
	DIJUN_PHASEB_FUSE_EBUSY = 2,
	DIJUN_PHASEB_FUSE_IOCTL_ERR = 3,
	DIJUN_PHASEB_FUSE_UNSUPPORTED = 4,
};

#define DIJUN_VDI_WAIT_STEP_MS 100u
#define DIJUN_VDI_WAIT_BUDGET_MS 5000u
#define DIJUN_VDI_WAIT_BUDGET_DEGRADED_MS 1500u
#define DIJUN_VDI_WAIT_STATE_PATH "/data/local/tmp/dijun-vdi-wait.state"
#define DIJUN_VDI_WAIT_STATE_VENDOR_PATH "/data/vendor/display/dijun-vdi-wait.state"

#define DIJUN_VDI_FRAME_LOG_BURST 5u
#define DIJUN_VDI_FRAME_LOG_PERIOD 600u
#define DIJUN_VDI_MODE_DOWN_COALESCE_MS 1500u

/* OLED 分段背光常量（三层统一 o2s 锚点：sys_prod JSON / chip_prod XML / composer_vdi）：
 *   Normal/Manual 1..57800 -> 15..8191 (2.0..1059.521 nit), Auto-HBM 57801..65535 -> 8192..16383 (1059.653..3200.0 nit) */
/* OS4 odm xiaomi_o2s_42_02_0a_cmd_mode_dsc_dsi_panel_bl.json 与 DTSI 实证锚点：
 *   dsi-panel-brightness-min-level=<15> (dsi_display.c:1324 将非零 1..14 钳位至 15),
 *   15=2.0nit, 411=IC dimming, 5460=DDIC HBM threshold(740.83nit),
 *   8191=ManualMaxBl(1059.521nit, 对应 57800/223), 8192=AutoHbmMin(1059.653nit, 对应 57801),
 *   12285=RemapThreshold(1664.664nit), 16383=autoMaxBl(3200.0nit) */
#define DIJUN_BL_NORMAL_INPUT_MAX 57800u
#define DIJUN_BL_INPUT_MAX 65535u
#define DIJUN_BL_NORMAL_MIN 15u
#define DIJUN_BL_DDIC_HBM_THRESHOLD 5460u
#define DIJUN_BL_NORMAL_MAX 8191u
#define DIJUN_BL_HBM_MIN 8192u
#define DIJUN_BL_MANUAL_MAX 8191u
#define DIJUN_BL_REMAP_THRESHOLD 12285u
#define DIJUN_BL_AUTO_MAX 16383u
#define DIJUN_BL_HW_MAX_DEFAULT 16383u

/* OS4.0.5.0 xring-drm.ko::disp_param_store 严格十进制 (base 10) 有效 feature ID */
#define DIJUN_MI_DISP_PARAM_HBM 1u
#define DIJUN_MI_DISP_PARAM_DOZE_BRIGHTNESS 3u
#define DIJUN_MI_DISP_PARAM_FLAT_MODE 6u
#define DIJUN_MI_DISP_PARAM_DC 8u
#define DIJUN_MI_DISP_PARAM_SENSOR_LUX 10u
#define DIJUN_MI_DISP_PARAM_DC_BACKLIGHT 18u
#define DIJUN_MI_DISP_PARAM_GIR 19u
#define DIJUN_MI_DISP_PARAM_DBI 20u
#define DIJUN_MI_DISP_PARAM_FULLSCREEN_AOD_STATUS 35u
#define DIJUN_MI_DISP_PARAM_MAX_LUX 100000u

/* XRING O1 DPU PostPQ 3x4 矩阵硬件位宽 (dpu_hw_postpre_proc_reg.h: TABLE=16b, OFFSET=13b, Q12 二补码) */
#define DIJUN_POSTPQ_Q12_ONE 4096
#define DIJUN_POSTPQ_MAT_MIN (-32768)
#define DIJUN_POSTPQ_MAT_MAX 32767
#define DIJUN_POSTPQ_OFF_MIN (-4096)
#define DIJUN_POSTPQ_OFF_MAX 4095

enum dijun_vdi_stage {
	DIJUN_STAGE_NONE = 0,
	DIJUN_STAGE_OPEN,
	DIJUN_STAGE_SET_CLIENT_CAP,
	DIJUN_STAGE_SET_MASTER,
	DIJUN_STAGE_GET_RESOURCES,
	DIJUN_STAGE_GET_CONNECTOR,
	DIJUN_STAGE_NO_CONNECTED_DSI,
	DIJUN_STAGE_NO_MODES,
	DIJUN_STAGE_GET_ENCODER,
	DIJUN_STAGE_GET_CRTC,
	DIJUN_STAGE_GET_PLANE,
	DIJUN_STAGE_CRTC_PROP,
	DIJUN_STAGE_CONNECTOR_PROP,
	DIJUN_STAGE_PLANE_PROP,
	DIJUN_STAGE_MODE_BLOB,
	DIJUN_STAGE_CREATE_DUMB,
	DIJUN_STAGE_MAP_DUMB,
	DIJUN_STAGE_ADD_FB,
	DIJUN_STAGE_COMMIT,
	DIJUN_STAGE_HANDOFF_TIMEOUT,
	DIJUN_STAGE_NO_CONNECTED_DSI_TIMEOUT,
	DIJUN_STAGE_COUNT
};

struct dijun_vdi_mode {
	uint32_t width;
	uint32_t height;
	uint32_t refresh;
	uint32_t vblank_hz;
	uint32_t ddic_mode;
	uint32_t id;
	uint32_t type;
	uint32_t clock;
	uint32_t raw_bytes[17]; /* struct drm_mode_modeinfo (68 bytes) */
};

struct dijun_vdi_ddic_mode {
	uint32_t width;
	uint32_t height;
	uint32_t sf_hz;
	uint32_t ddic_min_hz;
	uint16_t hskew;
	uint8_t is_idle;
	uint8_t pad;
	uint32_t blob_id;
	uint32_t raw_bytes[17]; /* struct drm_mode_modeinfo (68 bytes) */
};

enum dijun_ltpo_conf_err {
	DIJUN_LTPO_CONF_ERR_NONE = 0,
	DIJUN_LTPO_CONF_ERR_OPEN = 1,
	DIJUN_LTPO_CONF_ERR_IO = 2,
	DIJUN_LTPO_CONF_ERR_TRUNCATED = 3,
	DIJUN_LTPO_CONF_ERR_EMPTY = 4,
};

struct dijun_vdi_ltpo_conf {
	int conf_present;
	uint32_t extra_modes_mask; /* bit0=24Hz, bit1=40Hz, bit2=10Hz/1Hz HGM full LTPO */
	int phase_b_vrr;
	int idle_stepdown;
	int idle_stepdown_with_vsync;
	uint32_t idle_ms;
	uint32_t min_bl_threshold;
	uint32_t fuse_timeout_ms;
	uint32_t max_consec_errors;
	uint32_t min_vrr_hz;
	uint16_t target_hskew;
	uint16_t pad;
	uint32_t perf_status_max_age_ms;
	int has_mode_down_debounce_ms;
	uint32_t mode_down_debounce_ms;
	uint32_t real_vblank_ns;
	int conf_error; /* enum dijun_ltpo_conf_err */
	int conf_errno; /* captured errno / EMSGSIZE / ENODATA */
};

struct dijun_vdi_phaseb_env {
	struct dijun_vdi_ltpo_conf conf;
	int bl_readable;
	uint32_t hw_backlight;
	int perf_status_fresh;
	int perf_interactive_locked;
};

struct dijun_vdi_client_buffer {
	int32_t fd;
	int32_t width;
	int32_t height;
	int32_t stride;
	int32_t format; /* OHOS PIXEL_FMT_* */
};

struct dijun_vdi_layer_commit {
	uint32_t plane_index;
	uint32_t layer_id;
	int32_t fd;
	int32_t acquire_fence_fd;
	int32_t width;
	int32_t height;
	int32_t stride;
	int32_t format;    /* OHOS PIXEL_FMT_* */
	uint64_t modifier; /* DRM_FORMAT_MOD_* (0 = linear) */
	int32_t src_x;
	int32_t src_y;
	int32_t src_w;
	int32_t src_h;
	int32_t dst_x;
	int32_t dst_y;
	int32_t dst_w;
	int32_t dst_h;
	uint32_t zpos;
	uint32_t alpha;
	uint32_t blend_mode;
	uint32_t rotation;
	int32_t assigned_rch_id; /* -1 = use static/default, 0..9 = dynamic RCH pool */
	int32_t color_space;     /* 0=BT709/sRGB, 1=BT601, 2=BT2020_HLG, 3=BT2020_PQ */
	int32_t is_hdr_layer;    /* 1 = enable PrePQ PLANE_COLOR_TM */
	float hdr_headroom;      /* >1.0f for UltraHDR GainMap / HDR layer local peak */
	uint32_t prebuilt_fb_id; /* Non-zero = persistent internal FB (e.g. SOLID_COLOR dumb FB) */
	uint32_t slice_h;        /* Optional coded luma slice height for linear NV12/NV21/P010/P016 (0 = compact height) */
	uint32_t buffer_size;    /* Optional BufferHandle::size ceiling in bytes (0 = derive from fstat) */
	uint32_t has_dmta_tail;  /* 1 = trailing 4KB DMTA v4 metadata page confirmed at ceiling */
	uint8_t dmabuf_sync_skip; /* 1 = uncached heap or no CPU-write usage; skip redundant END|WRITE sync */
	uint8_t dmabuf_cpu_write; /* 1 = explicit CPU-write linear RGB; bounded fence poll before sync */
	uint8_t is_protected;     /* 1 = verified xring_cpa protected layer (Stage 4B) */
	uint8_t dmabuf_sync_pad;
};

struct dijun_vdi_plane {
	uint32_t id;
	uint32_t possible_crtcs;
	uint32_t type;
	uint32_t rch_id;
	int has_rch_id;
	int has_cmdlist_node_id;
	int is_video;
	int supports_rgb;
	int supports_10bit;
	int supports_yuv;

	uint32_t fb_id_prop;
	uint32_t crtc_id_prop;
	uint32_t src_x_prop;
	uint32_t src_y_prop;
	uint32_t src_w_prop;
	uint32_t src_h_prop;
	uint32_t crtc_x_prop;
	uint32_t crtc_y_prop;
	uint32_t crtc_w_prop;
	uint32_t crtc_h_prop;
	uint32_t zpos_prop;
	uint32_t alpha_prop;
	uint32_t blend_mode_prop;
	uint32_t rotation_prop;
	uint32_t rotation_supported_mask;
	uint32_t acquire_fence_fd_prop;
	uint32_t ext_state_prop;
	uint32_t protected_prop; /* kernel "rch_protected_buffer" property (dpu_sec_drm.c:34) */
	uint32_t sharefd_prop;
	uint32_t sram_prop;
	uint32_t rch_id_prop;
	uint32_t cmdlist_node_id_prop;

	/* Stage D1+ PrePQ properties (Video RCH {1,3,7,8}) */
	uint32_t prepq_y2r_en_prop;
	uint32_t prepq_y2r_prop;
	uint32_t prepq_scaler_en_prop;
	uint32_t prepq_scaler_prop;
	uint32_t prepq_tm_en_prop;
	uint32_t prepq_tm_prop;
	/* R4P10-W2: PrePQ blk_pre_3dlut (17x17x17 -> 31,216 B) properties */
	uint32_t prepq_lut3d_en_prop;
	uint32_t prepq_lut3d_prop;

	uint32_t active_fb_id;
	uint8_t active_fb_owned; /* 1 = import_fb owned transient FB, 0 = caller prebuilt_fb_id */
	int32_t active_rch_id;
	uint32_t active_y2r_blob;
	uint32_t active_scaler_blob;
	uint32_t active_tm_blob;
	uint32_t active_lut3d_blob;
	uint8_t cached_y2r_valid;
	uint8_t cached_scaler_valid;
	uint8_t cached_tm_valid;
	uint8_t cached_lut3d_valid;
	uint8_t staged_lut3d_active;
	uint8_t cached_prepq_pad[3];
	uint64_t cached_lut3d_hash;
	uint64_t staged_lut3d_hash;
	struct dijun_dpu_lut_3d_cfg *staged_lut3d_cfg;
	struct dijun_dpu_csc_matrix_cfg cached_y2r_cfg;
	struct dijun_dpu_2d_scaler_cfg cached_scaler_cfg;
	struct dijun_dpu_tm_cfg cached_tm_cfg;
	int32_t resident_fd;
	uint8_t resident_fd_valid;
	uint8_t resident_fd_owned;
};

struct dijun_wb_connector {
	int present;
	int32_t hw_wb_id; /* 0 = WB0 (CRTC-1 online clone), 1 = WB1 (CRTC-2 offline) */
	uint32_t connector_id;
	uint32_t encoder_id;
	uint32_t possible_crtcs;
	uint32_t crtc_id_prop;
	uint32_t wb_fb_id_prop;
	uint32_t wb_out_fence_prop;
};

struct dijun_wb_engine {
	int initialized;
	int wb_cap_set;
	uint32_t crtc2_id;
	uint32_t crtc2_index;
	uint32_t crtc2_active_prop;
	uint32_t crtc2_mode_id_prop;
	uint32_t crtc2_out_fence_prop;
	uint32_t crtc2_release_fence_prop;
	uint32_t crtc2_update_en_prop;
	uint32_t crtc2_ext_state_prop;
	uint32_t crtc2_frame_no_prop;
	uint64_t crtc2_frame_no;
	struct dijun_dpu_crtc_ext_state_618 crtc2_ext;
	uint32_t hw_plane_count;
	struct dijun_vdi_plane hw_planes[DIJUN_VDI_MAX_PLANES];
	struct dijun_dpu_plane_ext_state_618 plane_ext[DIJUN_VDI_MAX_PLANES];
	struct dijun_dpu_sram_param plane_sram[DIJUN_VDI_MAX_PLANES];
	struct dijun_wb_connector wb[DIJUN_VDI_MAX_WB_CONNECTORS]; /* [0]=WB0, [1]=WB1 */
	uint32_t cached_mode_blob;
	uint32_t cached_mode_w;
	uint32_t cached_mode_h;
	uint32_t active_wb1_fb_id;
	uint16_t active_rch_mask;
	uint32_t offline_commits;
	uint32_t online_clone_commits;
	/* P2-1A: Reversible WB offload switch & color space consistency tracking */
	int offload_enabled;
	int32_t wb_color_gamut;
	int32_t wb_output_color_space;
	uint32_t wb_routing_rejects;
};

struct dijun_edid_audio_info {
	int connected;
	int audio_supported;
	uint32_t sad_count;
	uint32_t max_channels;
	uint32_t sample_rates_mask;
};

struct dijun_dp_edid_caps {
	int parsed;
	uint32_t colorimetry_mask; /* DIJUN_DP_COLORIMETRY_* bits from CEA-861 Colorimetry DB */
	uint8_t supports_ycbcr444;
	uint8_t supports_ycbcr422;
	uint8_t supports_bt2020_rgb;
	uint8_t supports_bt2020_ycc;
	uint8_t supports_dcip3;
	uint8_t supports_srgb_default;
	uint8_t pad[2];
};

struct dijun_vdi_vblank_event {
	uint64_t sequence;
	uint64_t time_ns;
	uint64_t user_data;
	uint32_t event_type;
	uint32_t hist_blob_id;
};

struct dijun_vdi_hdr_caps {
	int hdr_supported;
	int hdr10_plus_supported;
	int spatial_dap_vision_supported;
	int hdr_vivid_supported;
	uint32_t eotf_mask;
	float max_lum;
	float max_avg_lum;
	float min_lum;
	uint32_t aod_mode;
};

struct dijun_vdi_hdr_meta_input {
	uint32_t eotf;
	float red_x;
	float red_y;
	float green_x;
	float green_y;
	float blue_x;
	float blue_y;
	float white_x;
	float white_y;
	float max_lum;
	float min_lum;
	float max_cll;
	float max_fall;
	float sdr_ratio;
	uint32_t peak_nit;
	uint32_t dyn_size;
	uint8_t dyn_data[DIJUN_DP_MAX_METADATA_SIZE];
};

struct dijun_native_aod_staged_frame {
	uint32_t valid;
	uint32_t frame_seq;
	uint32_t opr_ppm;
	uint32_t lit_pixels;
	uint64_t timestamp_ns;
	int stage_rc;
	uint32_t *pixels;
	uint8_t bbox_valid;
	uint32_t bbox_x0;
	uint32_t bbox_y0;
	uint32_t bbox_x1;
	uint32_t bbox_y1;
};

struct dijun_vdi {
	int fd;
	int shared_fd;     /* 1 = 借用主屏 card0 fd，绝不 close / DROP_MASTER */
	int is_external;   /* 1 = Type-C DP-1 / HDMI-A 外接副屏 */
	int init_state;    /* 0 = 未初始化，1 = 已初始化，-1 = 初始化失败 */
	int fail_stage;
	int fail_errno;

	uint32_t reserved_crtc_mask;
	uint32_t reserved_plane_ids[DIJUN_VDI_MAX_PLANES];
	uint32_t reserved_plane_count;

	uint32_t crtc_id;
	uint32_t crtc_index;
	uint32_t connector_id;
	uint32_t encoder_id;
	uint32_t plane_id;
	uint32_t mm_width;
	uint32_t mm_height;
	uint32_t connector_type;

	uint32_t hw_plane_count;
	int video_plane_idx;
	int has_cmdlist_rch_pool;
	uint16_t active_rch_mask;
	struct dijun_vdi_plane hw_planes[DIJUN_VDI_MAX_PLANES];

	uint32_t mode_count;
	struct dijun_vdi_mode modes[DIJUN_VDI_MAX_MODES];
	uint32_t selected_mode;
	uint32_t hw_mode;
	uint32_t hw_mode_blob;
	uint32_t mode_blob;
	uint32_t mode_blobs[DIJUN_VDI_MAX_MODES];
	int has_pending_mode;
	uint32_t pending_mode_id;
	int pending_mode_due_ms;
	uint32_t mode_down_debounce_ms;
	int mode_down_debounce_configured;
	int mode_last_dir;
	int mode_last_change_ms;
	uint32_t mode_flipflop_count;
	uint32_t mode_osc_guard_blocks;
	uint32_t frame_commit_count;
	uint32_t modeset_exec_count;
	uint32_t modeset_coalesced_count;
	uint32_t errno_22_count;
	uint32_t bw_log_count;
	uint32_t test_only_pass_count;
	uint32_t test_only_fail_count;
	int last_commit_was_layers;
	uint32_t last_layer_count;
	uint64_t last_client_modifier;
	int32_t last_client_rch_id;
	struct dijun_vdi_layer_commit last_layers[DIJUN_VDI_MAX_PLANES];

	uint32_t crtc_active_prop;
	uint32_t crtc_mode_id_prop;
	uint32_t crtc_out_fence_prop;
	uint32_t crtc_present_fence_prop;
	uint32_t crtc_release_fence_prop;
	uint32_t crtc_mul_matrix_prop;
	uint32_t crtc_mul_matrix_en_prop;
	uint32_t crtc_color_matrix_prop;
	uint32_t crtc_color_matrix_en_prop;
	uint32_t crtc_post_3dlut_prop;
	uint32_t crtc_post_3dlut_en_prop;
	uint32_t crtc_post_gamma_prop;
	uint32_t crtc_post_gamma_en_prop;
	uint32_t crtc_post_dither_prop;
	uint32_t crtc_post_dither_en_prop;
	uint32_t crtc_post_hist_prop;
	uint32_t crtc_post_hist_read_mode_prop;
	uint32_t crtc_update_en_prop;
	uint32_t crtc_ext_state_prop;
	uint32_t crtc_frame_no_prop;
	uint32_t conn_crtc_id_prop;
	uint32_t conn_power_mode_prop;
	uint32_t conn_panel_caps_prop;
	uint64_t conn_panel_caps_blob_id;
	uint32_t conn_edid_prop;
	uint64_t conn_edid_blob_id;
	uint32_t conn_hdr_output_meta_prop;
	uint32_t conn_dp_hdr_caps_prop;
	uint64_t conn_dp_hdr_caps_blob_id;
	uint32_t conn_dp_hdr_meta_prop;

	uint32_t plane_fb_id_prop;
	uint32_t plane_crtc_id_prop;
	uint32_t plane_src_x_prop;
	uint32_t plane_src_y_prop;
	uint32_t plane_src_w_prop;
	uint32_t plane_src_h_prop;
	uint32_t plane_crtc_x_prop;
	uint32_t plane_crtc_y_prop;
	uint32_t plane_crtc_w_prop;
	uint32_t plane_crtc_h_prop;
	uint32_t plane_ext_state_prop;
	uint32_t plane_sharefd_prop;

	uint64_t xring_frame_no;
	uint32_t last_voted_bw_mbs;
	int bw_voted;
	int bw_unsupported;
	struct dijun_dpu_crtc_ext_state_618 crtc_ext;
	struct dijun_dpu_plane_ext_state_618 plane_ext[DIJUN_VDI_MAX_PLANES];
	struct dijun_dpu_sram_param plane_sram[DIJUN_VDI_MAX_PLANES];

	uint32_t fb_id[DIJUN_VDI_MAX_FB];
	uint32_t gem_handle[DIJUN_VDI_MAX_FB];
	uint32_t pitch[DIJUN_VDI_MAX_FB];
	uint32_t fb_width;
	uint32_t fb_height;

	uint32_t active_client_fb;
	uint32_t matrix_blob;
	uint32_t color_matrix_blob;
	int color_transform_en;
	int color_transform_dirty;
	uint32_t postpq_deferred_count;
	int postpq_deferred_set_ms;
	uint32_t postpq_flush_count;
	uint8_t postpq_flush_retries;
	uint8_t client_dmabuf_sync_skip;
	uint8_t client_dmabuf_cpu_write;
	struct dijun_dpu_post_matrix_3x4_cfg color_transform_cfg;
	int gamut_matrix_active;
	struct dijun_dpu_post_matrix_3x4_cfg gamut_matrix_cfg;
	int transform_matrix_active;
	struct dijun_dpu_post_matrix_3x4_cfg transform_matrix_cfg;
	int effect_matrix_active;
	struct dijun_dpu_post_matrix_3x4_cfg effect_matrix_cfg;
	uint32_t effect_state_seq;
	int32_t effect_color_mode;
	int32_t effect_xcc_mode;
	uint32_t effect_flags;
	int effect_hdr_bypassed;
	int gamut_hdr_bypassed;
	char color_state_path_override[256];
	int mi_disp_hbm_enabled;
	int mi_disp_flat_mode;
	int mi_disp_flat_mode_known;
	uint32_t mi_disp_last_lux;
	int mi_disp_lux_known;
	uint32_t mi_disp_param_err_count;
	uint32_t post_off_bl_retry_count;
	uint32_t post_off_bl_residual_warn_count;
	uint32_t hdr_output_blob;
	int hdr_meta_active;
	uint32_t peak_hdr_mode;
	int peak_hdr_hw_enabled;
	int spatial_dap_vision_active;
	int spatial_dap_status_hw_enabled;
	int hdr_vivid_active;
	float ultrahdr_headroom;
	uint16_t sdr_ui_oetf_max; /* Independent SDR UI/danmaku headroom cap during Peak HDR */
	uint32_t cur_backlight_level;
	int cur_backlight_known;
	int32_t color_gamut;
	struct dijun_dp_hdr_static_metadata dp_static_hdr;
	struct dijun_dp_hdr_dynamic_metadata dp_dyn_hdr;
	struct dijun_dp_hdr_metadata dp_hdr_meta_pkt;
	struct hdr_output_metadata std_hdr_meta;

	/* Optional one-shot WB0 online clone capture on CRTC-0/CRTC-1 */
	int wb0_clone_pending;
	uint32_t wb0_conn_id;
	uint32_t wb0_crtc_id_prop;
	uint32_t wb0_fb_id_prop;
	uint32_t wb0_out_fence_prop;
	struct dijun_vdi_client_buffer wb0_buf;
	uint8_t wb0_buf_fd_owned;
	uint8_t wb0_pad[3];
	int32_t wb0_color_gamut;
	uint64_t wb0_modifier;
	uint32_t active_wb0_fb_id;
	int32_t *wb0_out_fence_ptr;

	struct dijun_edid_audio_info dp_audio;
	struct dijun_dp_edid_caps dp_edid_caps;

	int powered_on;
	uint32_t power_mode;
	uint8_t pre_on_active;
	uint8_t rch_id_prop_absent_logged;
	uint8_t pre_on_bl_fallback_applied;
	uint8_t early_pre_on_active;          /* R11: DDIC pre-powered with STRICTLY ZERO backlight */
	uint8_t early_pre_on_from_aod;        /* R11: 1 if early PRE_ON entered from DOZE/DOZE_SUSPEND */
	uint8_t early_pre_on_prev_power_mode; /* R11: logical framework power mode before early PRE_ON */
	uint8_t early_pre_on_speculative;     /* R12: 1 while speculative (450ms TTL, cancellable) */
	uint8_t r11_early_preon_pad;
	uint64_t early_pre_on_deadline_ms; /* R11: hard anti-ghost-screen-on TTL deadline */
	uint32_t early_pre_on_count;
	uint32_t early_pre_on_promoted_count;
	uint32_t early_pre_on_timeout_reclaim_count;
	uint32_t early_pre_on_rejected_count;
	uint32_t early_pre_on_cancel_count;
	int handoff_done;
	uint32_t commit_count;
	uint32_t handoff_release_frame;
	uint32_t handoff_extra_frames;
	uint32_t settle_ms;
	uint32_t handoff_budget_ms;
	uint32_t handoff_start_ms;

	int vblank_cap_checked;
	int vblank_in_event_supported;

	uint32_t wait_step_ms;
	uint32_t wait_budget_ms;
	int wait_polls;
	int wait_streak;
	int caps_set;
	int master_set;
	int force_disabled;
	int force_modeset;
	int force_attempted;
	int conn_status;
	uint32_t conn_modes;

	/* S6-Media + W43 Addon #2: rotation guard, monotonic vsync, 30Hz DOZE & OLED burn-in protection */
	int aod_enable_override;
	uint32_t aod_enabled;
	uint32_t aod_active;
	uint32_t aod_timed_out;
	uint32_t aod_max_dwell_ms;
	uint32_t aod_max_hw_bl;
	uint32_t aod_doze_bl_mode;
	uint32_t aod_pref_doze_bl_mode;
	uint8_t aod_explicit_lbm_force;
	uint32_t aod_pre_doze_mode_id;
	int aod_has_pre_doze_mode;
	uint32_t aod_doze_entries;
	uint32_t aod_doze_suspend_entries;
	uint32_t aod_doze_30hz_switches;
	uint32_t aod_doze_bl_writes;
	uint32_t aod_timeout_blanks;
	uint32_t aod_shift_step;
	int32_t aod_shift_x;
	int32_t aod_shift_y;
	uint64_t aod_enter_ms;
	uint64_t aod_last_shift_ms;
	uint32_t rot_fallback_count;
	uint64_t rs_display_prop_val;

	void (*vblank_gate_cb)(void *user, int in_modeset, int powered_on_after);
	void *vblank_gate_user;
	uint32_t crop_sanitized_count;

	/* LTPO Phase B internal DDIC self-refresh & 32ms hardware fuse state */
	uint32_t ddic_mode_count;
	struct dijun_vdi_ddic_mode ddic_modes[DIJUN_VDI_MAX_DDIC_MODES];
	int phase_b_conf_enabled;
	int phase_b_active;
	int phase_b_fused;
	int phase_b_need_sync_restore;
	uint32_t phase_b_fuse_reason;
	uint32_t phase_b_active_ddic_idx;
	uint16_t phase_b_active_hskew;
	uint16_t phase_b_pad;
	uint32_t phase_b_active_ddic_hz;
	uint32_t phase_b_active_blob;
	uint32_t phase_b_idle_ms;
	uint32_t phase_b_min_bl_threshold;
	uint32_t phase_b_fuse_timeout_us;
	uint32_t phase_b_max_consec_errors;
	uint32_t phase_b_consec_errors;
	uint32_t phase_b_enter_count;
	uint32_t phase_b_leave_count;
	uint32_t phase_b_nonblock_commits;
	uint32_t phase_b_low_bl_blocks;
	uint64_t phase_b_last_activity_ms;
	uint64_t phase_b_last_enter_ms;
	uint64_t phase_b_last_leave_ms;
	uint64_t phase_b_last_thrash_ms;
	uint32_t phase_b_thrash_level;
	uint32_t phase_b_hysteresis_blocks;
	uint64_t phase_b_last_ioctl_us;
	uint64_t phase_b_max_ioctl_us;
	uint64_t phase_b_fuse_latency_us;
	int hw_vsync_event_enabled;
	int pending_backlight_restore;
	uint8_t wake_bl_gate_armed;
	uint8_t wake_bl_gate_commits_left;
	uint8_t wake_bl_gate_pad[2];
	uint64_t wake_bl_gate_deadline_ms;
	int coldboot_bl_applied;
	int bootanim_pre_started;
	int bootanim_window_closed;
	int bootanim_window_started;
	int bootanim_clamped_user_bl;
	uint64_t bootanim_pre_start_ms;
	uint64_t bootanim_window_start_ms;
	uint64_t bootanim_last_check_ms;

	/* LTPO 1-120Hz content cadence lock & <2ms touch boost */
	uint64_t ltpo_last_touch_ns;
	uint64_t ltpo_last_video_pts_ns;
	uint64_t ltpo_last_frame_ns;
	uint64_t ltpo_cadence_start_ns;
	uint32_t ltpo_avg_frame_us;
	uint32_t ltpo_detected_fps;
	uint32_t ltpo_locked_hz;
	uint32_t ltpo_cadence_frames;
	uint32_t ltpo_touch_boost_count;
	int ltpo_idle_stepdown_enabled;
	int ltpo_idle_stepdown_with_vsync;
	uint32_t real_base_vblank_ns;

	/* baseline/4.9F Xiaomi o2s 1Hz GRAM Hardware AOD & 512x512 SOLID_COLOR dumb pool */
	int aod_last_doze_bl_rc;
	uint8_t aod_doze_bl_latched;
	uint32_t aod_fb_id[2];
	uint32_t aod_gem_handle[2];
	uint32_t aod_pitch[2];
	uint64_t aod_dumb_size[2];
	void *aod_fp_map[2];
	size_t aod_fp_map_size[2];
	uint8_t aod_fb_cleared[2];
	uint8_t aod_native_dirty_valid[2];
	uint32_t aod_native_dirty_y0[2];
	uint32_t aod_native_dirty_y1[2];
	uint32_t aod_front_idx;
	uint32_t aod_ambient_lux;
	uint8_t aod_pocket_occluded;
	uint8_t aod_force_off;
	uint8_t aod_hw_gram_mode;
	uint8_t aod_battery_pct;
	uint8_t aod_charging;
	uint8_t aod_tap_session;
	uint8_t aod_hw_bl_latched;
	uint8_t seamless_nonblock_unsupported;
	uint32_t aod_last_opr_ppm;
	uint32_t aod_gram_flushes;
	uint32_t aod_settle_us;
	struct dijun_aod_render_stats aod_last_stats;

	uint32_t solid_fb_id[DIJUN_VDI_MAX_SOLID_FBS][DIJUN_VDI_SOLID_RING];
	uint32_t solid_gem_handle[DIJUN_VDI_MAX_SOLID_FBS][DIJUN_VDI_SOLID_RING];
	uint32_t solid_pitch[DIJUN_VDI_MAX_SOLID_FBS][DIJUN_VDI_SOLID_RING];
	uint64_t solid_dumb_size[DIJUN_VDI_MAX_SOLID_FBS][DIJUN_VDI_SOLID_RING];
	uint32_t solid_color_argb[DIJUN_VDI_MAX_SOLID_FBS][DIJUN_VDI_SOLID_RING];
	uint8_t solid_color_valid[DIJUN_VDI_MAX_SOLID_FBS][DIJUN_VDI_SOLID_RING];
	uint8_t solid_active_idx[DIJUN_VDI_MAX_SOLID_FBS];
	uint8_t solid_last_committed_idx[DIJUN_VDI_MAX_SOLID_FBS];
	uint8_t solid_last_committed_valid[DIJUN_VDI_MAX_SOLID_FBS];

	/* cold-boot one-shot Frame-90 splash dumb FB (0 daily wake-up pollution, 0 steady-state RAM) */
	uint32_t splash_fb_id[2];
	uint32_t splash_gem_handle;
	uint32_t splash_pitch;
	uint64_t splash_dumb_size;
	uint8_t splash_done;
	uint8_t splash_pad[3];
	uint32_t splash_loaded_count;
	uint32_t splash_reclaimed_count;
	uint32_t splash_nonzero_pixels;

	/* MOD11-W2 video direct scanout & SpatialDap Vision Profile 5/7 FEL routing telemetry */
	uint32_t video_direct_scanout_hits;
	uint32_t video_dyn_hdr_p5_gpu_routed;
	uint32_t video_dyn_hdr_p7fel_gpu_routed;
	uint32_t video_fallback_count;

	/* Alpha R4-B1 (R4-07): DP-1 4-tier mode & 2s throttled diagnostic snapshot */
	uint64_t dp_diag_last_log_ms;
	int dp_diag_last_mode;
	uint32_t dp_diag_snapshot_count;
	uint32_t dp_mirror_afbc_scaler_skips;

	/* Alpha R4-B1 (P0-1): PrePQ blob content-dedup cache telemetry */
	uint32_t prepq_y2r_blob_creates;
	uint32_t prepq_y2r_blob_cache_hits;
	uint32_t prepq_scaler_blob_creates;
	uint32_t prepq_scaler_blob_cache_hits;
	uint32_t prepq_tm_blob_creates;
	uint32_t prepq_tm_blob_cache_hits;
	/* R4P10-W2: PrePQ blk_pre_3dlut blob cache & SpatialDap Vision 3DLUT telemetry */
	uint32_t prepq_lut3d_blob_creates;
	uint32_t prepq_lut3d_blob_cache_hits;
	uint32_t mi_disp_feat_unsupported_mask;
	struct dijun_dyn_hdr_display_cfg dyn_hdr_disp_cfg;
	dijun_dyn_hdr_lut_provider_fn dyn_hdr_lut_provider;
	void *dyn_hdr_lut_provider_user;
	uint32_t dyn_hdr_lut_source_last;
	uint32_t dyn_hdr_drm_rejected_count;
	uint32_t dyn_hdr_gpu_reshape_count;
	uint32_t dyn_hdr_hw_3dlut_staged_count;
	uint32_t dyn_hdr_hw_3dlut_applied_count;
	uint32_t dyn_hdr_hw_3dlut_commit_fail_count;
	uint8_t mi_disp_unverified_hdr_feat_enabled; /* R4P10 P1-09: default 0 (cmds 27/34 disabled) */

	/* Alpha R4-B1 (R4-08B): Screen-off / AOD fingerprint glow animation overlay */
	struct dijun_aod_fp_anim_cache fp_anim_cache;
	char fp_anim_root_override[256];
	char fp_anim_theme_override[40];
	uint8_t fp_anim_active;
	uint8_t fp_anim_restore_aod_on_stop;
	uint8_t fp_anim_restore_off_on_stop;
	uint8_t fp_anim_saved_doze_bl_valid;
	uint8_t fp_anim_saved_doze_bl_mode;
	uint8_t fp_anim_boosted_hbm;
	uint8_t fp_anim_dirty_valid[2];
	uint8_t fp_anim_base_valid[2];
	uint8_t fp_anim_base_with_aod[2];
	uint32_t fp_anim_cur_frame;
	uint32_t fp_anim_frames_committed;
	uint32_t fp_anim_start_count;
	uint32_t fp_anim_stop_count;
	uint32_t fp_anim_hbm_boost_count;
	uint32_t fp_anim_hbm_restore_count;
	uint32_t fp_anim_partial_blits;
	uint32_t fp_anim_base_shift_step[2];
	uint32_t fp_anim_base_width[2];
	uint32_t fp_anim_base_height[2];
	uint32_t fp_anim_base_env_key[2];
	int32_t fp_anim_dirty_x0[2];
	int32_t fp_anim_dirty_y0[2];
	int32_t fp_anim_dirty_x1[2];
	int32_t fp_anim_dirty_y1[2];
	uint64_t fp_anim_start_ms;
	uint64_t fp_anim_step_start_ms;
	uint64_t fp_anim_last_step_ms;
	struct dijun_aod_fp_anim_stats fp_anim_last_stats;
	/* R10-FOD-Display: Ultrasonic screen-off Suspend->Doze fp-anim default-off switch & telemetry */
	int8_t fp_anim_screen_off_override;     /* 0 = config/default(0), 1 = force OFF, 2 = force ON */
	uint32_t fp_anim_screen_off_skip_count; /* Pure black ultrasonic screen-off skips */
	uint32_t fp_anim_urgent_abort_count;    /* Preemptions by UrgentPowerWaiterGuard */
	uint32_t fp_anim_preloaded_hits;        /* Off-lock staged fp_anim_cache hits */

	/* R4P8-D1: Urgent PRE_ON/ON waiter callback & post-off preemption telemetry */
	int (*urgent_wake_cb)(void *user);
	void *urgent_wake_user;
	uint32_t post_off_preempt_yields;
	uint32_t aod_short_dwell_ignored;

	/* R4P8-D1-R4: Explicit LTPO hot-reload error state & fallback tracking */
	int ltpo_conf_was_present;
	int ltpo_conf_last_error;
	int ltpo_conf_last_errno;
	uint32_t ltpo_conf_reload_errors;

	/* R4P10-W3 / R4P10-S2 P1-05: Native Huawei AOD (Route A) frame bridge & unlocked staging */
	char native_aod_frame_path_override[256];
	char native_aod_status_path_override[256];
	uint8_t native_aod_frame_active;
	uint8_t native_aod_last_used;
	uint8_t native_aod_defer_status_write;
	uint8_t native_aod_status_dirty;
	uint32_t native_aod_frame_seq;
	uint32_t native_aod_latched_seq;
	uint32_t native_aod_hit_count;
	uint32_t native_aod_fallback_count;
	uint32_t native_aod_staged_hit_count;
	uint32_t native_aod_deferred_status_flushes;
	uint32_t native_aod_max_opr_ppm;
	uint64_t native_aod_max_age_ns;
	uint32_t fp_anim_base_native_seq[2];
	const struct dijun_native_aod_staged_frame *native_aod_staged;
	struct dijun_native_aod_status_snap native_aod_pending_status;
	char native_aod_pending_status_path[256];

	/* R4P9-D1-Next: Synchronous frame-merged modeset, resident sharefd & HGM VSync ownership */
	int32_t last_client_format;
	int32_t active_client_fd;
	uint8_t active_client_fd_valid;
	uint8_t active_client_fd_owned;
	uint8_t deferred_modeset_pending;
	uint32_t deferred_mode_id;
	uint32_t deferred_mode_blob;
	int deferred_modeset_set_ms;
	uint32_t deferred_modeset_fail_count;
	uint32_t deferred_modeset_timeout_flushes;
	uint8_t frame_prepare_in_flight;
	uint8_t entry_managed_layers;
	uint8_t active_stream_has_layers;
	int last_frame_commit_ms;
	uint8_t hgm_owns_vsync;

	/* R4P10-W5 P2 / R4P10-S2 P1-16 & P2-04: 4 KiB lockless seqlock frame telemetry page */
	char frame_telemetry_path_override[256];
	struct dijun_frame_telemetry_page *frame_telemetry_page;
	uint64_t frame_telemetry_last_try_ns;
	uint64_t frame_telemetry_last_present_ns;
	uint64_t frame_telemetry_total_commits;
	uint64_t frame_telemetry_total_janks;
	uint32_t frame_telemetry_jank_streak;
	uint32_t frame_telemetry_write_errors;
	uint32_t frame_telemetry_writer_epoch;
	uint32_t frame_telemetry_last_seq;

	/* R4P10-S2 P1-21: thermal_scene.state v2 display policy consumer */
	char thermal_scene_path_override[256];
	uint32_t thermal_bl_cap_pct;        /* 20..100 (100 = unclamped) */
	uint32_t thermal_hz_cap;            /* 0 = unclamped, else e.g. 60/90 */
	uint64_t thermal_last_poll_ms;
	uint64_t thermal_last_hb_ms;
	uint32_t thermal_last_ttl_ms;
	uint8_t thermal_cap_active;         /* 1 iff valid v2 & dijun_r4p10_perf_hb_is_alive */
	uint8_t thermal_unclamped_mode_valid;
	uint32_t thermal_unclamped_mode_id;
	uint32_t thermal_bl_clamp_count;
	uint32_t thermal_hz_clamp_count;
	uint32_t thermal_hb_expired_count;

	/* R8-r10 Stage 1D + b000027 T3 + b000030 T2: CIE 2015 persist/vendor 3DLUT & runtime state */
	char cie2015_persist_dir_override[256];
	char cie2015_wp_info_path_override[256];
	char cie2015_vendor_dir_override[256];
	uint32_t post_3dlut_blob;
	uint64_t post_3dlut_hash;
	int post_3dlut_en;
	int post_3dlut_dirty;
	int post_3dlut_hdr_bypassed;
	int cie2015_prefer_d75;
	int cie2015_profile_active;
	int cie2015_last_status;
	int cie2015_last_errno;
	int cie2015_source; /* enum dijun_cie2015_source */
	uint32_t post_3dlut_blob_creates;
	uint32_t post_3dlut_blob_cache_hits;
	uint32_t cie2015_active_count;
	uint32_t cie2015_fallback_count;
	uint8_t cie2015_boot_attempted;
	uint8_t cie2015_policy_disabled;
	uint8_t color_mode_preset;        /* enum dijun_color_mode_preset (0..3, default 0) */
	uint8_t truetone_hdr_bypassed;
	uint8_t paper_matte_hdr_bypassed;
	uint8_t mi_disp_policy_synced;    /* 1 iff primary /data/vendor/display/mi_disp_policy.conf loaded */
	uint8_t panel_caps_probed;
	uint8_t dc_hw_supported;          /* 0 on o2s_42_02_0a */
	uint8_t flatmode_hw_supported;    /* 0 on o2s_42_02_0a */
	char cie2015_matched_file[384];
	char color_runtime_state_path_override[256];
	char panel_info_path_override[256];
	char runtime_state_last_buf[384];
	int64_t mi_disp_policy_mtime_sec;
	int64_t mi_disp_policy_mtime_nsec;
	uint64_t mi_disp_policy_ino;
	int64_t mi_disp_policy_size;

	/* R8-r10 Stage 1D + b000027 T3: mi_disp GIR(19) / DC(8) / DC_BACKLIGHT(18) / DBI(20) control */
	struct dijun_mi_disp_ctrl_state mi_disp_ctrl;
	char mi_disp_policy_path_override[256];
	char mi_disp_thermal_path_override[256];
	char mi_disp_board_temp_path_override[256];
	uint32_t last_hw_bl_dbv;

	/* b000027/b000028 T3: True Tone (ambient CCT adaptive), OOBE anti-flicker & Wave H2 B-6 hooks */
	uint8_t truetone_enabled;
	uint8_t truetone_active;
	uint8_t truetone_sample_valid;
	uint8_t wave_h2_paper_matte_enabled;
	uint8_t oobe_window_closed;
	uint8_t truetone_cct_subscribed;
	uint8_t truetone_cct_smooth_init;
	uint8_t truetone_sub_latched_unsupported;
	uint8_t truetone_sub_fail_count;
	uint8_t cct_pcc_probe_attempted;
	uint8_t oobe_guard_pad[3];
	uint32_t truetone_sub_attempts;
	uint64_t truetone_sub_next_retry_ms;
	struct dijun_cct_pcc_table cct_pcc_tbl;
	uint64_t oobe_guard_start_ms;
	uint64_t oobe_guard_timeout_ms;
	uint32_t truetone_last_cct_k;
	uint32_t truetone_smooth_cct_k;
	uint32_t truetone_last_lux;
	uint32_t truetone_cct_samples_applied;
	uint64_t truetone_last_ts_ns;
	uint32_t truetone_pending_seq;
	uint32_t truetone_consumed_seq;
	uint32_t truetone_pending_cct_k;
	uint32_t truetone_pending_lux;
	uint64_t truetone_pending_ts_ns;
	int64_t ambient_cct_state_mtime_sec;
	int64_t ambient_cct_state_mtime_nsec;
	uint64_t ambient_cct_state_ino;
	uint64_t ambient_cct_last_poll_ms;
	char ambient_cct_state_path_override[256];
	char oobe_status_path_override[256];
	struct dijun_dpu_post_matrix_3x4_cfg truetone_matrix_cfg;
	uint32_t nonblank_bl_floor_hw;      /* Optional [15..411] non-blanking transition floor; 0 = 15 */
	uint32_t nonblank_bl_clamp_hits;

	/* R8-r10 Stage 1D: (821, 230) ALS ROI seqlock producer */
	struct dijun_als_roi_producer als_roi;

	/* b000041 T3 / b000042 P0-4b: Per-layer RGB gamut, AFBC, VSync & blend observability */
	uint32_t rgb_gamut_client_fallbacks;
	uint32_t rgb_gamut_hw_allowed;
	uint32_t afbc_overlay_client_fallbacks;
	uint32_t vsync_short_jitter_drops;
	uint32_t blend_srcover_premulti_cnt;
	uint32_t dmta_ignore_alpha_cnt;
	uint64_t gamut_status_last_write_ms;
	uint64_t gamut_status_last_sig;
	uint32_t gamut_status_writes;
	char gamut_status_path_override[256];

	/* P2-1A: DPU PostPQ Gamma/Histogram, ADE/VEU 2D offload & CB1 2.4 read-only bridge */
	uint32_t post_gamma_blob;
	int post_gamma_en;
	int post_gamma_dirty;
	uint32_t post_hist_cfg_blob;
	uint32_t post_hist_read_mode;
	int post_hist_dirty;
	uint32_t hist_event_registered;
	uint32_t post_gamma_blob_creates;
	uint32_t hist_events_consumed;
	int adaptive_hdr_last_lut_id;
	uint32_t veu_offload_hits;
	uint32_t veu_offload_fallbacks;
	uint32_t cb1_cmv4_apply_calls;
	char dpu_offload_conf_override[256];
	struct dijun_veu_ctx veu_ctx;
	struct dijun_hist_sdr2hdr_ctx hist_sdr2hdr;
	struct dijun_cb1_bridge_ctx cb1_bridge;

	/* Wave H2 B-6 (1AB): PostPQ Dither(0x73), Rhythm, Qingshan, SRE, TTv2 & asset modes */
	int post_dither_en;
	int post_dither_dirty;
	uint8_t cie2015_cached_ref_wp_valid;
	uint8_t sre_lch_en;
	uint8_t qingshan_eyecare_en;
	uint8_t qingshan_level;
	uint8_t qingshan_google_gray_exempt;
	uint8_t rhythm_eyecare_en;
	uint8_t rhythm_app_type;
	uint8_t rhythm_dark_mode;
	uint16_t cie2015_cached_ref_wp_12b[3];
	uint16_t b6_paper_classic_cct_k;
	float sre_delta_c;
	float rhythm_local_hour_24;
	int b6_sre_acad_asset_mode; /* -1 = default(seeded_o2s probe), 0 = oss_analytic, 1 = seeded_o2s */
	int b6_hdr_lut_asset_mode;  /* -1 = default(seeded_o2s probe), 0 = oss_analytic, 1 = seeded_o2s */
	uint8_t b6_sdr2hdr_presets_seeded;
	uint8_t rhythm_hdr_bypassed;
	uint8_t b6_paper_mode;            /* 0=off, 1=color paper, 2=B&W paper */
	uint8_t b6_classic_eyecare_en;
	uint8_t b6_truetone_v2_en;
	uint8_t b6_truetone_v2_gallery;
	uint8_t b6_tt2_used_back_als;
	uint8_t cie2015_cached_raw_valid;
	uint32_t b6_sre_hist_packed;
	uint64_t b6_board_apl_poll_ms;
	double b6_tt2_fused_lux;
	double b6_tt2_fused_cct_k;
	uint16_t *cie2015_cached_raw_14739;
	char cie2015_cached_raw_file[384];
	char b6_asset_dir_override[256];
	uint32_t b6_prepq_staged_plane_mask;
	int b6_prepq_cached_lut_id[DIJUN_VDI_MAX_PLANES];
	int b6_prepq_cached_mode[DIJUN_VDI_MAX_PLANES];
	uint8_t b6_prepq_last_used_seeded;
	uint8_t b6_tt2_last_mode_wp_valid;
	uint16_t b6_tt2_last_ref_wp_12b[3];
	uint16_t b6_tt2_last_mode_wp_12b[3];
	struct dijun_rhythm_state rhythm_state;
	struct dijun_truetone_v2_state tt2_state;
	struct dijun_b6_sre_hist_state sre_hist_state;
	struct dijun_b6_acad_state acad_state;
	struct dijun_b6_acad_ltm_data acad_ltm_data;
};

struct dijun_vdi_probe {
	int open_ok;
	int status;
	uint32_t modes;
	uint32_t connector_id;
	int ready;
	int force;
	int rc;
};

struct dijun_vdi_atomic_req {
	uint32_t objs[DIJUN_VDI_REQ_OBJ];
	uint32_t counts[DIJUN_VDI_REQ_OBJ];
	uint32_t props[DIJUN_VDI_REQ_PROP];
	uint64_t values[DIJUN_VDI_REQ_PROP];
	int obj_count;
	int prop_count;
};

/* Self-contained unlocked DRM_MODE_ATOMIC_NONBLOCK job for LTPO Phase B worker */
struct dijun_vdi_phaseb_job {
	int action; /* enum dijun_phaseb_action */
	int fd;
	uint32_t crtc_mode_id_prop;
	uint32_t target_ddic_idx;
	uint32_t target_blob_id;
	uint32_t created_blob_id;
	uint32_t target_ddic_hz;
	uint16_t target_hskew;
	uint16_t pad;
	uint32_t raw_mode_bytes[17];
	uint32_t fuse_timeout_us;
	uint64_t committed_frame_no;
	struct dijun_dpu_crtc_ext_state_618 crtc_ext;
	struct dijun_dpu_plane_ext_state_618 plane_ext[DIJUN_VDI_MAX_PLANES];
	struct dijun_dpu_sram_param plane_sram[DIJUN_VDI_MAX_PLANES];
	struct dijun_vdi_atomic_req req;
	int32_t owned_fds[DIJUN_VDI_MAX_PLANES];
	uint32_t owned_fd_count;
	const void *cross_crtc_owner;
	uint32_t cross_crtc_id;
	uint16_t cross_crtc_rch_mask;
	uint8_t cross_crtc_reserved;
	uint8_t cross_crtc_pad;
	uint64_t cross_crtc_token;
	int ioctl_rc;
	int ioctl_errno;
	uint64_t elapsed_us;
	char reason[32];
};

int dijun_vdi_init(struct dijun_vdi *v);
int dijun_vdi_probe_external_connector(int card_fd, uint32_t *out_conn_id,
	uint32_t *out_conn_type, int *out_connected, uint32_t *out_modes);
int dijun_vdi_init_external(struct dijun_vdi *dp, const struct dijun_vdi *primary,
	uint32_t ext_conn_id);
void dijun_vdi_detach_external(struct dijun_vdi *dp);
int dijun_vdi_get_edid(struct dijun_vdi *v, uint8_t *buf, uint32_t cap, uint32_t *out_len);

int dijun_vdi_set_mode(struct dijun_vdi *v, uint32_t mode_id);
int dijun_vdi_flush_deferred_mode(struct dijun_vdi *v, int force_now);
int dijun_vdi_get_active_mode(const struct dijun_vdi *v, uint32_t *out_active_mode,
	uint32_t *out_target_mode, uint8_t *out_deferred);
uint64_t dijun_vdi_get_active_vblank_period_ns(const struct dijun_vdi *v);
int dijun_vdi_power_on(struct dijun_vdi *v);
int dijun_vdi_power_pre_on(struct dijun_vdi *v);
int dijun_vdi_early_pre_on_zero_bl(struct dijun_vdi *v, uint32_t ttl_ms);
int dijun_vdi_early_pre_on_zero_bl_ex(struct dijun_vdi *v, uint32_t ttl_ms, int is_speculative);
int dijun_vdi_early_pre_on_cancel(struct dijun_vdi *v);
int dijun_vdi_early_pre_on_check_timeout(struct dijun_vdi *v);
int dijun_vdi_power_off(struct dijun_vdi *v);
int dijun_vdi_set_power_status(struct dijun_vdi *v, int32_t ohos_status);
int dijun_vdi_get_power(struct dijun_vdi *v, int32_t *status);

int dijun_vdi_commit_client(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t *out_fence);
int dijun_vdi_commit_client_ex(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t acquire_fence,
	uint64_t modifier, int32_t *out_fence);
int dijun_vdi_commit_client_rch_fences(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t acquire_fence,
	uint64_t modifier, int32_t rch_id,
	int32_t *out_present_fence, int32_t *out_release_fence);
int dijun_vdi_commit_client_rch(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t acquire_fence,
	uint64_t modifier, int32_t rch_id, int32_t *out_fence);
int dijun_vdi_test_layers(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count);
int dijun_vdi_commit_layers_fences(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	int32_t *out_present_fence, int32_t *out_release_fence);
int dijun_vdi_commit_layers(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	int32_t *out_present_fence);

void dijun_vdi_fini(struct dijun_vdi *v);

int dijun_vdi_retry_once(struct dijun_vdi *v, struct dijun_vdi_probe *probe);
uint32_t dijun_vdi_wait_budget_ms(void);

int dijun_vdi_client_fence_owned(struct dijun_vdi *v, int32_t fd);
void dijun_vdi_close_owned_fence(int32_t fd);

/* 格式、6.18 AFBC 16/8 白名单、10-RCH 动态池与策略配置守门 */
uint32_t dijun_vdi_pixel_format_to_drm(int32_t ohos_format, int *is_yuv);
int dijun_vdi_format_is_fp16(int32_t ohos_format);
int dijun_vdi_format_is_10bit(int32_t ohos_format);
int dijun_vdi_format_is_video_priority(int32_t ohos_format, uint64_t modifier);
bool dijun_dpu_is_mod_supported_618(uint32_t drm_fmt, uint64_t mod);
int dijun_vdi_afbc_modifier_valid(uint64_t modifier, int is_yuv);
int dijun_dpu_rch_allows_layer(int32_t rch_id, int is_yuv, int rot90,
	int32_t scale_in_w, int32_t scale_in_h, int32_t dst_w, int32_t dst_h);
uint16_t dijun_dpu_expand_sram_pair_mask(uint16_t rch_mask);
int32_t dijun_dpu_pick_rch_from_pool_ex(int need_video, int is_yuv, int rot90,
	int32_t scale_in_w, int32_t scale_in_h, int32_t dst_w, int32_t dst_h,
	uint16_t *io_free_video_mask, uint16_t *io_free_gfx_mask,
	uint16_t prefer_partner_mask);
int32_t dijun_dpu_pick_rch_from_pool(int need_video, int is_yuv, int rot90,
	int32_t scale_in_w, int32_t scale_in_h, int32_t dst_w, int32_t dst_h,
	uint16_t *io_free_video_mask, uint16_t *io_free_gfx_mask);
uint16_t dijun_dpu_get_cross_crtc_active_mask(uint32_t exclude_crtc_id);
uint16_t dijun_dpu_get_cross_crtc_pending_mask(uint32_t crtc_id);
void dijun_dpu_compute_plane_sram(int32_t rch_id, uint16_t active_rch_mask,
	int is_linear_planar_yuv, struct dijun_dpu_sram_param *out);
/* XRING O1 PrePQ TM register TM_M_NOETF_MAX_LENGTH = 12 bits (0..4095) */
#define DIJUN_TM_OETF_MAX_12BIT 4095u
#define DIJUN_AOD_LIVE_REFRESH_SETTLE_US 17000u

int dijun_dpu_build_2d_scaler_cfg(int32_t scale_in_w, int32_t scale_in_h,
	int32_t dst_w, int32_t dst_h, struct dijun_dpu_2d_scaler_cfg *out);
void dijun_dpu_select_y2r_q12_matrix(int32_t color_space, int is_10bit,
	int is_full_range, int16_t out_matrix[12]);
uint16_t dijun_dpu_compute_pq_gain_to_full(float target_nits);
#ifdef DIJUN_HOST_TEST
void dijun_vdi_reset_hw_vsync_cache_for_test(void);
#endif
int dijun_vdi_compute_mirror_letterbox(int32_t src_w, int32_t src_h,
	int32_t crtc_w, int32_t crtc_h,
	int32_t *out_dst_x, int32_t *out_dst_y,
	int32_t *out_dst_w, int32_t *out_dst_h);
int dijun_vdi_scale_supported(const struct dijun_vdi *v, int plane_index,
	int is_yuv, int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h);
int dijun_vdi_sanitize_layer_rects(const struct dijun_vdi *v,
	struct dijun_vdi_layer_commit *lc);
int dijun_vdi_read_max_hw_planes(int override_val);
int dijun_vdi_read_rgb_gamut_match_guard(int override_val);
int dijun_vdi_parse_dp_mirror_mode(const char *val, int *out_mode);
const char *dijun_vdi_dp_mirror_mode_name(int mode);
int dijun_vdi_read_dp_mirror_mode(int mode_override, int legacy_ext_override);
int dijun_vdi_read_dp_extended_mode(int override_val);
void dijun_vdi_dp_log_diag_snapshot(struct dijun_vdi *dp, int mode, int32_t rch_id,
	int32_t src_x, int32_t src_y, int32_t src_w, int32_t src_h,
	int32_t dst_x, int32_t dst_y, int32_t dst_w, int32_t dst_h,
	uint64_t modifier, int scaler_en, int commit_rc,
	uint32_t ok_count, uint32_t err_count, int force);

/* Hardware Writeback (WB0 online clone & WB1 offline CRTC-2, SPEC §3) */
int dijun_vdi_wb_init(struct dijun_wb_engine *wb, int drm_fd);
void dijun_vdi_wb_release_session(struct dijun_wb_engine *wb, struct dijun_vdi *fb_owner);
void dijun_vdi_wb_fini(struct dijun_wb_engine *wb, int drm_fd);
void dijun_vdi_wb_set_enabled(struct dijun_wb_engine *wb, int enable);
int dijun_vdi_wb_is_enabled(const struct dijun_wb_engine *wb);
int dijun_vdi_wb_routing_allowed(uint32_t mixer_type, int32_t wb_id,
	uint32_t possible_crtcs, uint32_t crtc_index);
int dijun_vdi_wb_is_format_supported(uint32_t drm_fmt, uint64_t modifier);
int dijun_vdi_wb_commit_offline(struct dijun_wb_engine *wb,
	struct dijun_vdi *fb_owner,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	uint16_t busy_rch_mask,
	const struct dijun_vdi_client_buffer *out_buf, uint64_t out_modifier,
	int32_t *out_fence);
int dijun_vdi_wb0_arm_clone_ex(struct dijun_vdi *target, const struct dijun_wb_engine *wb,
	const struct dijun_vdi_client_buffer *wb_buf, uint64_t wb_modifier,
	int32_t color_gamut, int32_t *out_wb_fence);
int dijun_vdi_wb0_arm_clone(struct dijun_vdi *dp, const struct dijun_wb_engine *wb,
	const struct dijun_vdi_client_buffer *wb_buf, uint64_t wb_modifier,
	int32_t *out_wb_fence);

/* DP EDID CEA-861 Audio & Colorimetry Capabilities */
void dijun_vdi_parse_dp_edid_caps(const uint8_t *edid, uint32_t len,
	struct dijun_dp_edid_caps *out);
int dijun_vdi_sync_dp_edid_audio(struct dijun_vdi *dp);
void dijun_vdi_clear_dp_edid_audio(void);

/* 硬件 VBlank 助手 */
int dijun_vdi_vblank_supported(struct dijun_vdi *v);
int dijun_vdi_queue_vblank_fd(int fd, uint32_t crtc_id, uint64_t user_data, uint64_t *out_seq);
int dijun_vdi_queue_vblank(struct dijun_vdi *v, uint64_t user_data, uint64_t *out_seq);
int dijun_vdi_read_vblank_events_fd(int fd,
	struct dijun_vdi_vblank_event *out, int max_events);
int dijun_vdi_read_vblank_events(struct dijun_vdi *v,
	struct dijun_vdi_vblank_event *out, int max_events);
int dijun_vdi_register_hw_vsync_fd(int fd, uint32_t crtc_id, uint32_t *out_event_type);
int dijun_vdi_unregister_hw_vsync_fd(int fd, uint32_t crtc_id, uint32_t event_type);

#define DIJUN_AOD_CONF_PATH "/data/vendor/dijun/aod.conf"
#define DIJUN_AOD_RO_CONF_PATH "/vendor/etc/dijun/aod_default.conf"
#define DIJUN_SMART_AOD_CONF_PATH "/data/vendor/dijun/smart_aod.conf"
#define DIJUN_SMART_AOD_RO_CONF_PATH "/vendor/etc/dijun/smart_aod.conf.default"
#define DIJUN_AOD_GESTURE_CONF_PATH "/data/vendor/dijun/aod_gesture.conf"
#define DIJUN_UNATTENDED_MODE_PATH "/data/vendor/dijun/unattended_mode"
#define DIJUN_AOD_CONTROL_PATH "/data/local/tmp/dijun_aod.enable"
#define DIJUN_MI_DISP_DOZE_BL_PATH "/sys/class/mi_display/disp-DSI-0/doze_brightness"
#define DIJUN_MI_DISP_PARAM_PATH "/sys/class/mi_display/disp-DSI-0/disp_param"
#define DIJUN_DOZE_BL_NORMAL 0u
#define DIJUN_DOZE_BL_HBM 1u
#define DIJUN_DOZE_BL_LBM 2u
#define DIJUN_AOD_DOZE_LBM_DBV 35u
#define DIJUN_AOD_DOZE_HBM_DBV 300u
#define DIJUN_PRE_ON_WAKE_GATE_MS 50u
#define DIJUN_PRE_ON_ANIM_HW_BL DIJUN_AOD_DOZE_HBM_DBV
#define DIJUN_AOD_MAX_PERCENT 2u
#define DIJUN_AOD_MAX_HW_BL 327u
#define DIJUN_AOD_MAX_HDI_BL 1310u
#define DIJUN_AOD_SHIFT_INTERVAL_MS 30000u
#define DIJUN_AOD_SHIFT_MAX_X 12
#define DIJUN_AOD_SHIFT_MAX_Y 16
#define DIJUN_AOD_ALS_HBM_ENTER_LUX 1000u
#define DIJUN_AOD_ALS_LBM_RETURN_LUX 500u
#define DIJUN_AOD_DEFAULT_SETTLE_US 34000u
#define DIJUN_AOD_SMART_DEFAULT_DWELL_MS 180000u
#define DIJUN_AOD_MIN_DWELL_MS 2000u
#define DIJUN_AOD_MAX_DWELL_MS 180000u

#define DIJUN_OLED_BLANK_LOCK_PATH "/data/vendor/dijun/oled_blank.lock"
#define DIJUN_COLDBOOT_STARTUP_HW_BL 2400u
#define DIJUN_BOOTANIM_MIN_HW_BL 1800u
#define DIJUN_BOOTANIM_MAX_WINDOW_MS 60000u
#define DIJUN_BOOTANIM_RETRY_THROTTLE_MS 250u

#define DIJUN_DISP_PROP_SKIP_VALIDATE 1u
#define DIJUN_DISP_PROP_HARD_CURSOR 2u
#define DIJUN_DISP_PROP_ADAPTIVE_SYNC 3u
#define DIJUN_DISP_PROP_RS_GENERIC 5u
#define DIJUN_DISP_PROP_AOD_CAP 0x1001u
#define DIJUN_DISP_PROP_AOD_STATE 0x1002u
#define DIJUN_DISP_PROP_LTPO_PHASEB_STATE 0x1003u
#define DIJUN_DISP_PROP_LTPO_PHASEB_CAP 0x1004u
#define DIJUN_DISP_PROP_LTPO_CADENCE_STATE 0x1005u
/* P2-1A: Production DisplayProperty routes for mi_disp 5 setters & DPU offload switches */
#define DIJUN_DISP_PROP_MI_DISP_DC           0x1010u
#define DIJUN_DISP_PROP_MI_DISP_DC_BACKLIGHT 0x1011u
#define DIJUN_DISP_PROP_MI_DISP_GIR_POLICY   0x1012u
#define DIJUN_DISP_PROP_MI_DISP_DBI_ENABLE   0x1013u
#define DIJUN_DISP_PROP_MI_DISP_DBI_RAW      0x1014u
#define DIJUN_DISP_PROP_WAVE_H2_FEATURE      0x1015u /* (feat<<32) | (uint32_t)val */
#define DIJUN_DISP_PROP_TRUETONE_ENABLE      0x1016u
#define DIJUN_DISP_PROP_MULTI_SAME_COLOR     0x1017u
#define DIJUN_DISP_PROP_DPU_WB_OFFLOAD_EN    0x1020u
#define DIJUN_DISP_PROP_DPU_VEU_OFFLOAD_EN   0x1021u
#define DIJUN_DISP_PROP_DPU_HIST_SDR2HDR_EN  0x1022u
#define DIJUN_DISP_PROP_DPU_CB1_24_EN        0x1023u
/* Wave H2 B-6 (1AB): Internal DisplayProperty routes (zero exports.map change) */
#define DIJUN_DISP_PROP_POSTPQ_DITHER        0x1030u /* 0 | 1 */
#define DIJUN_DISP_PROP_RHYTHM_EYECARE       0x1031u /* en | (app<<8) | (dark<<16) | (hour_x10<<24) */
#define DIJUN_DISP_PROP_QINGSHAN_3DLUT       0x1032u /* en | (level<<8) | (gray_exempt<<16) */
#define DIJUN_DISP_PROP_SRE_LCH              0x1033u /* en | (delta_c_x100<<8) */
#define DIJUN_DISP_PROP_PAPER_MODE           0x1034u /* mode | (classic_en<<8) | (cct_k<<16) */
#define DIJUN_DISP_PROP_B6_ASSET_MODE        0x1035u /* low32=sre_acad_mode, hi32=hdr_lut_mode */
#define DIJUN_DISP_PROP_TRUETONE_V2          0x1036u /* en | (gallery<<8) */
#define DIJUN_DISP_PROP_TRUETONE_V2_TOUCH    0x1037u /* bit0=is_down, (val>>8)=optional now_ms */
#define DIJUN_DPU_OFFLOAD_CONF_PATH          "/data/vendor/dijun/dpu_offload.conf"

/* LTPO Phase B async DDIC self-refresh & Post-W48 content cadence lock API */
void dijun_vdi_ltpo_read_conf(struct dijun_vdi_ltpo_conf *out);
void dijun_vdi_apply_ltpo_conf(struct dijun_vdi *v,
	const struct dijun_vdi_ltpo_conf *cfg, int is_init);
void dijun_vdi_ltpo_touch_boost(struct dijun_vdi *v, uint64_t now_ns);
void dijun_vdi_ltpo_observe_video_frame(struct dijun_vdi *v, uint64_t now_ns);
uint32_t dijun_vdi_ltpo_recommend_hz(struct dijun_vdi *v, uint64_t now_ns);
uint64_t dijun_vdi_ltpo_pack_cadence_state(const struct dijun_vdi *v);
void dijun_vdi_phaseb_sample_env(struct dijun_vdi_phaseb_env *env);
void dijun_vdi_phaseb_note_activity(struct dijun_vdi *v);
int dijun_vdi_phaseb_prepare_job(struct dijun_vdi *v,
	const struct dijun_vdi_phaseb_env *env,
	int dp_active, int wb_active,
	struct dijun_vdi_phaseb_job *job);
void dijun_vdi_phaseb_execute_job(struct dijun_vdi_phaseb_job *job);
void dijun_vdi_phaseb_release_job_fds(struct dijun_vdi_phaseb_job *job);
int dijun_vdi_phaseb_complete_job(struct dijun_vdi *v,
	const struct dijun_vdi_phaseb_job *job,
	int gen_current);
int dijun_vdi_phaseb_restore_normal(struct dijun_vdi *v,
	int allow_sync_fallback, const char *reason);
const char *dijun_vdi_phaseb_fuse_reason_name(uint32_t reason);
uint64_t dijun_vdi_phaseb_pack_cap(const struct dijun_vdi *v);
uint64_t dijun_vdi_phaseb_pack_state(const struct dijun_vdi *v);

uint32_t dijun_vdi_sanitize_refresh_hz(const struct dijun_vdi *v, uint32_t req_hz);
uint64_t dijun_vdi_get_vblank_period_ns(const struct dijun_vdi *v);
uint64_t dijun_vdi_get_mode_period_ns(const struct dijun_vdi *v, uint32_t mode_id);
uint32_t dijun_vdi_pick_doze_mode_id(const struct dijun_vdi *v);
int dijun_vdi_flush_pending_mode(struct dijun_vdi *v);
int dijun_vdi_transform_supported(const struct dijun_vdi *v, int plane_index,
	uint32_t drm_rotation, uint64_t modifier, int is_yuv,
	int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h);
int dijun_vdi_rch_transform_supported(const struct dijun_vdi *v, int plane_index,
	int32_t rch_id, uint32_t drm_rotation, uint64_t modifier, int is_yuv,
	int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h);
int dijun_vdi_ensure_solid_color_fb(struct dijun_vdi *v, uint32_t slot_idx,
	uint32_t argb8888, uint32_t *out_fb_id);

void dijun_vdi_aod_set_enabled(struct dijun_vdi *v, int enabled);
int dijun_vdi_aod_is_enabled(struct dijun_vdi *v);
uint32_t dijun_vdi_aod_clamp_backlight_level(const struct dijun_vdi *v, uint32_t level);
uint32_t dijun_vdi_aod_clamp_hw_backlight(const struct dijun_vdi *v, uint32_t hw, uint32_t hw_max);
int dijun_vdi_backlight_set_for_vdi(struct dijun_vdi *v, uint32_t level);
int dijun_vdi_flush_wake_backlight_if_ready(struct dijun_vdi *v, int on_commit);
void dijun_vdi_bootanim_backlight_tick(struct dijun_vdi *v, int from_commit);
int dijun_vdi_aod_tick_and_guard(struct dijun_vdi *v);
int dijun_vdi_enter_hw_aod_gram(struct dijun_vdi *v);
int dijun_vdi_aod_apply_ipc(struct dijun_vdi *v, const struct dijun_aod_ipc_msg *msg);
void dijun_vdi_fp_anim_set_paths(struct dijun_vdi *v, const char *root_dir,
	const char *theme_override);
void dijun_vdi_fp_anim_set_screen_off_override(struct dijun_vdi *v, int override_mode);
int dijun_vdi_fp_anim_screen_off_enabled(const struct dijun_vdi *v);
int dijun_vdi_fp_anim_would_start_locked(const struct dijun_vdi *v);
void dijun_vdi_fp_anim_get_paths_locked(const struct dijun_vdi *v,
	char *root_out, size_t root_cap, char *theme_out, size_t theme_cap);
void dijun_vdi_native_aod_set_paths(struct dijun_vdi *v, const char *frame_path,
	const char *status_path);
void dijun_vdi_native_aod_get_config(const struct dijun_vdi *v,
	char *out_frame_path, size_t frame_cap,
	char *out_status_path, size_t status_cap,
	uint32_t *out_max_opr_ppm, uint64_t *out_max_age_ns);
int dijun_vdi_native_aod_stage_frame_unlocked(const char *frame_path,
	uint32_t max_opr_ppm, uint64_t max_age_ns, uint64_t now_ns,
	struct dijun_native_aod_staged_frame *out);
void dijun_vdi_native_aod_stage_free(struct dijun_native_aod_staged_frame *staged);
void dijun_vdi_native_aod_write_status_unlocked(const char *dst_path,
	const struct dijun_native_aod_status_snap *snap);
int dijun_vdi_fp_anim_start(struct dijun_vdi *v);
int dijun_vdi_fp_anim_step(struct dijun_vdi *v);
int dijun_vdi_fp_anim_stop(struct dijun_vdi *v, int restore_prev_state);

/* 色域、PostPQ 3x4 色彩矩阵、mi_display 十进制 lux 与 HDR 元数据 */
int dijun_vdi_get_hdr_caps(struct dijun_vdi *v, struct dijun_vdi_hdr_caps *out);
int dijun_vdi_compose_postpq_matrix(
	const struct dijun_dpu_post_matrix_3x4_cfg *transform,
	const struct dijun_dpu_post_matrix_3x4_cfg *gamut,
	struct dijun_dpu_post_matrix_3x4_cfg *out);
int dijun_vdi_sync_sensor_lux(struct dijun_vdi *v, uint32_t lux);
int dijun_vdi_set_color_gamut(struct dijun_vdi *v, int32_t gamut);
int dijun_vdi_set_color_transform(struct dijun_vdi *v, const float *matrix, uint32_t count);
int dijun_vdi_set_postpq_matrix(struct dijun_vdi *v,
	const struct dijun_dpu_post_matrix_3x4_cfg *cfg, int enable);
int dijun_vdi_flush_deferred_postpq(struct dijun_vdi *v, int force_now);
void dijun_vdi_set_color_state_path(struct dijun_vdi *v, const char *path);
int dijun_vdi_set_color_effect_matrix(struct dijun_vdi *v,
	const struct dijun_dpu_post_matrix_3x4_cfg *cfg, int enable,
	uint32_t seq, int32_t color_mode, int32_t xcc_mode, uint32_t flags);
int dijun_vdi_reload_color_effect_state(struct dijun_vdi *v);
int dijun_vdi_refresh_color_postpq(struct dijun_vdi *v);
int dijun_vdi_set_hdr_metadata(struct dijun_vdi *v, const struct dijun_vdi_hdr_meta_input *in);
void dijun_vdi_clear_hdr_metadata(struct dijun_vdi *v);

/* R4P10-W2: Cleartext SpatialDap Vision blk_pre_3dlut (31,216 B) hardware closure API */
int dijun_vdi_set_plane_lut3d(struct dijun_vdi *v, uint32_t plane_index,
	const struct dijun_dpu_lut_3d_cfg *cfg);
void dijun_vdi_clear_plane_lut3d(struct dijun_vdi *v, uint32_t plane_index);
void dijun_vdi_set_dyn_hdr_lut_provider(struct dijun_vdi *v,
	dijun_dyn_hdr_lut_provider_fn fn, void *user);
int dijun_vdi_load_dyn_hdr_cfg(struct dijun_vdi *v, const char *cfg_path);
int dijun_vdi_apply_dyn_hdr_3dlut(struct dijun_vdi *v, uint32_t plane_index,
	const struct dijun_dyn_hdr_rpu_meta *rpu, enum dijun_dyn_hdr_route *out_route);
int dijun_vdi_apply_dyn_hdr_3dlut_ex(struct dijun_vdi *v, uint32_t plane_index,
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_cb1_cmv4_ext_meta *cmv4,
	uint64_t picture_id, int64_t pts_us,
	enum dijun_dyn_hdr_route *out_route,
	struct dijun_cb1_bridge_report *out_cb1_report);
void dijun_vdi_set_mi_disp_hdr_feat_optin(struct dijun_vdi *v, int enable);

/* P2-1A: DPU 100ms Histogram SDR2HDR / PostPQ User Gamma, VEU 2D & Offload Config API */
int dijun_vdi_set_postpq_gamma(struct dijun_vdi *v,
	const struct dijun_dpu_gamma_cfg *cfg, int enable);
int dijun_vdi_set_postpq_dither(struct dijun_vdi *v, int enable);
void dijun_vdi_set_b6_3dlut_effects(struct dijun_vdi *v,
	uint8_t sre_lch_en, float sre_delta_c,
	uint8_t qingshan_en, uint8_t qingshan_level, uint8_t google_gray_exempt);
void dijun_vdi_set_b6_rhythm_eyecare(struct dijun_vdi *v,
	uint8_t enable, uint8_t app_type, uint8_t dark_mode, float local_hour_24);
void dijun_vdi_set_b6_asset_modes(struct dijun_vdi *v,
	int sre_acad_mode, int hdr_lut_mode);
int dijun_vdi_select_prepq_hdr_lut_for_layer(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layer,
	const struct dijun_dyn_hdr_rpu_meta *rpu_opt,
	uint8_t hdr_type, uint32_t ambient_lux, uint32_t panel_dbv,
	int *out_prepq_lut_id);
int dijun_vdi_set_b6_paper_mode(struct dijun_vdi *v, uint8_t paper_mode,
	uint8_t classic_eyecare_en, uint16_t classic_eyecare_cct_k);
int dijun_vdi_set_b6_truetone_v2(struct dijun_vdi *v, uint8_t enable, uint8_t is_gallery);
void dijun_vdi_set_b6_truetone_v2_touch(struct dijun_vdi *v, int is_down, uint64_t now_ms);
int dijun_vdi_submit_tt2_dual_als(struct dijun_vdi *v,
	double front_lux, double front_cct_k,
	double back_lux, double back_cct_k,
	double panel_nits, uint64_t now_ms);
int dijun_vdi_poll_board_thermal_and_apl(struct dijun_vdi *v,
	int32_t temp_mc, int has_temp_mc, uint64_t now_ms);
int dijun_vdi_step_b6_dynamic_color(struct dijun_vdi *v, uint64_t now_ms);
void dijun_vdi_set_b6_asset_modes_dir(struct dijun_vdi *v,
	int sre_acad_mode, int hdr_lut_mode, const char *allow_dir_opt);
int dijun_vdi_stage_prepq_adaptive_hdr_for_layer(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layer,
	const struct dijun_dyn_hdr_rpu_meta *rpu_opt,
	uint8_t hdr_type);
int dijun_vdi_register_hist_event(struct dijun_vdi *v, int enable);
int dijun_vdi_sync_hist_hw_enable(struct dijun_vdi *v);
int dijun_vdi_read_hist_blob_fd(int fd, uint32_t blob_id,
	uint32_t out_bins[DIJUN_HIST_BIN_COUNT]);
int dijun_vdi_update_adaptive_hdr_state(struct dijun_vdi *v);
int dijun_vdi_ingest_dpu_histogram(struct dijun_vdi *v,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT], uint64_t now_ms, int force);
int dijun_vdi_try_veu_2d_offload(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *src_layer,
	const struct dijun_vdi_client_buffer *dst_buf, uint64_t dst_modifier,
	struct dijun_veu_job_result *out_res);
void dijun_vdi_set_dpu_offload_conf_path(struct dijun_vdi *v, const char *path);
int dijun_vdi_reload_dpu_offload_conf(struct dijun_vdi *v, struct dijun_wb_engine *wb);

/* R4P10-S2 P1-21: thermal_scene.state v2 display cap consumer API */
void dijun_vdi_set_thermal_scene_path(struct dijun_vdi *v, const char *path);
uint32_t dijun_vdi_thermal_clamp_level_pct(uint32_t level, uint32_t bl_cap_pct);
uint32_t dijun_vdi_thermal_effective_bl_cap_pct(const struct dijun_vdi *v);
uint32_t dijun_vdi_thermal_effective_hz_cap(const struct dijun_vdi *v);
int dijun_vdi_refresh_thermal_scene_cap(struct dijun_vdi *v, uint64_t now_mono_ms);

const char *dijun_vdi_stage_name(int stage);
int dijun_vdi_backlight_get(uint32_t *level);
int dijun_vdi_backlight_set(uint32_t level);
int dijun_vdi_backlight_write_nonzero_standalone(uint32_t level,
	int *io_hbm_enabled, uint32_t *out_hw);
uint32_t dijun_vdi_backlight_map_to_hw(uint32_t level, uint32_t hw_max);
uint32_t dijun_vdi_backlight_map_from_hw(uint32_t hw, uint32_t hw_max);
void dijun_vdi_invalidate_borrowed_fd(struct dijun_vdi *v, int32_t closing_fd);
int dijun_vdi_eval_aod_param_active(const char *persist_sw, const char *aod_svc_pid,
	int has_dev_aod);

/* R4P10-W5 P2: 4 KiB lockless seqlock frame telemetry publisher helpers */
void dijun_vdi_set_frame_telemetry_path(struct dijun_vdi *v, const char *path);
int dijun_vdi_publish_frame_telemetry_now(struct dijun_vdi *v,
	uint64_t commit_ts_ns, uint64_t present_ts_ns,
	uint32_t refresh_hz, uint32_t layer_count, uint32_t power_on);

/* R8-r10 Stage 1D + b000030 T2: CIE 2015 3-tier calibration, 17x17x17 3DLUT & runtime state API */
void dijun_vdi_set_cie2015_paths(struct dijun_vdi *v, const char *persist_dir,
	const char *wp_info_path);
void dijun_vdi_set_cie2015_vendor_dir(struct dijun_vdi *v, const char *vendor_dir);
void dijun_vdi_set_color_runtime_state_path(struct dijun_vdi *v, const char *path);
void dijun_vdi_set_panel_info_path(struct dijun_vdi *v, const char *path);
int dijun_vdi_publish_color_runtime_state(struct dijun_vdi *v);
int dijun_vdi_set_color_mode_preset(struct dijun_vdi *v, uint32_t preset);
int dijun_vdi_set_postpq_3dlut(struct dijun_vdi *v,
	const struct dijun_dpu_lut_3d_cfg *cfg, int enable);
int dijun_vdi_apply_cie2015_for_gamut(struct dijun_vdi *v, int32_t gamut, int prefer_d75);

/* R8-r10 Stage 1D + b000027 T3: mi_disp GIR(19) / DC(8) / DC_BACKLIGHT(18) / DBI(20) API */
void dijun_vdi_set_mi_disp_policy_paths(struct dijun_vdi *v, const char *policy_path,
	const char *thermal_path);
void dijun_vdi_set_mi_disp_board_temp_path(struct dijun_vdi *v, const char *board_temp_path);
int dijun_vdi_reload_mi_disp_policy(struct dijun_vdi *v);
int dijun_vdi_poll_mi_disp_dbi_thermal(struct dijun_vdi *v, int force_now);
void dijun_vdi_sync_mi_disp_after_backlight(struct dijun_vdi *v, uint32_t hw_bl);
int dijun_vdi_set_mi_disp_dc(struct dijun_vdi *v, int enable);
int dijun_vdi_set_mi_disp_dc_backlight(struct dijun_vdi *v, uint32_t hw_bl);
int dijun_vdi_set_mi_disp_gir_policy(struct dijun_vdi *v, uint32_t policy);
int dijun_vdi_set_mi_disp_dbi_enable(struct dijun_vdi *v, int enable);
int dijun_vdi_update_mi_disp_dbi_temp(struct dijun_vdi *v, int32_t temp_c);
int dijun_vdi_set_mi_disp_dbi_raw(struct dijun_vdi *v, uint32_t raw_val);

/* b000027 T3: Fail-closed True Tone (ambient CCT) & Wave H2 B-6 7-feature production interfaces */
struct dijun_truetone_ambient_sample {
	uint32_t valid;         /* Must be 1 from real hardware RGB/CCT sensor; 0 => fail-closed */
	uint32_t lux;
	uint32_t cct_kelvin;    /* Valid real-world ambient range [2000, 12000] K */
	float cie_x;
	float cie_y;
	uint64_t timestamp_ns;
};

enum dijun_wave_h2_display_feature {
	DIJUN_WAVE_H2_FEAT_DC_DIMMING              = 1u,
	DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY          = 2u,
	DIJUN_WAVE_H2_FEAT_DBI_THERMAL_COMP        = 3u,
	DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT      = 4u,
	DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE         = 5u,
	DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR        = 6u,
	DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK       = 7u,
	DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR = 8u,
	DIJUN_WAVE_H2_FEAT_COLOR_MODE_PRESET       = 9u,
};

#define DIJUN_MI_DISP_POLICY_PATH_FALLBACK       "/data/vendor/dijun/mi_disp_policy.conf"
#define DIJUN_AMBIENT_CCT_STATE_PATH_DEFAULT     "/data/vendor/display/ambient_cct.state"
#define DIJUN_AMBIENT_CCT_STATE_PATH_FALLBACK    "/data/vendor/dijun/ambient_cct.state"
#define DIJUN_COLOR_RUNTIME_STATE_PATH_DEFAULT   "/data/vendor/display/display_color_runtime.state"
#define DIJUN_COLOR_RUNTIME_STATE_ENV_KEY        "DIJUN_COLOR_RUNTIME_STATE_PATH"
#define DIJUN_MI_DISP_PANEL_INFO_PATH            "/sys/class/mi_display/disp-DSI-0/panel_info"
#define DIJUN_MI_DISP_PANEL_INFO_ENV_KEY         "DIJUN_MI_DISP_PANEL_INFO_PATH"
#define DIJUN_OOBE_STATUS_PATH_DEFAULT           "/data/vendor/dijun/oobe_prefs_sync.status"
#define DIJUN_DPU_GAMUT_STATUS_PATH              "/data/vendor/dijun/dpu_gamut.status"
#define DIJUN_DPU_GAMUT_STATUS_INTERVAL_MS       2000ULL

int32_t dijun_vdi_effective_crtc_gamut(const struct dijun_vdi *v);

void dijun_vdi_maybe_export_gamut_status(struct dijun_vdi *v,
	int rgb_gamut_guard, int force);

int dijun_vdi_apply_truetone_ambient_cct(struct dijun_vdi *v, int enable,
	const struct dijun_truetone_ambient_sample *sample);
int dijun_vdi_update_ambient_cct_sample(struct dijun_vdi *v,
	const struct dijun_truetone_ambient_sample *sample);
void dijun_vdi_set_ambient_cct_state_path(struct dijun_vdi *v, const char *path);
void dijun_vdi_set_oobe_status_path(struct dijun_vdi *v, const char *path);
int dijun_vdi_poll_ambient_cct(struct dijun_vdi *v, int force_now);
int dijun_vdi_set_wave_h2_display_feature(struct dijun_vdi *v, uint32_t feature, int32_t value);
uint32_t dijun_vdi_clamp_nonblank_hw_bl(const struct dijun_vdi *v, uint32_t hw_bl,
	uint32_t hw_max, int is_blanking);

/* R8-r10 Stage 1D: (821, 230) ALS ROI producer configuration & WB callback API */
void dijun_vdi_als_roi_set_paths(struct dijun_vdi *v, const char *shm_path,
	const char *conf_path);
void dijun_vdi_als_roi_set_enabled(struct dijun_vdi *v, int enable);
void dijun_vdi_als_roi_set_wb_callback(struct dijun_vdi *v,
	dijun_als_roi_wb_readback_fn cb, void *user);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_DRM_H */
