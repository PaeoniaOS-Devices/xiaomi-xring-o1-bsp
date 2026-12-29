/* SPDX-License-Identifier: Apache-2.0 */
/*
 * 假 DRM 设备的观测面（Stage D1+ OS4 Linux 6.18 增强版）：
 *   1. 默认兼容 r213 2-plane / dijun 5-plane / W38 18-plane + DP-1 历史回归测试；
 *   2. mock_enable_os4_618_d1p() 完整复刻 OS4 6.18 xring-drm.ko：
 *      - 3 CRTC (30/104/175) + 4 Connector (DSI-1/DP-1/WB-0/WB-1，受 DRM_CLIENT_CAP_WRITEBACK_CONNECTORS=5 门控)
 *      - 24 Universal Planes (3 Primary + 21 Overlay)，暴露 cmdlist_node_id + PrePQ (Y2R/SCALER/TM)
 *      - 10-RCH 全局池冲突校验 + 0x18a Video RCH {1,3,7,8} 硬件能力门禁
 *      - ADDFB2 DRM_MODE_FB_MODIFIERS (RGB 16 / YUV 8 无 YTR 白名单 + AFBC 单平面硬门禁)
 *      - CRTC-2 mixer_type=3, wb_id=1 门禁 + PostPQ 48B 3x4 矩阵 + DP 24B hdr_metadata + CEA-861 EDID 音频
 *      - /dev/mi_display/disp_feature feature 27 (Peak HDR) 与 BRI=0 熄屏归零铁律校验
 */
#ifndef MOCK_STATE_H
#define MOCK_STATE_H

#include <stdint.h>
#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MOCK_MAX_COMMITS 32
#define MOCK_LOG_BYTES 262144
#define MOCK_MAX_PLANES 10
#define MOCK_W38_LEGACY_PLANES 18
#define MOCK_W38_TOTAL_PLANES 24
#define MOCK_MAX_TRACKED_BLOBS 16384
#define MOCK_MAX_TRACKED_FBS 8192

struct mock_commit {
	unsigned int flags;
	unsigned int crtc_obj;
	unsigned int conn_obj;
	unsigned int active;
	unsigned int mode_id;
	unsigned int conn_crtc;
	unsigned int power_mode;
	unsigned int plane_fb;
	unsigned int plane_crtc;
	unsigned int src_w;
	unsigned int crtc_w;
	unsigned int objs;
	unsigned int props;
	unsigned int plane_count;
	unsigned int plane_ids[MOCK_MAX_PLANES];
	unsigned int plane_fbs[MOCK_MAX_PLANES];
	unsigned int plane_zpos[MOCK_MAX_PLANES];
	int32_t plane_acquire_fences[MOCK_MAX_PLANES];
	int present_fence_ptr_seen;
	int release_fence_ptr_seen;
	unsigned int mul_matrix_blob;
	unsigned int mul_matrix_enable;
	unsigned int color_matrix_blob;
	unsigned int color_matrix_enable;
	unsigned int post_3dlut_blob;
	unsigned int post_3dlut_enable;
	int post_3dlut_en_seen;
	unsigned int post_gamma_blob;
	unsigned int post_gamma_enable;
	int post_gamma_en_seen;
	unsigned int post_dither_enable;
	int post_dither_en_seen;
	unsigned int post_hist_blob;
	unsigned int post_hist_read_mode;
	int post_hist_read_mode_seen;
	int update_en_seen;
	unsigned int update_en;
	int crtc_ext_seen;
	uint8_t crtc_ext_bytes[72];
	int frame_no_seen;
	uint64_t frame_no;
	int plane_ext_seen[MOCK_MAX_PLANES];
	uint8_t plane_ext_bytes[MOCK_MAX_PLANES][16];
	int plane_protected_seen[MOCK_MAX_PLANES];
	uint64_t plane_protected_val[MOCK_MAX_PLANES];
	int plane_sram_seen[MOCK_MAX_PLANES];
	struct dijun_dpu_sram_param plane_sram[MOCK_MAX_PLANES];
	int plane_sharefd_seen[MOCK_MAX_PLANES];
	int32_t plane_sharefds[MOCK_MAX_PLANES];
	unsigned int plane_rotations[MOCK_MAX_PLANES];
	int plane_alpha_seen[MOCK_MAX_PLANES];
	unsigned int plane_alpha[MOCK_MAX_PLANES];
	int plane_blend_mode_seen[MOCK_MAX_PLANES];
	unsigned int plane_blend_mode[MOCK_MAX_PLANES];
	uint32_t plane_src_x[MOCK_MAX_PLANES];
	uint32_t plane_src_y[MOCK_MAX_PLANES];
	uint32_t plane_src_w[MOCK_MAX_PLANES];
	uint32_t plane_src_h[MOCK_MAX_PLANES];
	int32_t plane_dst_x[MOCK_MAX_PLANES];
	int32_t plane_dst_y[MOCK_MAX_PLANES];
	uint32_t plane_dst_w[MOCK_MAX_PLANES];
	uint32_t plane_dst_h[MOCK_MAX_PLANES];
	int plane_rch_id_seen[MOCK_MAX_PLANES];
	uint32_t plane_rch_id_val[MOCK_MAX_PLANES];
	int plane_cmdlist_seen[MOCK_MAX_PLANES];
	uint32_t plane_cmdlist_rch[MOCK_MAX_PLANES];
	unsigned int plane_y2r_en[MOCK_MAX_PLANES];
	unsigned int plane_y2r_blob[MOCK_MAX_PLANES];
	unsigned int plane_scaler_en[MOCK_MAX_PLANES];
	unsigned int plane_scaler_blob[MOCK_MAX_PLANES];
	unsigned int plane_tm_en[MOCK_MAX_PLANES];
	unsigned int plane_tm_blob[MOCK_MAX_PLANES];
	unsigned int plane_lut3d_en[MOCK_MAX_PLANES];
	unsigned int plane_lut3d_blob[MOCK_MAX_PLANES];
	unsigned int wb_conn_obj;
	unsigned int wb_crtc_id;
	unsigned int wb_fb_id;
	int wb_out_fence_seen;
	int hdr_output_blob_seen;
	unsigned int hdr_output_blob_id;
	int dp_hdr_meta_seen;
	struct dijun_dp_hdr_metadata dp_hdr_meta;
	struct dijun_dp_hdr_static_metadata dp_static_hdr;
	struct dijun_dp_hdr_dynamic_metadata dp_dyn_hdr;
};

struct mock_state {
	int open_calls;
	int close_calls;           /* 只计 card0 的关闭次数 */
	int real_fd_close_calls;   /* 计非 card0 真实 fd 的关闭次数 */
	int dup_cloexec_calls;
	int mmap_calls;
	int munmap_calls;
	int prime_calls;
	int gem_close_calls;
	int live_gem_handles;
	int addfb_calls;
	int rmfb_calls;
	int live_fb_count;
	int blob_calls;
	int destroy_blob_calls;
	int live_blob_count;
	int dumb_calls;
	int dumb_destroy_calls;
	int live_dumb_handles;
	int open_errno;
	int conn_status;
	int atomic_fail_from;       /* 第 N 次 atomic 起返回 EINVAL，0 = 不失败 */
	int atomic_test_only_errno; /* 非 0 时仅让 DRM_MODE_ATOMIC_TEST_ONLY 返回该 errno */
	int now_ms;                 /* 假单调时钟（毫秒）；0 = 不走时 */
	int atomic_advance_ms;
	int atomic_sleep_ms;
	unsigned int atomic_attempts;
	unsigned int test_only_calls;
	unsigned int commit_count;

	uint32_t last_fb_format;
	uint32_t last_fb_flags;
	uint64_t last_fb_modifier;
	uint32_t last_fb_pitches[4];
	uint32_t last_fb_offsets[4];
	uint32_t last_fb_handles[4];
	uint32_t fb_formats[MOCK_MAX_TRACKED_FBS];
	uint64_t fb_modifiers[MOCK_MAX_TRACKED_FBS];

	int use_dijun_5planes;
	int use_w38_16planes_dp;
	int use_os4_618_d1p;
	int cap_atomic_set;
	int cap_universal_planes_set;
	int cap_writeback_connectors_set;
	int expose_dijun_props;
	int expose_sram_prop;
	int expose_ltpo_modes;
	int expose_o2s_10modes;
	int expose_panel_caps;
	int present_fence_make_real_pipe;
	int32_t mock_present_fence_fd;
	int32_t mock_release_fence_fd;
	int bw_vote_calls;
	uint32_t last_bw_vote_mbs;

	/* DP-1 secondary connector, extended/mirror conf & EDID audio mock */
	int dp_conn_status;
	int dp_mode_profile; /* 0 = 4K60+2K60+1080p60, 1 = 2K60+1080p60 */
	int netlink_pipe_rd;
	int netlink_pipe_wr;
	int netlink_open_calls;
	int dp_extended_conf_present;
	char dp_extended_conf_text[4096];
	int dp_mirror_mode_conf_present;
	char dp_mirror_mode_conf_text[4096];
	int mock_dp_mirror_param_present;
	char mock_dp_mirror_param_val[64];
	int mock_fp_theme_param_present;
	char mock_fp_theme_param_val[64];
	int mock_aod_enable_param_present;
	char mock_aod_enable_param_val[64];
	int mock_oobe_param_present;
	char mock_after_oobe_cust_val[32];
	char mock_vtp_oobe_val[32];
	char mock_bootanim_finished_val[32];
	char mock_launcher_ready_val[32];
	char mock_boot_completed_val[32];
	int mock_ambient_cct_sub_fail_rc;
	int mock_ambient_cct_subscribed;
	uint32_t mock_ambient_cct_sub_calls;
	uint32_t mock_ambient_cct_unsub_calls;
	int mock_native_aod_disable_present;
	int mock_backlight_write_sleep_ms;
	int mock_backlight_nonzero_writes;
	int mock_backlight_zero_writes;
	uint32_t mock_backlight_last_nonzero_hw;
	int dp_edid_has_cea_audio;
	int dp_audio_writes;
	unsigned int dp_commit_count;
	char dp_audio_state_text[256];

	/* Overlay policy file (/data/vendor/dijun/dpu_overlay.conf) mock */
	int overlay_conf_present;
	char overlay_conf_text[4096];

	/* LTPO optional modes config (/data/vendor/dijun/ltpo_modes.conf & /vendor/etc/display/ltpo_modes.conf) mock */
	int ltpo_modes_conf_present;
	char ltpo_modes_conf_text[8192];
	int ltpo_ro_modes_conf_present;
	char ltpo_ro_modes_conf_text[8192];
	int ltpo_modes_conf_eacces;
	int mock_smart_aod_conf_present;
	char mock_smart_aod_conf_text[4096];

	/* LTPO Phase B: perf_daemon.status + ltpo_phaseb.state + NONBLOCK fault injection */
	int perf_status_present;
	uint64_t perf_status_age_ms;
	char perf_status_text[4096];
	size_t mock_conf_read_off[32];
	size_t mock_conf_short_read_chunk;
	int mock_o2s_doze_ro_latch;
	int mock_mi_doze_write_sleep_ms;
	int ltpo_phaseb_state_writes;
	char ltpo_phaseb_state_text[512];
	int dpu_gamut_status_writes;
	char dpu_gamut_status_text[512];
	int allow_seamless_vrr_nonblock;
	int nonblock_atomic_errno;
	int nonblock_atomic_errno_times;
	int nonblock_atomic_advance_ms;
	int nonblock_atomic_sleep_ms;
	unsigned int nonblock_atomic_calls;
	unsigned int nonblock_allow_modeset_calls;
	unsigned int nonblock_allow_modeset_einvals;
	unsigned int sync_modeset_at_bri0_or_off;
	uint8_t blob_is_mode[MOCK_MAX_TRACKED_BLOBS];
	uint16_t blob_mode_hskew[MOCK_MAX_TRACKED_BLOBS];
	uint16_t blob_mode_w[MOCK_MAX_TRACKED_BLOBS];
	uint16_t blob_mode_h[MOCK_MAX_TRACKED_BLOBS];
	uint16_t last_dsi_mode_hskew;
	uint16_t nonblock_hskew_history[64];
	unsigned int nonblock_hskew_history_count;

	/* Created HDR_OUTPUT_METADATA, PrePQ & POSTPQ matrix blobs */
	struct hdr_output_metadata last_hdr_blob_data;
	int hdr_blob_created_seen;
	struct dijun_dpu_post_matrix_3x4_cfg last_matrix_blob_data;
	int matrix_blob_created_seen;
	struct dijun_dpu_csc_matrix_cfg last_y2r_blob_data;
	int y2r_blob_created_seen;
	struct dijun_dpu_2d_scaler_cfg last_scaler_blob_data;
	int scaler_blob_created_seen;
	int tm_blob_created_seen;
	int lut3d_blob_created_seen;
	int lut3d_blob_create_count;
	uint32_t last_lut3d_blob_len;
	int lut3d_blob_invalid_len_einvals;
	int lut3d_blob_invalid_pad_einvals;
	int mi_disp_feat_errno;

	/* /dev/mi_display/disp_feature Peak HDR (feat 27) & SpatialDap Status (feat 34) mock */
	int mi_disp_feat_present;
	int mi_disp_feat_calls;
	uint32_t last_mi_disp_id;
	int32_t last_mi_feat_id;
	int32_t last_mi_feat_val;
	int peak_hdr_ioctl_calls;
	int32_t peak_hdr_cur_val;
	int peak_hdr_violation_on_bri0;
	int spatial_dap_status_ioctl_calls;
	int32_t spatial_dap_status_cur_val;
	int spatial_dap_status_violation_on_bri0;
	unsigned int dma_buf_sync_calls;
	uint64_t last_dma_buf_sync_flags;
	unsigned int hilog_mirror_calls;
	unsigned int hilog_mirror_slot_calls[8];
	char last_hilog_mirror[448];

	/* VBlank mock */
	int vblank_queue_calls;
	int vblank_seq_einval_times;
	int strict_kernel_vblank_gate;
	int in_modeset_window;
	int vblank_strict_einval_hits;
	uint64_t vblank_seq;
	int vblank_pipe_rd;
	int vblank_pipe_wr;
	int vblank_auto_emit;

	/* Backlight mock */
	int backlight_present;
	uint32_t backlight_max;
	uint32_t backlight_hw;
	int backlight_writes;
	int primary_panel_powered_off;
	int backlight_writes_while_panel_off;
	int mock_oled_blank_lock_present;
	int mock_backlight_ro_erofs;

	/* r125：连接器状态翻转开关 */
	int conn_probe_calls;
	int conn_flip_after;
	int conn_mode_count;
	int res_ioctl_errno;
	int conn_ioctl_errno;

	/* r128：两阶段语义可控面 */
	int conn_efault_times;
	int conn_efault_always;
	int conn_phase2_calls;
	int conn_prop_count;
	int conn_mode_count_after;
	int conn_grow_after;
	int res_calls;
	int fb_count;
	uint32_t conn_mm_width;
	uint32_t conn_mm_height;

	/* r125：内存版 /data/local/tmp/dijun-vdi-wait.state */
	int wait_state_present;
	int wait_streak;
	int wait_state_writes;

	/* S6-Media + W43 Addon #2: rotation bitmask + AOD conf + mi_disp doze_brightness mock */
	int mock_omit_plane_rotation[MOCK_W38_TOTAL_PLANES];
	uint32_t mock_plane_rot_mask[MOCK_W38_TOTAL_PLANES];
	int mock_omit_plane_rch_id;
	int mock_expose_open_source_rch_id;
	int mock_omit_release_fence_prop;
	int mock_aod_control_present;
	int mock_aod_control_enabled;
	int mock_aod_conf_present;
	int mock_aod_conf_open_count;
	char mock_aod_conf_text[256];
	int mock_mi_doze_present;
	uint32_t mock_mi_doze_mode;
	int mock_mi_doze_writes;
	uint32_t mock_mi_doze_reset_bl_snapshot;

	/* 内核 blob 生命周期、CRTC 状态、ADDFB2 与 10-RCH 门禁计数 */
	uint8_t blob_state[MOCK_MAX_TRACKED_BLOBS]; /* 0=unused, 1=live, 2=destroyed */
	uint32_t crtc_active_state[3];
	uint32_t crtc_mode_blob_state[3];
	uint16_t active_crtc_rch_mask[3];
	unsigned int stale_mode_blob_einvals;
	unsigned int mode_without_modeset_einvals;
	unsigned int bare_modeset_without_planes;
	unsigned int zpos_einvals;
	unsigned int addfb_mod_einvals;
	unsigned int addfb_afbc_multiplane_einvals;
	unsigned int rch_collision_einvals;
	unsigned int rch_cap_einvals;
	unsigned int zero_blob_einvals;

	/* W47 HW TE VSync event & OS4/legacy fallback mock controls */
	int hw_vsync_event_supported;
	int hw_vsync_reject_os4_for_legacy_test;
	int hw_vsync_registered;
	uint32_t hw_vsync_last_event_type;
	uint32_t hw_vsync_register_calls;
	uint32_t hw_vsync_unregister_calls;
	uint32_t hw_vsync_os4_attempts;
	uint32_t hw_vsync_legacy_attempts;
	struct dijun_dpu_tm_cfg last_tm_blob_data;

	/* W49D-R7B bootanim window sustained brightness & composer_host service UID mock */
	int mock_uid_override;
	int mock_local_tmp_open_attempts;
	int mock_vendor_wait_state_opens;
	int mock_bootanim_param_present;
	int mock_bootanim_started;
	int mock_bootanim_finished;
	int mock_panel_uninit_fail_bl_writes;
	int mock_actual_bl_present;
	uint32_t mock_actual_bl_hw;

	/* W49G-T2: aod_service param & o2s mi,hwc-set-doze-brightness & disp_param mock */
	int mock_aod_svc_param_present;
	int mock_aod_svc_active;
	int mock_unattended_param_present;
	int mock_unattended_mode_active;
	int mock_mi_hwc_doze_skip;
	int mock_mi_disp_param_present;
	int mock_mi_disp_param_writes;
	int mock_mi_disp_param_errno;
	char mock_mi_disp_param_last[64];
	int mock_omit_post_3dlut_props;
	int mock_mi_dc_writes;
	int32_t mock_mi_dc_last;
	int mock_mi_dc_bl_writes;
	int32_t mock_mi_dc_bl_last;
	int mock_mi_gir_writes;
	int32_t mock_mi_gir_last;
	int mock_mi_dbi_writes;
	int32_t mock_mi_dbi_last;
	int mock_mi_apl_writes;
	int32_t mock_mi_apl_last;
	int last_dsi_power_mode;

	/* W49H cold-boot splash UOB1 & dumb FB mmap inspection mock */
	int mock_boot_splash_ro_present;
	int mock_boot_splash_data_present;
	uint32_t mock_boot_splash_len;
	uint32_t mock_boot_splash_read_off;
	uint8_t mock_boot_splash_buf[131072];
	uint32_t last_mmap_nonzero_u32;
	uint32_t last_mmap_max_r;
	uint64_t last_mmap_fnv1a64;

	/* P2-1A additive mock controls (all default 0 so legacy tests stay 100% invariant) */
	int expose_p2_1a_postpq_hist_gamma;
	int expose_rch_protected_prop;
	int dp_edid_colorimetry_mode; /* 0=legacy, 1=CEA Colorimetry DCI-P3+BT2020, 2=sRGB-only */
	int dp_hdr_caps_sdr_only;
	int mock_hist_event_registered;
	uint32_t mock_hist_event_reg_calls;
	uint32_t mock_hist_event_unreg_calls;
	int post_hist_blob_created_seen;
	uint32_t last_post_hist_blob_len;
	struct dijun_dpu_hist_cfg last_post_hist_cfg;
	uint32_t mock_hist_blob_id;
	struct dijun_dpu_hist_data mock_hist_blob_data;
	int mock_hist_blob_ready;
	uint32_t rmfb_history[128];
	uint32_t rmfb_history_count;

	struct mock_commit last_test_commit;
	struct mock_commit last_dsi_commit;
	struct mock_commit last_dp_commit;
	struct mock_commit last_wb_commit;
	struct mock_commit commits[MOCK_MAX_COMMITS];
	char logs[MOCK_LOG_BYTES];
	unsigned long log_used;
};

extern struct mock_state g_mock;

void mock_reset(void);
void mock_enable_dijun_full(void);
void mock_enable_o2s_ltpo10(void);
void mock_enable_w38_dpu_dp(void);
void mock_enable_os4_618_d1p(void);
void mock_set_overlay_conf(const char *content);
void mock_set_dp_extended_conf(const char *content);
void mock_set_dp_mirror_mode_conf(const char *content);
void mock_set_dp_mirror_param(const char *val);
void mock_set_fp_theme_param(const char *val);
void mock_set_backlight_write_sleep_ms(int ms);
uint32_t mock_get_backlight_hw_tsan(void);
int mock_get_backlight_writes_tsan(void);
void mock_set_ltpo_modes_conf(const char *content);
void mock_set_ltpo_ro_modes_conf(const char *content);
void mock_set_smart_aod_conf(const char *content);
void mock_set_native_aod_disable(int present);
void mock_set_perf_status(const char *content, uint64_t age_ms);
int mock_get_ltpo_phaseb_state(char *out, size_t cap);
int mock_get_dpu_gamut_status(char *out, size_t cap);
uint16_t mock_get_last_dsi_mode_hskew(void);
unsigned int mock_get_nonblock_atomic_calls(void);
unsigned int mock_get_nonblock_allow_modeset_calls(void);
int mock_get_dp_audio_state(char *out, size_t cap);
void mock_emit_dp_uevent(int connected);
void mock_emit_raw_uevent(const char *buf, size_t len);
void mock_emit_vblank(uint64_t seq, int64_t time_ns, uint64_t user_data);
void mock_emit_hw_vsync(int64_t time_ns);
void mock_emit_hist_event(uint32_t blob_id, const uint32_t bins[DIJUN_HIST_DATA_SIZE]);
int mock_rmfb_contains(uint32_t fb_id);
void mock_set_dp_state(int conn_status, int edid_has_cea_audio,
	int edid_colorimetry_mode, int hdr_caps_sdr_only);
int mock_get_close_calls_tsan(void);
struct mock_hw_vsync_stats {
	int registered;
	uint32_t last_event_type;
	uint32_t register_calls;
	uint32_t unregister_calls;
	int vblank_queue_calls;
	int close_calls;
};
void mock_get_hw_vsync_stats(struct mock_hw_vsync_stats *out);
void mock_force_destroy_blob_in_kernel(uint32_t blob_id);
void mock_set_now_ms(int ms);
void mock_advance_now_ms(int delta_ms);
void mock_set_now_ns(uint64_t ns);
void mock_set_boot_splash_ro(const uint8_t *data, uint32_t len);
void mock_set_boot_splash_data(const uint8_t *data, uint32_t len);
void mock_emit_ambient_cct(uint32_t cct_kelvin, uint32_t lux, uint64_t timestamp_ns);
const char *mock_logs(void);

#ifdef __cplusplus
}
#endif

#endif /* MOCK_STATE_H */
