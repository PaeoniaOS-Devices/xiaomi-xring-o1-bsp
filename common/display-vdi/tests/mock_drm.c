/* SPDX-License-Identifier: Apache-2.0 */
/*
 * 主机侧假 DRM 设备（Stage D1+ OS4 Linux 6.18 线程安全增强版）：
 *   1. 默认模拟 r213 2-plane card0 保持全部历史断言兼容；
 *   2. mock_enable_dijun_full() 模拟 5 层 dijun XRING DPU；
 *   3. mock_enable_w38_dpu_dp() 模拟 3 CRTC (30/104/175) + 双连接器 (31=DSI-1, 61=DP-1 4K60) +
 *      18 个硬件 Plane + Netlink UEvent 热插拔 + 10-bit HDR；
 *   4. mock_enable_os4_618_d1p() 完整模拟 OS4 6.18 xring-drm.ko：
 *      - DRM_CLIENT_CAP_WRITEBACK_CONNECTORS=5 门控暴露 WB-0 (91) / WB-1 (93)
 *      - 24 Universal Planes (3 Primary + 21 Overlay)，暴露 cmdlist_node_id + PrePQ (Y2R/SCALER/TM)
 *      - 10-RCH 池冲突门禁 + 0x18a Video RCH {1,3,7,8} 硬件能力门禁
 *      - ADDFB2 DRM_MODE_FB_MODIFIERS 白名单 + AFBC 单平面硬门禁 + 线性双平面 YUV 门禁
 *      - CRTC-2 mixer_type=3, wb_id=1 门禁 + PostPQ 48B 矩阵 + DP 24B hdr_metadata + CEA-861 EDID 音频
 *      - /dev/mi_display/disp_feature feature 27 (Peak HDR) 与 BRI=0 熄屏归零铁律校验
 */
#define _GNU_SOURCE
#include "dijun_sys.h"
#include "dijun_drm.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#include "uapi/dijun_drm_uapi.h"
#include "mock_state.h"

#define DIJUN_CARD_PATH_FOR_MOCK "/dev/dri/card0"
#define MOCK_WAIT_STATE_PATH "/data/local/tmp/dijun-vdi-wait.state"
#define MOCK_VENDOR_WAIT_STATE_PATH "/data/vendor/display/dijun-vdi-wait.state"
#define MOCK_BACKLIGHT_MAX_PATH "/sys/class/backlight/panel0-backlight/max_brightness"
#define MOCK_BACKLIGHT_CUR_PATH "/sys/class/backlight/panel0-backlight/brightness"
#define MOCK_BACKLIGHT_ACTUAL_PATH "/sys/class/backlight/panel0-backlight/actual_brightness"
#define MOCK_AOD_CTRL_PATH "/data/local/tmp/dijun_aod.enable"
#define MOCK_AOD_CONF_PATH "/data/vendor/dijun/aod.conf"
#define MOCK_MI_DOZE_PATH "/sys/class/mi_display/disp-DSI-0/doze_brightness"
#define MOCK_MI_DISP_PARAM_PATH "/sys/class/mi_display/disp-DSI-0/disp_param"
#define MOCK_OVERLAY_CONF_PATH "/data/vendor/dijun/dpu_overlay.conf"
#define MOCK_DP_EXT_CONF_PATH "/data/vendor/dijun/dp_extended.conf"
#define MOCK_DP_MIRROR_CONF_PATH "/data/vendor/dijun/dp_mirror_mode.conf"
#define MOCK_MI_DISP_FEAT_PATH "/dev/mi_display/disp_feature"
#define MOCK_DP_AUDIO_STATE_PATH "/data/vendor/dijun/dp_audio.state"
#define MOCK_DP_AUDIO_FALLBACK_PATH "/data/local/tmp/dijun_dp_audio.state"
#define MOCK_LTPO_MODES_CONF_PATH "/data/vendor/dijun/ltpo_modes.conf"
#define MOCK_LTPO_RO_MODES_CONF_PATH "/vendor/etc/display/ltpo_modes.conf"
#define MOCK_SMART_AOD_CONF_PATH "/data/vendor/dijun/smart_aod.conf"
#define MOCK_AOD_GESTURE_CONF_PATH "/data/vendor/dijun/aod_gesture.conf"
#define MOCK_PERF_STATUS_PATH "/data/vendor/dijun/perf_daemon.status"
#define MOCK_LTPO_STATE_PATH "/data/vendor/dijun/ltpo_phaseb.state"
#define MOCK_DPU_GAMUT_STATUS_PATH "/data/vendor/dijun/dpu_gamut.status"
#define MOCK_OLED_BLANK_LOCK_PATH "/data/vendor/dijun/oled_blank.lock"
#define MOCK_BOOT_SPLASH_DATA_PATH "/data/vendor/dijun/boot_splash.uobp"
#define MOCK_BOOT_SPLASH_RO_PATH "/vendor/etc/dijun/boot_splash.uobp"

#define MOCK_CARD_FD 77001
#define MOCK_WAIT_STATE_FD 77002
#define MOCK_BL_MAX_FD 77003
#define MOCK_BL_CUR_FD 77004
#define MOCK_AOD_CTRL_FD 77005
#define MOCK_OVERLAY_CONF_FD 77006
#define MOCK_NETLINK_FD 77007
#define MOCK_AOD_CONF_FD 77008
#define MOCK_MI_DOZE_FD 77009
#define MOCK_DP_EXT_CONF_FD 77010
#define MOCK_MI_DISP_FEAT_FD 77011
#define MOCK_DP_AUDIO_STATE_FD 77012
#define MOCK_LTPO_MODES_CONF_FD 77013
#define MOCK_PERF_STATUS_FD 77014
#define MOCK_LTPO_STATE_FD 77015
#define MOCK_LTPO_RO_MODES_CONF_FD 77016
#define MOCK_SMART_AOD_CONF_FD 77017
#define MOCK_OLED_BLANK_LOCK_FD 77018
#define MOCK_BL_ACTUAL_FD 77019
#define MOCK_MI_DISP_PARAM_FD 77020
#define MOCK_BOOT_SPLASH_RO_FD 77021
#define MOCK_BOOT_SPLASH_DATA_FD 77022
#define MOCK_DP_MIRROR_CONF_FD 77023
#define MOCK_DPU_GAMUT_STATUS_FD 77024

struct mock_state g_mock;
static pthread_mutex_t g_mock_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_mock_now_ns_override = 0ull;
static dijun_ambient_cct_cb_fn g_mock_ambient_cct_cb = NULL;
static void *g_mock_ambient_cct_user = NULL;

static const uint32_t k_5plane_ids[5] = {34u, 105u, 176u, 247u, 276u};
static const uint32_t k_5plane_rch[5] = {0u, 2u, 4u, 6u, 8u};

/* 24-plane 拓扑：3 个 Primary (34,105,176) + 21 个 Overlay (247..827)；前 18 个与 W38 完全一致 */
static const uint32_t k_w38_plane_ids[MOCK_W38_TOTAL_PLANES] = {
	34u, 105u, 176u,
	247u, 276u, 305u, 334u, 363u, 392u, 421u,
	450u, 479u, 508u, 537u, 566u, 595u, 624u, 653u,
	682u, 711u, 740u, 769u, 798u, 827u
};
static const uint32_t k_w38_plane_rch[MOCK_W38_TOTAL_PLANES] = {
	0u, 2u, 4u,
	5u, 8u, 7u, 9u, 10u, 11u, 12u,
	13u, 3u, 14u, 15u, 16u, 17u, 18u, 19u,
	20u, 21u, 22u, 23u, 24u, 25u
};

static int active_w38_plane_total(void)
{
	return g_mock.use_os4_618_d1p ? MOCK_W38_TOTAL_PLANES : MOCK_W38_LEGACY_PLANES;
}

void mock_reset(void)
{
	pthread_mutex_lock(&g_mock_lock);
	if (g_mock.vblank_pipe_rd >= 0)
		(void)close(g_mock.vblank_pipe_rd);
	if (g_mock.vblank_pipe_wr >= 0)
		(void)close(g_mock.vblank_pipe_wr);
	if (g_mock.netlink_pipe_rd >= 0)
		(void)close(g_mock.netlink_pipe_rd);
	if (g_mock.netlink_pipe_wr >= 0)
		(void)close(g_mock.netlink_pipe_wr);
	memset(&g_mock, 0, sizeof(g_mock));
	g_mock.conn_status = DRM_MODE_CONNECTED;
	g_mock.dp_conn_status = DRM_MODE_DISCONNECTED;
	g_mock.conn_mode_count = 2;
	g_mock.conn_prop_count = 1;
	g_mock.mock_present_fence_fd = -1;
	g_mock.mock_release_fence_fd = -1;
	g_mock.vblank_pipe_rd = -1;
	g_mock.vblank_pipe_wr = -1;
	g_mock.netlink_pipe_rd = -1;
	g_mock.netlink_pipe_wr = -1;
	g_mock.backlight_max = 16383u;
	g_mock_ambient_cct_cb = NULL;
	g_mock_ambient_cct_user = NULL;
	__atomic_store_n(&g_mock_now_ns_override, 0ull, __ATOMIC_RELEASE);
	dijun_vdi_reset_hw_vsync_cache_for_test();
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_enable_dijun_full(void)
{
	int fds[2] = {-1, -1};

	pthread_mutex_lock(&g_mock_lock);
	g_mock.use_dijun_5planes = 1;
	g_mock.expose_dijun_props = 1;
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_panel_caps = 1;
	g_mock.conn_mode_count = 6;
	g_mock.conn_prop_count = 3;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 5460u;
	if (g_mock.vblank_pipe_rd < 0 && pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0) {
		g_mock.vblank_pipe_rd = fds[0];
		g_mock.vblank_pipe_wr = fds[1];
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_enable_o2s_ltpo10(void)
{
	mock_enable_dijun_full();
	pthread_mutex_lock(&g_mock_lock);
	g_mock.expose_o2s_10modes = 1;
	g_mock.allow_seamless_vrr_nonblock = 1;
	g_mock.conn_mode_count = 10;
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_enable_w38_dpu_dp(void)
{
	int nl_fds[2] = {-1, -1};

	mock_enable_dijun_full();
	pthread_mutex_lock(&g_mock_lock);
	g_mock.use_dijun_5planes = 0;
	g_mock.use_w38_16planes_dp = 1;
	g_mock.expose_sram_prop = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.allow_seamless_vrr_nonblock = 1;
	g_mock.conn_mode_count = 10;
	g_mock.conn_prop_count = 4;
	if (g_mock.netlink_pipe_rd < 0 && pipe2(nl_fds, O_NONBLOCK | O_CLOEXEC) == 0) {
		g_mock.netlink_pipe_rd = nl_fds[0];
		g_mock.netlink_pipe_wr = nl_fds[1];
	}
	for (int i = 0; i < MOCK_W38_LEGACY_PLANES; i++) {
		if (k_w38_plane_rch[i] == DIJUN_RCH_V_3 || k_w38_plane_rch[i] == DIJUN_RCH_V_1) {
			g_mock.mock_plane_rot_mask[i] = DRM_MODE_ROTATE_0 | DRM_MODE_ROTATE_90 |
				DRM_MODE_ROTATE_180 | DRM_MODE_ROTATE_270;
		} else {
			g_mock.mock_plane_rot_mask[i] = DRM_MODE_ROTATE_0;
		}
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_enable_os4_618_d1p(void)
{
	mock_enable_w38_dpu_dp();
	pthread_mutex_lock(&g_mock_lock);
	g_mock.use_os4_618_d1p = 1;
	g_mock.mi_disp_feat_present = 1;
	g_mock.dp_edid_has_cea_audio = 1;
	for (int i = 0; i < MOCK_W38_TOTAL_PLANES; i++) {
		g_mock.mock_plane_rot_mask[i] = DRM_MODE_ROTATE_0 | DRM_MODE_ROTATE_90 |
			DRM_MODE_ROTATE_180 | DRM_MODE_ROTATE_270 |
			DRM_MODE_REFLECT_X | DRM_MODE_REFLECT_Y;
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_overlay_conf(const char *content)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.overlay_conf_present = 0;
		g_mock.overlay_conf_text[0] = '\0';
	} else {
		g_mock.overlay_conf_present = 1;
		snprintf(g_mock.overlay_conf_text, sizeof(g_mock.overlay_conf_text), "%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_dp_extended_conf(const char *content)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.dp_extended_conf_present = 0;
		g_mock.dp_extended_conf_text[0] = '\0';
	} else {
		g_mock.dp_extended_conf_present = 1;
		snprintf(g_mock.dp_extended_conf_text, sizeof(g_mock.dp_extended_conf_text), "%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_dp_mirror_mode_conf(const char *content)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.dp_mirror_mode_conf_present = 0;
		g_mock.dp_mirror_mode_conf_text[0] = '\0';
	} else {
		g_mock.dp_mirror_mode_conf_present = 1;
		snprintf(g_mock.dp_mirror_mode_conf_text, sizeof(g_mock.dp_mirror_mode_conf_text),
			"%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_dp_mirror_param(const char *val)
{
	pthread_mutex_lock(&g_mock_lock);
	if (val == NULL) {
		g_mock.mock_dp_mirror_param_present = 0;
		g_mock.mock_dp_mirror_param_val[0] = '\0';
	} else {
		g_mock.mock_dp_mirror_param_present = 1;
		snprintf(g_mock.mock_dp_mirror_param_val, sizeof(g_mock.mock_dp_mirror_param_val),
			"%s", val);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_fp_theme_param(const char *val)
{
	pthread_mutex_lock(&g_mock_lock);
	if (val == NULL) {
		g_mock.mock_fp_theme_param_present = 0;
		g_mock.mock_fp_theme_param_val[0] = '\0';
	} else {
		g_mock.mock_fp_theme_param_present = 1;
		snprintf(g_mock.mock_fp_theme_param_val, sizeof(g_mock.mock_fp_theme_param_val),
			"%s", val);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_backlight_write_sleep_ms(int ms)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock.mock_backlight_write_sleep_ms = ms > 0 ? ms : 0;
	pthread_mutex_unlock(&g_mock_lock);
}

uint32_t mock_get_backlight_hw_tsan(void)
{
	uint32_t v;

	pthread_mutex_lock(&g_mock_lock);
	v = g_mock.backlight_hw;
	pthread_mutex_unlock(&g_mock_lock);
	return v;
}

int mock_get_backlight_writes_tsan(void)
{
	int v;

	pthread_mutex_lock(&g_mock_lock);
	v = g_mock.backlight_writes;
	pthread_mutex_unlock(&g_mock_lock);
	return v;
}

void mock_set_ltpo_modes_conf(const char *content)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.ltpo_modes_conf_present = 0;
		g_mock.ltpo_modes_conf_text[0] = '\0';
	} else {
		g_mock.ltpo_modes_conf_present = 1;
		snprintf(g_mock.ltpo_modes_conf_text, sizeof(g_mock.ltpo_modes_conf_text), "%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_ltpo_ro_modes_conf(const char *content)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.ltpo_ro_modes_conf_present = 0;
		g_mock.ltpo_ro_modes_conf_text[0] = '\0';
	} else {
		g_mock.ltpo_ro_modes_conf_present = 1;
		snprintf(g_mock.ltpo_ro_modes_conf_text, sizeof(g_mock.ltpo_ro_modes_conf_text), "%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_smart_aod_conf(const char *content)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.mock_smart_aod_conf_present = 0;
		g_mock.mock_smart_aod_conf_text[0] = '\0';
	} else {
		g_mock.mock_smart_aod_conf_present = 1;
		snprintf(g_mock.mock_smart_aod_conf_text, sizeof(g_mock.mock_smart_aod_conf_text), "%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_perf_status(const char *content, uint64_t age_ms)
{
	pthread_mutex_lock(&g_mock_lock);
	if (content == NULL) {
		g_mock.perf_status_present = 0;
		g_mock.perf_status_age_ms = 0ull;
		g_mock.perf_status_text[0] = '\0';
	} else {
		g_mock.perf_status_present = 1;
		g_mock.perf_status_age_ms = age_ms;
		snprintf(g_mock.perf_status_text, sizeof(g_mock.perf_status_text), "%s", content);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

int mock_get_ltpo_phaseb_state(char *out, size_t cap)
{
	int writes;

	pthread_mutex_lock(&g_mock_lock);
	writes = g_mock.ltpo_phaseb_state_writes;
	if (out != NULL && cap > 0u)
		snprintf(out, cap, "%s", g_mock.ltpo_phaseb_state_text);
	pthread_mutex_unlock(&g_mock_lock);
	return writes;
}

int mock_get_dpu_gamut_status(char *out, size_t cap)
{
	int writes;

	pthread_mutex_lock(&g_mock_lock);
	writes = g_mock.dpu_gamut_status_writes;
	if (out != NULL && cap > 0u)
		snprintf(out, cap, "%s", g_mock.dpu_gamut_status_text);
	pthread_mutex_unlock(&g_mock_lock);
	return writes;
}

uint16_t mock_get_last_dsi_mode_hskew(void)
{
	uint16_t hs;

	pthread_mutex_lock(&g_mock_lock);
	hs = g_mock.last_dsi_mode_hskew;
	pthread_mutex_unlock(&g_mock_lock);
	return hs;
}

unsigned int mock_get_nonblock_atomic_calls(void)
{
	unsigned int n;

	pthread_mutex_lock(&g_mock_lock);
	n = g_mock.nonblock_atomic_calls;
	pthread_mutex_unlock(&g_mock_lock);
	return n;
}

unsigned int mock_get_nonblock_allow_modeset_calls(void)
{
	unsigned int n;

	pthread_mutex_lock(&g_mock_lock);
	n = g_mock.nonblock_allow_modeset_calls;
	pthread_mutex_unlock(&g_mock_lock);
	return n;
}

int mock_get_dp_audio_state(char *out, size_t cap)
{
	int writes;

	pthread_mutex_lock(&g_mock_lock);
	writes = g_mock.dp_audio_writes;
	if (out != NULL && cap > 0u)
		snprintf(out, cap, "%s", g_mock.dp_audio_state_text);
	pthread_mutex_unlock(&g_mock_lock);
	return writes;
}

void mock_emit_dp_uevent(int connected)
{
	char msg[160];
	size_t off = 0;
	int wr = -1;

	pthread_mutex_lock(&g_mock_lock);
	g_mock.dp_conn_status = connected ? DRM_MODE_CONNECTED : DRM_MODE_DISCONNECTED;
	wr = g_mock.netlink_pipe_wr;
	pthread_mutex_unlock(&g_mock_lock);

	if (wr < 0)
		return;
	memset(msg, 0, sizeof(msg));
	off += (size_t)snprintf(msg + off, sizeof(msg) - off,
		"change@/devices/platform/xring_dpu/drm/card0") + 1u;
	off += (size_t)snprintf(msg + off, sizeof(msg) - off, "ACTION=change") + 1u;
	off += (size_t)snprintf(msg + off, sizeof(msg) - off, "SUBSYSTEM=drm") + 1u;
	off += (size_t)snprintf(msg + off, sizeof(msg) - off, "HOTPLUG=1") + 1u;
	off += (size_t)snprintf(msg + off, sizeof(msg) - off, "DP_HPD=%d", connected ? 1 : 0) + 1u;
	{
		ssize_t nw = write(wr, msg, off);
		(void)nw;
	}
}

void mock_emit_raw_uevent(const char *buf, size_t len)
{
	int wr = -1;

	if (buf == NULL || len == 0u)
		return;
	pthread_mutex_lock(&g_mock_lock);
	wr = g_mock.netlink_pipe_wr;
	pthread_mutex_unlock(&g_mock_lock);
	if (wr >= 0) {
		ssize_t nw = write(wr, buf, len);
		(void)nw;
	}
}

void mock_emit_vblank(uint64_t seq, int64_t time_ns, uint64_t user_data)
{
	struct drm_event_crtc_sequence ev;
	int wr = -1;

	pthread_mutex_lock(&g_mock_lock);
	wr = g_mock.vblank_pipe_wr;
	pthread_mutex_unlock(&g_mock_lock);
	if (wr < 0)
		return;
	memset(&ev, 0, sizeof(ev));
	ev.base.type = DRM_EVENT_CRTC_SEQUENCE;
	ev.base.length = sizeof(ev);
	ev.user_data = user_data;
	ev.time_ns = time_ns;
	ev.sequence = seq;
	{
		ssize_t nw = write(wr, &ev, sizeof(ev));
		(void)nw;
	}
}

void mock_emit_hw_vsync(int64_t time_ns)
{
	struct dpu_drm_event_res ev;
	int wr = -1;
	uint32_t ev_type = DRM_PRIVATE_EVENT_VSYNC_OS4;

	pthread_mutex_lock(&g_mock_lock);
	wr = g_mock.vblank_pipe_wr;
	if (g_mock.hw_vsync_last_event_type != 0u)
		ev_type = g_mock.hw_vsync_last_event_type;
	pthread_mutex_unlock(&g_mock_lock);
	if (wr < 0)
		return;
	memset(&ev, 0, sizeof(ev));
	ev.base.type = ev_type;
	ev.base.length = (uint32_t)sizeof(ev);
	memcpy(ev.data, &time_ns, sizeof(time_ns));
	{
		ssize_t nw = write(wr, &ev, sizeof(ev));
		(void)nw;
	}
}

void mock_emit_hist_event(uint32_t blob_id, const uint32_t bins[DIJUN_HIST_DATA_SIZE])
{
	struct {
		struct drm_event base;
		uint32_t blob_id;
	} ev;
	int wr = -1;

	if (blob_id == 0u || bins == NULL)
		return;
	pthread_mutex_lock(&g_mock_lock);
	g_mock.mock_hist_blob_id = blob_id;
	memcpy(g_mock.mock_hist_blob_data.data, bins, sizeof(g_mock.mock_hist_blob_data.data));
	g_mock.mock_hist_blob_ready = 1;
	wr = g_mock.vblank_pipe_wr;
	pthread_mutex_unlock(&g_mock_lock);
	if (wr < 0)
		return;
	memset(&ev, 0, sizeof(ev));
	ev.base.type = DRM_PRIVATE_EVENT_HISTOGRAM;
	ev.base.length = (uint32_t)sizeof(ev);
	ev.blob_id = blob_id;
	{
		ssize_t nw = write(wr, &ev, sizeof(ev));
		(void)nw;
	}
}

int mock_rmfb_contains(uint32_t fb_id)
{
	uint32_t i;
	int found = 0;

	pthread_mutex_lock(&g_mock_lock);
	for (i = 0u; i < g_mock.rmfb_history_count && i < 128u; i++) {
		if (g_mock.rmfb_history[i] == fb_id) {
			found = 1;
			break;
		}
	}
	pthread_mutex_unlock(&g_mock_lock);
	return found;
}

void mock_set_dp_state(int conn_status, int edid_has_cea_audio,
	int edid_colorimetry_mode, int hdr_caps_sdr_only)
{
	pthread_mutex_lock(&g_mock_lock);
	if (conn_status >= 0)
		g_mock.dp_conn_status = conn_status;
	if (edid_has_cea_audio >= 0)
		g_mock.dp_edid_has_cea_audio = edid_has_cea_audio;
	if (edid_colorimetry_mode >= 0)
		g_mock.dp_edid_colorimetry_mode = edid_colorimetry_mode;
	if (hdr_caps_sdr_only >= 0)
		g_mock.dp_hdr_caps_sdr_only = hdr_caps_sdr_only;
	pthread_mutex_unlock(&g_mock_lock);
}

int mock_get_close_calls_tsan(void)
{
	int v;

	pthread_mutex_lock(&g_mock_lock);
	v = g_mock.close_calls;
	pthread_mutex_unlock(&g_mock_lock);
	return v;
}

void mock_get_hw_vsync_stats(struct mock_hw_vsync_stats *out)
{
	if (!out)
		return;
	pthread_mutex_lock(&g_mock_lock);
	out->registered = g_mock.hw_vsync_registered;
	out->last_event_type = g_mock.hw_vsync_last_event_type;
	out->register_calls = g_mock.hw_vsync_register_calls;
	out->unregister_calls = g_mock.hw_vsync_unregister_calls;
	out->vblank_queue_calls = g_mock.vblank_queue_calls;
	out->close_calls = g_mock.close_calls;
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_force_destroy_blob_in_kernel(uint32_t blob_id)
{
	pthread_mutex_lock(&g_mock_lock);
	if (blob_id > 0u && blob_id < MOCK_MAX_TRACKED_BLOBS &&
	    g_mock.blob_state[blob_id] == 1u) {
		g_mock.blob_state[blob_id] = 2u;
		if (g_mock.live_blob_count > 0)
			g_mock.live_blob_count--;
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_advance_now_ms(int delta_ms)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock.now_ms += delta_ms;
	pthread_mutex_unlock(&g_mock_lock);
}

static int find_5plane_idx(unsigned int object)
{
	for (int i = 0; i < 5; i++) {
		if (k_5plane_ids[i] == object)
			return i;
	}
	return -1;
}

static int find_w38_plane_idx(unsigned int object)
{
	int total = active_w38_plane_total();

	for (int i = 0; i < total; i++) {
		if (k_w38_plane_ids[i] == object)
			return i;
	}
	return -1;
}

static int find_any_plane_idx(unsigned int object)
{
	if (g_mock.use_w38_16planes_dp)
		return find_w38_plane_idx(object);
	if (g_mock.use_dijun_5planes)
		return find_5plane_idx(object);
	if (object == 40u)
		return 0;
	if (object == 41u)
		return 1;
	return -1;
}

static unsigned int prop_value(unsigned int object, unsigned int prop)
{
	if (prop == 100) { /* plane type */
		if (g_mock.use_w38_16planes_dp)
			return (object == 34u || object == 105u || object == 176u) ? 1u : 0u;
		if (g_mock.use_dijun_5planes)
			return object == 34u ? 1u : 0u;
		return object == 41u ? 1u : 0u;
	}
	if (prop == 115) { /* rch_id */
		if (g_mock.mock_expose_open_source_rch_id) {
			/* 复刻开源 6.18.32-4k dpu_plane_res_mgr_lite_update: 前 5 平面依次 0/2/4/6/8，其余为 0 */
			if (object == 34u)
				return DIJUN_RCH_G_0;
			if (object == 105u)
				return DIJUN_RCH_G_1;
			if (object == 176u)
				return DIJUN_RCH_G_2;
			if (object == 247u)
				return DIJUN_RCH_G_4;
			if (object == 276u)
				return DIJUN_RCH_V_3;
			return DIJUN_RCH_G_0;
		}
		if (g_mock.use_w38_16planes_dp) {
			int idx = find_w38_plane_idx(object);
			return idx >= 0 ? k_w38_plane_rch[idx] : 0u;
		}
		int idx = find_5plane_idx(object);
		return idx >= 0 ? k_5plane_rch[idx] : 0u;
	}
	if (prop == 132) /* PANEL_CAPS blob id on DSI-1 */
		return (object == 31u && g_mock.expose_panel_caps) ? 301u : 0u;
	if (prop == 133) /* EDID blob id on DP-1 */
		return (object == 61u && g_mock.dp_conn_status == DRM_MODE_CONNECTED) ? 303u : 0u;
	if (prop == 135) /* dp_hdr_caps blob id on DP-1 */
		return (object == 61u && g_mock.dp_conn_status == DRM_MODE_CONNECTED) ? 302u : 0u;
	if (prop == 139) /* WRITEBACK_PIXEL_FORMATS blob id */
		return (object == 91u || object == 93u) ? 304u : 0u;
	return 0;
}

/* ---------- 日志/系统调用 ---------- */

void dijun_sys_log(const char *line)
{
	size_t length;

	if (line == NULL)
		return;
	length = strlen(line);
	pthread_mutex_lock(&g_mock_lock);
	if (g_mock.log_used + length + 2 < sizeof(g_mock.logs)) {
		memcpy(g_mock.logs + g_mock.log_used, line, length);
		g_mock.log_used += length;
		g_mock.logs[g_mock.log_used++] = '\n';
		g_mock.logs[g_mock.log_used] = '\0';
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void dijun_sys_hilog_mirror(int slot, int level, uint32_t min_interval_ms, const char *line)
{
	(void)level;
	(void)min_interval_ms;
	if (line == NULL)
		return;
	pthread_mutex_lock(&g_mock_lock);
	g_mock.hilog_mirror_calls++;
	if (slot >= 0 && slot < 8)
		g_mock.hilog_mirror_slot_calls[slot]++;
	(void)snprintf(g_mock.last_hilog_mirror, sizeof(g_mock.last_hilog_mirror), "%s", line);
	pthread_mutex_unlock(&g_mock_lock);
}

const char *mock_logs(void)
{
	static _Thread_local char snapshot[MOCK_LOG_BYTES];
	pthread_mutex_lock(&g_mock_lock);
	memcpy(snapshot, g_mock.logs, g_mock.log_used + 1);
	pthread_mutex_unlock(&g_mock_lock);
	return snapshot;
}

const char *dijun_sys_log_primary_path(void)
{
	return "/data/local/tmp/dijun-vdi.log";
}

const char *dijun_sys_log_fallback_path(void)
{
	return "/data/vendor/display/dijun-vdi.log";
}

unsigned long long dijun_sys_log_cap_bytes(void)
{
	return 262144ull;
}

int dijun_sys_log_fd(void)
{
	return -1;
}

const char *dijun_sys_log_path(void)
{
	return NULL;
}

unsigned long long dijun_sys_log_bytes_written(void)
{
	return 0ull;
}

unsigned long long dijun_sys_log_existing_bytes(void)
{
	return 0ull;
}

unsigned long long dijun_sys_log_truncated_bytes(void)
{
	return 0ull;
}

int dijun_sys_log_capped(void)
{
	return 0;
}

int dijun_sys_open(const char *path, int flags)
{
	int err = 0;
	int ret = -1;

	(void)flags;
	pthread_mutex_lock(&g_mock_lock);
	if (strncmp(path, "/data/local/tmp/", 16) == 0)
		g_mock.mock_local_tmp_open_attempts++;
	if (strcmp(path, MOCK_WAIT_STATE_PATH) == 0) {
		g_mock.wait_state_present = 1;
		g_mock.wait_state_writes++;
		pthread_mutex_unlock(&g_mock_lock);
		return MOCK_WAIT_STATE_FD;
	}
	if (strcmp(path, MOCK_VENDOR_WAIT_STATE_PATH) == 0) {
		g_mock.wait_state_present = 1;
		g_mock.wait_state_writes++;
		g_mock.mock_vendor_wait_state_opens++;
		pthread_mutex_unlock(&g_mock_lock);
		return MOCK_WAIT_STATE_FD;
	}
	if (strcmp(path, MOCK_BACKLIGHT_CUR_PATH) == 0) {
		int ok = g_mock.backlight_present;
		int ro_erofs = g_mock.mock_backlight_ro_erofs;
		pthread_mutex_unlock(&g_mock_lock);
		if (!ok) {
			errno = ENOENT;
			return -1;
		}
		if (ro_erofs && (flags & O_ACCMODE) != O_RDONLY) {
			errno = EROFS;
			return -1;
		}
		return MOCK_BL_CUR_FD;
	}
	if (strcmp(path, MOCK_MI_DOZE_PATH) == 0) {
		int ok = g_mock.mock_mi_doze_present;
		pthread_mutex_unlock(&g_mock_lock);
		if (!ok) {
			errno = ENOENT;
			return -1;
		}
		return MOCK_MI_DOZE_FD;
	}
	if (strcmp(path, MOCK_MI_DISP_PARAM_PATH) == 0) {
		int ok = g_mock.mock_mi_disp_param_present || g_mock.mock_mi_doze_present;
		pthread_mutex_unlock(&g_mock_lock);
		if (!ok) {
			errno = ENOENT;
			return -1;
		}
		return MOCK_MI_DISP_PARAM_FD;
	}
	if (strcmp(path, MOCK_MI_DISP_FEAT_PATH) == 0) {
		int ok = g_mock.mi_disp_feat_present;
		pthread_mutex_unlock(&g_mock_lock);
		if (!ok) {
			errno = ENOENT;
			return -1;
		}
		return MOCK_MI_DISP_FEAT_FD;
	}
	g_mock.open_calls++;
	if (g_mock.open_errno != 0) {
		err = g_mock.open_errno;
	} else if (strcmp(path, DIJUN_CARD_PATH_FOR_MOCK) != 0) {
		err = ENOENT;
	} else {
		ret = MOCK_CARD_FD;
	}
	pthread_mutex_unlock(&g_mock_lock);
	if (ret < 0)
		errno = err;
	return ret;
}

int dijun_sys_open_create(const char *path, int flags, unsigned int mode)
{
	if (path != NULL &&
	    (strcmp(path, MOCK_DP_AUDIO_STATE_PATH) == 0 ||
	     strcmp(path, MOCK_DP_AUDIO_FALLBACK_PATH) == 0)) {
		return MOCK_DP_AUDIO_STATE_FD;
	}
	if (path != NULL && strcmp(path, MOCK_LTPO_STATE_PATH) == 0)
		return MOCK_LTPO_STATE_FD;
	if (path != NULL && strcmp(path, MOCK_DPU_GAMUT_STATUS_PATH) == 0)
		return MOCK_DPU_GAMUT_STATUS_FD;
	if (path != NULL && strncmp(path, "/data/", 6) != 0 &&
	    strncmp(path, "/sys/", 5) != 0 && strncmp(path, "/dev/", 5) != 0) {
		return open(path, flags | O_CLOEXEC, (mode_t)mode);
	}
	errno = EACCES;
	return -1;
}

static int mock_conf_fd_slot(int fd)
{
	switch (fd) {
	case MOCK_WAIT_STATE_FD:        return 0;
	case MOCK_BL_MAX_FD:            return 1;
	case MOCK_BL_CUR_FD:            return 2;
	case MOCK_BL_ACTUAL_FD:         return 3;
	case MOCK_AOD_CONF_FD:          return 4;
	case MOCK_MI_DOZE_FD:           return 5;
	case MOCK_AOD_CTRL_FD:          return 6;
	case MOCK_OVERLAY_CONF_FD:      return 7;
	case MOCK_DP_EXT_CONF_FD:       return 8;
	case MOCK_DP_MIRROR_CONF_FD:    return 9;
	case MOCK_LTPO_MODES_CONF_FD:   return 10;
	case MOCK_LTPO_RO_MODES_CONF_FD:return 11;
	case MOCK_SMART_AOD_CONF_FD:    return 12;
	case MOCK_PERF_STATUS_FD:       return 13;
	case MOCK_OLED_BLANK_LOCK_FD:   return 14;
	default:                        return -1;
	}
}

static long mock_read_text_with_offset(int fd, const char *src, char *buf, size_t length)
{
	int slot = mock_conf_fd_slot(fd);
	size_t slen = strlen(src);
	size_t off = 0u;
	size_t rem;
	size_t take;

	if (slot >= 0 && slot < 32)
		off = g_mock.mock_conf_read_off[slot];
	if (off >= slen)
		return 0;
	rem = slen - off;
	take = rem < length ? rem : length;
	if (g_mock.mock_conf_short_read_chunk > 0u && take > g_mock.mock_conf_short_read_chunk)
		take = g_mock.mock_conf_short_read_chunk;
	if (take > 0u)
		memcpy(buf, src + off, take);
	if (slot >= 0 && slot < 32)
		g_mock.mock_conf_read_off[slot] = off + take;
	return (long)take;
}

int dijun_sys_open_ro(const char *path)
{
	int ret = -1;
	int err_code = ENOENT;

	pthread_mutex_lock(&g_mock_lock);
	if (strncmp(path, "/data/local/tmp/", 16) == 0)
		g_mock.mock_local_tmp_open_attempts++;
	if (strcmp(path, MOCK_WAIT_STATE_PATH) == 0) {
		if (g_mock.wait_state_present)
			ret = MOCK_WAIT_STATE_FD;
	} else if (strcmp(path, MOCK_VENDOR_WAIT_STATE_PATH) == 0) {
		g_mock.mock_vendor_wait_state_opens++;
		if (g_mock.wait_state_present)
			ret = MOCK_WAIT_STATE_FD;
	} else if (strcmp(path, MOCK_BACKLIGHT_MAX_PATH) == 0) {
		if (g_mock.backlight_present)
			ret = MOCK_BL_MAX_FD;
	} else if (strcmp(path, MOCK_BACKLIGHT_CUR_PATH) == 0) {
		if (g_mock.backlight_present)
			ret = MOCK_BL_CUR_FD;
	} else if (strcmp(path, MOCK_BACKLIGHT_ACTUAL_PATH) == 0) {
		if (g_mock.backlight_present && g_mock.mock_actual_bl_present)
			ret = MOCK_BL_ACTUAL_FD;
	} else if (strcmp(path, MOCK_AOD_CONF_PATH) == 0) {
		g_mock.mock_aod_conf_open_count++;
		if (g_mock.mock_aod_conf_present)
			ret = MOCK_AOD_CONF_FD;
	} else if (strcmp(path, MOCK_SMART_AOD_CONF_PATH) == 0 ||
		   strcmp(path, MOCK_AOD_GESTURE_CONF_PATH) == 0) {
		g_mock.mock_aod_conf_open_count++;
		if (g_mock.mock_smart_aod_conf_present)
			ret = MOCK_SMART_AOD_CONF_FD;
	} else if (strcmp(path, MOCK_AOD_CTRL_PATH) == 0) {
		if (g_mock.mock_aod_control_present)
			ret = MOCK_AOD_CTRL_FD;
	} else if (strcmp(path, MOCK_MI_DOZE_PATH) == 0) {
		if (g_mock.mock_mi_doze_present)
			ret = MOCK_MI_DOZE_FD;
	} else if (strcmp(path, MOCK_OVERLAY_CONF_PATH) == 0) {
		if (g_mock.overlay_conf_present)
			ret = MOCK_OVERLAY_CONF_FD;
	} else if (strcmp(path, MOCK_DP_EXT_CONF_PATH) == 0) {
		if (g_mock.dp_extended_conf_present)
			ret = MOCK_DP_EXT_CONF_FD;
	} else if (strcmp(path, MOCK_DP_MIRROR_CONF_PATH) == 0) {
		if (g_mock.dp_mirror_mode_conf_present)
			ret = MOCK_DP_MIRROR_CONF_FD;
	} else if (strcmp(path, MOCK_LTPO_MODES_CONF_PATH) == 0) {
		if (g_mock.ltpo_modes_conf_eacces)
			err_code = EACCES;
		else if (g_mock.ltpo_modes_conf_present)
			ret = MOCK_LTPO_MODES_CONF_FD;
	} else if (strcmp(path, MOCK_LTPO_RO_MODES_CONF_PATH) == 0) {
		if (g_mock.ltpo_ro_modes_conf_present)
			ret = MOCK_LTPO_RO_MODES_CONF_FD;
	} else if (strcmp(path, MOCK_PERF_STATUS_PATH) == 0) {
		if (g_mock.perf_status_present)
			ret = MOCK_PERF_STATUS_FD;
	} else if (strcmp(path, MOCK_OLED_BLANK_LOCK_PATH) == 0) {
		if (g_mock.mock_oled_blank_lock_present)
			ret = MOCK_OLED_BLANK_LOCK_FD;
	} else if (strcmp(path, MOCK_BOOT_SPLASH_DATA_PATH) == 0) {
		if (g_mock.mock_boot_splash_data_present) {
			g_mock.mock_boot_splash_read_off = 0u;
			ret = MOCK_BOOT_SPLASH_DATA_FD;
		}
	} else if (strcmp(path, MOCK_BOOT_SPLASH_RO_PATH) == 0) {
		if (g_mock.mock_boot_splash_ro_present) {
			g_mock.mock_boot_splash_read_off = 0u;
			ret = MOCK_BOOT_SPLASH_RO_FD;
		}
	}
	if (ret >= 0) {
		int slot = mock_conf_fd_slot(ret);
		if (slot >= 0 && slot < 32)
			g_mock.mock_conf_read_off[slot] = 0u;
	}
	pthread_mutex_unlock(&g_mock_lock);
	if (ret < 0)
		errno = err_code;
	return ret;
}

int dijun_sys_netlink_open(void)
{
	int has_nl = 0;

	pthread_mutex_lock(&g_mock_lock);
	g_mock.netlink_open_calls++;
	has_nl = (g_mock.netlink_pipe_rd >= 0);
	pthread_mutex_unlock(&g_mock_lock);
	if (!has_nl) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	return MOCK_NETLINK_FD;
}

int dijun_sys_close(int fd)
{
	if (fd == MOCK_WAIT_STATE_FD || fd == MOCK_BL_MAX_FD ||
	    fd == MOCK_BL_CUR_FD || fd == MOCK_AOD_CTRL_FD ||
	    fd == MOCK_AOD_CONF_FD || fd == MOCK_MI_DOZE_FD ||
	    fd == MOCK_MI_DISP_PARAM_FD ||
	    fd == MOCK_OLED_BLANK_LOCK_FD ||
	    fd == MOCK_OVERLAY_CONF_FD || fd == MOCK_NETLINK_FD ||
	    fd == MOCK_DP_EXT_CONF_FD || fd == MOCK_DP_MIRROR_CONF_FD ||
	    fd == MOCK_MI_DISP_FEAT_FD ||
	    fd == MOCK_DP_AUDIO_STATE_FD || fd == MOCK_LTPO_MODES_CONF_FD ||
	    fd == MOCK_LTPO_RO_MODES_CONF_FD || fd == MOCK_SMART_AOD_CONF_FD ||
	    fd == MOCK_PERF_STATUS_FD || fd == MOCK_LTPO_STATE_FD ||
	    fd == MOCK_DPU_GAMUT_STATUS_FD ||
	    fd == MOCK_BL_ACTUAL_FD ||
	    fd == MOCK_BOOT_SPLASH_RO_FD || fd == MOCK_BOOT_SPLASH_DATA_FD)
		return 0;
	if (fd == MOCK_CARD_FD) {
		pthread_mutex_lock(&g_mock_lock);
		g_mock.close_calls++;
		pthread_mutex_unlock(&g_mock_lock);
		return 0;
	}
	if (fd >= 0) {
		pthread_mutex_lock(&g_mock_lock);
		g_mock.real_fd_close_calls++;
		pthread_mutex_unlock(&g_mock_lock);
		return close(fd);
	}
	return 0;
}

long dijun_sys_read(int fd, char *buf, size_t length)
{
	if (fd == MOCK_WAIT_STATE_FD) {
		int streak;
		char tmp[32];
		long n;
		pthread_mutex_lock(&g_mock_lock);
		streak = g_mock.wait_streak;
		snprintf(tmp, sizeof(tmp), "streak=%d\n", streak);
		n = mock_read_text_with_offset(fd, tmp, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_BL_MAX_FD) {
		uint32_t m;
		char tmp[32];
		long n;
		pthread_mutex_lock(&g_mock_lock);
		m = g_mock.backlight_max;
		snprintf(tmp, sizeof(tmp), "%u\n", m);
		n = mock_read_text_with_offset(fd, tmp, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_BL_CUR_FD) {
		uint32_t hw;
		char tmp[32];
		long n;
		pthread_mutex_lock(&g_mock_lock);
		hw = g_mock.backlight_hw;
		snprintf(tmp, sizeof(tmp), "%u\n", hw);
		n = mock_read_text_with_offset(fd, tmp, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_BL_ACTUAL_FD) {
		uint32_t act;
		char tmp[32];
		long n;
		pthread_mutex_lock(&g_mock_lock);
		act = g_mock.mock_actual_bl_hw;
		snprintf(tmp, sizeof(tmp), "%u\n", act);
		n = mock_read_text_with_offset(fd, tmp, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_AOD_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.mock_aod_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_MI_DOZE_FD) {
		uint32_t m;
		char tmp[32];
		long n;
		pthread_mutex_lock(&g_mock_lock);
		m = g_mock.mock_mi_doze_mode;
		snprintf(tmp, sizeof(tmp), "%u\n", m);
		n = mock_read_text_with_offset(fd, tmp, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_AOD_CTRL_FD) {
		int en;
		long n;
		pthread_mutex_lock(&g_mock_lock);
		en = g_mock.mock_aod_control_enabled;
		n = mock_read_text_with_offset(fd, en ? "1\n" : "0\n", buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_OVERLAY_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.overlay_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_DP_EXT_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.dp_extended_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_DP_MIRROR_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.dp_mirror_mode_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_LTPO_MODES_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.ltpo_modes_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_LTPO_RO_MODES_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.ltpo_ro_modes_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_SMART_AOD_CONF_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.mock_smart_aod_conf_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_PERF_STATUS_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, g_mock.perf_status_text, buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_OLED_BLANK_LOCK_FD) {
		long n = 0;
		pthread_mutex_lock(&g_mock_lock);
		n = mock_read_text_with_offset(fd, "1\n", buf, length);
		pthread_mutex_unlock(&g_mock_lock);
		return n;
	}
	if (fd == MOCK_BOOT_SPLASH_RO_FD || fd == MOCK_BOOT_SPLASH_DATA_FD) {
		long chunk = 0;
		pthread_mutex_lock(&g_mock_lock);
		if (g_mock.mock_boot_splash_read_off < g_mock.mock_boot_splash_len) {
			size_t rem = (size_t)(g_mock.mock_boot_splash_len - g_mock.mock_boot_splash_read_off);
			size_t take = length < rem ? length : rem;
			if (take > 16384u)
				take = 16384u;
			memcpy(buf, g_mock.mock_boot_splash_buf + g_mock.mock_boot_splash_read_off, take);
			g_mock.mock_boot_splash_read_off += (uint32_t)take;
			chunk = (long)take;
		}
		pthread_mutex_unlock(&g_mock_lock);
		return chunk;
	}
	if (fd == MOCK_NETLINK_FD) {
		int rd = -1;
		pthread_mutex_lock(&g_mock_lock);
		rd = g_mock.netlink_pipe_rd;
		pthread_mutex_unlock(&g_mock_lock);
		if (rd >= 0)
			return (long)read(rd, buf, length);
		errno = EAGAIN;
		return -1;
	}
	if (fd == MOCK_CARD_FD) {
		int rd = -1;
		pthread_mutex_lock(&g_mock_lock);
		rd = g_mock.vblank_pipe_rd;
		pthread_mutex_unlock(&g_mock_lock);
		if (rd >= 0)
			return (long)read(rd, buf, length);
		errno = EAGAIN;
		return -1;
	}
	return (long)read(fd, buf, length);
}

long dijun_sys_write(int fd, const char *buf, size_t length)
{
	if (fd == MOCK_WAIT_STATE_FD) {
		int value = 0;
		if (sscanf(buf, "streak=%d", &value) == 1) {
			pthread_mutex_lock(&g_mock_lock);
			g_mock.wait_streak = value;
			pthread_mutex_unlock(&g_mock_lock);
		}
		return (long)length;
	}
	if (fd == MOCK_BL_CUR_FD) {
		unsigned int val = 0;
		int sleep_ms = 0;
		pthread_mutex_lock(&g_mock_lock);
		if (g_mock.mock_panel_uninit_fail_bl_writes > 0) {
			g_mock.mock_panel_uninit_fail_bl_writes--;
			pthread_mutex_unlock(&g_mock_lock);
			errno = EIO;
			return -1;
		}
		sleep_ms = g_mock.mock_backlight_write_sleep_ms;
		pthread_mutex_unlock(&g_mock_lock);
		if (sscanf(buf, "%u", &val) == 1) {
			if (val > 0u && sleep_ms > 0) {
				struct timespec ts;
				ts.tv_sec = sleep_ms / 1000;
				ts.tv_nsec = (long)(sleep_ms % 1000) * 1000000L;
				(void)nanosleep(&ts, NULL);
			}
			pthread_mutex_lock(&g_mock_lock);
			g_mock.backlight_hw = val;
			g_mock.mock_actual_bl_hw = val;
			g_mock.backlight_writes++;
			if (val > 0u) {
				g_mock.mock_backlight_nonzero_writes++;
				g_mock.mock_backlight_last_nonzero_hw = val;
			} else {
				g_mock.mock_backlight_zero_writes++;
			}
			if (g_mock.primary_panel_powered_off)
				g_mock.backlight_writes_while_panel_off++;
			if (g_mock.mock_mi_hwc_doze_skip &&
			    g_mock.last_dsi_power_mode == (int)DPU_POWER_MODE_DOZE) {
				if (val == 0u) {
					if (!g_mock.mock_o2s_doze_ro_latch)
						g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_NORMAL;
				} else if (val <= 150u) {
					g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_LBM;
				} else {
					g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_HBM;
				}
			} else if (val == 0u && g_mock.mock_mi_hwc_doze_skip && !g_mock.mock_o2s_doze_ro_latch) {
				g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_NORMAL;
			}
			pthread_mutex_unlock(&g_mock_lock);
		}
		return (long)length;
	}
	if (fd == MOCK_MI_DOZE_FD) {
		unsigned int val = 0;
		int sleep_ms = 0;
		pthread_mutex_lock(&g_mock_lock);
		sleep_ms = g_mock.mock_mi_doze_write_sleep_ms;
		pthread_mutex_unlock(&g_mock_lock);
		if (sleep_ms > 0) {
			struct timespec ts;
			ts.tv_sec = sleep_ms / 1000;
			ts.tv_nsec = (long)(sleep_ms % 1000) * 1000000L;
			(void)nanosleep(&ts, NULL);
		}
		if (sscanf(buf, "%u", &val) == 1) {
			pthread_mutex_lock(&g_mock_lock);
			if (val == 0u)
				g_mock.mock_mi_doze_reset_bl_snapshot = g_mock.backlight_hw;
			if (!g_mock.mock_mi_hwc_doze_skip ||
			    (val == 0u && !g_mock.mock_o2s_doze_ro_latch))
				g_mock.mock_mi_doze_mode = val;
			g_mock.mock_mi_doze_writes++;
			pthread_mutex_unlock(&g_mock_lock);
		}
		return (long)length;
	}
	if (fd == MOCK_MI_DISP_PARAM_FD) {
		size_t cap = sizeof(g_mock.mock_mi_disp_param_last) - 1u;
		size_t n = length < cap ? length : cap;
		pthread_mutex_lock(&g_mock_lock);
		if (g_mock.mock_mi_disp_param_errno != 0) {
			int err_save = g_mock.mock_mi_disp_param_errno;
			pthread_mutex_unlock(&g_mock_lock);
			errno = err_save;
			return -1;
		}
		memcpy(g_mock.mock_mi_disp_param_last, buf, n);
		g_mock.mock_mi_disp_param_last[n] = '\0';
		g_mock.mock_mi_disp_param_writes++;
		{
			unsigned int fid = 0u;
			unsigned int fval = 0u;
			if (sscanf(g_mock.mock_mi_disp_param_last, "%u %u", &fid, &fval) == 2) {
				if (fid == DIJUN_DISP_FEATURE_DC) {
					g_mock.mock_mi_dc_writes++;
					g_mock.mock_mi_dc_last = (int32_t)fval;
				} else if (fid == DIJUN_DISP_FEATURE_DC_BACKLIGHT) {
					g_mock.mock_mi_dc_bl_writes++;
					g_mock.mock_mi_dc_bl_last = (int32_t)fval;
				} else if (fid == DIJUN_DISP_FEATURE_GIR) {
					g_mock.mock_mi_gir_writes++;
					g_mock.mock_mi_gir_last = (int32_t)fval;
				} else if (fid == DIJUN_DISP_FEATURE_DBI) {
					g_mock.mock_mi_dbi_writes++;
					g_mock.mock_mi_dbi_last = (int32_t)fval;
				} else if (fid == DIJUN_DISP_FEATURE_APL_DIMMING) {
					g_mock.mock_mi_apl_writes++;
					g_mock.mock_mi_apl_last = (int32_t)fval;
				}
			}
		}
		pthread_mutex_unlock(&g_mock_lock);
		return (long)length;
	}
	if (fd == MOCK_DP_AUDIO_STATE_FD) {
		size_t cap = sizeof(g_mock.dp_audio_state_text) - 1u;
		size_t n = length < cap ? length : cap;
		pthread_mutex_lock(&g_mock_lock);
		memcpy(g_mock.dp_audio_state_text, buf, n);
		g_mock.dp_audio_state_text[n] = '\0';
		g_mock.dp_audio_writes++;
		pthread_mutex_unlock(&g_mock_lock);
		return (long)length;
	}
	if (fd == MOCK_LTPO_STATE_FD) {
		size_t cap = sizeof(g_mock.ltpo_phaseb_state_text) - 1u;
		size_t n = length < cap ? length : cap;
		pthread_mutex_lock(&g_mock_lock);
		memcpy(g_mock.ltpo_phaseb_state_text, buf, n);
		g_mock.ltpo_phaseb_state_text[n] = '\0';
		g_mock.ltpo_phaseb_state_writes++;
		pthread_mutex_unlock(&g_mock_lock);
		return (long)length;
	}
	if (fd == MOCK_DPU_GAMUT_STATUS_FD) {
		size_t cap = sizeof(g_mock.dpu_gamut_status_text) - 1u;
		size_t n = length < cap ? length : cap;
		pthread_mutex_lock(&g_mock_lock);
		memcpy(g_mock.dpu_gamut_status_text, buf, n);
		g_mock.dpu_gamut_status_text[n] = '\0';
		g_mock.dpu_gamut_status_writes++;
		pthread_mutex_unlock(&g_mock_lock);
		return (long)length;
	}
	if (fd == MOCK_CARD_FD) {
		errno = EINVAL;
		return -1;
	}
	return (long)write(fd, buf, length);
}

int dijun_sys_poll(struct pollfd *fds, unsigned long nfds, int timeout_ms)
{
	int saved_card_idx = -1;
	int saved_nl_idx = -1;
	int vblank_rd = -1;
	int nl_rd = -1;
	int rc;

	pthread_mutex_lock(&g_mock_lock);
	vblank_rd = g_mock.vblank_pipe_rd;
	nl_rd = g_mock.netlink_pipe_rd;
	pthread_mutex_unlock(&g_mock_lock);

	for (unsigned long i = 0; i < nfds; i++) {
		if (fds[i].fd == MOCK_CARD_FD) {
			saved_card_idx = (int)i;
			fds[i].fd = vblank_rd;
		} else if (fds[i].fd == MOCK_NETLINK_FD) {
			saved_nl_idx = (int)i;
			fds[i].fd = nl_rd;
		}
	}
	rc = poll(fds, (nfds_t)nfds, timeout_ms);
	if (saved_card_idx >= 0)
		fds[saved_card_idx].fd = MOCK_CARD_FD;
	if (saved_nl_idx >= 0)
		fds[saved_nl_idx].fd = MOCK_NETLINK_FD;
	return rc;
}

int dijun_sys_eventfd(unsigned int initval, int flags)
{
	return eventfd(initval, flags);
}

void mock_set_native_aod_disable(int present)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock.mock_native_aod_disable_present = present ? 1 : 0;
	pthread_mutex_unlock(&g_mock_lock);
}

int dijun_sys_access(const char *path, int mode)
{
	int ok = 0;
	int dis = 0;

	(void)mode;
	if (path == NULL) {
		errno = ENOENT;
		return -1;
	}
	pthread_mutex_lock(&g_mock_lock);
	ok = g_mock.backlight_present;
	dis = g_mock.mock_native_aod_disable_present;
	pthread_mutex_unlock(&g_mock_lock);
	if (dis && strcmp(path, DIJUN_NATIVE_AOD_DISABLE_PATH) == 0)
		return 0;
	if (ok &&
	    (strcmp(path, MOCK_BACKLIGHT_MAX_PATH) == 0 ||
	     strcmp(path, MOCK_BACKLIGHT_CUR_PATH) == 0))
		return 0;
	errno = ENOENT;
	return -1;
}

int dijun_sys_dup_cloexec(int fd)
{
	int dupfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);

	if (dupfd >= 0) {
		pthread_mutex_lock(&g_mock_lock);
		g_mock.dup_cloexec_calls++;
		pthread_mutex_unlock(&g_mock_lock);
	}
	return dupfd;
}

int dijun_sys_now_ms(void)
{
	int now;
	pthread_mutex_lock(&g_mock_lock);
	now = g_mock.now_ms;
	pthread_mutex_unlock(&g_mock_lock);
	return now;
}

void mock_set_now_ms(int ms)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock.now_ms = ms;
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_now_ns(uint64_t ns)
{
	__atomic_store_n(&g_mock_now_ns_override, ns, __ATOMIC_RELEASE);
	if (ns > 0ull) {
		pthread_mutex_lock(&g_mock_lock);
		g_mock.now_ms = (int)(ns / 1000000ull);
		pthread_mutex_unlock(&g_mock_lock);
	}
}

uint64_t dijun_sys_now_ns(void)
{
	uint64_t ov = __atomic_load_n(&g_mock_now_ns_override, __ATOMIC_ACQUIRE);
	struct timespec ts;

	if (ov > 0ull)
		return ov;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
	return 0ull;
}

int dijun_sys_file_age_ms(int fd, uint64_t *out_age_ms)
{
	if (out_age_ms != NULL)
		*out_age_ms = 0ull;
	if (fd == MOCK_PERF_STATUS_FD) {
		uint64_t age = 0ull;
		pthread_mutex_lock(&g_mock_lock);
		age = g_mock.perf_status_age_ms;
		pthread_mutex_unlock(&g_mock_lock);
		if (out_age_ms != NULL)
			*out_age_ms = age;
		return 0;
	}
	return -ENOENT;
}

int dijun_sys_getpid(void)
{
	return 4242;
}

int dijun_sys_getuid(void)
{
	int u;

	pthread_mutex_lock(&g_mock_lock);
	u = g_mock.mock_uid_override;
	pthread_mutex_unlock(&g_mock_lock);
	return u != 0 ? u : 2000;
}

int dijun_sys_bootanim_window_state(int *out_started, int *out_finished)
{
	int present;
	int st;
	int fin;

	pthread_mutex_lock(&g_mock_lock);
	present = g_mock.mock_bootanim_param_present;
	st = g_mock.mock_bootanim_started;
	fin = g_mock.mock_bootanim_finished;
	pthread_mutex_unlock(&g_mock_lock);
	if (out_started != NULL)
		*out_started = st;
	if (out_finished != NULL)
		*out_finished = fin;
	return present ? 0 : -ENOSYS;
}

int dijun_sys_aod_service_active(int *out_active)
{
	int present;
	int act;
	int dis;

	pthread_mutex_lock(&g_mock_lock);
	present = g_mock.mock_aod_svc_param_present;
	act = g_mock.mock_aod_svc_active;
	dis = g_mock.mock_native_aod_disable_present;
	pthread_mutex_unlock(&g_mock_lock);
	if (dis) {
		if (out_active != NULL)
			*out_active = 0;
		return 0;
	}
	if (out_active != NULL)
		*out_active = act;
	return present ? 0 : -ENOSYS;
}

int dijun_sys_unattended_mode_active(int *out_active)
{
	int present;
	int act;

	pthread_mutex_lock(&g_mock_lock);
	present = g_mock.mock_unattended_param_present;
	act = g_mock.mock_unattended_mode_active;
	pthread_mutex_unlock(&g_mock_lock);
	if (out_active != NULL)
		*out_active = act;
	return present ? 0 : -ENOSYS;
}

int dijun_sys_get_param(const char *key, const char *def, char *out_val, uint32_t out_cap)
{
	int rc = -ENOSYS;

	if (key == NULL || key[0] == '\0' || out_val == NULL || out_cap < 2u)
		return -EINVAL;
	out_val[0] = '\0';
	pthread_mutex_lock(&g_mock_lock);
	if (strcmp(key, "persist.dijun.dp_mirror_mode") == 0 &&
	    g_mock.mock_dp_mirror_param_present) {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_dp_mirror_param_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "persist.dijun.fp_theme") == 0 &&
	    g_mock.mock_fp_theme_param_present) {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_fp_theme_param_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "persist.dijun.aod.enable") == 0 &&
	    g_mock.mock_aod_enable_param_present) {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_aod_enable_param_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "persist.edc.after_oobe_customization_status") == 0 &&
	    g_mock.mock_oobe_param_present && g_mock.mock_after_oobe_cust_val[0] != '\0') {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_after_oobe_cust_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "persist.systemui.virtualTouchPadOobeStatus") == 0 &&
	    g_mock.mock_oobe_param_present && g_mock.mock_vtp_oobe_val[0] != '\0') {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_vtp_oobe_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "bootevent.bootanimation.finished") == 0 &&
	    g_mock.mock_oobe_param_present && g_mock.mock_bootanim_finished_val[0] != '\0') {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_bootanim_finished_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "bootevent.launcher.ready") == 0 &&
	    g_mock.mock_oobe_param_present && g_mock.mock_launcher_ready_val[0] != '\0') {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_launcher_ready_val);
		rc = n >= 0 ? n : 0;
	} else if (strcmp(key, "bootevent.boot.completed") == 0 &&
	    g_mock.mock_oobe_param_present && g_mock.mock_boot_completed_val[0] != '\0') {
		int n = snprintf(out_val, out_cap, "%s", g_mock.mock_boot_completed_val);
		rc = n >= 0 ? n : 0;
	} else if (def != NULL && def[0] != '\0') {
		int n = snprintf(out_val, out_cap, "%s", def);
		rc = n >= 0 ? n : 0;
	}
	pthread_mutex_unlock(&g_mock_lock);
	return rc;
}

int dijun_sys_ambient_cct_subscribe(dijun_ambient_cct_cb_fn cb, void *user)
{
	int fail_rc;

	if (cb == NULL)
		return -EINVAL;
	pthread_mutex_lock(&g_mock_lock);
	fail_rc = g_mock.mock_ambient_cct_sub_fail_rc;
	if (fail_rc != 0) {
		pthread_mutex_unlock(&g_mock_lock);
		return fail_rc;
	}
	g_mock_ambient_cct_cb = cb;
	g_mock_ambient_cct_user = user;
	g_mock.mock_ambient_cct_subscribed = 1;
	g_mock.mock_ambient_cct_sub_calls++;
	pthread_mutex_unlock(&g_mock_lock);
	return 0;
}

void dijun_sys_ambient_cct_unsubscribe(void)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock_ambient_cct_cb = NULL;
	g_mock_ambient_cct_user = NULL;
	if (g_mock.mock_ambient_cct_subscribed) {
		g_mock.mock_ambient_cct_subscribed = 0;
		g_mock.mock_ambient_cct_unsub_calls++;
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_emit_ambient_cct(uint32_t cct_kelvin, uint32_t lux, uint64_t timestamp_ns)
{
	dijun_ambient_cct_cb_fn cb;
	void *user;

	pthread_mutex_lock(&g_mock_lock);
	cb = g_mock_ambient_cct_cb;
	user = g_mock_ambient_cct_user;
	pthread_mutex_unlock(&g_mock_lock);
	if (cb != NULL)
		cb(user, cct_kelvin, lux, timestamp_ns);
}

void mock_set_boot_splash_ro(const uint8_t *data, uint32_t len)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock.mock_boot_splash_read_off = 0u;
	if (data == NULL || len == 0u || len > sizeof(g_mock.mock_boot_splash_buf)) {
		g_mock.mock_boot_splash_ro_present = 0;
		g_mock.mock_boot_splash_len = 0u;
	} else {
		g_mock.mock_boot_splash_ro_present = 1;
		g_mock.mock_boot_splash_len = len;
		memcpy(g_mock.mock_boot_splash_buf, data, len);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void mock_set_boot_splash_data(const uint8_t *data, uint32_t len)
{
	pthread_mutex_lock(&g_mock_lock);
	g_mock.mock_boot_splash_read_off = 0u;
	if (data == NULL || len == 0u || len > sizeof(g_mock.mock_boot_splash_buf)) {
		g_mock.mock_boot_splash_data_present = 0;
		g_mock.mock_boot_splash_len = 0u;
	} else {
		g_mock.mock_boot_splash_data_present = 1;
		g_mock.mock_boot_splash_len = len;
		memcpy(g_mock.mock_boot_splash_buf, data, len);
	}
	pthread_mutex_unlock(&g_mock_lock);
}

void *dijun_sys_mmap(void *addr, size_t length, int prot, int flags, int fd, long offset)
{
	(void)addr;
	(void)prot;
	(void)flags;
	(void)fd;
	(void)offset;
	pthread_mutex_lock(&g_mock_lock);
	g_mock.mmap_calls++;
	pthread_mutex_unlock(&g_mock_lock);
	return calloc(1u, length > 0u ? length : 1u);
}

int dijun_sys_munmap(void *addr, size_t length)
{
	uint32_t nz = 0u;
	uint32_t max_r = 0u;
	uint64_t fnv = 14695981039346656037ull;

	if (addr != NULL && length >= 4u) {
		const uint32_t *px = (const uint32_t *)addr;
		size_t n = length / 4u;
		size_t i;

		for (i = 0u; i < n; i++) {
			uint32_t v = px[i];
			if (v != 0u) {
				uint32_t r = (v >> 16) & 0xFFu;
				nz++;
				if (r > max_r)
					max_r = r;
			}
			fnv ^= (uint64_t)v;
			fnv *= 1099511628211ull;
		}
	}
	pthread_mutex_lock(&g_mock_lock);
	g_mock.munmap_calls++;
	g_mock.last_mmap_nonzero_u32 = nz;
	g_mock.last_mmap_max_r = max_r;
	g_mock.last_mmap_fnv1a64 = fnv;
	pthread_mutex_unlock(&g_mock_lock);
	free(addr);
	return 0;
}

/* ---------- ioctl (called under g_mock_lock except optional sleep) ---------- */

static int do_resources(struct drm_mode_card_res *res)
{
	uint32_t n_fbs;
	uint32_t n_crtcs = g_mock.use_w38_16planes_dp ? 3u : 1u;
	uint32_t n_conns = g_mock.use_w38_16planes_dp ? 2u : 1u;
	uint32_t n_encs = g_mock.use_w38_16planes_dp ? 2u : 1u;

	if (g_mock.use_os4_618_d1p && g_mock.cap_writeback_connectors_set) {
		n_conns = 4u;
		n_encs = 4u;
	}

	if (g_mock.res_ioctl_errno != 0) {
		errno = g_mock.res_ioctl_errno;
		return -1;
	}
	g_mock.res_calls++;
	n_fbs = (uint32_t)g_mock.fb_count;
	if (n_fbs > 0 && res->count_fbs >= n_fbs) {
		uint32_t *p = (uint32_t *)(uintptr_t)res->fb_id_ptr;
		if (p == NULL) {
			errno = EFAULT;
			return -1;
		}
		for (uint32_t k = 0; k < n_fbs; k++)
			p[k] = 900u + k;
	}
	res->count_fbs = n_fbs;

	if (res->count_crtcs >= n_crtcs) {
		uint32_t *p = (uint32_t *)(uintptr_t)res->crtc_id_ptr;
		if (p == NULL) {
			errno = EFAULT;
			return -1;
		}
		p[0] = 30u;
		if (n_crtcs >= 3u) {
			p[1] = 104u;
			p[2] = 175u;
		}
	}
	res->count_crtcs = n_crtcs;

	if (res->count_connectors >= n_conns) {
		uint32_t *p = (uint32_t *)(uintptr_t)res->connector_id_ptr;
		if (p == NULL) {
			errno = EFAULT;
			return -1;
		}
		p[0] = 31u;
		if (n_conns >= 2u)
			p[1] = 61u; /* DP-1 */
		if (n_conns >= 4u) {
			p[2] = 91u; /* WB-0 */
			p[3] = 93u; /* WB-1 */
		}
	}
	res->count_connectors = n_conns;

	if (res->count_encoders >= n_encs) {
		uint32_t *p = (uint32_t *)(uintptr_t)res->encoder_id_ptr;
		if (p == NULL) {
			errno = EFAULT;
			return -1;
		}
		p[0] = 32u;
		if (n_encs >= 2u)
			p[1] = 62u;
		if (n_encs >= 4u) {
			p[2] = 92u;
			p[3] = 94u;
		}
	}
	res->count_encoders = n_encs;
	res->max_width = 8192;
	res->max_height = 8192;
	return 0;
}

static uint32_t mock_props_count(void)
{
	return g_mock.conn_prop_count > 0 ? (uint32_t)g_mock.conn_prop_count : 1u;
}

static int do_wb_connector(struct drm_mode_get_connector *conn, uint32_t enc_id)
{
	uint32_t n_encs = 1u;
	uint32_t n_props = 4u;
	static const uint32_t wb_props[4] = {130u, 137u, 138u, 139u};

	conn->connection = DRM_MODE_CONNECTED;
	conn->connector_type = DRM_MODE_CONNECTOR_WRITEBACK;
	conn->encoder_id = enc_id;
	conn->mm_width = 0u;
	conn->mm_height = 0u;

	if (conn->count_encoders >= n_encs) {
		uint32_t *encs = (uint32_t *)(uintptr_t)conn->encoders_ptr;
		if (encs == NULL) {
			errno = EFAULT;
			return -1;
		}
		encs[0] = enc_id;
	}
	conn->count_encoders = n_encs;
	conn->count_modes = 0u;

	if (conn->count_props >= n_props) {
		uint32_t *pp = (uint32_t *)(uintptr_t)conn->props_ptr;
		uint64_t *pv = (uint64_t *)(uintptr_t)conn->prop_values_ptr;
		if (pp == NULL || pv == NULL) {
			errno = EFAULT;
			return -1;
		}
		for (uint32_t k = 0; k < n_props; k++) {
			pp[k] = wb_props[k];
			pv[k] = prop_value(conn->connector_id, wb_props[k]);
		}
	}
	conn->count_props = n_props;
	return 0;
}

static int do_dp_connector(struct drm_mode_get_connector *conn)
{
	int connected = (g_mock.dp_conn_status == DRM_MODE_CONNECTED);
	uint32_t n_modes = connected ? (g_mock.dp_mode_profile == 1 ? 2u : 4u) : 0u;
	uint32_t n_encs = 1u;
	uint32_t n_props = 5u;

	conn->connection = (uint32_t)g_mock.dp_conn_status;
	conn->connector_type = DRM_MODE_CONNECTOR_DisplayPort;
	conn->encoder_id = connected ? 62u : 0u;
	conn->mm_width = connected ? 600u : 0u;
	conn->mm_height = connected ? 340u : 0u;

	if (conn->count_encoders >= n_encs) {
		uint32_t *encs = (uint32_t *)(uintptr_t)conn->encoders_ptr;
		if (encs == NULL) {
			errno = EFAULT;
			return -1;
		}
		encs[0] = 62u;
	}
	conn->count_encoders = n_encs;

	if (conn->count_modes >= n_modes && n_modes > 0) {
		struct drm_mode_modeinfo *modes = (struct drm_mode_modeinfo *)(uintptr_t)conn->modes_ptr;
		if (modes == NULL) {
			errno = EFAULT;
			return -1;
		}
		memset(modes, 0, sizeof(*modes) * conn->count_modes);
		if (g_mock.dp_mode_profile == 1) {
			modes[0].hdisplay = 1920; modes[0].vdisplay = 1080; modes[0].vrefresh = 60;
			modes[0].clock = 148500; modes[0].type = DRM_MODE_TYPE_PREFERRED;
			snprintf(modes[0].name, DRM_DISPLAY_MODE_LEN, "1920x1080@60");
			modes[1].hdisplay = 2560; modes[1].vdisplay = 1440; modes[1].vrefresh = 60;
			modes[1].clock = 241500;
			snprintf(modes[1].name, DRM_DISPLAY_MODE_LEN, "2560x1440@60");
		} else {
			/* 故意把 1080p 放第 0 个并标 PREFERRED，验证 pick_dp_mode 优先选 3840x2160@60 */
			modes[0].hdisplay = 1920; modes[0].vdisplay = 1080; modes[0].vrefresh = 60;
			modes[0].clock = 148500; modes[0].type = DRM_MODE_TYPE_PREFERRED;
			snprintf(modes[0].name, DRM_DISPLAY_MODE_LEN, "1920x1080@60");
			modes[1].hdisplay = 2560; modes[1].vdisplay = 1440; modes[1].vrefresh = 60;
			modes[1].clock = 241500;
			snprintf(modes[1].name, DRM_DISPLAY_MODE_LEN, "2560x1440@60");
			modes[2].hdisplay = 3840; modes[2].vdisplay = 2160; modes[2].vrefresh = 30;
			modes[2].clock = 297000;
			snprintf(modes[2].name, DRM_DISPLAY_MODE_LEN, "3840x2160@30");
			modes[3].hdisplay = 3840; modes[3].vdisplay = 2160; modes[3].vrefresh = 60;
			modes[3].clock = 594000;
			snprintf(modes[3].name, DRM_DISPLAY_MODE_LEN, "3840x2160@60");
		}
	}
	conn->count_modes = n_modes;

	if (conn->count_props >= n_props) {
		uint32_t *pp = (uint32_t *)(uintptr_t)conn->props_ptr;
		uint64_t *pv = (uint64_t *)(uintptr_t)conn->prop_values_ptr;
		static const uint32_t dp_props[5] = {130u, 133u, 134u, 135u, 136u};

		if (pp == NULL || pv == NULL) {
			errno = EFAULT;
			return -1;
		}
		for (uint32_t k = 0; k < n_props; k++) {
			pp[k] = dp_props[k];
			pv[k] = prop_value(61u, dp_props[k]);
		}
	}
	conn->count_props = n_props;
	return 0;
}

static int do_connector(struct drm_mode_get_connector *conn)
{
	uint32_t n_modes;
	uint32_t n_encs;
	uint32_t n_props;
	uint32_t copied;
	int status;

	if (g_mock.conn_ioctl_errno != 0) {
		errno = g_mock.conn_ioctl_errno;
		return -1;
	}
	if (g_mock.use_w38_16planes_dp && conn->connector_id == 61u)
		return do_dp_connector(conn);
	if (g_mock.use_os4_618_d1p && g_mock.cap_writeback_connectors_set) {
		if (conn->connector_id == 91u)
			return do_wb_connector(conn, 92u);
		if (conn->connector_id == 93u)
			return do_wb_connector(conn, 94u);
	}

	g_mock.conn_probe_calls++;
	if (conn->connector_id != 31u) {
		errno = ENOENT;
		return -1;
	}
	if (g_mock.conn_flip_after > 0 && g_mock.conn_probe_calls <= g_mock.conn_flip_after)
		status = 0;
	else
		status = g_mock.conn_status;
	conn->connection = (uint32_t)status;
	conn->connector_type = DRM_MODE_CONNECTOR_DSI;
	conn->encoder_id = status == DRM_MODE_CONNECTED ? 32u : 0u;
	conn->mm_width = g_mock.conn_mm_width ? g_mock.conn_mm_width : 71u;
	conn->mm_height = g_mock.conn_mm_height ? g_mock.conn_mm_height : 158u;

	n_modes = (uint32_t)g_mock.conn_mode_count;
	if (g_mock.conn_grow_after > 0 && g_mock.conn_probe_calls >= g_mock.conn_grow_after)
		n_modes = (uint32_t)g_mock.conn_mode_count_after;
	n_encs = 1u;
	n_props = mock_props_count();

	if (conn->count_encoders >= n_encs && n_encs > 0) {
		uint32_t *encs = (uint32_t *)(uintptr_t)conn->encoders_ptr;
		if (encs == NULL) {
			errno = EFAULT;
			return -1;
		}
		encs[0] = 32u;
	}
	conn->count_encoders = n_encs;

	if (conn->count_modes >= n_modes && n_modes > 0) {
		struct drm_mode_modeinfo *modes = (struct drm_mode_modeinfo *)(uintptr_t)conn->modes_ptr;
		if (modes == NULL) {
			errno = EFAULT;
			return -1;
		}
		memset(modes, 0, sizeof(*modes) * conn->count_modes);
		if (g_mock.expose_o2s_10modes && n_modes >= 10u) {
			static const uint32_t k_o2s_vref[10] = {120, 60, 90, 40, 30, 24, 60, 60, 60, 120};
			static const uint16_t k_o2s_hskew[10] = {
				0u, 0u, 0u, 0u, 0u, 0u,
				24074u,
				24065u,
				40458u,
				48158u
			};
			for (uint32_t k = 0; k < 10u && k < n_modes; k++) {
				modes[k].hdisplay = 1440;
				modes[k].vdisplay = 3200;
				modes[k].vrefresh = k_o2s_vref[k];
				modes[k].hskew = k_o2s_hskew[k];
				modes[k].clock = 600000;
				modes[k].type = (k == 0) ? DRM_MODE_TYPE_PREFERRED : 0u;
				snprintf(modes[k].name, DRM_DISPLAY_MODE_LEN, "1440x3200@%u_%u",
					k_o2s_vref[k], (unsigned int)k_o2s_hskew[k]);
			}
		} else if (g_mock.expose_ltpo_modes && n_modes >= 6u) {
			static const uint32_t k_ltpo_hz[6] = {120, 120, 90, 60, 30, 24};
			for (uint32_t k = 0; k < 6u; k++) {
				modes[k].hdisplay = 1440;
				modes[k].vdisplay = 3200;
				modes[k].vrefresh = k_ltpo_hz[k];
				modes[k].clock = 600000;
				modes[k].type = (k == 0) ? DRM_MODE_TYPE_PREFERRED : 0u;
				snprintf(modes[k].name, DRM_DISPLAY_MODE_LEN, "1440x3200@%u",
					k_ltpo_hz[k]);
			}
			for (uint32_t k = 6u; k < n_modes; k++) {
				modes[k].hdisplay = 1440;
				modes[k].vdisplay = 3200;
				modes[k].vrefresh = 60;
				snprintf(modes[k].name, DRM_DISPLAY_MODE_LEN, "1440x3200@60");
			}
		} else {
			for (uint32_t k = 0; k < n_modes; k++) {
				modes[k].hdisplay = (uint16_t)(1080u + k * 10u);
				modes[k].vdisplay = (uint16_t)(2400u + k * 10u);
				modes[k].vrefresh = 120;
				modes[k].type = 0;
				snprintf(modes[k].name, DRM_DISPLAY_MODE_LEN, "%ux%u",
					modes[k].hdisplay, modes[k].vdisplay);
			}
			if (n_modes >= 2u) {
				modes[1].hdisplay = 1260;
				modes[1].vdisplay = 2800;
				modes[1].type = DRM_MODE_TYPE_PREFERRED;
				snprintf(modes[1].name, DRM_DISPLAY_MODE_LEN, "1260x2800");
			}
		}
	}
	conn->count_modes = n_modes;

	{
		int has_arrays = (conn->modes_ptr != 0 || conn->props_ptr != 0 ||
			conn->prop_values_ptr != 0 || conn->encoders_ptr != 0);
		if (has_arrays) {
			g_mock.conn_phase2_calls++;
			if (g_mock.conn_efault_always ||
				(g_mock.conn_efault_times > 0 &&
				 g_mock.conn_phase2_calls <= g_mock.conn_efault_times)) {
				errno = EFAULT;
				return -1;
			}
		}
	}

	copied = 0;
	for (uint32_t k = 0; k < n_props; k++) {
		uint32_t pid = (k == 3u) ? 134u : (130u + k);
		if (conn->count_props > copied) {
			uint32_t *pp = (uint32_t *)(uintptr_t)conn->props_ptr;
			uint64_t *pv = (uint64_t *)(uintptr_t)conn->prop_values_ptr;
			if (pp == NULL || pv == NULL) {
				errno = EFAULT;
				return -1;
			}
			pp[copied] = pid;
			pv[copied] = prop_value(31u, pid);
		}
		copied++;
	}
	conn->count_props = copied;
	return 0;
}

static int do_encoder(struct drm_mode_get_encoder *enc)
{
	if (g_mock.use_w38_16planes_dp && enc->encoder_id == 62u) {
		enc->encoder_type = 2u;
		enc->crtc_id = 104u;
		enc->possible_crtcs = 0x7u;
		return 0;
	}
	if (g_mock.use_os4_618_d1p && g_mock.cap_writeback_connectors_set &&
	    (enc->encoder_id == 92u || enc->encoder_id == 94u)) {
		enc->encoder_type = 5u;
		enc->crtc_id = 0u;
		enc->possible_crtcs = 0x7u;
		return 0;
	}
	if (enc->encoder_id != 32u) {
		errno = ENOENT;
		return -1;
	}
	enc->encoder_type = 2u;
	enc->crtc_id = 30u;
	enc->possible_crtcs = 0x1u;
	return 0;
}

static int do_plane_res(struct drm_mode_get_plane_res *res)
{
	if (g_mock.use_w38_16planes_dp) {
		uint32_t total = (uint32_t)active_w38_plane_total();
		if (res->count_planes >= total) {
			uint32_t *p = (uint32_t *)(uintptr_t)res->plane_id_ptr;
			if (p == NULL) {
				errno = EFAULT;
				return -1;
			}
			for (uint32_t i = 0; i < total; i++)
				p[i] = k_w38_plane_ids[i];
		}
		res->count_planes = total;
		return 0;
	}
	if (g_mock.use_dijun_5planes) {
		if (res->count_planes >= 5u) {
			uint32_t *p = (uint32_t *)(uintptr_t)res->plane_id_ptr;
			if (p == NULL) {
				errno = EFAULT;
				return -1;
			}
			for (int i = 0; i < 5; i++)
				p[i] = k_5plane_ids[i];
		}
		res->count_planes = 5u;
		return 0;
	}
	if (res->count_planes >= 2u) {
		uint32_t *p = (uint32_t *)(uintptr_t)res->plane_id_ptr;
		if (p == NULL) {
			errno = EFAULT;
			return -1;
		}
		p[0] = 40u;
		p[1] = 41u;
	}
	res->count_planes = 2u;
	return 0;
}

static int do_plane(struct drm_mode_get_plane *plane)
{
	uint32_t *formats;

	if (g_mock.use_os4_618_d1p) {
		static const uint32_t k_618_fmts[] = {
			DRM_FORMAT_ABGR8888, DRM_FORMAT_ARGB8888, DRM_FORMAT_XRGB8888, DRM_FORMAT_XBGR8888,
			DRM_FORMAT_RGB888, DRM_FORMAT_BGR888, DRM_FORMAT_RGB565, DRM_FORMAT_BGR565,
			DRM_FORMAT_ABGR2101010, DRM_FORMAT_ARGB2101010,
			DRM_FORMAT_NV12, DRM_FORMAT_NV21, DRM_FORMAT_P010, DRM_FORMAT_P016
		};
		const uint32_t n_fmt = (uint32_t)(sizeof(k_618_fmts) / sizeof(k_618_fmts[0]));
		int idx = find_w38_plane_idx(plane->plane_id);

		if (idx < 0) {
			errno = ENOENT;
			return -1;
		}
		plane->possible_crtcs = 0x7u;
		plane->gamma_size = 0;
		if (plane->count_format_types >= n_fmt) {
			formats = (uint32_t *)(uintptr_t)plane->format_type_ptr;
			if (formats == NULL) {
				errno = EFAULT;
				return -1;
			}
			memcpy(formats, k_618_fmts, sizeof(k_618_fmts));
		}
		plane->count_format_types = n_fmt;
		return 0;
	}

	if (g_mock.use_w38_16planes_dp) {
		int idx = find_w38_plane_idx(plane->plane_id);
		int is_vid;
		uint32_t n_fmt;

		if (idx < 0) {
			errno = ENOENT;
			return -1;
		}
		is_vid = (k_w38_plane_rch[idx] == DIJUN_RCH_V_3 || k_w38_plane_rch[idx] == DIJUN_RCH_V_1);
		n_fmt = is_vid ? 7u : 5u;
		plane->possible_crtcs = 0x7u;
		plane->gamma_size = 0;
		if (plane->count_format_types >= n_fmt) {
			formats = (uint32_t *)(uintptr_t)plane->format_type_ptr;
			if (formats == NULL) {
				errno = EFAULT;
				return -1;
			}
			formats[0] = DRM_FORMAT_ABGR8888;
			formats[1] = DRM_FORMAT_ARGB8888;
			formats[2] = DRM_FORMAT_XRGB8888;
			formats[3] = DRM_FORMAT_ABGR2101010;
			formats[4] = DRM_FORMAT_ARGB2101010;
			if (is_vid) {
				formats[5] = DRM_FORMAT_NV12;
				formats[6] = DRM_FORMAT_P010;
			}
		}
		plane->count_format_types = n_fmt;
		return 0;
	}

	if (g_mock.use_dijun_5planes) {
		int idx = find_5plane_idx(plane->plane_id);
		if (idx < 0) {
			errno = ENOENT;
			return -1;
		}
		plane->possible_crtcs = 1u;
		plane->gamma_size = 0;
		if (plane->count_format_types >= 4u) {
			formats = (uint32_t *)(uintptr_t)plane->format_type_ptr;
			if (formats == NULL) {
				errno = EFAULT;
				return -1;
			}
			formats[0] = DRM_FORMAT_ABGR8888;
			formats[1] = DRM_FORMAT_ABGR2101010;
			formats[2] = DRM_FORMAT_XRGB8888;
			formats[3] = (idx == 4) ? DRM_FORMAT_NV12 : DRM_FORMAT_ARGB8888;
		}
		plane->count_format_types = 4u;
		return 0;
	}

	if (plane->plane_id != 40u && plane->plane_id != 41u) {
		errno = ENOENT;
		return -1;
	}
	plane->possible_crtcs = 1u;
	plane->gamma_size = 0;
	if (plane->count_format_types >= 2u) {
		formats = (uint32_t *)(uintptr_t)plane->format_type_ptr;
		if (formats == NULL) {
			errno = EFAULT;
			return -1;
		}
		formats[0] = DRM_FORMAT_XRGB8888;
		formats[1] = 0x34324241u;
	}
	plane->count_format_types = 2u;
	return 0;
}

static const char *prop_name(unsigned int prop)
{
	if (prop >= 210u && prop < 210u + MOCK_W38_TOTAL_PLANES)
		return "rotation";
	switch (prop) {
	case 100: return "type";
	case 101: return "FB_ID";
	case 102: return "CRTC_ID";
	case 103: return "SRC_X";
	case 104: return "SRC_Y";
	case 105: return "SRC_W";
	case 106: return "SRC_H";
	case 107: return "CRTC_X";
	case 108: return "CRTC_Y";
	case 109: return "CRTC_W";
	case 110: return "CRTC_H";
	case 111: return "zpos";
	case 112: return "alpha";
	case 113: return "pixel blend mode";
	case 114: return "rotation";
	case 115: return "rch_id";
	case 116: return "acquire_fence_fd";
	case 117: return "plane_ext_state";
	case 118: return "sharefd";
	case 119: return "sram";
	case 120: return "ACTIVE";
	case 121: return "MODE_ID";
	case 122: return "OUT_FENCE_PTR";
	case 123: return "present_fence_ptr";
	case 124: return "DPU_CRTC_POSTPQ_MUL_MATRIX";
	case 125: return "DPU_CRTC_POSTPQ_MUL_MATRIX_EN";
	case 126: return "update_en";
	case 127: return "crtc_ext_state";
	case 128: return "DPU_CRTC_FRAME_NUMBER";
	case 130: return "CRTC_ID";
	case 131: return "power_mode";
	case 132: return "PANEL_CAPS";
	case 133: return "EDID";
	case 134: return "HDR_OUTPUT_METADATA";
	case 135: return "dp_hdr_caps";
	case 136: return "dp_hdr_metadata";
	case 137: return "WRITEBACK_FB_ID";
	case 138: return "WRITEBACK_OUT_FENCE_PTR";
	case 139: return "WRITEBACK_PIXEL_FORMATS";
	case 140: return "cmdlist_node_id";
	case 141: return "PLANE_COLOR_Y2R_EN";
	case 142: return "PLANE_COLOR_Y2R";
	case 143: return "PLANE_COLOR_SCALER_EN";
	case 144: return "PLANE_COLOR_SCALER";
	case 145: return "PLANE_COLOR_TM_EN";
	case 146: return "PLANE_COLOR_TM";
	case 147: return "DPU_CRTC_POSTPQ_COLOR_MATRIX";
	case 148: return "DPU_CRTC_POSTPQ_COLOR_MATRIX_EN";
	case 149: return "release_fence_ptr";
	case 150: return "PLANE_COLOR_LUT3D_EN";
	case 151: return "PLANE_COLOR_LUT3D";
	case 152: return "DPU_CRTC_POSTPQ_3DLUT";
	case 153: return "DPU_CRTC_POSTPQ_3DLUT_EN";
	case 154: return "DPU_CRTC_POSTPQ_USR_GAMMA";
	case 155: return "DPU_CRTC_POSTPQ_USR_GAMMA_EN";
	case 156: return "DPU_CRTC_POSTPQ_HIST";
	case 157: return "DPU_CRTC_POSTPQ_HIST_READ_MODE";
	case 158: return "rch_protected_buffer";
	case 159: return "DPU_CRTC_POSTPQ_DITHER_EN";
	default: return "";
	}
}

static int do_get_property(struct drm_mode_get_property *prop)
{
	const char *name = prop_name(prop->prop_id);

	if (name[0] == '\0') {
		errno = ENOENT;
		return -1;
	}
	snprintf(prop->name, DRM_PROP_NAME_LEN, "%s", name);
	if (prop->prop_id >= 210u && prop->prop_id < 210u + MOCK_W38_TOTAL_PLANES) {
		uint32_t p_idx = prop->prop_id - 210u;
		uint32_t mask = g_mock.mock_plane_rot_mask[p_idx];
		uint64_t shifts[8];
		uint32_t cnt = 0;

		for (uint32_t bit = 0; bit < 6u; bit++) {
			if ((mask & (1u << bit)) != 0u)
				shifts[cnt++] = bit;
		}
		prop->flags = DRM_MODE_PROP_BITMASK;
		prop->count_enum_blobs = 0;
		if (prop->values_ptr != 0 && prop->count_values > 0) {
			uint64_t *out = (uint64_t *)(uintptr_t)prop->values_ptr;
			uint32_t n = prop->count_values < cnt ? prop->count_values : cnt;
			for (uint32_t k = 0; k < n; k++)
				out[k] = shifts[k];
		}
		prop->count_values = cnt;
		return 0;
	}
	prop->flags = 0;
	prop->count_values = 0;
	prop->count_enum_blobs = 0;
	return 0;
}

static int obj_props(unsigned int object, unsigned int *ids, unsigned int *count)
{
	if (object == 30u || (g_mock.use_w38_16planes_dp && (object == 104u || object == 175u))) {
		ids[0] = 120;
		ids[1] = 121;
		ids[2] = 122;
		*count = 3;
		if (g_mock.expose_dijun_props) {
			unsigned int idx = 3u;
			ids[idx++] = 123;
			if (!g_mock.mock_omit_release_fence_prop)
				ids[idx++] = 149;
			ids[idx++] = 124;
			ids[idx++] = 125;
			ids[idx++] = 126;
			ids[idx++] = 127;
			ids[idx++] = 128;
			if (g_mock.use_os4_618_d1p) {
				ids[idx++] = 147;
				ids[idx++] = 148;
				if (!g_mock.mock_omit_post_3dlut_props) {
					ids[idx++] = 152;
					ids[idx++] = 153;
				}
				if (g_mock.expose_p2_1a_postpq_hist_gamma) {
					ids[idx++] = 154;
					ids[idx++] = 155;
					ids[idx++] = 156;
					ids[idx++] = 157;
					ids[idx++] = 159;
				}
			}
			*count = idx;
		}
		return 0;
	}
	if (object == 31u) {
		ids[0] = 130;
		*count = 1;
		if (g_mock.expose_dijun_props) {
			ids[1] = 131;
			ids[2] = 132;
			ids[3] = 134;
			*count = g_mock.use_w38_16planes_dp ? 4u : 3u;
		}
		return 0;
	}
	if (g_mock.use_w38_16planes_dp && object == 61u) {
		ids[0] = 130;
		ids[1] = 133;
		ids[2] = 134;
		ids[3] = 135;
		ids[4] = 136;
		*count = 5;
		return 0;
	}
	if (g_mock.use_os4_618_d1p && g_mock.cap_writeback_connectors_set &&
	    (object == 91u || object == 93u)) {
		ids[0] = 130;
		ids[1] = 137;
		ids[2] = 138;
		ids[3] = 139;
		*count = 4;
		return 0;
	}
	{
		int p_idx = find_any_plane_idx(object);
		if (p_idx >= 0) {
			ids[0] = 100;
			ids[1] = 101;
			ids[2] = 102;
			ids[3] = 103;
			ids[4] = 104;
			ids[5] = 105;
			ids[6] = 106;
			ids[7] = 107;
			ids[8] = 108;
			ids[9] = 109;
			ids[10] = 110;
			*count = 11;
			if (g_mock.expose_dijun_props || g_mock.use_dijun_5planes || g_mock.use_w38_16planes_dp) {
				unsigned int idx = 11u;
				ids[idx++] = 111;
				ids[idx++] = 112;
				ids[idx++] = 113;
				if (!g_mock.mock_omit_plane_rotation[p_idx]) {
					ids[idx++] = g_mock.mock_plane_rot_mask[p_idx] != 0u ?
						(210u + (unsigned int)p_idx) : 114u;
				}
				if (!g_mock.mock_omit_plane_rch_id &&
				    (!g_mock.use_os4_618_d1p || g_mock.mock_expose_open_source_rch_id))
					ids[idx++] = 115;
				ids[idx++] = 116;
				ids[idx++] = 117;
				ids[idx++] = 118;
				if (g_mock.expose_sram_prop)
					ids[idx++] = 119;
				if (g_mock.use_os4_618_d1p && !g_mock.mock_omit_plane_rch_id) {
					ids[idx++] = 140;
					ids[idx++] = 141;
					ids[idx++] = 142;
					ids[idx++] = 143;
					ids[idx++] = 144;
					ids[idx++] = 145;
					ids[idx++] = 146;
					ids[idx++] = 150;
					ids[idx++] = 151;
				}
				if (g_mock.expose_rch_protected_prop)
					ids[idx++] = 158;
				*count = idx;
			}
			return 0;
		}
	}
	errno = ENOENT;
	return -1;
}

static int do_obj_props(struct drm_mode_obj_get_properties *query)
{
	unsigned int ids[32];
	unsigned int count = 0;
	uint32_t copied = 0;

	if (obj_props(query->obj_id, ids, &count) != 0)
		return -1;
	for (unsigned int i = 0; i < count; i++) {
		if (query->count_props > copied) {
			uint32_t *pp = (uint32_t *)(uintptr_t)query->props_ptr;
			uint64_t *pv = (uint64_t *)(uintptr_t)query->prop_values_ptr;
			if (pp == NULL || pv == NULL) {
				errno = EFAULT;
				return -1;
			}
			pp[copied] = ids[i];
			pv[copied] = prop_value(query->obj_id, ids[i]);
		}
		copied++;
	}
	query->count_props = copied;
	return 0;
}

static int do_get_blob(struct drm_mode_get_blob *blob)
{
	if (g_mock.mock_hist_blob_ready && blob->blob_id != 0u &&
	    blob->blob_id == g_mock.mock_hist_blob_id) {
		if (blob->length >= sizeof(g_mock.mock_hist_blob_data) && blob->data != 0)
			memcpy((void *)(uintptr_t)blob->data, &g_mock.mock_hist_blob_data,
				sizeof(g_mock.mock_hist_blob_data));
		blob->length = (uint32_t)sizeof(g_mock.mock_hist_blob_data);
		return 0;
	}
	if (blob->blob_id == 301u && g_mock.expose_panel_caps) {
		struct dijun_dsi_panel_hdr_caps caps;
		memset(&caps, 0, sizeof(caps));
		caps.hdr_enabled = 1;
		caps.peak_brightness = 18000000u; /* 1800 nit * 10000 */
		caps.blackness_level = 50u;
		if (blob->length >= sizeof(caps) && blob->data != 0)
			memcpy((void *)(uintptr_t)blob->data, &caps, sizeof(caps));
		blob->length = sizeof(caps);
		return 0;
	}
	if (blob->blob_id == 302u && g_mock.use_w38_16planes_dp) {
		struct dijun_dp_hdr_caps_sink dc;
		memset(&dc, 0, sizeof(dc));
		dc.caps_valid = 1;
		dc.eotf_supported = DIJUN_DP_EOTF_SDR | DIJUN_DP_EOTF_PQ | DIJUN_DP_EOTF_HLG;
		dc.static_metadata_type_supported = DIJUN_DP_STATIC_METADATA_TYPE_1;
		dc.max_cll = 138u;
		dc.max_fall = 115u;
		dc.min_cll = 10u;
		dc.hdr10_plus_supported = 1;
		if (g_mock.dp_hdr_caps_sdr_only) {
			dc.eotf_supported = DIJUN_DP_EOTF_SDR;
			dc.hdr10_plus_supported = 0u;
			dc.hdr_spatial_dap_supported = 0u;
			dc.colorimetry_supported = DIJUN_DP_COLORIMETRY_BT709;
		} else {
			dc.colorimetry_supported = DIJUN_DP_COLORIMETRY_BT2020 | DIJUN_DP_COLORIMETRY_DCIP3;
		}
		dc.max_metadata_size = DIJUN_DP_MAX_METADATA_SIZE;
		if (blob->length >= sizeof(dc) && blob->data != 0)
			memcpy((void *)(uintptr_t)blob->data, &dc, sizeof(dc));
		blob->length = sizeof(dc);
		return 0;
	}
	if (blob->blob_id == 303u && g_mock.use_w38_16planes_dp) {
		uint8_t edid[256];
		int has_cea = (g_mock.dp_edid_has_cea_audio || g_mock.dp_edid_colorimetry_mode != 0) ? 1 : 0;
		uint32_t total_len = has_cea ? 256u : 128u;
		uint8_t sum = 0;

		memset(edid, 0, sizeof(edid));
		edid[1] = 0xFF; edid[2] = 0xFF; edid[3] = 0xFF;
		edid[4] = 0xFF; edid[5] = 0xFF; edid[6] = 0xFF;
		edid[8] = 0x10; edid[9] = 0xAC;
		edid[21] = 60;  edid[22] = 34;
		if (has_cea)
			edid[126] = 1u; /* 1 CEA-861 extension block */
		for (int i = 0; i < 127; i++)
			sum = (uint8_t)(sum + edid[i]);
		edid[127] = (uint8_t)(0x100u - sum);

		if (has_cea) {
			uint8_t *cea = edid + 128;
			uint8_t csum = 0;
			uint32_t pos = 4u;

			cea[0] = 0x02u; /* CEA-861 Tag */
			cea[1] = 0x03u; /* Revision 3 */
			cea[3] = 0x00u;
			if (g_mock.dp_edid_has_cea_audio) {
				cea[3] |= 0x40u; /* Basic Audio supported */
				cea[pos++] = (uint8_t)((1u << 5) | 6u); /* Audio Data Block, 2 SADs = 6 bytes */
				cea[pos++] = 0x09u; cea[pos++] = 0x07u; cea[pos++] = 0x07u;
				cea[pos++] = 0x15u; cea[pos++] = 0x04u; cea[pos++] = 0x50u;
			}
			if (g_mock.dp_edid_colorimetry_mode == 1) {
				cea[3] |= 0x30u; /* YCbCr 4:4:4 + 4:2:2 */
				/* Extended Tag 7, len=3, ext_tag=0x05 (Colorimetry DB): BT2020_RGB|YCC + DCI-P3 */
				cea[pos++] = (uint8_t)((7u << 5) | 3u);
				cea[pos++] = 0x05u;
				cea[pos++] = 0xE2u; /* BT2020_RGB | BT2020_YCC | BT2020_cYCC | xvYCC709 */
				cea[pos++] = 0x80u; /* DCI-P3 */
			}
			cea[2] = (uint8_t)pos;
			for (int i = 0; i < 127; i++)
				csum = (uint8_t)(csum + cea[i]);
			cea[127] = (uint8_t)(0x100u - csum);
		}
		if (blob->length >= total_len && blob->data != 0)
			memcpy((void *)(uintptr_t)blob->data, edid, total_len);
		blob->length = total_len;
		return 0;
	}
	if (blob->blob_id == 304u && g_mock.use_os4_618_d1p) {
		static const uint32_t wb_fmts[] = {
			DRM_FORMAT_ABGR8888, DRM_FORMAT_XRGB8888, DRM_FORMAT_ABGR2101010,
			DRM_FORMAT_NV12, DRM_FORMAT_P010
		};
		if (blob->length >= sizeof(wb_fmts) && blob->data != 0)
			memcpy((void *)(uintptr_t)blob->data, wb_fmts, sizeof(wb_fmts));
		blob->length = sizeof(wb_fmts);
		return 0;
	}
	errno = ENOENT;
	return -1;
}

static int fb_fmt_is_yuv(uint32_t fmt)
{
	return fmt == DRM_FORMAT_NV12 || fmt == DRM_FORMAT_NV21 ||
		fmt == DRM_FORMAT_P010 || fmt == DRM_FORMAT_P016;
}

static int do_atomic(struct drm_mode_atomic *atomic, int *out_sleep_ms)
{
	const uint32_t *objs = (const uint32_t *)(uintptr_t)atomic->objs_ptr;
	const uint32_t *counts = (const uint32_t *)(uintptr_t)atomic->count_props_ptr;
	const uint32_t *props = (const uint32_t *)(uintptr_t)atomic->props_ptr;
	const uint64_t *values = (const uint64_t *)(uintptr_t)atomic->prop_values_ptr;
	const int is_test = (atomic->flags & DRM_MODE_ATOMIC_TEST_ONLY) != 0;
	const int is_nonblock = (atomic->flags & DRM_MODE_ATOMIC_NONBLOCK) != 0;
	struct mock_commit *record;
	unsigned int index = 0;
	unsigned int i;
	unsigned int j;

	*out_sleep_ms = 0;
	g_mock.atomic_attempts++;
	if (is_nonblock && (atomic->flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	    !g_mock.allow_seamless_vrr_nonblock) {
		g_mock.nonblock_allow_modeset_einvals++;
		errno = EINVAL;
		return -1;
	}
	if (is_test) {
		g_mock.test_only_calls++;
		if (g_mock.atomic_test_only_errno != 0) {
			errno = g_mock.atomic_test_only_errno;
			return -1;
		}
	}
	if (is_nonblock && !is_test) {
		g_mock.nonblock_atomic_calls++;
		if ((atomic->flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u)
			g_mock.nonblock_allow_modeset_calls++;
		if (g_mock.nonblock_atomic_errno != 0) {
			int inj_err = g_mock.nonblock_atomic_errno;
			if (g_mock.nonblock_atomic_errno_times > 0) {
				g_mock.nonblock_atomic_errno_times--;
				if (g_mock.nonblock_atomic_errno_times == 0)
					g_mock.nonblock_atomic_errno = 0;
			}
			g_mock.now_ms += g_mock.nonblock_atomic_advance_ms;
			errno = inj_err;
			return -1;
		}
	}
	if (g_mock.atomic_fail_from > 0 &&
		(int)g_mock.atomic_attempts >= g_mock.atomic_fail_from) {
		errno = EINVAL;
		return -1;
	}

	record = is_test ? &g_mock.last_test_commit :
		&g_mock.commits[g_mock.commit_count % MOCK_MAX_COMMITS];
	memset(record, 0, sizeof(*record));
	for (i = 0; i < MOCK_MAX_PLANES; i++) {
		record->plane_acquire_fences[i] = -1;
		record->plane_sharefds[i] = -2;
	}
	record->flags = atomic->flags;
	record->objs = atomic->count_objs;
	record->props = 0;

	{
		uint32_t next_active[3];
		uint32_t next_mode_blob[3];
		int crtc_touched[3] = {0, 0, 0};
		int power_mode_seen = 0;
		uint32_t plane_zpos_mask[3] = {0u, 0u, 0u};
		uint16_t commit_rch_mask[3] = {0u, 0u, 0u};
		int commit_has_planes_for_crtc[3] = {0, 0, 0};
		int32_t *pending_fence_out[3] = {NULL, NULL, NULL};
		int32_t *pending_release_fence_out[3] = {NULL, NULL, NULL};
		int32_t *pending_wb_fence_out = NULL;

		memcpy(next_active, g_mock.crtc_active_state, sizeof(next_active));
		memcpy(next_mode_blob, g_mock.crtc_mode_blob_state, sizeof(next_mode_blob));

		for (i = 0; i < atomic->count_objs; i++) {
			uint32_t obj = objs[i];
			int p_slot = -1;
			int c_slot = -1;
			int is_wb_conn = (obj == 91u || obj == 93u);
			unsigned int obj_fb = 0u;
			unsigned int obj_crtc = 0u;
			int obj_zpos_seen = 0;
			unsigned int obj_zpos = 0u;

			if (obj == 30u || obj == 104u || obj == 175u) {
				record->crtc_obj = obj;
				c_slot = (obj == 104u) ? 1 : (obj == 175u ? 2 : 0);
			} else if (obj == 31u || obj == 61u) {
				record->conn_obj = obj;
			} else if (is_wb_conn) {
				record->wb_conn_obj = obj;
				if (record->conn_obj == 0u)
					record->conn_obj = obj;
			} else if (find_any_plane_idx(obj) >= 0) {
				if (record->plane_count < MOCK_MAX_PLANES) {
					p_slot = (int)record->plane_count++;
					record->plane_ids[p_slot] = obj;
				}
			}

			for (j = 0; j < counts[i]; j++, index++) {
				uint64_t value = values[index];
				uint32_t pid = props[index];

				record->props++;
				if (pid == 120) {
					record->active = (unsigned int)value;
					if (c_slot >= 0) {
						next_active[c_slot] = (uint32_t)value;
						crtc_touched[c_slot] = 1;
					}
				} else if (pid == 121) {
					record->mode_id = (unsigned int)value;
					if (c_slot >= 0) {
						crtc_touched[c_slot] = 1;
						if (value == 0ull) {
							next_mode_blob[c_slot] = 0u;
						} else if (value < MOCK_MAX_TRACKED_BLOBS &&
							   g_mock.blob_state[value] == 1u) {
							next_mode_blob[c_slot] = (uint32_t)value;
						} else {
							next_mode_blob[c_slot] = 0u;
							g_mock.stale_mode_blob_einvals++;
						}
					}
				} else if ((pid == 122 || pid == 123) && value != 0) {
					record->present_fence_ptr_seen = 1;
					if (c_slot >= 0)
						pending_fence_out[c_slot] = (int32_t *)(uintptr_t)value;
					else
						pending_fence_out[0] = (int32_t *)(uintptr_t)value;
				} else if (pid == 149 && value != 0) {
					record->release_fence_ptr_seen = 1;
					if (c_slot >= 0)
						pending_release_fence_out[c_slot] = (int32_t *)(uintptr_t)value;
					else
						pending_release_fence_out[0] = (int32_t *)(uintptr_t)value;
				} else if (pid == 124) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->mul_matrix_blob = (unsigned int)value;
				} else if (pid == 125)
					record->mul_matrix_enable = (unsigned int)value;
				else if (pid == 147) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->color_matrix_blob = (unsigned int)value;
				} else if (pid == 148)
					record->color_matrix_enable = (unsigned int)value;
				else if (pid == 152) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->post_3dlut_blob = (unsigned int)value;
				} else if (pid == 153) {
					record->post_3dlut_en_seen = 1;
					record->post_3dlut_enable = (unsigned int)value;
				} else if (pid == 154) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->post_gamma_blob = (unsigned int)value;
				} else if (pid == 155) {
					record->post_gamma_en_seen = 1;
					record->post_gamma_enable = (unsigned int)value;
				} else if (pid == 156) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->post_hist_blob = (unsigned int)value;
				} else if (pid == 157) {
					record->post_hist_read_mode_seen = 1;
					record->post_hist_read_mode = (unsigned int)value;
				} else if (pid == 159) {
					record->post_dither_en_seen = 1;
					record->post_dither_enable = (unsigned int)value;
				} else if (pid == 126) {
					if (value > 1ull) {
						errno = ERANGE;
						return -1;
					}
					record->update_en_seen = 1;
					record->update_en = (unsigned int)value;
				} else if (pid == 127) {
					if (value == 0) {
						errno = EFAULT;
						return -1;
					}
					memcpy(record->crtc_ext_bytes, (const void *)(uintptr_t)value,
						sizeof(record->crtc_ext_bytes));
					record->crtc_ext_seen = 1;
				} else if (pid == 128) {
					record->frame_no_seen = 1;
					record->frame_no = value;
				} else if (pid == 130) {
					if (is_wb_conn)
						record->wb_crtc_id = (unsigned int)value;
					else
						record->conn_crtc = (unsigned int)value;
				} else if (pid == 131) {
					record->power_mode = (unsigned int)value;
					power_mode_seen = 1;
				} else if (pid == 134) {
					record->hdr_output_blob_seen = 1;
					record->hdr_output_blob_id = (unsigned int)value;
				} else if (pid == 136) {
					if (value == 0) {
						errno = EFAULT;
						return -1;
					}
					memcpy(&record->dp_hdr_meta, (const void *)(uintptr_t)value,
						sizeof(record->dp_hdr_meta));
					record->dp_hdr_meta_seen = 1;
					if (record->dp_hdr_meta.buffer != NULL) {
						if (record->dp_hdr_meta.type == DIJUN_DP_METADATA_STATIC &&
						    record->dp_hdr_meta.size >= sizeof(record->dp_static_hdr)) {
							memcpy(&record->dp_static_hdr, record->dp_hdr_meta.buffer,
								sizeof(record->dp_static_hdr));
						} else if (record->dp_hdr_meta.type == DIJUN_DP_METADATA_DYNAMIC_HDR10_PLUS &&
							   record->dp_hdr_meta.size >= sizeof(record->dp_dyn_hdr)) {
							memcpy(&record->dp_dyn_hdr, record->dp_hdr_meta.buffer,
								sizeof(record->dp_dyn_hdr));
						}
					}
				} else if (pid == 137) {
					record->wb_fb_id = (unsigned int)value;
				} else if (pid == 138 && value != 0) {
					record->wb_out_fence_seen = 1;
					pending_wb_fence_out = (int32_t *)(uintptr_t)value;
				} else if (pid == 101) {
					record->plane_fb = (unsigned int)value;
					obj_fb = (unsigned int)value;
					if (p_slot >= 0)
						record->plane_fbs[p_slot] = (unsigned int)value;
				} else if (pid == 102) {
					record->plane_crtc = (unsigned int)value;
					obj_crtc = (unsigned int)value;
				} else if (pid == 103 && p_slot >= 0)
					record->plane_src_x[p_slot] = (uint32_t)(value >> 16);
				else if (pid == 104 && p_slot >= 0)
					record->plane_src_y[p_slot] = (uint32_t)(value >> 16);
				else if (pid == 105) {
					record->src_w = (unsigned int)value;
					if (p_slot >= 0)
						record->plane_src_w[p_slot] = (uint32_t)(value >> 16);
				} else if (pid == 106 && p_slot >= 0)
					record->plane_src_h[p_slot] = (uint32_t)(value >> 16);
				else if (pid == 107 && p_slot >= 0)
					record->plane_dst_x[p_slot] = (int32_t)(uint32_t)value;
				else if (pid == 108 && p_slot >= 0)
					record->plane_dst_y[p_slot] = (int32_t)(uint32_t)value;
				else if (pid == 109) {
					record->crtc_w = (unsigned int)value;
					if (p_slot >= 0)
						record->plane_dst_w[p_slot] = (uint32_t)value;
				} else if (pid == 110 && p_slot >= 0)
					record->plane_dst_h[p_slot] = (uint32_t)value;
				else if (pid == 111 && p_slot >= 0) {
					record->plane_zpos[p_slot] = (unsigned int)value;
					obj_zpos_seen = 1;
					obj_zpos = (unsigned int)value;
				} else if (pid == 112 && p_slot >= 0) {
					record->plane_alpha_seen[p_slot] = 1;
					record->plane_alpha[p_slot] = (unsigned int)value;
				} else if (pid == 113 && p_slot >= 0) {
					record->plane_blend_mode_seen[p_slot] = 1;
					record->plane_blend_mode[p_slot] = (unsigned int)value;
				} else if ((pid == 114 ||
					  (pid >= 210 && pid < 210 + MOCK_W38_TOTAL_PLANES)) &&
					 p_slot >= 0)
					record->plane_rotations[p_slot] = (unsigned int)value;
				else if (pid == 115 && p_slot >= 0) {
					record->plane_rch_id_seen[p_slot] = 1;
					record->plane_rch_id_val[p_slot] = (uint32_t)value;
				} else if (pid == 116 && p_slot >= 0) {
					int64_t sfd = (int64_t)value;
					if (sfd < -1 || sfd > 0x7fffffffll) {
						errno = ERANGE;
						return -1;
					}
					record->plane_acquire_fences[p_slot] = (int32_t)sfd;
				} else if (pid == 117 && p_slot >= 0) {
					if (value == 0) {
						errno = EFAULT;
						return -1;
					}
					memcpy(record->plane_ext_bytes[p_slot],
						(const void *)(uintptr_t)value,
						sizeof(record->plane_ext_bytes[p_slot]));
					record->plane_ext_seen[p_slot] = 1;
				} else if (pid == 118 && p_slot >= 0) {
					int64_t sfd = (int64_t)value;
					if (sfd < -1 || sfd > 0x7fffffffll) {
						errno = ERANGE;
						return -1;
					}
					record->plane_sharefd_seen[p_slot] = 1;
					record->plane_sharefds[p_slot] = (int32_t)sfd;
				} else if (pid == 119 && p_slot >= 0) {
					if (value == 0) {
						errno = EFAULT;
						return -1;
					}
					memcpy(&record->plane_sram[p_slot],
						(const void *)(uintptr_t)value,
						sizeof(record->plane_sram[p_slot]));
					record->plane_sram_seen[p_slot] = 1;
				} else if (pid == 140 && p_slot >= 0) {
					record->plane_cmdlist_seen[p_slot] = 1;
					record->plane_cmdlist_rch[p_slot] = (uint32_t)(value >> 32);
				} else if (pid == 141 && p_slot >= 0)
					record->plane_y2r_en[p_slot] = (unsigned int)value;
				else if (pid == 142 && p_slot >= 0) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->plane_y2r_blob[p_slot] = (unsigned int)value;
				} else if (pid == 143 && p_slot >= 0)
					record->plane_scaler_en[p_slot] = (unsigned int)value;
				else if (pid == 144 && p_slot >= 0) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->plane_scaler_blob[p_slot] = (unsigned int)value;
				} else if (pid == 145 && p_slot >= 0)
					record->plane_tm_en[p_slot] = (unsigned int)value;
				else if (pid == 146 && p_slot >= 0) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->plane_tm_blob[p_slot] = (unsigned int)value;
				} else if (pid == 150 && p_slot >= 0)
					record->plane_lut3d_en[p_slot] = (unsigned int)value;
				else if (pid == 151 && p_slot >= 0) {
					if (value == 0ull) {
						g_mock.zero_blob_einvals++;
						errno = EINVAL;
						return -1;
					}
					record->plane_lut3d_blob[p_slot] = (unsigned int)value;
				} else if (pid == 158 && p_slot >= 0) {
					record->plane_protected_seen[p_slot] = 1;
					record->plane_protected_val[p_slot] = value;
				}
			}

			if (p_slot >= 0 && obj_fb != 0u &&
			    (g_mock.expose_dijun_props || g_mock.use_dijun_5planes ||
			     g_mock.use_w38_16planes_dp)) {
				int pc = (obj_crtc == 104u) ? 1 : (obj_crtc == 175u ? 2 : 0);
				commit_has_planes_for_crtc[pc] = 1;
				if (obj_zpos_seen) {
					if (obj_zpos >= 16u ||
					    (plane_zpos_mask[pc] & (1u << obj_zpos)) != 0u) {
						g_mock.zpos_einvals++;
						errno = EINVAL;
						return -1;
					}
					plane_zpos_mask[pc] |= (1u << obj_zpos);
				}
				/* OS4 6.18 / 开源 6.18.32-4k 10-RCH 池与 0x18a Video RCH 能力校验 */
				if (g_mock.use_os4_618_d1p &&
				    (g_mock.mock_expose_open_source_rch_id ||
				     record->plane_cmdlist_seen[p_slot])) {
					uint32_t rch = g_mock.mock_expose_open_source_rch_id ?
						(record->plane_rch_id_seen[p_slot] ?
							record->plane_rch_id_val[p_slot] :
							prop_value(obj, 115u)) :
						record->plane_cmdlist_rch[p_slot];
					uint32_t fb_fmt = (obj_fb < MOCK_MAX_TRACKED_FBS) ?
						g_mock.fb_formats[obj_fb] : 0u;
					int rot90 = (record->plane_rotations[p_slot] &
						(DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u;
					uint32_t eff_sw = rot90 ? record->plane_src_h[p_slot] :
						record->plane_src_w[p_slot];
					uint32_t eff_sh = rot90 ? record->plane_src_w[p_slot] :
						record->plane_src_h[p_slot];
					int scaled = (eff_sw > 0u && record->plane_dst_w[p_slot] > 0u &&
						(eff_sw != record->plane_dst_w[p_slot] ||
						 eff_sh != record->plane_dst_h[p_slot]));

					if (rch >= DIJUN_RCH_COUNT ||
					    (commit_rch_mask[pc] & (1u << rch)) != 0u) {
						g_mock.rch_collision_einvals++;
						errno = EBUSY;
						return -1;
					}
					for (int oc = 0; oc < 3; oc++) {
						if (oc != pc && g_mock.crtc_active_state[oc] != 0u &&
						    (g_mock.active_crtc_rch_mask[oc] & (1u << rch)) != 0u) {
							g_mock.rch_collision_einvals++;
							errno = EBUSY;
							return -1;
						}
					}
					if ((fb_fmt_is_yuv(fb_fmt) || rot90 || scaled) &&
					    ((DIJUN_DPU_VIDEO_RCH_MASK >> rch) & 1u) == 0u) {
						g_mock.rch_cap_einvals++;
						errno = EINVAL;
						return -1;
					}
					/* 复刻内核 dpu_plane.c:187-190: RCH_V_0 (1) 缩放输入宽度上限 3000px */
					if (scaled && rch == DIJUN_RCH_V_0 && eff_sw > 3000u) {
						g_mock.rch_cap_einvals++;
						errno = EINVAL;
						return -1;
					}
					commit_rch_mask[pc] |= (uint16_t)(1u << rch);
				}
			}
		}

		/* 复刻 OS4 xring-drm.ko MIXER_PRIMARY 互斥门禁 */
		if (g_mock.use_w38_16planes_dp && record->crtc_obj == 104u &&
		    next_active[1] != 0u && g_mock.crtc_active_state[0] != 0u) {
			struct dijun_dpu_crtc_ext_state_618 ext;

			memset(&ext, 0, sizeof(ext));
			if (record->crtc_ext_seen)
				memcpy(&ext, record->crtc_ext_bytes, sizeof(ext));
			if (!record->crtc_ext_seen ||
			    ext.mixer_type == DPU_CRTC_NONE ||
			    ext.mixer_type == DPU_CRTC_PRIMARY) {
				errno = EBUSY;
				return -1;
			}
		}

		/* 复刻 OS4 6.18 CRTC-2 (175u) WB1 离线合成门禁: mixer_type==3 && wb_id==1 */
		if (g_mock.use_os4_618_d1p && record->crtc_obj == 175u && next_active[2] != 0u) {
			struct dijun_dpu_crtc_ext_state_618 ext2;

			memset(&ext2, 0, sizeof(ext2));
			if (record->crtc_ext_seen)
				memcpy(&ext2, record->crtc_ext_bytes, sizeof(ext2));
			if (!record->crtc_ext_seen ||
			    ext2.mixer_type != DPU_CRTC_THIRD ||
			    ext2.wb_reserve_info.wb_id != 1) {
				errno = EINVAL;
				return -1;
			}
		}

		for (i = 0; i < 3u; i++) {
			if (crtc_touched[i] && next_active[i] != 0u && next_mode_blob[i] == 0u) {
				errno = EINVAL;
				return -1;
			}
		}

		for (i = 0; i < 3u; i++) {
			if (crtc_touched[i] && (atomic->flags & DRM_MODE_ATOMIC_ALLOW_MODESET) == 0u) {
				uint32_t cur_mb = g_mock.crtc_mode_blob_state[i];
				int cur_mb_live = (cur_mb > 0u && cur_mb < MOCK_MAX_TRACKED_BLOBS &&
					g_mock.blob_state[cur_mb] == 1u);
				int active_changed = (cur_mb_live &&
					next_active[i] != g_mock.crtc_active_state[i]);
				int mode_changed = (cur_mb_live && next_mode_blob[i] != cur_mb);
				if (active_changed || mode_changed) {
					g_mock.mode_without_modeset_einvals++;
					errno = EINVAL;
					return -1;
				}
			}
		}

		if (!is_test && !is_nonblock && (atomic->flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
		    record->crtc_obj == 30u && record->active == 1u && record->power_mode == 0u &&
		    g_mock.crtc_active_state[0] == 1u &&
		    g_mock.backlight_present && g_mock.backlight_hw == 0u) {
			g_mock.sync_modeset_at_bri0_or_off++;
		}

		if (!is_test && (atomic->flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
		    record->active == 1u && record->power_mode == 0u &&
		    record->plane_count == 0u &&
		    (g_mock.expose_dijun_props || g_mock.use_dijun_5planes ||
		     g_mock.use_w38_16planes_dp)) {
			g_mock.bare_modeset_without_planes++;
		}

		if (!is_test) {
			memcpy(g_mock.crtc_active_state, next_active, sizeof(next_active));
			memcpy(g_mock.crtc_mode_blob_state, next_mode_blob, sizeof(next_mode_blob));
			if (!power_mode_seen && (record->conn_obj == 31u || record->crtc_obj == 30u))
				record->power_mode = (unsigned int)g_mock.last_dsi_power_mode;
			if (crtc_touched[0]) {
				g_mock.primary_panel_powered_off =
					(next_active[0] == 0u &&
					 record->power_mode != DPU_POWER_MODE_DOZE_SUSPEND) ? 1 : 0;
			}
			if (power_mode_seen && (record->conn_obj == 31u || record->crtc_obj == 30u))
				g_mock.last_dsi_power_mode = (int)record->power_mode;
			if (crtc_touched[0] && next_mode_blob[0] > 0u &&
			    next_mode_blob[0] < MOCK_MAX_TRACKED_BLOBS &&
			    g_mock.blob_is_mode[next_mode_blob[0]]) {
				uint16_t hs = g_mock.blob_mode_hskew[next_mode_blob[0]];
				g_mock.last_dsi_mode_hskew = hs;
				if (is_nonblock && g_mock.nonblock_hskew_history_count < 64u)
					g_mock.nonblock_hskew_history[g_mock.nonblock_hskew_history_count++] = hs;
			}
			for (i = 0; i < 3u; i++) {
				if (crtc_touched[i] && next_active[i] == 0u)
					g_mock.active_crtc_rch_mask[i] = 0u;
				else if (commit_has_planes_for_crtc[i])
					g_mock.active_crtc_rch_mask[i] = (i == 2u) ? 0u : commit_rch_mask[i];
				if (pending_fence_out[i] != NULL) {
					if (g_mock.present_fence_make_real_pipe) {
						int efd = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
						*pending_fence_out[i] = efd;
					} else {
						*pending_fence_out[i] = g_mock.mock_present_fence_fd;
					}
				}
				if (pending_release_fence_out[i] != NULL) {
					if (g_mock.present_fence_make_real_pipe) {
						int efd = eventfd(2, EFD_NONBLOCK | EFD_CLOEXEC);
						*pending_release_fence_out[i] = efd;
					} else {
						*pending_release_fence_out[i] = g_mock.mock_release_fence_fd;
					}
				}
			}
			if (pending_wb_fence_out != NULL) {
				if (g_mock.present_fence_make_real_pipe)
					*pending_wb_fence_out = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
				else
					*pending_wb_fence_out = g_mock.mock_present_fence_fd;
			}
			if (record->crtc_obj == 175u || record->conn_obj == 93u)
				g_mock.last_wb_commit = *record;
			else if (record->crtc_obj == 104u || record->conn_obj == 61u) {
				g_mock.last_dp_commit = *record;
				g_mock.dp_commit_count++;
			} else
				g_mock.last_dsi_commit = *record;
			g_mock.commit_count++;
		}
	}
	if (is_nonblock && !is_test) {
		g_mock.now_ms += g_mock.nonblock_atomic_advance_ms;
		*out_sleep_ms = g_mock.nonblock_atomic_sleep_ms > 0 ?
			g_mock.nonblock_atomic_sleep_ms : g_mock.atomic_sleep_ms;
	} else {
		g_mock.now_ms += g_mock.atomic_advance_ms;
		*out_sleep_ms = g_mock.atomic_sleep_ms;
	}
	return 0;
}

int dijun_sys_ioctl(int fd, unsigned long request, void *arg)
{
	int rc = 0;
	int saved_err = 0;
	int sleep_ms = 0;
	int clear_modeset_after_sleep = 0;
	int emit_vblank_now = 0;
	uint64_t vblank_seq_now = 0;
	uint64_t vblank_udata_now = 0;

	pthread_mutex_lock(&g_mock_lock);

	if (request == 0x40086200ul) { /* DMA_BUF_IOCTL_SYNC */
		g_mock.dma_buf_sync_calls++;
		if (arg != NULL)
			memcpy(&g_mock.last_dma_buf_sync_flags, arg, sizeof(uint64_t));
		pthread_mutex_unlock(&g_mock_lock);
		return 0;
	}

	if (fd == MOCK_MI_DISP_FEAT_FD) {
		if (request == DIJUN_MI_DISP_IOCTL_SET_FEATURE) {
			const struct dijun_mi_disp_feature_req *req =
				(const struct dijun_mi_disp_feature_req *)arg;
			if (req == NULL) {
				saved_err = EFAULT;
				rc = -1;
			} else if (g_mock.mi_disp_feat_errno != 0) {
				g_mock.mi_disp_feat_calls++;
				saved_err = g_mock.mi_disp_feat_errno;
				rc = -1;
			} else {
				g_mock.mi_disp_feat_calls++;
				g_mock.last_mi_disp_id = req->base.disp_id;
				g_mock.last_mi_feat_id = req->feature_id;
				g_mock.last_mi_feat_val = req->feature_val;
				if (req->feature_id == DIJUN_DISP_FEATURE_PEAK_HDR_MODE) {
					g_mock.peak_hdr_ioctl_calls++;
					g_mock.peak_hdr_cur_val = req->feature_val;
					if (req->feature_val != 0 &&
					    g_mock.backlight_present &&
					    g_mock.backlight_hw == 0u) {
						g_mock.peak_hdr_violation_on_bri0++;
					}
				} else if (req->feature_id == DIJUN_DISP_FEATURE_SPATIAL_DAP_STATUS) {
					g_mock.spatial_dap_status_ioctl_calls++;
					g_mock.spatial_dap_status_cur_val = req->feature_val;
					if (req->feature_val != 0 &&
					    g_mock.backlight_present &&
					    g_mock.backlight_hw == 0u) {
						g_mock.spatial_dap_status_violation_on_bri0++;
					}
				} else if (req->feature_id == DIJUN_DISP_FEATURE_DC) {
					g_mock.mock_mi_dc_writes++;
					g_mock.mock_mi_dc_last = req->feature_val;
				} else if (req->feature_id == DIJUN_DISP_FEATURE_DC_BACKLIGHT) {
					g_mock.mock_mi_dc_bl_writes++;
					g_mock.mock_mi_dc_bl_last = req->feature_val;
				} else if (req->feature_id == DIJUN_DISP_FEATURE_GIR) {
					g_mock.mock_mi_gir_writes++;
					g_mock.mock_mi_gir_last = req->feature_val;
				} else if (req->feature_id == DIJUN_DISP_FEATURE_DBI) {
					g_mock.mock_mi_dbi_writes++;
					g_mock.mock_mi_dbi_last = req->feature_val;
				} else if (req->feature_id == DIJUN_DISP_FEATURE_APL_DIMMING) {
					g_mock.mock_mi_apl_writes++;
					g_mock.mock_mi_apl_last = req->feature_val;
				}
			}
		} else {
			saved_err = ENOTTY;
			rc = -1;
		}
		pthread_mutex_unlock(&g_mock_lock);
		if (rc != 0)
			errno = saved_err;
		return rc;
	}

	switch (request) {
	case DRM_IOCTL_GET_CAP: {
		struct drm_get_cap *cap = (struct drm_get_cap *)arg;
		cap->value = (cap->capability == DRM_CAP_CRTC_IN_VBLANK_EVENT &&
			g_mock.expose_dijun_props) ? 1ull : 0ull;
		break;
	}
	case DRM_IOCTL_SET_CLIENT_CAP: {
		struct drm_set_client_cap *sc = (struct drm_set_client_cap *)arg;
		if (sc != NULL) {
			if (sc->capability == DRM_CLIENT_CAP_UNIVERSAL_PLANES)
				g_mock.cap_universal_planes_set = (int)sc->value;
			else if (sc->capability == DRM_CLIENT_CAP_ATOMIC)
				g_mock.cap_atomic_set = (int)sc->value;
			else if (sc->capability == DRM_CLIENT_CAP_WRITEBACK_CONNECTORS)
				g_mock.cap_writeback_connectors_set = (int)sc->value;
		}
		break;
	}
	case DRM_IOCTL_SET_MASTER:
	case DRM_IOCTL_DROP_MASTER:
		break;
	case DRM_IOCTL_MODE_GETRESOURCES:
		rc = do_resources((struct drm_mode_card_res *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_GETCONNECTOR:
		rc = do_connector((struct drm_mode_get_connector *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_GETENCODER:
		rc = do_encoder((struct drm_mode_get_encoder *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_GETPLANERESOURCES:
		rc = do_plane_res((struct drm_mode_get_plane_res *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_GETPLANE:
		rc = do_plane((struct drm_mode_get_plane *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_GETPROPERTY:
		rc = do_get_property((struct drm_mode_get_property *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_GETPROPBLOB:
		rc = do_get_blob((struct drm_mode_get_blob *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_OBJ_GETPROPERTIES:
		rc = do_obj_props((struct drm_mode_obj_get_properties *)arg);
		saved_err = errno;
		break;
	case DRM_IOCTL_MODE_CREATEPROPBLOB: {
		struct drm_mode_create_blob *blob = (struct drm_mode_create_blob *)arg;
		g_mock.blob_calls++;
		g_mock.live_blob_count++;
		blob->blob_id = 200u + ((unsigned int)g_mock.blob_calls % 16000u);
		if (blob->blob_id < MOCK_MAX_TRACKED_BLOBS) {
			g_mock.blob_state[blob->blob_id] = 1u;
			g_mock.blob_is_mode[blob->blob_id] = 0u;
			if (blob->data != 0 && blob->length == sizeof(struct drm_mode_modeinfo)) {
				struct drm_mode_modeinfo mi;
				memcpy(&mi, (const void *)(uintptr_t)blob->data, sizeof(mi));
				g_mock.blob_is_mode[blob->blob_id] = 1u;
				g_mock.blob_mode_hskew[blob->blob_id] = mi.hskew;
				g_mock.blob_mode_w[blob->blob_id] = mi.hdisplay;
				g_mock.blob_mode_h[blob->blob_id] = mi.vdisplay;
			}
		}
		if (blob->data != 0 && blob->length == sizeof(struct hdr_output_metadata)) {
			memcpy(&g_mock.last_hdr_blob_data, (const void *)(uintptr_t)blob->data,
				sizeof(g_mock.last_hdr_blob_data));
			g_mock.hdr_blob_created_seen = 1;
		} else if (blob->data != 0 &&
			   blob->length == sizeof(struct dijun_dpu_post_matrix_3x4_cfg)) {
			memcpy(&g_mock.last_matrix_blob_data, (const void *)(uintptr_t)blob->data,
				sizeof(g_mock.last_matrix_blob_data));
			g_mock.matrix_blob_created_seen = 1;
		} else if (blob->data != 0 &&
			   blob->length == sizeof(struct dijun_dpu_csc_matrix_cfg)) {
			memcpy(&g_mock.last_y2r_blob_data, (const void *)(uintptr_t)blob->data,
				sizeof(g_mock.last_y2r_blob_data));
			g_mock.y2r_blob_created_seen = 1;
		} else if (blob->data != 0 &&
			   blob->length == sizeof(struct dijun_dpu_2d_scaler_cfg)) {
			memcpy(&g_mock.last_scaler_blob_data, (const void *)(uintptr_t)blob->data,
				sizeof(g_mock.last_scaler_blob_data));
			g_mock.scaler_blob_created_seen = 1;
		} else if (blob->data != 0 &&
			   blob->length == sizeof(struct dijun_dpu_tm_cfg)) {
			memcpy(&g_mock.last_tm_blob_data, (const void *)(uintptr_t)blob->data,
				sizeof(g_mock.last_tm_blob_data));
			g_mock.tm_blob_created_seen = 1;
		} else if (blob->data != 0 &&
			   blob->length == sizeof(struct dijun_dpu_hist_cfg)) {
			memcpy(&g_mock.last_post_hist_cfg, (const void *)(uintptr_t)blob->data,
				sizeof(g_mock.last_post_hist_cfg));
			g_mock.last_post_hist_blob_len = blob->length;
			g_mock.post_hist_blob_created_seen = 1;
		} else if (blob->data != 0 &&
			   blob->length == sizeof(struct dijun_dpu_lut_3d_cfg)) {
			const struct dijun_dpu_lut_3d_cfg *lc3d =
				(const struct dijun_dpu_lut_3d_cfg *)(uintptr_t)blob->data;
			int bad_pad = 0;
			for (uint32_t r = 0u; r < DIJUN_DPU_LUT_3D_ROWS; r++) {
				const uint16_t *row = lc3d->lut_3d + r * DIJUN_DPU_LUT_3D_ROW_STRIDE;
				if (row[51] != 0u || row[52] != 0u || row[53] != 0u) {
					bad_pad = 1;
					break;
				}
			}
			if (bad_pad) {
				g_mock.lut3d_blob_invalid_pad_einvals++;
			}
			g_mock.lut3d_blob_created_seen = 1;
			g_mock.lut3d_blob_create_count++;
			g_mock.last_lut3d_blob_len = blob->length;
		} else if (blob->data != 0 &&
			   blob->length >= 30000u && blob->length <= 32000u &&
			   blob->length != sizeof(struct dijun_dpu_lut_3d_cfg)) {
			g_mock.lut3d_blob_invalid_len_einvals++;
		}
		break;
	}
	case DRM_IOCTL_MODE_DESTROYPROPBLOB: {
		struct drm_mode_destroy_blob *db = (struct drm_mode_destroy_blob *)arg;
		g_mock.destroy_blob_calls++;
		if (db != NULL && db->blob_id > 0u && db->blob_id < MOCK_MAX_TRACKED_BLOBS) {
			if (g_mock.blob_state[db->blob_id] == 1u) {
				g_mock.blob_state[db->blob_id] = 2u;
				if (g_mock.live_blob_count > 0)
					g_mock.live_blob_count--;
			}
		} else if (g_mock.live_blob_count > 0) {
			g_mock.live_blob_count--;
		}
		break;
	}
	case DRM_IOCTL_MODE_CREATEDUMB: {
		struct drm_mode_create_dumb *dumb = (struct drm_mode_create_dumb *)arg;
		g_mock.dumb_calls++;
		g_mock.live_dumb_handles++;
		dumb->pitch = dumb->width * 4u;
		dumb->size = (uint64_t)dumb->pitch * dumb->height;
		dumb->handle = 500u + (unsigned int)g_mock.dumb_calls;
		break;
	}
	case DRM_IOCTL_MODE_MAP_DUMB: {
		struct drm_mode_map_dumb *map = (struct drm_mode_map_dumb *)arg;
		map->offset = (uint64_t)map->handle * 0x1000u;
		break;
	}
	case DRM_IOCTL_MODE_DESTROYDUMB:
		g_mock.dumb_destroy_calls++;
		if (g_mock.live_dumb_handles > 0)
			g_mock.live_dumb_handles--;
		break;
	case DRM_IOCTL_MODE_ADDFB2: {
		struct drm_mode_fb_cmd2 *fb = (struct drm_mode_fb_cmd2 *)arg;
		if (g_mock.use_os4_618_d1p) {
			uint64_t mod = (fb->flags & DRM_MODE_FB_MODIFIERS) != 0u ? fb->modifier[0] : 0ull;
			if (mod != 0ull) {
				if (!dijun_dpu_is_mod_supported_618(fb->pixel_format, mod)) {
					g_mock.addfb_mod_einvals++;
					saved_err = EINVAL;
					rc = -1;
					break;
				}
				if (fb->handles[1] != 0u || fb->handles[2] != 0u || fb->handles[3] != 0u) {
					g_mock.addfb_afbc_multiplane_einvals++;
					saved_err = EINVAL;
					rc = -1;
					break;
				}
			} else if (fb_fmt_is_yuv(fb->pixel_format)) {
				if (fb->handles[0] == 0u || fb->handles[1] == 0u || fb->pitches[1] == 0u) {
					saved_err = EINVAL;
					rc = -1;
					break;
				}
			}
		}
		g_mock.addfb_calls++;
		g_mock.live_fb_count++;
		g_mock.last_fb_format = fb->pixel_format;
		g_mock.last_fb_flags = fb->flags;
		g_mock.last_fb_modifier = fb->modifier[0];
		for (int p = 0; p < 4; p++) {
			g_mock.last_fb_pitches[p] = fb->pitches[p];
			g_mock.last_fb_offsets[p] = fb->offsets[p];
			g_mock.last_fb_handles[p] = fb->handles[p];
		}
		fb->fb_id = 700u + ((unsigned int)g_mock.addfb_calls % (MOCK_MAX_TRACKED_FBS - 800u));
		if (fb->fb_id < MOCK_MAX_TRACKED_FBS) {
			g_mock.fb_formats[fb->fb_id] = fb->pixel_format;
			g_mock.fb_modifiers[fb->fb_id] = fb->modifier[0];
		}
		break;
	}
	case DRM_IOCTL_MODE_RMFB: {
		uint32_t fb_id = (arg != NULL) ? *(const uint32_t *)arg : 0u;
		g_mock.rmfb_calls++;
		if (g_mock.rmfb_history_count < 128u)
			g_mock.rmfb_history[g_mock.rmfb_history_count++] = fb_id;
		if (g_mock.live_fb_count > 0)
			g_mock.live_fb_count--;
		break;
	}
	case DRM_IOCTL_PRIME_FD_TO_HANDLE: {
		struct drm_prime_handle *prime = (struct drm_prime_handle *)arg;
		g_mock.prime_calls++;
		g_mock.live_gem_handles++;
		prime->handle = 800u + (unsigned int)g_mock.prime_calls;
		break;
	}
	case DRM_IOCTL_GEM_CLOSE:
		g_mock.gem_close_calls++;
		if (g_mock.live_gem_handles > 0)
			g_mock.live_gem_handles--;
		break;
	case DRM_IOCTL_CRTC_QUEUE_SEQUENCE: {
		struct drm_crtc_queue_sequence *qs = (struct drm_crtc_queue_sequence *)arg;
		int cidx = (qs->crtc_id == 104u) ? 1 : (qs->crtc_id == 175u ? 2 : 0);
		g_mock.vblank_queue_calls++;
		if (g_mock.strict_kernel_vblank_gate &&
		    (g_mock.crtc_active_state[cidx] == 0u || g_mock.in_modeset_window != 0)) {
			g_mock.vblank_strict_einval_hits++;
			saved_err = EINVAL;
			rc = -1;
			break;
		}
		if (g_mock.vblank_seq_einval_times > 0) {
			g_mock.vblank_seq_einval_times--;
			saved_err = EINVAL;
			rc = -1;
			break;
		}
		g_mock.vblank_seq++;
		qs->sequence = g_mock.vblank_seq;
		if (g_mock.vblank_auto_emit) {
			emit_vblank_now = 1;
			vblank_seq_now = g_mock.vblank_seq;
			vblank_udata_now = qs->user_data;
		}
		break;
	}
	case DRM_IOCTL_DPU_REGISTER_EVENT: {
		const struct dpu_drm_event_req *req = (const struct dpu_drm_event_req *)arg;
		if (req != NULL && req->object_type == DRM_MODE_OBJECT_CRTC && req->object_id != 0u &&
		    req->event_type == DRM_PRIVATE_EVENT_HISTOGRAM &&
		    g_mock.expose_p2_1a_postpq_hist_gamma) {
			g_mock.mock_hist_event_reg_calls++;
			g_mock.mock_hist_event_registered = 1;
			break;
		}
		if (!g_mock.hw_vsync_event_supported) {
			saved_err = ENOTTY;
			rc = -1;
			break;
		}
		if (req == NULL || req->object_type != DRM_MODE_OBJECT_CRTC || req->object_id == 0u ||
		    (req->event_type != DRM_PRIVATE_EVENT_VSYNC_OS4 &&
		     req->event_type != DRM_PRIVATE_EVENT_VSYNC_LEGACY)) {
			saved_err = EINVAL;
			rc = -1;
			break;
		}
		if (req->event_type == DRM_PRIVATE_EVENT_VSYNC_OS4)
			g_mock.hw_vsync_os4_attempts++;
		else if (req->event_type == DRM_PRIVATE_EVENT_VSYNC_LEGACY)
			g_mock.hw_vsync_legacy_attempts++;
		if (req->event_type == DRM_PRIVATE_EVENT_VSYNC_OS4 &&
		    g_mock.hw_vsync_reject_os4_for_legacy_test) {
			saved_err = EINVAL;
			rc = -1;
			break;
		}
		g_mock.hw_vsync_register_calls++;
		g_mock.hw_vsync_registered = 1;
		g_mock.hw_vsync_last_event_type = req->event_type;
		break;
	}
	case DRM_IOCTL_DPU_UNREGISTER_EVENT: {
		const struct dpu_drm_event_req *req = (const struct dpu_drm_event_req *)arg;
		if (req != NULL && req->object_type == DRM_MODE_OBJECT_CRTC && req->object_id != 0u &&
		    req->event_type == DRM_PRIVATE_EVENT_HISTOGRAM &&
		    g_mock.expose_p2_1a_postpq_hist_gamma) {
			g_mock.mock_hist_event_unreg_calls++;
			g_mock.mock_hist_event_registered = 0;
			break;
		}
		if (!g_mock.hw_vsync_event_supported) {
			saved_err = ENOTTY;
			rc = -1;
			break;
		}
		if (req == NULL || req->object_type != DRM_MODE_OBJECT_CRTC || req->object_id == 0u ||
		    (req->event_type != DRM_PRIVATE_EVENT_VSYNC_OS4 &&
		     req->event_type != DRM_PRIVATE_EVENT_VSYNC_LEGACY)) {
			saved_err = EINVAL;
			rc = -1;
			break;
		}
		g_mock.hw_vsync_unregister_calls++;
		g_mock.hw_vsync_registered = 0;
		break;
	}
	case DRM_IOCTL_DPU_BANDWIDTH: {
		if (!g_mock.expose_dijun_props) {
			saved_err = ENOTTY;
			rc = -1;
			break;
		}
		if (arg == NULL) {
			saved_err = EFAULT;
			rc = -1;
			break;
		}
		g_mock.bw_vote_calls++;
		g_mock.last_bw_vote_mbs = *(const uint32_t *)arg;
		break;
	}
	case DRM_IOCTL_MODE_ATOMIC: {
		struct drm_mode_atomic *at = (struct drm_mode_atomic *)arg;
		int is_live_ms = (at != NULL &&
			(at->flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
			(at->flags & DRM_MODE_ATOMIC_NONBLOCK) == 0u &&
			(at->flags & DRM_MODE_ATOMIC_TEST_ONLY) == 0u);
		if (is_live_ms)
			g_mock.in_modeset_window = 1;
		rc = do_atomic(at, &sleep_ms);
		saved_err = errno;
		if (is_live_ms && (rc != 0 || sleep_ms <= 0))
			g_mock.in_modeset_window = 0;
		else if (is_live_ms && rc == 0 && sleep_ms > 0)
			clear_modeset_after_sleep = 1;
		break;
	}
	default:
		saved_err = ENOTTY;
		rc = -1;
		break;
	}

	pthread_mutex_unlock(&g_mock_lock);

	if (emit_vblank_now)
		mock_emit_vblank(vblank_seq_now, (int64_t)dijun_sys_now_ns(), vblank_udata_now);
	if (rc == 0 && sleep_ms > 0) {
		(void)usleep((useconds_t)sleep_ms * 1000u);
		if (clear_modeset_after_sleep) {
			pthread_mutex_lock(&g_mock_lock);
			g_mock.in_modeset_window = 0;
			pthread_mutex_unlock(&g_mock_lock);
		}
	}
	if (rc != 0)
		errno = saved_err;
	return rc;
}
