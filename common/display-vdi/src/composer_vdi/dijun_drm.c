/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun DRM composer VDI —— KMS 核心实现。
 *
 * 设计约束：
 *   1. 只用标准 DRM ioctl，不链 libdrm、不链 dma-heap。
 *   2. card0 的 fd 全程保持打开，只在 .fini_array (dijun_vdi_fini) 关闭；
 *      运行期绝不 close card0（dpu_lastclose 会强关屏）。
 *   3. 首帧用 dumb buffer，4 次成功提交触发 cont-display 释放（提交 #1 带 ACTIVE=1 + ALLOW_MODESET）。
 *   4. 每帧提交通过 DRM_IOCTL_GEM_CLOSE + DRM_IOCTL_MODE_RMFB(prev_fb) 实现零内核对象泄漏。
 */
#define _GNU_SOURCE
#include "dijun_drm.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "dijun_sys.h"
#include "dijun_color_state.h"
#include "../../../include/dijun_r4p10_contracts.h"
#include "../aod_bridge/dijun_native_aod_frame.h"
#include "uapi/dijun_drm_uapi.h"

#define DIJUN_MAX_OBJECTS 8

static void vdi_log(const char *format, ...)
{
	char message[400];
	va_list args;

	va_start(args, format);
	(void)vsnprintf(message, sizeof(message), format, args);
	va_end(args);
	dijun_sys_log(message);
}

static void vdi_hilog_mirror(int slot, int level, uint32_t min_interval_ms,
	const char *format, ...)
{
	char message[384];
	va_list args;

	va_start(args, format);
	(void)vsnprintf(message, sizeof(message), format, args);
	va_end(args);
	dijun_sys_hilog_mirror(slot, level, min_interval_ms, message);
}

static int fail(struct dijun_vdi *v, int stage, int err)
{
	v->fail_stage = stage;
	v->fail_errno = err;
	vdi_log("stage=%s errno=%d (%s)", dijun_vdi_stage_name(stage), err, strerror(err));
	return -err;
}

#ifndef DIJUN_VDI_BUILD_TAG
#define DIJUN_VDI_BUILD_TAG "unknown"
#endif
#ifndef DIJUN_VDI_BUILD_SRC
#define DIJUN_VDI_BUILD_SRC "unknown"
#endif

#define DIJUN_BOOT_ID_PATH "/proc/sys/kernel/random/boot_id"
#define DIJUN_VDI_CONF_BUF_BYTES 4096u

/* Full-file bounded read: fails closed (-1) on I/O error or overflow (>= cap). */
static long dijun_read_conf_full(int fd, char *buf, size_t cap, const char *tag, int *out_truncated)
{
	size_t total = 0u;
	int eintr_left = 8;

	if (out_truncated != NULL)
		*out_truncated = 0;
	if (fd < 0 || buf == NULL || cap < 2u) {
		errno = EINVAL;
		return -1;
	}

	while (total < cap - 1u) {
		long n = dijun_sys_read(fd, buf + total, cap - 1u - total);
		if (n < 0) {
			int saved_err = errno;

			if (saved_err == EINTR && eintr_left > 0) {
				eintr_left--;
				continue;
			}
			buf[0] = '\0';
			errno = saved_err;
			return -1;
		}
		if (n == 0)
			break;
		if ((size_t)n > (cap - 1u - total))
			n = (long)(cap - 1u - total);
		total += (size_t)n;
	}
	buf[total] = '\0';
	if (total >= cap - 1u) {
		char extra = '\0';
		long more = -1;
		int more_eintr = 4;
		int saved_err = 0;

		while (more_eintr > 0) {
			more = dijun_sys_read(fd, &extra, 1u);
			if (more < 0) {
				saved_err = errno;
				if (saved_err == EINTR) {
					more_eintr--;
					continue;
				}
			}
			break;
		}
		if (more < 0) {
			buf[0] = '\0';
			errno = saved_err ? saved_err : EIO;
			return -1; /* EOF unproven, never parse a partial number. */
		}
		if (more > 0) {
			if (out_truncated != NULL)
				*out_truncated = 1;
			vdi_log("conf-truncated tag=%s cap=%zu",
				tag != NULL ? tag : "unknown", cap - 1u);
			buf[0] = '\0';
			errno = EMSGSIZE;
			return -1;
		}
	}
	return (long)total;
}

/* Fixed-prefix read for inherently bounded tokens like /proc/.../boot_id. */
static long dijun_read_conf_prefix(int fd, char *buf, size_t cap)
{
	size_t total = 0u;
	int eintr_left = 8;

	if (fd < 0 || buf == NULL || cap < 2u) {
		errno = EINVAL;
		return -1;
	}
	while (total < cap - 1u) {
		long n = dijun_sys_read(fd, buf + total, cap - 1u - total);
		if (n < 0) {
			int saved_err = errno;

			if (saved_err == EINTR && eintr_left > 0) {
				eintr_left--;
				continue;
			}
			buf[0] = '\0';
			errno = saved_err;
			return -1;
		}
		if (n == 0)
			break;
		if ((size_t)n > (cap - 1u - total))
			n = (long)(cap - 1u - total);
		total += (size_t)n;
	}
	buf[total] = '\0';
	return (long)total;
}

static void read_boot_id(char *out, size_t size)
{
	int fd;
	long n;

	if (out == NULL || size < 2u)
		return;
	out[0] = '\0';
	fd = dijun_sys_open_ro(DIJUN_BOOT_ID_PATH);
	if (fd < 0)
		return;
	n = dijun_read_conf_prefix(fd, out, size);
	(void)dijun_sys_close(fd);
	if (n <= 0) {
		out[0] = '\0';
		return;
	}
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
		out[--n] = '\0';
}

static void log_session_identity(void)
{
	char boot[64];
	const char *path;

	read_boot_id(boot, sizeof(boot));
	boot[8] = '\0';
	vdi_log("vdi-build tag=%s src=%s boot=%s note=getconn=one-impl-two-phase",
		DIJUN_VDI_BUILD_TAG, DIJUN_VDI_BUILD_SRC, boot[0] ? boot : "unknown");
	path = dijun_sys_log_path();
	vdi_log("vdi-log path=%s rotate=per-boot truncated_bytes=%llu base=0 written=%llu capped=%d note=append-across-boots",
		path != NULL ? path : "none", dijun_sys_log_truncated_bytes(),
		dijun_sys_log_bytes_written(), dijun_sys_log_capped());
}

static const char *connector_type_name(uint32_t type)
{
	switch (type) {
	case DRM_MODE_CONNECTOR_DSI:
		return "DSI";
	case DRM_MODE_CONNECTOR_DisplayPort:
		return "DP";
	case DRM_MODE_CONNECTOR_HDMIA:
		return "HDMI-A";
	case DRM_MODE_CONNECTOR_eDP:
		return "eDP";
	case DRM_MODE_CONNECTOR_WRITEBACK:
		return "Writeback";
	case 7:
		return "LVDS";
	case 3:
		return "DVI-D";
	case 4:
		return "DVI-A";
	case 1:
		return "VGA";
	default:
		return "other";
	}
}

const char *dijun_vdi_stage_name(int stage)
{
	static const char *const names[DIJUN_STAGE_COUNT] = {
		"none", "open-card0", "set-client-cap", "set-master", "get-resources",
		"get-connector", "no-connected-dsi", "no-modes", "get-encoder",
		"get-crtc", "get-plane", "crtc-prop", "connector-prop", "plane-prop",
		"mode-blob", "create-dumb", "map-dumb", "add-fb", "atomic-commit",
		"handoff-timeout", "no-connected-dsi-timeout"
	};

	if (stage < 0 || stage >= DIJUN_STAGE_COUNT)
		return "unknown";
	return names[stage];
}

static int io(int fd, unsigned long request, void *arg, int *err)
{
	int rc = dijun_sys_ioctl(fd, request, arg);

	if (rc != 0)
		*err = errno;
	return rc;
}

/* ---------- 格式与 AFBC 守门 ---------- */

uint32_t dijun_vdi_pixel_format_to_drm(int32_t ohos_format, int *is_yuv)
{
	if (is_yuv != NULL)
		*is_yuv = 0;
	switch (ohos_format) {
	case 3: /* PIXEL_FMT_RGB_565 */
	case 4: /* Android HAL_PIXEL_FORMAT_RGB_565 */
	case (int32_t)DRM_FORMAT_RGB565:
		return DRM_FORMAT_RGB565;
	case 14: /* PIXEL_FMT_BGR_565 */
	case (int32_t)DRM_FORMAT_BGR565:
		return DRM_FORMAT_BGR565;
	case 13: /* PIXEL_FMT_RGB_888 (R,G,B byte order = little-endian BGR888) */
	case (int32_t)DRM_FORMAT_BGR888:
		return DRM_FORMAT_BGR888;
	case (int32_t)DRM_FORMAT_RGB888:
		return DRM_FORMAT_RGB888;
	case 2:  /* Android HAL_PIXEL_FORMAT_RGBX_8888 */
	case 11: /* PIXEL_FMT_RGBX_8888 */
	case (int32_t)DRM_FORMAT_XBGR8888:
		return DRM_FORMAT_XBGR8888;
	case 1:  /* Android HAL_PIXEL_FORMAT_RGBA_8888 */
	case 12: /* PIXEL_FMT_RGBA_8888 */
	case (int32_t)DRM_FORMAT_ABGR8888:
		return DRM_FORMAT_ABGR8888;
	case 19: /* PIXEL_FMT_BGRX_8888 */
	case (int32_t)DRM_FORMAT_XRGB8888:
		return DRM_FORMAT_XRGB8888;
	case 20: /* PIXEL_FMT_BGRA_8888 */
	case (int32_t)DRM_FORMAT_ARGB8888:
		return DRM_FORMAT_ARGB8888;
	case 34: /* PIXEL_FMT_RGBA_1010102 */
	case 43: /* Android HAL_PIXEL_FORMAT_RGBA_1010102 */
	case (int32_t)DRM_FORMAT_ABGR2101010:
		return DRM_FORMAT_ABGR2101010;
	case DIJUN_PIXEL_FMT_ARGB_2101010:
	case DIJUN_PIXEL_FMT_BGRA_1010102:
	case (int32_t)DRM_FORMAT_ARGB2101010:
		return DRM_FORMAT_ARGB2101010;
	case DIJUN_PIXEL_FMT_RGBX_1010102:
	case (int32_t)DRM_FORMAT_XBGR2101010:
		return DRM_FORMAT_XBGR2101010;
	case DIJUN_PIXEL_FMT_BGRX_1010102:
	case (int32_t)DRM_FORMAT_XRGB2101010:
		return DRM_FORMAT_XRGB2101010;
	case 22: /* PIXEL_FMT_YCBCR_422_SP / YUYV */
	case 30: /* PIXEL_FMT_YUYV_422_PKG */
	case (int32_t)DRM_FORMAT_YUYV:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_YUYV;
	case 23:
	case 31: /* PIXEL_FMT_UYVY_422_PKG */
	case (int32_t)DRM_FORMAT_UYVY:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_UYVY;
	case 24: /* PIXEL_FMT_YCBCR_420_SP */
	case (int32_t)DRM_FORMAT_NV12:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_NV12;
	case 25: /* PIXEL_FMT_YCRCB_420_SP */
	case (int32_t)DRM_FORMAT_NV21:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_NV21;
	case 28: /* PIXEL_FMT_YCBCR_420_P */
	case (int32_t)DRM_FORMAT_YUV420:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_YUV420;
	case 29: /* PIXEL_FMT_YCRCB_420_P */
	case (int32_t)DRM_FORMAT_YVU420:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_YVU420;
	case 35: /* PIXEL_FMT_YCBCR_P010 */
	case 54: /* Android HAL_PIXEL_FORMAT_YCBCR_P010 (0x36) */
	case (int32_t)DRM_FORMAT_P010:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_P010;
	case 36: /* PIXEL_FMT_YCRCB_P010 */
	case (int32_t)DRM_FORMAT_P016:
		if (is_yuv != NULL)
			*is_yuv = 1;
		return DRM_FORMAT_P016;
	case 39: /* PIXEL_FMT_RGBA16_FLOAT (AB4H): XRing RCH 硬件层明确禁用 */
		return 0;
	default:
		return 0;
	}
}

int dijun_vdi_format_is_fp16(int32_t ohos_format)
{
	return ohos_format == 39;
}

int dijun_vdi_format_is_10bit(int32_t ohos_format)
{
	uint32_t fmt = dijun_vdi_pixel_format_to_drm(ohos_format, NULL);

	return fmt == DRM_FORMAT_ABGR2101010 ||
		fmt == DRM_FORMAT_ARGB2101010 ||
		fmt == DRM_FORMAT_XBGR2101010 ||
		fmt == DRM_FORMAT_XRGB2101010 ||
		fmt == DRM_FORMAT_RGBA1010102 ||
		fmt == DRM_FORMAT_BGRA1010102 ||
		fmt == DRM_FORMAT_RGBX1010102 ||
		fmt == DRM_FORMAT_BGRX1010102 ||
		fmt == DRM_FORMAT_P010 ||
		fmt == DRM_FORMAT_P016;
}

int dijun_vdi_format_is_video_priority(int32_t ohos_format, uint64_t modifier)
{
	int is_yuv = 0;
	uint32_t fmt = dijun_vdi_pixel_format_to_drm(ohos_format, &is_yuv);

	if (fmt == 0u)
		return 0;
	if (is_yuv)
		return 1;
	if (modifier != DRM_FORMAT_MOD_LINEAR && dijun_vdi_format_is_10bit(ohos_format))
		return 1;
	return 0;
}

int dijun_dpu_rch_allows_layer(int32_t rch_id, int is_yuv, int rot90,
	int32_t scale_in_w, int32_t scale_in_h, int32_t dst_w, int32_t dst_h)
{
	int is_vid;
	int need_scale;

	if (rch_id < 0 || rch_id >= (int32_t)DIJUN_RCH_COUNT)
		return 0;
	if (scale_in_w <= 0 || scale_in_h <= 0 || dst_w <= 0 || dst_h <= 0)
		return 0;
	is_vid = ((DIJUN_DPU_VIDEO_RCH_MASK >> (uint32_t)rch_id) & 1u) != 0u;
	need_scale = (scale_in_w != dst_w || scale_in_h != dst_h) ? 1 : 0;
	if ((is_yuv || need_scale || rot90) && !is_vid)
		return 0;
	if (scale_in_w > 4096 || scale_in_h > 4096 || dst_w > 4096 || dst_h > 8192)
		return 0;
	if (rot90) {
		/* SPEC §1.1: RCH 1 (rch_v_full) rot cap=3000; RCH {3,7,8} (rch_v_lite) cap=1500 */
		int32_t rot_cap = ((uint32_t)rch_id == DIJUN_RCH_V_0) ? 3000 : 1500;
		int32_t max_rot_dim = scale_in_w > scale_in_h ? scale_in_w : scale_in_h;

		if (max_rot_dim > rot_cap)
			return 0;
	}
	if (need_scale) {
		if (scale_in_w < 10 || scale_in_h < 10 || dst_w < 4 || dst_h < 4)
			return 0;
		/* MOD11-W2: Hardware dpu_cap.h:L40 & dpu_plane.c:L187-L190 limit RCH_V_0
		 * scaler input width to 3000px (while RCH_V_1..3 allow up to 4096px). */
		if ((uint32_t)rch_id == DIJUN_RCH_V_0 && scale_in_w > 3000)
			return 0;
		if ((int64_t)scale_in_w > (int64_t)dst_w * 4ll ||
		    (int64_t)scale_in_h > (int64_t)dst_h * 4ll)
			return 0;
		if ((int64_t)dst_w > (int64_t)scale_in_w * 8ll ||
		    (int64_t)dst_h > (int64_t)scale_in_h * 8ll)
			return 0;
	}
	return 1;
}

uint16_t dijun_dpu_expand_sram_pair_mask(uint16_t rch_mask)
{
	uint16_t m = (uint16_t)(rch_mask & 0x03FFu);

	return (uint16_t)(m | ((m & 0x0155u) << 1) | ((m & 0x02AAu) >> 1));
}

static int32_t pick_rch_from_order_ex(const uint8_t *order, uint32_t count,
	uint16_t *io_pool_mask, uint16_t used_mask, uint16_t prefer_partner_mask,
	int is_yuv, int rot90, int32_t scale_in_w, int32_t scale_in_h,
	int32_t dst_w, int32_t dst_h)
{
	uint32_t pass;
	uint32_t k;
	const uint16_t pref = (uint16_t)(prefer_partner_mask & 0x03FFu);

	/* P0-3-A (R2): XRING O1 pairs RCHs into 5 shared 128 KiB line-buffer SRAM banks:
	 * (0,1), (2,3), (4,5), (6,7), (8,9).
	 * - Pass 0 (enabled ONLY when pref != 0, i.e. multi-CRTC contention): pack extra
	 *   layers of THIS CRTC into its own half-used pairs (intra-CRTC split is atomic
	 *   and safe) so scarce whole SRAM pairs stay free for concurrent DP-1 / WB1 CRTCs.
	 * - Pass 1: prefer an RCH whose pair partner (r ^ 1) is NOT active so single-CRTC
	 *   <= 5-layer scenes (OOBE UI + video) get exclusive full 128 KiB SRAM.
	 * - Pass 2: allocate paired RCHs when all 5 pairs are occupied (6..10 layers). */
	for (pass = (pref != 0u) ? 0u : 1u; pass < 3u; pass++) {
		for (k = 0u; k < count; k++) {
			uint8_t r = order[k];

			if (((*io_pool_mask >> r) & 1u) == 0u)
				continue;
			if (pass == 0u && (((pref >> (r ^ 1u)) & 1u) == 0u))
				continue;
			if (pass == 1u && (((used_mask >> (r ^ 1u)) & 1u) != 0u))
				continue;
			if (dijun_dpu_rch_allows_layer((int32_t)r, is_yuv, rot90,
					scale_in_w, scale_in_h, dst_w, dst_h)) {
				*io_pool_mask &= (uint16_t)~(1u << r);
				return (int32_t)r;
			}
		}
	}
	return -1;
}

void dijun_dpu_compute_plane_sram(int32_t rch_id, uint16_t active_rch_mask,
	int is_linear_planar_yuv, struct dijun_dpu_sram_param *out)
{
	int is_odd;
	int pair_shared;
	uint16_t total;

	if (out == NULL)
		return;
	memset(out, 0, sizeof(*out));

	if (rch_id < 0 || rch_id >= (int32_t)DIJUN_RCH_COUNT) {
		out->total_sram_size = 4096u;
		out->left_sram_size = is_linear_planar_yuv ? 2048u : 4096u;
		out->right_sram_size = 0u;
		out->sram_base_addr = 0u;
		out->sram_mem_map = 1u;
		return;
	}

	/* Matches kernel dpu_plane.c IS_ODD_RCH (RCH 1,3,5,7,9) and dpu_plane_pipe_check:
	 * - Even RCH {0,2,4,6,8}: max 4096, sram_mem_map MUST be 1.
	 * - Odd  RCH {1,3,5,7,9}: single-bank keeps (base + total) < 4096 & sram_mem_map = 0.
	 * - Shared pair (both rch_id and rch_id^1 active): even=[0,2048), odd=[2048,4064).
	 * - Linear multi-plane YUV (!AFBC, plane_count != 1): (left << 1) == total. */
	is_odd = (((uint32_t)rch_id & 1u) != 0u) ? 1 : 0;
	pair_shared = (((active_rch_mask >> ((uint32_t)rch_id ^ 1u)) & 1u) != 0u) ? 1 : 0;

	if (pair_shared) {
		if (is_odd) {
			total = 2016u;
			out->sram_base_addr = 2048u;
			out->sram_mem_map = 0u;
		} else {
			total = 2048u;
			out->sram_base_addr = 0u;
			out->sram_mem_map = 1u;
		}
	} else {
		if (is_odd) {
			total = 4064u;
			out->sram_base_addr = 0u;
			out->sram_mem_map = 0u;
		} else {
			total = 4096u;
			out->sram_base_addr = 0u;
			out->sram_mem_map = 1u;
		}
	}

	out->total_sram_size = total;
	out->left_sram_size = is_linear_planar_yuv ? (uint16_t)(total >> 1) : total;
	out->right_sram_size = 0u;
}

int32_t dijun_dpu_pick_rch_from_pool_ex(int need_video, int is_yuv, int rot90,
	int32_t scale_in_w, int32_t scale_in_h, int32_t dst_w, int32_t dst_h,
	uint16_t *io_free_video_mask, uint16_t *io_free_gfx_mask,
	uint16_t prefer_partner_mask)
{
	static const uint8_t kVideoLiteFirst[4] = { 3u, 7u, 8u, 1u };
	static const uint8_t kVideoWideScaleFirst[4] = { 3u, 7u, 8u, 1u };
	static const uint8_t kVideoFullFirst[4] = { 1u, 3u, 7u, 8u };
	/* P0-3-A: Keep RCH_G_0 (0) first for single-client/DP-1 compatibility, then RCH_G_2 (4)
	 * next because Pair 2 (4,5) has NO Video RCH partner. Combined with two-pass partner-free
	 * selection, ALL <= 5-layer video-first frames (and OOBE 2 UI + 1/2 NV12 in either order)
	 * achieve zero SRAM pair sharing. */
	static const uint8_t kGfxOrder[6] = { 0u, 4u, 2u, 6u, 9u, 5u };
	uint16_t used_mask;
	int32_t picked;

	if (io_free_video_mask == NULL || io_free_gfx_mask == NULL)
		return -1;

	used_mask = (uint16_t)(~(*io_free_video_mask | *io_free_gfx_mask)) & 0x03FFu;

	if (need_video || is_yuv || rot90 || scale_in_w != dst_w || scale_in_h != dst_h) {
		const int need_scale = (scale_in_w != dst_w || scale_in_h != dst_h) ? 1 : 0;
		const int wide_scale = (need_scale && scale_in_w > 3000) ? 1 : 0;
		/* MOD11-W2: Any scaled layer with scale_in_w > 3000 (e.g. 4K 3840x2160)
		 * MUST bypass RCH_V_0 (3000px cap) and prefer RCH_V_1/RCH_V_2 (DOUBLE_SRAM + 4096px). */
		const int need_full = (!wide_scale &&
			((rot90 && (scale_in_w > 1500 || scale_in_h > 1500)) || is_yuv != 0)) ? 1 : 0;
		const uint8_t *order = wide_scale ? kVideoWideScaleFirst :
			(need_full ? kVideoFullFirst : kVideoLiteFirst);

		return pick_rch_from_order_ex(order, 4u, io_free_video_mask, used_mask,
			prefer_partner_mask, is_yuv, rot90, scale_in_w, scale_in_h, dst_w, dst_h);
	}

	picked = pick_rch_from_order_ex(kGfxOrder, 6u, io_free_gfx_mask, used_mask,
		prefer_partner_mask, 0, 0, scale_in_w, scale_in_h, dst_w, dst_h);
	if (picked >= 0)
		return picked;

	/* Graphic RCH 用尽时允许 1:1 RGB 图层借用空闲 Video RCH（优先 lite 3/7/8） */
	return pick_rch_from_order_ex(kVideoLiteFirst, 4u, io_free_video_mask, used_mask,
		prefer_partner_mask, 0, 0, scale_in_w, scale_in_h, dst_w, dst_h);
}

int32_t dijun_dpu_pick_rch_from_pool(int need_video, int is_yuv, int rot90,
	int32_t scale_in_w, int32_t scale_in_h, int32_t dst_w, int32_t dst_h,
	uint16_t *io_free_video_mask, uint16_t *io_free_gfx_mask)
{
	return dijun_dpu_pick_rch_from_pool_ex(need_video, is_yuv, rot90,
		scale_in_w, scale_in_h, dst_w, dst_h,
		io_free_video_mask, io_free_gfx_mask, 0u);
}

/* P0-3-A (R2): Chip-wide thread-safe cross-CRTC active RCH SRAM pair registry.
 * Independent CRTCs (DSI-1 CRTC-0, DP-1 CRTC-1, WB1 CRTC-2) commit asynchronously and
 * cannot shrink another live CRTC's SRAM window. No two live CRTCs may simultaneously
 * hold RCHs belonging to the same physical 128 KiB SRAM pair (2k, 2k+1). */
#define DIJUN_CROSS_CRTC_MAX_SLOTS 8u
#define DIJUN_CROSS_CRTC_MAX_PENDING 8u

struct dijun_cross_crtc_pending {
	uint64_t token;       /* 0 = free; unique non-zero in-flight reservation token */
	uint64_t base_epoch;  /* slot->commit_epoch captured at reserve time */
	uint16_t mask;        /* reserved 10-bit RCH mask */
	uint16_t pad;
};

struct dijun_cross_crtc_slot {
	const void *owner;
	uint32_t crtc_id;
	uint16_t committed_mask;
	uint16_t pad;
	uint64_t commit_epoch;
	struct dijun_cross_crtc_pending pending[DIJUN_CROSS_CRTC_MAX_PENDING];
};

static pthread_mutex_t g_cross_crtc_mu = PTHREAD_MUTEX_INITIALIZER;
static struct dijun_cross_crtc_slot g_cross_crtc_slots[DIJUN_CROSS_CRTC_MAX_SLOTS];
static uint64_t g_cross_crtc_next_token = 1ull;

static int cross_crtc_slot_matches(const struct dijun_cross_crtc_slot *s,
	const void *owner, uint32_t crtc_id)
{
	if (owner != NULL && s->owner == owner)
		return 1;
	if (crtc_id != 0u && s->crtc_id == crtc_id)
		return 1;
	return 0;
}

static uint16_t cross_crtc_slot_pending_union_locked(const struct dijun_cross_crtc_slot *s)
{
	uint32_t j;
	uint16_t mask = 0u;

	for (j = 0u; j < DIJUN_CROSS_CRTC_MAX_PENDING; j++) {
		if (s->pending[j].token != 0ull)
			mask |= (uint16_t)(s->pending[j].mask & 0x03FFu);
	}
	return mask;
}

static int cross_crtc_slot_has_pending_locked(const struct dijun_cross_crtc_slot *s)
{
	uint32_t j;

	for (j = 0u; j < DIJUN_CROSS_CRTC_MAX_PENDING; j++) {
		if (s->pending[j].token != 0ull)
			return 1;
	}
	return 0;
}

static uint16_t cross_crtc_other_active_locked(const void *self_owner, uint32_t self_crtc_id)
{
	uint32_t i;
	uint16_t mask = 0u;

	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		const struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];
		uint16_t active = (uint16_t)((s->committed_mask |
			cross_crtc_slot_pending_union_locked(s)) & 0x03FFu);

		if (active == 0u)
			continue;
		if (cross_crtc_slot_matches(s, self_owner, self_crtc_id))
			continue;
		mask |= active;
	}
	return mask;
}

static struct dijun_cross_crtc_slot *cross_crtc_find_or_alloc_locked(const void *owner,
	uint32_t crtc_id)
{
	struct dijun_cross_crtc_slot *matched = NULL;
	uint32_t i;

	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];

		if (cross_crtc_slot_matches(s, owner, crtc_id)) {
			if (matched == NULL) {
				matched = s;
				matched->owner = owner;
				if (crtc_id != 0u)
					matched->crtc_id = crtc_id;
				if (matched->commit_epoch == 0ull)
					matched->commit_epoch = 1ull;
			} else {
				uint32_t j;
				uint64_t saved_ep = s->commit_epoch + 1ull;

				matched->committed_mask |= s->committed_mask;
				if (s->commit_epoch > matched->commit_epoch)
					matched->commit_epoch = s->commit_epoch;
				for (j = 0u; j < DIJUN_CROSS_CRTC_MAX_PENDING; j++) {
					if (s->pending[j].token != 0ull) {
						uint32_t k;

						for (k = 0u; k < DIJUN_CROSS_CRTC_MAX_PENDING; k++) {
							if (matched->pending[k].token == 0ull) {
								matched->pending[k] = s->pending[j];
								break;
							}
						}
					}
				}
				memset(s, 0, sizeof(*s));
				s->commit_epoch = saved_ep;
			}
		}
	}
	if (matched != NULL)
		return matched;
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];

		if (s->owner == NULL && s->crtc_id == 0u &&
		    s->committed_mask == 0u && !cross_crtc_slot_has_pending_locked(s)) {
			uint64_t next_ep = s->commit_epoch + 1ull;

			memset(s, 0, sizeof(*s));
			s->owner = owner;
			s->crtc_id = crtc_id;
			s->commit_epoch = next_ep;
			return s;
		}
	}
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];

		if (s->committed_mask == 0u && !cross_crtc_slot_has_pending_locked(s)) {
			uint64_t next_ep = s->commit_epoch + 1ull;

			memset(s, 0, sizeof(*s));
			s->owner = owner;
			s->crtc_id = crtc_id;
			s->commit_epoch = next_ep;
			return s;
		}
	}
	return NULL;
}

static int cross_crtc_alloc_pending_locked(struct dijun_cross_crtc_slot *slot,
	uint16_t mask, uint64_t *out_token)
{
	uint32_t j;
	uint64_t tok;

	if (out_token != NULL)
		*out_token = 0ull;
	if (slot == NULL)
		return -EBUSY;
	for (j = 0u; j < DIJUN_CROSS_CRTC_MAX_PENDING; j++) {
		if (slot->pending[j].token == 0ull) {
			tok = g_cross_crtc_next_token++;
			if (tok == 0ull)
				tok = g_cross_crtc_next_token++;
			slot->pending[j].token = tok;
			slot->pending[j].base_epoch = slot->commit_epoch;
			slot->pending[j].mask = (uint16_t)(mask & 0x03FFu);
			if (out_token != NULL)
				*out_token = tok;
			return 0;
		}
	}
	return -EBUSY;
}

uint16_t dijun_dpu_get_cross_crtc_active_mask(uint32_t exclude_crtc_id)
{
	uint16_t active;

	pthread_mutex_lock(&g_cross_crtc_mu);
	active = cross_crtc_other_active_locked(NULL, exclude_crtc_id);
	pthread_mutex_unlock(&g_cross_crtc_mu);
	return active;
}

uint16_t dijun_dpu_get_cross_crtc_pending_mask(uint32_t crtc_id)
{
	uint32_t i;
	uint16_t pending = 0u;

	pthread_mutex_lock(&g_cross_crtc_mu);
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		const struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];

		if (crtc_id == 0u || s->crtc_id == crtc_id)
			pending |= cross_crtc_slot_pending_union_locked(s);
	}
	pthread_mutex_unlock(&g_cross_crtc_mu);
	return pending;
}

static uint16_t cross_crtc_other_pair_busy(const void *owner, uint32_t crtc_id,
	uint16_t extra_busy_mask)
{
	uint16_t other;

	pthread_mutex_lock(&g_cross_crtc_mu);
	other = (uint16_t)(cross_crtc_other_active_locked(owner, crtc_id) |
		(extra_busy_mask & 0x03FFu));
	pthread_mutex_unlock(&g_cross_crtc_mu);
	return dijun_dpu_expand_sram_pair_mask(other);
}

static void cross_crtc_clear_slot(const void *owner, uint32_t crtc_id)
{
	uint32_t i;

	pthread_mutex_lock(&g_cross_crtc_mu);
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];

		if (cross_crtc_slot_matches(s, owner, crtc_id)) {
			s->committed_mask = 0u;
			s->commit_epoch++;
			if (!cross_crtc_slot_has_pending_locked(s)) {
				s->owner = NULL;
				s->crtc_id = 0u;
			}
		}
	}
	pthread_mutex_unlock(&g_cross_crtc_mu);
}

static void cross_crtc_destroy_slot(const void *owner, uint32_t crtc_id)
{
	uint32_t i;

	pthread_mutex_lock(&g_cross_crtc_mu);
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];

		if (cross_crtc_slot_matches(s, owner, crtc_id)) {
			s->committed_mask = 0u;
			s->commit_epoch++;
			memset(s->pending, 0, sizeof(s->pending));
			s->owner = NULL;
			s->crtc_id = 0u;
		}
	}
	pthread_mutex_unlock(&g_cross_crtc_mu);
}

static int cross_crtc_try_reserve_mask(const void *owner, uint32_t crtc_id,
	uint16_t desired_mask, uint16_t extra_busy_mask, uint64_t *out_token)
{
	uint16_t desired = (uint16_t)(desired_mask & 0x03FFu);
	uint16_t other_pairs;
	struct dijun_cross_crtc_slot *slot;
	int rc;

	if (out_token != NULL)
		*out_token = 0ull;
	pthread_mutex_lock(&g_cross_crtc_mu);
	other_pairs = dijun_dpu_expand_sram_pair_mask((uint16_t)(
		cross_crtc_other_active_locked(owner, crtc_id) |
		(extra_busy_mask & 0x03FFu)));
	if ((desired & other_pairs) != 0u) {
		pthread_mutex_unlock(&g_cross_crtc_mu);
		return -EBUSY;
	}
	slot = cross_crtc_find_or_alloc_locked(owner, crtc_id);
	if (slot == NULL) {
		pthread_mutex_unlock(&g_cross_crtc_mu);
		return -EBUSY;
	}
	rc = cross_crtc_alloc_pending_locked(slot, desired, out_token);
	pthread_mutex_unlock(&g_cross_crtc_mu);
	return rc;
}

static int cross_crtc_pick_single_and_reserve(const void *owner, uint32_t crtc_id,
	int32_t requested_rch, int strict_pin, int need_video, int is_yuv,
	int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h,
	int32_t *out_rch, uint64_t *out_token)
{
	uint16_t other_pairs;
	int32_t chosen = -1;
	struct dijun_cross_crtc_slot *slot;
	int rc;

	if (out_token != NULL)
		*out_token = 0ull;
	if (out_rch == NULL)
		return -EINVAL;
	if (src_w <= 0)
		src_w = 1440;
	if (src_h <= 0)
		src_h = 3200;
	if (dst_w <= 0)
		dst_w = src_w;
	if (dst_h <= 0)
		dst_h = src_h;

	pthread_mutex_lock(&g_cross_crtc_mu);
	other_pairs = dijun_dpu_expand_sram_pair_mask(
		cross_crtc_other_active_locked(owner, crtc_id));

	if (requested_rch >= 0 && requested_rch < (int32_t)DIJUN_RCH_COUNT) {
		uint16_t rbit = (uint16_t)(1u << (uint32_t)requested_rch);
		int pair_ok = ((other_pairs & rbit) == 0u) ? 1 : 0;
		int cap_ok = (!need_video || dijun_dpu_rch_allows_layer(requested_rch, is_yuv,
			0, src_w, src_h, dst_w, dst_h)) ? 1 : 0;

		if (pair_ok && cap_ok) {
			chosen = requested_rch;
		} else if (strict_pin) {
			pthread_mutex_unlock(&g_cross_crtc_mu);
			return -EBUSY;
		}
	}

	if (chosen < 0) {
		uint16_t fv = (uint16_t)(DIJUN_DPU_VIDEO_RCH_MASK & ~other_pairs);
		uint16_t fg = (uint16_t)(DIJUN_DPU_GRAPHIC_RCH_MASK & ~other_pairs);

		chosen = dijun_dpu_pick_rch_from_pool_ex(need_video, is_yuv, 0,
			src_w, src_h, dst_w, dst_h, &fv, &fg, 0u);
		if (chosen < 0) {
			pthread_mutex_unlock(&g_cross_crtc_mu);
			return -EBUSY;
		}
	}

	slot = cross_crtc_find_or_alloc_locked(owner, crtc_id);
	if (slot == NULL) {
		pthread_mutex_unlock(&g_cross_crtc_mu);
		return -EBUSY;
	}
	rc = cross_crtc_alloc_pending_locked(slot, (uint16_t)(1u << (uint32_t)chosen), out_token);
	pthread_mutex_unlock(&g_cross_crtc_mu);
	if (rc != 0)
		return rc;
	*out_rch = chosen;
	return 0;
}

static void cross_crtc_commit_reserved(const void *owner, uint32_t crtc_id,
	uint64_t token, uint16_t committed_mask)
{
	uint16_t cm = (uint16_t)(committed_mask & 0x03FFu);
	uint32_t i;

	if (token == 0ull)
		return;
	pthread_mutex_lock(&g_cross_crtc_mu);
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];
		uint32_t j;

		for (j = 0u; j < DIJUN_CROSS_CRTC_MAX_PENDING; j++) {
			if (s->pending[j].token == token) {
				uint64_t base_ep = s->pending[j].base_epoch;
				uint16_t eff_mask = (cm != 0u) ? cm : s->pending[j].mask;

				memset(&s->pending[j], 0, sizeof(s->pending[j]));
				if (s->commit_epoch == base_ep) {
					s->committed_mask = eff_mask;
					s->commit_epoch++;
					if (owner != NULL)
						s->owner = owner;
					if (crtc_id != 0u)
						s->crtc_id = crtc_id;
				}
				if (s->committed_mask == 0u && !cross_crtc_slot_has_pending_locked(s)) {
					s->owner = NULL;
					s->crtc_id = 0u;
				}
				pthread_mutex_unlock(&g_cross_crtc_mu);
				return;
			}
		}
	}
	pthread_mutex_unlock(&g_cross_crtc_mu);
}

static void cross_crtc_abort_reserved(const void *owner, uint32_t crtc_id, uint64_t token)
{
	uint32_t i;

	(void)owner;
	(void)crtc_id;
	if (token == 0ull)
		return;
	pthread_mutex_lock(&g_cross_crtc_mu);
	for (i = 0u; i < DIJUN_CROSS_CRTC_MAX_SLOTS; i++) {
		struct dijun_cross_crtc_slot *s = &g_cross_crtc_slots[i];
		uint32_t j;

		for (j = 0u; j < DIJUN_CROSS_CRTC_MAX_PENDING; j++) {
			if (s->pending[j].token == token) {
				memset(&s->pending[j], 0, sizeof(s->pending[j]));
				if (s->committed_mask == 0u && !cross_crtc_slot_has_pending_locked(s)) {
					s->owner = NULL;
					s->crtc_id = 0u;
				}
				pthread_mutex_unlock(&g_cross_crtc_mu);
				return;
			}
		}
	}
	pthread_mutex_unlock(&g_cross_crtc_mu);
}

int dijun_vdi_scale_supported(const struct dijun_vdi *v, int plane_index,
	int is_yuv, int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h)
{
	const struct dijun_vdi_plane *p;

	if (v == NULL || plane_index < 0 || (uint32_t)plane_index >= v->hw_plane_count)
		return 0;
	if (src_w <= 0 || src_h <= 0 || dst_w <= 0 || dst_h <= 0)
		return 0;
	p = &v->hw_planes[plane_index];
	if (!v->has_cmdlist_rch_pool) {
		if (is_yuv && !p->is_video)
			return 0;
		if (src_w == dst_w && src_h == dst_h)
			return 1;
		if (!p->is_video)
			return 0;
		if (p->has_rch_id && p->rch_id == DIJUN_RCH_V_0 && src_w > 3000)
			return 0;
	} else if (src_w == dst_w && src_h == dst_h) {
		return (src_w <= 4096 && src_h <= 4096) ? 1 : 0;
	}
	if (src_w < 10 || src_h < 10 || src_w > 4096 || src_h > 4096)
		return 0;
	if (dst_w < 4 || dst_h < 4 || dst_w > 4096 || dst_h > 8192)
		return 0;
	if ((int64_t)src_w > (int64_t)dst_w * 4ll || (int64_t)src_h > (int64_t)dst_h * 4ll)
		return 0;
	if ((int64_t)dst_w > (int64_t)src_w * 8ll || (int64_t)dst_h > (int64_t)src_h * 8ll)
		return 0;
	return 1;
}

static int parse_max_hw_planes_buf(const char *buf, long len, int *out_val)
{
	const char *p = buf;
	const char *end = buf + len;

	while (p < end) {
		const char *line_end = p;

		while (line_end < end && *line_end != '\n' && *line_end != '\r')
			line_end++;
		while (p < line_end && (*p == ' ' || *p == '\t'))
			p++;
		if (p < line_end && *p != '#') {
			if ((line_end - p) > 14 && strncmp(p, "max_hw_planes=", 14) == 0) {
				char tmp[16];
				size_t n = (size_t)(line_end - (p + 14));
				char *ep = NULL;
				long v;

				if (n >= sizeof(tmp))
					n = sizeof(tmp) - 1;
				memcpy(tmp, p + 14, n);
				tmp[n] = '\0';
				v = strtol(tmp, &ep, 10);
				if (ep != tmp) {
					if (v < 0)
						v = 0;
					if (v > DIJUN_VDI_MAX_PLANES)
						v = DIJUN_VDI_MAX_PLANES;
					*out_val = (int)v;
					return 0;
				}
			}
		}
		p = line_end;
		while (p < end && (*p == '\n' || *p == '\r'))
			p++;
	}
	return -ENOENT;
}

int dijun_vdi_read_max_hw_planes(int override_val)
{
	char buf[DIJUN_VDI_CONF_BUF_BYTES];
	int fd;
	long n;
	int val = DIJUN_VDI_MAX_PLANES;

	if (override_val >= 0) {
		if (override_val > DIJUN_VDI_MAX_PLANES)
			return DIJUN_VDI_MAX_PLANES;
		return override_val;
	}
	fd = dijun_sys_open_ro(DIJUN_OVERLAY_CONF_PATH);
	if (fd < 0)
		fd = dijun_sys_open_ro(DIJUN_OVERLAY_CONF_FALLBACK_PATH);
	if (fd < 0)
		return DIJUN_VDI_MAX_PLANES;
	n = dijun_read_conf_full(fd, buf, sizeof(buf), "dpu_overlay.conf", NULL);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return DIJUN_VDI_MAX_PLANES;
	if (parse_max_hw_planes_buf(buf, n, &val) == 0)
		return val;
	return DIJUN_VDI_MAX_PLANES;
}

static int parse_overlay_bool_buf(const char *buf, long len, const char *key, int *out_val)
{
	const char *p = buf;
	const char *end = buf + len;
	size_t klen;

	if (buf == NULL || len <= 0 || key == NULL || out_val == NULL)
		return -EINVAL;
	klen = strlen(key);
	while (p < end) {
		const char *line_end = p;

		while (line_end < end && *line_end != '\n' && *line_end != '\r')
			line_end++;
		while (p < line_end && (*p == ' ' || *p == '\t'))
			p++;
		if (p < line_end && *p != '#') {
			if ((size_t)(line_end - p) > klen && memcmp(p, key, klen) == 0) {
				const char *v = p + klen;
				while (v < line_end && (*v == ' ' || *v == '\t'))
					v++;
				if (v < line_end) {
					if (*v == '0') {
						*out_val = 0;
						return 0;
					}
					if (*v == '1') {
						*out_val = 1;
						return 0;
					}
				}
			}
		}
		p = line_end;
		while (p < end && (*p == '\n' || *p == '\r'))
			p++;
	}
	return -ENOENT;
}

static int allow_local_tmp_fallback(void)
{
	int uid = dijun_sys_getuid();

	return (uid == 0 || uid == 2000);
}

static int read_overlay_bool_flag(const char *key, int default_val)
{
	char buf[DIJUN_VDI_CONF_BUF_BYTES];
	int fd;
	long n;
	int val = default_val;

	fd = dijun_sys_open_ro(DIJUN_OVERLAY_CONF_PATH);
	if (fd < 0 && allow_local_tmp_fallback())
		fd = dijun_sys_open_ro(DIJUN_OVERLAY_CONF_FALLBACK_PATH);
	if (fd < 0)
		return default_val;
	n = dijun_read_conf_full(fd, buf, sizeof(buf), "dpu_overlay.conf", NULL);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return default_val;
	if (parse_overlay_bool_buf(buf, n, key, &val) == 0)
		return val;
	return default_val;
}

int dijun_vdi_read_rgb_gamut_match_guard(int override_val)
{
	if (override_val >= 0)
		return override_val != 0 ? 1 : 0;
	return read_overlay_bool_flag("rgb_gamut_match_guard=", 1);
}

/*
 * Alpha R4-B1 (R4-07): 4-tier DP-1 mirror/hotplug mode parsing & 2s throttled diag snapshot.
 * Default is DIJUN_DP_MIRROR_RS_HOTPLUG (0, W44-P1 1:1 zero-scale via RenderService).
 */
int dijun_vdi_parse_dp_mirror_mode(const char *val, int *out_mode)
{
	char tok[32];
	size_t i = 0u;
	size_t j = 0u;

	if (val == NULL || out_mode == NULL)
		return -EINVAL;
	while (val[i] == ' ' || val[i] == '\t')
		i++;
	while (val[i] != '\0' && val[i] != '\n' && val[i] != '\r' &&
	       val[i] != ' ' && val[i] != '\t' && val[i] != '#' &&
	       j + 1u < sizeof(tok)) {
		char c = val[i++];

		if (c >= 'A' && c <= 'Z')
			c = (char)(c - 'A' + 'a');
		tok[j++] = c;
	}
	tok[j] = '\0';
	if (j == 0u)
		return -EINVAL;
	if (strcmp(tok, "rs_hotplug") == 0 || strcmp(tok, "0") == 0 ||
	    strcmp(tok, "extended") == 0) {
		*out_mode = DIJUN_DP_MIRROR_RS_HOTPLUG;
		return 0;
	}
	if (strcmp(tok, "vdi_noscale_1to1") == 0 || strcmp(tok, "1") == 0 ||
	    strcmp(tok, "noscale") == 0 || strcmp(tok, "1to1") == 0) {
		*out_mode = DIJUN_DP_MIRROR_VDI_NOSCALE_1TO1;
		return 0;
	}
	if (strcmp(tok, "vdi_scaler_linear") == 0 || strcmp(tok, "2") == 0 ||
	    strcmp(tok, "linear") == 0) {
		*out_mode = DIJUN_DP_MIRROR_VDI_SCALER_LINEAR;
		return 0;
	}
	if (strcmp(tok, "vdi_scaler_afbc") == 0 || strcmp(tok, "3") == 0 ||
	    strcmp(tok, "afbc") == 0 || strcmp(tok, "mirror") == 0) {
		*out_mode = DIJUN_DP_MIRROR_VDI_SCALER_AFBC;
		return 0;
	}
	return -EINVAL;
}

const char *dijun_vdi_dp_mirror_mode_name(int mode)
{
	switch (mode) {
	case DIJUN_DP_MIRROR_RS_HOTPLUG:
		return "rs_hotplug";
	case DIJUN_DP_MIRROR_VDI_NOSCALE_1TO1:
		return "vdi_noscale_1to1";
	case DIJUN_DP_MIRROR_VDI_SCALER_LINEAR:
		return "vdi_scaler_linear";
	case DIJUN_DP_MIRROR_VDI_SCALER_AFBC:
		return "vdi_scaler_afbc";
	default:
		return "unknown";
	}
}

static int parse_dp_conf_buf(const char *buf, long n, int *out_explicit_mode, int *out_legacy_ext)
{
	const char *p = buf;
	const char *end = buf + n;
	int explicit_mode = -1;
	int legacy_ext = -1;

	while (p < end) {
		const char *line_end = p;

		while (line_end < end && *line_end != '\n' && *line_end != '\r')
			line_end++;
		while (p < line_end && (*p == ' ' || *p == '\t'))
			p++;
		if (p < line_end && *p != '#') {
			size_t ll = (size_t)(line_end - p);
			int parsed = -1;

			if (ll > 15u && strncmp(p, "dp_mirror_mode=", 15) == 0) {
				if (dijun_vdi_parse_dp_mirror_mode(p + 15, &parsed) == 0)
					explicit_mode = parsed;
			} else if (ll >= 10u && strncmp(p, "extended=", 9) == 0) {
				legacy_ext = (p[9] == '0') ? 0 : 1;
			} else if (ll >= 11u && strncmp(p, "mode=mirror", 11) == 0) {
				legacy_ext = 0;
			} else if (ll >= 13u && strncmp(p, "mode=extended", 13) == 0) {
				legacy_ext = 1;
			} else if (ll > 5u && strncmp(p, "mode=", 5) == 0) {
				if (dijun_vdi_parse_dp_mirror_mode(p + 5, &parsed) == 0)
					explicit_mode = parsed;
			} else if (dijun_vdi_parse_dp_mirror_mode(p, &parsed) == 0) {
				explicit_mode = parsed;
			}
		}
		p = line_end;
		while (p < end && (*p == '\n' || *p == '\r'))
			p++;
	}
	if (out_explicit_mode != NULL)
		*out_explicit_mode = explicit_mode;
	if (out_legacy_ext != NULL)
		*out_legacy_ext = legacy_ext;
	return (explicit_mode >= 0 || legacy_ext >= 0) ? 0 : -ENOENT;
}

int dijun_vdi_read_dp_mirror_mode(int mode_override, int legacy_ext_override)
{
	char val[64];
	char buf[DIJUN_VDI_CONF_BUF_BYTES];
	int parsed = -1;
	int explicit_mode = -1;
	int legacy_ext = -1;
	int fd;
	long n;

	if (mode_override >= DIJUN_DP_MIRROR_RS_HOTPLUG &&
	    mode_override <= DIJUN_DP_MIRROR_VDI_SCALER_AFBC)
		return mode_override;

	val[0] = '\0';
	if (dijun_sys_get_param(DIJUN_DP_MIRROR_MODE_PARAM, "", val,
		(uint32_t)sizeof(val)) >= 0 &&
	    val[0] != '\0' &&
	    dijun_vdi_parse_dp_mirror_mode(val, &parsed) == 0)
		return parsed;

	fd = dijun_sys_open_ro(DIJUN_DP_MIRROR_MODE_CONF_PATH);
	if (fd >= 0) {
		n = dijun_read_conf_full(fd, buf, sizeof(buf), "dp_mirror_mode.conf", NULL);
		(void)dijun_sys_close(fd);
		if (n > 0) {
			if (parse_dp_conf_buf(buf, n, &explicit_mode, &legacy_ext) == 0) {
				if (explicit_mode >= 0)
					return explicit_mode;
				if (legacy_ext >= 0)
					return legacy_ext ? DIJUN_DP_MIRROR_RS_HOTPLUG :
						DIJUN_DP_MIRROR_VDI_SCALER_AFBC;
			}
		}
	}

	if (legacy_ext_override >= 0)
		return legacy_ext_override ? DIJUN_DP_MIRROR_RS_HOTPLUG :
			DIJUN_DP_MIRROR_VDI_SCALER_AFBC;

	fd = dijun_sys_open_ro(DIJUN_DP_EXTENDED_CONF_PATH);
	if (fd < 0 && allow_local_tmp_fallback())
		fd = dijun_sys_open_ro(DIJUN_DP_EXTENDED_CONF_FALLBACK_PATH);
	if (fd < 0)
		return DIJUN_DP_MIRROR_RS_HOTPLUG;
	n = dijun_read_conf_full(fd, buf, sizeof(buf), "dp_extended.conf", NULL);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return DIJUN_DP_MIRROR_RS_HOTPLUG;
	if (parse_dp_conf_buf(buf, n, &explicit_mode, &legacy_ext) == 0) {
		if (explicit_mode >= 0)
			return explicit_mode;
		if (legacy_ext == 0)
			return DIJUN_DP_MIRROR_VDI_SCALER_AFBC;
	}
	return DIJUN_DP_MIRROR_RS_HOTPLUG;
}

/*
 * 读取 DP 模式（兼容旧调用方）：
 *   1 = RS 原生热插拔 / W44-P1 1:1 零缩放默认路径 (DIJUN_DP_MIRROR_RS_HOTPLUG)
 *   0 = VDI 内部镜像路径 (vdi_noscale_1to1 / vdi_scaler_linear / vdi_scaler_afbc)
 */
int dijun_vdi_read_dp_extended_mode(int override_val)
{
	return dijun_vdi_read_dp_mirror_mode(-1, override_val) == DIJUN_DP_MIRROR_RS_HOTPLUG ?
		1 : 0;
}

void dijun_vdi_dp_log_diag_snapshot(struct dijun_vdi *dp, int mode, int32_t rch_id,
	int32_t src_x, int32_t src_y, int32_t src_w, int32_t src_h,
	int32_t dst_x, int32_t dst_y, int32_t dst_w, int32_t dst_h,
	uint64_t modifier, int scaler_en, int commit_rc,
	uint32_t ok_count, uint32_t err_count, int force)
{
	int raw_now;
	uint64_t now_ms;
	uint32_t hz = 0u;
	uint32_t plane_id;

	if (dp == NULL)
		return;
	raw_now = dijun_sys_now_ms();
	now_ms = raw_now >= 0 ? ((uint64_t)(uint32_t)raw_now + 1ull) : 1ull;
	if (!force && dp->dp_diag_last_log_ms != 0ull &&
	    dp->dp_diag_last_mode == mode &&
	    now_ms >= dp->dp_diag_last_log_ms &&
	    (now_ms - dp->dp_diag_last_log_ms) < (uint64_t)DIJUN_DP_DIAG_THROTTLE_MS)
		return;

	dp->dp_diag_last_log_ms = now_ms;
	dp->dp_diag_last_mode = mode;
	dp->dp_diag_snapshot_count++;
	if (dp->hw_mode < dp->mode_count)
		hz = dp->modes[dp->hw_mode].refresh;
	else if (dp->selected_mode < dp->mode_count)
		hz = dp->modes[dp->selected_mode].refresh;
	plane_id = dp->hw_plane_count > 0u ? dp->hw_planes[0].id : dp->plane_id;
	vdi_log("dp-diag mode=%s(%d) crtc=%u conn=%u fb=%ux%u@%u plane=%u rch=%d "
		"src=%dx%d@(%d,%d) dst=%dx%d@(%d,%d) mod=0x%llx scaler=%d rc=%d errno=%d ok=%u err=%u",
		dijun_vdi_dp_mirror_mode_name(mode), mode,
		dp->crtc_id, dp->connector_id,
		dp->fb_width, dp->fb_height, hz, plane_id, rch_id,
		src_w, src_h, src_x, src_y,
		dst_w, dst_h, dst_x, dst_y,
		(unsigned long long)modifier, scaler_en ? 1 : 0,
		commit_rc, dp->fail_errno, ok_count, err_count);
}

static int drm_fmt_is_dpu_linear_supported(uint32_t drm_fmt)
{
	switch (drm_fmt) {
	case DRM_FORMAT_ARGB8888:
	case DRM_FORMAT_ABGR8888:
	case DRM_FORMAT_BGRA8888:
	case DRM_FORMAT_RGBA8888:
	case DRM_FORMAT_XRGB8888:
	case DRM_FORMAT_XBGR8888:
	case DRM_FORMAT_BGRX8888:
	case DRM_FORMAT_RGBX8888:
	case DRM_FORMAT_ARGB2101010:
	case DRM_FORMAT_ABGR2101010:
	case DRM_FORMAT_BGRA1010102:
	case DRM_FORMAT_RGBA1010102:
	case DRM_FORMAT_XRGB2101010:
	case DRM_FORMAT_XBGR2101010:
	case DRM_FORMAT_BGRX1010102:
	case DRM_FORMAT_RGBX1010102:
	case DRM_FORMAT_ARGB4444:
	case DRM_FORMAT_ABGR4444:
	case DRM_FORMAT_BGRA4444:
	case DRM_FORMAT_RGBA4444:
	case DRM_FORMAT_XRGB4444:
	case DRM_FORMAT_XBGR4444:
	case DRM_FORMAT_BGRX4444:
	case DRM_FORMAT_RGBX4444:
	case DRM_FORMAT_ARGB1555:
	case DRM_FORMAT_ABGR1555:
	case DRM_FORMAT_BGRA5551:
	case DRM_FORMAT_RGBA5551:
	case DRM_FORMAT_XRGB1555:
	case DRM_FORMAT_XBGR1555:
	case DRM_FORMAT_BGRX5551:
	case DRM_FORMAT_RGBX5551:
	case DRM_FORMAT_RGB565:
	case DRM_FORMAT_BGR565:
	case DRM_FORMAT_RGB888:
	case DRM_FORMAT_BGR888:
	case DRM_FORMAT_NV12:
	case DRM_FORMAT_NV21:
	case DRM_FORMAT_NV16:
	case DRM_FORMAT_NV61:
	case DRM_FORMAT_P010:
	case DRM_FORMAT_P016:
	case DRM_FORMAT_YUV420:
	case DRM_FORMAT_YVU420:
	case DRM_FORMAT_YUYV:
	case DRM_FORMAT_UYVY:
	case DRM_FORMAT_XYUV8888:
		return 1;
	default:
		return 0;
	}
}

static int drm_fmt_is_rgb_afbc_capable(uint32_t drm_fmt)
{
	/* Strictly mirror kernel xring-modules/drivers/display/dpu/dpu_format.c
	 * rch_format_map[] is_afbc_support == true entries (14 RGB formats).
	 * RGBA1010102/BGRA1010102 have is_afbc_support=false; XRGB2101010/XBGR2101010/
	 * RGBX1010102/BGRX1010102 are absent from rch_format_map[]. */
	switch (drm_fmt) {
	case DRM_FORMAT_ARGB8888:
	case DRM_FORMAT_ABGR8888:
	case DRM_FORMAT_BGRA8888:
	case DRM_FORMAT_RGBA8888:
	case DRM_FORMAT_XRGB8888:
	case DRM_FORMAT_XBGR8888:
	case DRM_FORMAT_BGRX8888:
	case DRM_FORMAT_RGBX8888:
	case DRM_FORMAT_ARGB2101010:
	case DRM_FORMAT_ABGR2101010:
	case DRM_FORMAT_RGB888:
	case DRM_FORMAT_BGR888:
	case DRM_FORMAT_RGB565:
	case DRM_FORMAT_BGR565:
		return 1;
	default:
		return 0;
	}
}

static uint64_t dijun_dpu_normalize_afbc_mod_for_drm(uint32_t drm_fmt, uint64_t mod)
{
	if (mod == DRM_FORMAT_MOD_LINEAR || mod == DRM_FORMAT_MOD_INVALID)
		return mod;
	if ((mod >> 52) != ((DRM_FORMAT_MOD_VENDOR_ARM << 4) | DRM_FORMAT_MOD_ARM_TYPE_AFBC))
		return mod;
	/* OS4 mapper.xring.so emits SPARSE(0x40) on RGB AFBC (0x71/0x61); DPU hardware has NO SC(0x200)
	 * bit in REG 0x88, so strip ONLY SPARSE and leave SC intact so it is hard-rejected below. */
	if (drm_fmt_is_rgb_afbc_capable(drm_fmt))
		return mod & ~AFBC_FORMAT_MOD_SPARSE;
	return mod;
}

/*
 * SPEC §4.1 & §4.2: OS4.0.5.0 Linux 6.18 xring-drm.ko plane_format_modifiers (.rodata+0x91390) 精确白名单。
 * RGB 先归一化剥离 SPARSE(0x40) 兼容 OS4 Mali-G925 产出 (0x71->0x31, 0x61->0x21)；
 * 硬拒 SC(0x200)、CBR(0x80)、64x4(0x03)、AFRC(type=0x02)、YUV+YTR/SPARSE/SC 及 NV21+AFBC。
 */
bool dijun_dpu_is_mod_supported_618(uint32_t drm_fmt, uint64_t mod)
{
	static const uint16_t kRgbAfbc16[16] = {
		0x001u, 0x021u, 0x011u, 0x031u,
		0x101u, 0x121u, 0x111u, 0x131u,
		0x002u, 0x022u, 0x012u, 0x032u,
		0x102u, 0x122u, 0x112u, 0x132u
	};
	static const uint16_t kYuvAfbc8[8] = {
		0x001u, 0x021u, 0x101u, 0x121u,
		0x002u, 0x022u, 0x102u, 0x122u
	};
	uint64_t norm_mod;
	uint64_t afbc_bits;
	int fmt_class = 0; /* 1 = RGB AFBC-capable, 2 = YUV AFBC-capable */
	size_t i;

	if (mod == DRM_FORMAT_MOD_LINEAR)
		return drm_fmt_is_dpu_linear_supported(drm_fmt) != 0;
	if (mod == DRM_FORMAT_MOD_INVALID)
		return false;
	if ((mod >> 52) != ((DRM_FORMAT_MOD_VENDOR_ARM << 4) | DRM_FORMAT_MOD_ARM_TYPE_AFBC))
		return false;
	norm_mod = dijun_dpu_normalize_afbc_mod_for_drm(drm_fmt, mod);
	afbc_bits = norm_mod & 0x000fffffffffffffull;
	if ((afbc_bits & AFBC_FORMAT_MOD_SPARSE) != 0ull || afbc_bits > 0xFFFFull)
		return false;

	/* Strictly align AFBC format whitelist with kernel dpu_format.c rch_format_map[]
	 * is_afbc_support==true: reject RGBA1010102/BGRA1010102/XRGB2101010/XBGR2101010/
	 * RGBX1010102/BGRX1010102/YUV420/XYUV8888/YUYV/UYVY (and NV21/YVU420 AFBC). */
	switch (drm_fmt) {
	case DRM_FORMAT_ARGB8888:
	case DRM_FORMAT_ABGR8888:
	case DRM_FORMAT_BGRA8888:
	case DRM_FORMAT_RGBA8888:
	case DRM_FORMAT_XRGB8888:
	case DRM_FORMAT_XBGR8888:
	case DRM_FORMAT_BGRX8888:
	case DRM_FORMAT_RGBX8888:
	case DRM_FORMAT_ARGB2101010:
	case DRM_FORMAT_ABGR2101010:
	case DRM_FORMAT_RGB888:
	case DRM_FORMAT_BGR888:
	case DRM_FORMAT_RGB565:
	case DRM_FORMAT_BGR565:
		fmt_class = 1;
		break;
	case DRM_FORMAT_NV12:
	case DRM_FORMAT_P010:
	case DRM_FORMAT_P016:
		fmt_class = 2;
		break;
	default:
		return false;
	}

	if (fmt_class == 1) {
		for (i = 0; i < 16u; i++) {
			if (afbc_bits == (uint64_t)kRgbAfbc16[i])
				return true;
		}
		return false;
	}
	for (i = 0; i < 8u; i++) {
		if (afbc_bits == (uint64_t)kYuvAfbc8[i])
			return true;
	}
	return false;
}

int dijun_vdi_afbc_modifier_valid(uint64_t modifier, int is_yuv)
{
	uint32_t probe_fmt = is_yuv ? DRM_FORMAT_NV12 : DRM_FORMAT_ABGR8888;

	return dijun_dpu_is_mod_supported_618(probe_fmt, modifier) ? 1 : 0;
}

/* ---------- 两阶段 ioctl 的通用契约 ---------- */

#define DIJUN_VDI_2PHASE_SLACK 8u
#define DIJUN_VDI_2PHASE_ATTEMPTS 3u
#define DIJUN_VDI_MAX_CONN_MODES 64u
#define DIJUN_VDI_MAX_CONN_PROPS 192u
#define DIJUN_VDI_MAX_CONN_ENCODERS 32u

static int twophase_retryable(int err)
{
	return err == EINVAL || err == EFAULT || err == ENOSPC;
}

static int object_prop_lookup(int fd, uint32_t obj, uint32_t obj_type,
	const char *name, uint32_t *out_id, uint64_t *out_value)
{
	struct drm_mode_obj_get_properties query;
	uint32_t *props = NULL;
	uint64_t *values = NULL;
	uint32_t capacity = 0;
	uint32_t i;
	unsigned attempt;
	int err = 0;
	int status = -ENOENT;

	memset(&query, 0, sizeof(query));
	query.obj_id = obj;
	query.obj_type = obj_type;
	if (io(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &query, &err) != 0)
		return -err;
	if (query.count_props == 0 || query.count_props > 128)
		return -ENOENT;

	for (attempt = 0; attempt < DIJUN_VDI_2PHASE_ATTEMPTS; attempt++) {
		uint32_t want = query.count_props;

		free(props);
		free(values);
		props = NULL;
		values = NULL;
		if (want == 0 || want > 128) {
			status = -ENOENT;
			goto done;
		}
		capacity = want + DIJUN_VDI_2PHASE_SLACK;
		props = calloc(capacity, sizeof(*props));
		values = calloc(capacity, sizeof(*values));
		if (props == NULL || values == NULL) {
			status = -ENOMEM;
			goto done;
		}
		query.count_props = capacity;
		query.props_ptr = (uint64_t)(uintptr_t)props;
		query.prop_values_ptr = (uint64_t)(uintptr_t)values;
		if (io(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &query, &err) != 0) {
			if (twophase_retryable(err)) {
				query.count_props = 0;
				query.props_ptr = 0;
				query.prop_values_ptr = 0;
				if (io(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &query, &err) != 0) {
					status = -err;
					goto done;
				}
				continue;
			}
			status = -err;
			goto done;
		}
		if (query.count_props > capacity)
			continue;
		break;
	}
	if (attempt == DIJUN_VDI_2PHASE_ATTEMPTS) {
		status = -EAGAIN;
		goto done;
	}
	if (query.count_props > capacity) {
		status = -EAGAIN;
		goto done;
	}
	for (i = 0; i < query.count_props; i++) {
		struct drm_mode_get_property prop;

		memset(&prop, 0, sizeof(prop));
		prop.prop_id = props[i];
		if (io(fd, DRM_IOCTL_MODE_GETPROPERTY, &prop, &err) != 0)
			continue;
		if (strncmp(prop.name, name, sizeof(prop.name)) == 0) {
			if (out_id != NULL)
				*out_id = props[i];
			if (out_value != NULL)
				*out_value = values[i];
			status = 0;
			break;
		}
	}
done:
	free(props);
	free(values);
	return status;
}

static int object_prop_id(int fd, uint32_t obj, uint32_t obj_type,
	const char *name, uint32_t *out)
{
	return object_prop_lookup(fd, obj, obj_type, name, out, NULL);
}

/* 精确长度语义的 GETPROPBLOB（只用于 PANEL_CAPS 等只读 blob）。 */
static int fetch_prop_blob(int fd, uint32_t blob_id, void *buf, uint32_t buf_size,
	uint32_t *out_len)
{
	struct drm_mode_get_blob blob;
	int err = 0;

	if (blob_id == 0 || buf == NULL || buf_size == 0)
		return -EINVAL;
	memset(&blob, 0, sizeof(blob));
	blob.blob_id = blob_id;
	if (io(fd, DRM_IOCTL_MODE_GETPROPBLOB, &blob, &err) != 0)
		return -err;
	if (blob.length == 0 || blob.length > 16384u)
		return -EINVAL;
	if (blob.length > buf_size) {
		void *tmp = calloc(1, blob.length);
		int rc;

		if (tmp == NULL)
			return -ENOMEM;
		blob.data = (uint64_t)(uintptr_t)tmp;
		rc = io(fd, DRM_IOCTL_MODE_GETPROPBLOB, &blob, &err);
		if (rc == 0) {
			memcpy(buf, tmp, buf_size);
			if (out_len != NULL)
				*out_len = buf_size;
		}
		free(tmp);
		return rc == 0 ? 0 : -err;
	}
	blob.data = (uint64_t)(uintptr_t)buf;
	if (io(fd, DRM_IOCTL_MODE_GETPROPBLOB, &blob, &err) != 0)
		return -err;
	if (out_len != NULL)
		*out_len = blob.length;
	return 0;
}

static void destroy_blob_safe(int fd, uint32_t blob_id)
{
	struct drm_mode_destroy_blob d;
	int err = 0;

	if (fd < 0 || blob_id == 0)
		return;
	memset(&d, 0, sizeof(d));
	d.blob_id = blob_id;
	(void)io(fd, DRM_IOCTL_MODE_DESTROYPROPBLOB, &d, &err);
}

static int is_persistent_vdi_fb(const struct dijun_vdi *v, uint32_t fb_id)
{
	uint32_t i;

	if (v == NULL || fb_id == 0u)
		return 0;
	for (i = 0; i < DIJUN_VDI_MAX_FB; i++) {
		if (v->fb_id[i] == fb_id)
			return 1;
	}
	for (i = 0; i < 2u; i++) {
		if (v->aod_fb_id[i] == fb_id)
			return 1;
	}
	for (i = 0; i < DIJUN_VDI_MAX_SOLID_FBS; i++) {
		uint32_t b;

		for (b = 0; b < DIJUN_VDI_SOLID_RING; b++) {
			if (v->solid_fb_id[i][b] == fb_id)
				return 1;
		}
	}
	for (i = 0; i < 2u; i++) {
		if (v->splash_fb_id[i] == fb_id)
			return 1;
	}
	return 0;
}

static void rmfb_safe(struct dijun_vdi *v, uint32_t fb_id)
{
	uint32_t id = fb_id;
	int err = 0;

	if (v == NULL || v->fd < 0 || id == 0)
		return;
	(void)io(v->fd, DRM_IOCTL_MODE_RMFB, &id, &err);
}

static void rmfb_transient_safe(struct dijun_vdi *v, uint32_t fb_id)
{
	if (v == NULL || fb_id == 0u || is_persistent_vdi_fb(v, fb_id))
		return;
	rmfb_safe(v, fb_id);
}

/* ---------- 发现与模式去重 ---------- */

static uint32_t parse_u32_simple(const char *s, const char *end, int *ok)
{
	uint64_t val = 0;
	int base = 10;
	int digits = 0;

	if (ok != NULL)
		*ok = 0;
	while (s < end && (*s == ' ' || *s == '\t'))
		s++;
	if (s + 2 <= end && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
		base = 16;
		s += 2;
	}
	while (s < end) {
		unsigned int d;
		char c = *s;

		if (c >= '0' && c <= '9')
			d = (unsigned int)(c - '0');
		else if (base == 16 && c >= 'a' && c <= 'f')
			d = (unsigned int)(c - 'a' + 10);
		else if (base == 16 && c >= 'A' && c <= 'F')
			d = (unsigned int)(c - 'A' + 10);
		else
			break;
		val = val * (uint64_t)base + (uint64_t)d;
		if (val > 0xFFFFFFFFull)
			val = 0xFFFFFFFFull;
		digits++;
		s++;
	}
	if (digits > 0 && ok != NULL)
		*ok = 1;
	return (uint32_t)val;
}

void dijun_vdi_ltpo_read_conf(struct dijun_vdi_ltpo_conf *out)
{
	char buf[DIJUN_VDI_CONF_BUF_BYTES];
	int fd;
	int err1 = 0;
	int err2 = 0;
	int truncated = 0;
	int read_err = 0;
	long n;
	long i = 0;

	if (out == NULL)
		return;
	memset(out, 0, sizeof(*out));
	out->idle_ms = DIJUN_LTPO_PHASEB_DEFAULT_IDLE_MS;
	out->min_bl_threshold = DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;
	out->fuse_timeout_ms = DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS;
	out->max_consec_errors = DIJUN_LTPO_PHASEB_DEFAULT_MAX_ERRORS;
	out->min_vrr_hz = 1u;
	out->target_hskew = 0u;
	out->perf_status_max_age_ms = DIJUN_LTPO_PERF_STATUS_MAX_AGE_MS;
	out->has_mode_down_debounce_ms = 0;
	out->mode_down_debounce_ms = DIJUN_VDI_MODE_DOWN_COALESCE_MS;
	out->idle_stepdown = 1;
	out->conf_error = DIJUN_LTPO_CONF_ERR_NONE;
	out->conf_errno = 0;

	errno = 0;
	fd = dijun_sys_open_ro(DIJUN_LTPO_MODES_CONF_PATH);
	if (fd < 0) {
		err1 = errno ? errno : ENOENT;
		errno = 0;
		fd = dijun_sys_open_ro(DIJUN_LTPO_MODES_RO_CONF_PATH);
		if (fd < 0)
			err2 = errno ? errno : ENOENT;
	}
	if (fd < 0) {
		if (err1 != ENOENT || err2 != ENOENT) {
			out->conf_error = DIJUN_LTPO_CONF_ERR_OPEN;
			out->conf_errno = (err2 != 0 && err2 != ENOENT) ? err2 : err1;
			vdi_log("conf-open-error tag=ltpo_modes.conf errno=%d", out->conf_errno);
		}
		return;
	}
	errno = 0;
	n = dijun_read_conf_full(fd, buf, sizeof(buf), "ltpo_modes.conf", &truncated);
	read_err = errno;
	(void)dijun_sys_close(fd);
	if (truncated) {
		out->conf_error = DIJUN_LTPO_CONF_ERR_TRUNCATED;
		out->conf_errno = EMSGSIZE;
		return;
	}
	if (n < 0) {
		out->conf_error = DIJUN_LTPO_CONF_ERR_IO;
		out->conf_errno = read_err ? read_err : EIO;
		vdi_log("conf-read-error tag=ltpo_modes.conf errno=%d", out->conf_errno);
		return;
	}
	if (n == 0) {
		out->conf_error = DIJUN_LTPO_CONF_ERR_EMPTY;
		out->conf_errno = ENODATA;
		vdi_log("conf-empty tag=ltpo_modes.conf");
		return;
	}
	out->conf_present = 1;
	out->conf_error = DIJUN_LTPO_CONF_ERR_NONE;
	out->conf_errno = 0;

	while (i < n) {
		long ls = i;
		long le;
		const char *eq;
		const char *val_s;
		const char *val_e;
		int ok = 0;
		uint32_t uval;

		while (i < n && buf[i] != '\n' && buf[i] != '\r')
			i++;
		le = i;
		while (i < n && (buf[i] == '\n' || buf[i] == '\r'))
			i++;
		while (ls < le && (buf[ls] == ' ' || buf[ls] == '\t'))
			ls++;
		if (ls >= le || buf[ls] == '#')
			continue;
		eq = memchr(&buf[ls], '=', (size_t)(le - ls));
		if (eq == NULL || eq == &buf[ls])
			continue;
		val_s = eq + 1;
		val_e = &buf[le];
		uval = parse_u32_simple(val_s, val_e, &ok);
		if (!ok)
			continue;

		{
			size_t klen = (size_t)(eq - &buf[ls]);
			while (klen > 0 && (buf[ls + (long)klen - 1] == ' ' ||
			       buf[ls + (long)klen - 1] == '\t'))
				klen--;

			if ((klen == 10u && memcmp(&buf[ls], "allow_24hz", 10u) == 0) ||
			    (klen == 11u && memcmp(&buf[ls], "enable_24hz", 11u) == 0)) {
				if (uval != 0u)
					out->extra_modes_mask |= 1u;
			} else if ((klen == 10u && memcmp(&buf[ls], "allow_40hz", 10u) == 0) ||
				   (klen == 11u && memcmp(&buf[ls], "enable_40hz", 11u) == 0)) {
				if (uval != 0u)
					out->extra_modes_mask |= 2u;
			} else if ((klen == 13u && memcmp(&buf[ls], "hgm_full_ltpo", 13u) == 0) ||
				   (klen == 14u && memcmp(&buf[ls], "allow_10hz_1hz", 14u) == 0)) {
				if (uval != 0u) {
					out->extra_modes_mask |= 4u;
					out->idle_stepdown_with_vsync = 1;
				}
			} else if (klen == 24u &&
				   memcmp(&buf[ls], "idle_stepdown_with_vsync", 24u) == 0) {
				out->idle_stepdown_with_vsync = (uval != 0u) ? 1 : 0;
			} else if (klen == 14u && memcmp(&buf[ls], "real_vblank_ns", 14u) == 0) {
				if (uval >= 8000000u && uval <= 9000000u)
					out->real_vblank_ns = uval;
			} else if (klen == 11u && memcmp(&buf[ls], "phase_b_vrr", 11u) == 0) {
				out->phase_b_vrr = (uval != 0u) ? 1 : 0;
			} else if (klen == 13u && memcmp(&buf[ls], "idle_stepdown", 13u) == 0) {
				out->idle_stepdown = (uval != 0u) ? 1 : 0;
			} else if (klen == 7u && memcmp(&buf[ls], "idle_ms", 7u) == 0) {
				if (uval < DIJUN_LTPO_PHASEB_MIN_IDLE_MS)
					uval = DIJUN_LTPO_PHASEB_MIN_IDLE_MS;
				if (uval > DIJUN_LTPO_PHASEB_MAX_IDLE_MS)
					uval = DIJUN_LTPO_PHASEB_MAX_IDLE_MS;
				out->idle_ms = uval;
			} else if (klen == 16u && memcmp(&buf[ls], "min_bl_threshold", 16u) == 0) {
				/* Hard floor: never allow below 411 (0x19b IC dimming threshold) */
				if (uval < DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD)
					uval = DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;
				if (uval > DIJUN_BL_HW_MAX_DEFAULT)
					uval = DIJUN_BL_HW_MAX_DEFAULT;
				out->min_bl_threshold = uval;
			} else if (klen == 15u && memcmp(&buf[ls], "fuse_timeout_ms", 15u) == 0) {
				if (uval < 1u)
					uval = 1u;
				if (uval > DIJUN_LTPO_PHASEB_MAX_FUSE_MS)
					uval = DIJUN_LTPO_PHASEB_MAX_FUSE_MS;
				out->fuse_timeout_ms = uval;
			} else if (klen == 17u && memcmp(&buf[ls], "max_consec_errors", 17u) == 0) {
				if (uval < 1u)
					uval = 1u;
				if (uval > 16u)
					uval = 16u;
				out->max_consec_errors = uval;
			} else if (klen == 10u && memcmp(&buf[ls], "min_vrr_hz", 10u) == 0) {
				if (uval <= 1u)
					out->min_vrr_hz = 1u;
				else if (uval <= 10u)
					out->min_vrr_hz = 10u;
				else
					out->min_vrr_hz = 30u;
			} else if (klen == 12u && memcmp(&buf[ls], "target_hskew", 12u) == 0) {
				if (uval == DIJUN_LTPO_HSKEW_AUTO_120_TO_30HZ ||
				    uval == DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ ||
				    uval == DIJUN_LTPO_HSKEW_IDLE_60_TO_1HZ ||
				    uval == DIJUN_LTPO_HSKEW_AUTO_60_TO_10HZ)
					out->target_hskew = (uint16_t)uval;
			} else if (klen == 22u &&
				   memcmp(&buf[ls], "perf_status_max_age_ms", 22u) == 0) {
				if (uval < 1000u)
					uval = 1000u;
				if (uval > 120000u)
					uval = 120000u;
				out->perf_status_max_age_ms = uval;
			} else if (klen == 21u &&
				   memcmp(&buf[ls], "mode_down_debounce_ms", 21u) == 0) {
				if (uval > 60000u)
					uval = 60000u;
				out->mode_down_debounce_ms = uval;
				out->has_mode_down_debounce_ms = 1;
			}
		}
	}
}

void dijun_vdi_apply_ltpo_conf(struct dijun_vdi *v,
	const struct dijun_vdi_ltpo_conf *cfg, int is_init)
{
	uint32_t eff_min_bl;
	uint32_t eff_idle_ms;
	uint32_t eff_fuse_ms;
	uint32_t eff_max_err;

	if (v == NULL || cfg == NULL)
		return;

	if (cfg->conf_error != DIJUN_LTPO_CONF_ERR_NONE) {
		v->ltpo_conf_last_error = cfg->conf_error;
		v->ltpo_conf_last_errno = cfg->conf_errno;
		v->ltpo_conf_reload_errors++;
		/* Explicit Fail-Closed fallback on hot-reload error/truncation. */
		v->phase_b_conf_enabled = 0;
		v->ltpo_idle_stepdown_enabled = 0;
		if (is_init) {
			v->ltpo_idle_stepdown_with_vsync = 0;
			v->real_base_vblank_ns = 0u;
		}
		v->phase_b_idle_ms = DIJUN_LTPO_PHASEB_DEFAULT_IDLE_MS;
		v->phase_b_min_bl_threshold = DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;
		v->phase_b_fuse_timeout_us = DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS * 1000u;
		v->phase_b_max_consec_errors = DIJUN_LTPO_PHASEB_DEFAULT_MAX_ERRORS;
		v->mode_down_debounce_ms = DIJUN_VDI_MODE_DOWN_COALESCE_MS;
		v->mode_down_debounce_configured = 0;
		return;
	}

	v->ltpo_conf_last_error = DIJUN_LTPO_CONF_ERR_NONE;
	v->ltpo_conf_last_errno = 0;

	if (!cfg->conf_present) {
		v->phase_b_conf_enabled = 0;
		v->ltpo_idle_stepdown_enabled = 0;
		if (is_init) {
			v->ltpo_idle_stepdown_with_vsync = 0;
			v->real_base_vblank_ns = 0u;
		}
		v->phase_b_idle_ms = DIJUN_LTPO_PHASEB_DEFAULT_IDLE_MS;
		v->phase_b_min_bl_threshold = DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;
		v->phase_b_fuse_timeout_us = DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS * 1000u;
		v->phase_b_max_consec_errors = DIJUN_LTPO_PHASEB_DEFAULT_MAX_ERRORS;
		if (v->ltpo_conf_was_present || !v->mode_down_debounce_configured) {
			v->mode_down_debounce_ms = DIJUN_VDI_MODE_DOWN_COALESCE_MS;
			v->mode_down_debounce_configured = 0;
			v->ltpo_conf_was_present = 0;
		}
		return;
	}

	v->ltpo_conf_was_present = 1;
	v->phase_b_conf_enabled = (cfg->phase_b_vrr != 0) ? 1 : 0;
	v->ltpo_idle_stepdown_enabled = (cfg->idle_stepdown != 0) ? 1 : 0;
	if (is_init) {
		v->ltpo_idle_stepdown_with_vsync = cfg->idle_stepdown_with_vsync;
		v->real_base_vblank_ns = cfg->real_vblank_ns;
	}
	eff_idle_ms = cfg->idle_ms > 0u ? cfg->idle_ms : DIJUN_LTPO_PHASEB_DEFAULT_IDLE_MS;
	eff_min_bl = cfg->min_bl_threshold >= DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD ?
		cfg->min_bl_threshold : DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;
	eff_fuse_ms = cfg->fuse_timeout_ms > 0u ? cfg->fuse_timeout_ms : DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS;
	eff_max_err = cfg->max_consec_errors > 0u ? cfg->max_consec_errors : DIJUN_LTPO_PHASEB_DEFAULT_MAX_ERRORS;
	v->phase_b_idle_ms = eff_idle_ms;
	v->phase_b_min_bl_threshold = eff_min_bl;
	v->phase_b_fuse_timeout_us = eff_fuse_ms * 1000u;
	v->phase_b_max_consec_errors = eff_max_err;
	if (cfg->has_mode_down_debounce_ms) {
		v->mode_down_debounce_ms = cfg->mode_down_debounce_ms;
		v->mode_down_debounce_configured = 1;
	} else {
		v->mode_down_debounce_ms = DIJUN_VDI_MODE_DOWN_COALESCE_MS;
		v->mode_down_debounce_configured = 0;
	}
}

static int read_hw_backlight_raw(uint32_t *out_hw);
static void write_phaseb_state_file(const struct dijun_vdi *v);

static void phaseb_clear_active_fields(struct dijun_vdi *v)
{
	int was_dirty;

	if (v == NULL)
		return;
	was_dirty = (v->phase_b_active != 0 ||
		v->phase_b_need_sync_restore != 0 ||
		v->phase_b_active_hskew != 0u ||
		v->phase_b_active_ddic_hz != 0u ||
		v->phase_b_active_blob != 0u) ? 1 : 0;
	v->phase_b_active = 0;
	v->phase_b_need_sync_restore = 0;
	v->phase_b_active_ddic_idx = 0u;
	v->phase_b_active_hskew = 0u;
	v->phase_b_active_ddic_hz = 0u;
	v->phase_b_active_blob = 0u;
	v->phase_b_last_enter_ms = 0ull;
	if (was_dirty && !v->is_external)
		write_phaseb_state_file(v);
}

static void phaseb_record_leave_dwell(struct dijun_vdi *v);

static int pick_mode(struct dijun_vdi *v, const struct drm_mode_modeinfo *modes,
	uint32_t count)
{
	uint32_t i;
	uint32_t preferred = count;
	uint32_t pref_w = 0, pref_h = 0;
	int all_same_res = 1;

	for (i = 0; i < count; i++) {
		if (modes[i].type & DRM_MODE_TYPE_PREFERRED) {
			preferred = i;
			break;
		}
	}
	if (preferred == count)
		preferred = 0;

	if (count > 0) {
		pref_w = modes[preferred].hdisplay;
		pref_h = modes[preferred].vdisplay;
		for (i = 0; i < count; i++) {
			if (modes[i].hdisplay != 0 && modes[i].vdisplay != 0 &&
				(modes[i].hdisplay != pref_w || modes[i].vdisplay != pref_h)) {
				all_same_res = 0;
				break;
			}
		}
	}
	(void)all_same_res;

	v->mode_count = 0;
	v->selected_mode = 0;
	v->ddic_mode_count = 0;
	memset(v->ddic_modes, 0, sizeof(v->ddic_modes));
	{
		int has_smooth_tier = 0;
		struct dijun_vdi_ltpo_conf ltpo_cfg;
		uint32_t ltpo_extra_mask;

		memset(&ltpo_cfg, 0, sizeof(ltpo_cfg));
		if (!v->is_external) {
			dijun_vdi_ltpo_read_conf(&ltpo_cfg);
			ltpo_extra_mask = ltpo_cfg.extra_modes_mask;
			dijun_vdi_apply_ltpo_conf(v, &ltpo_cfg, 1);
		} else {
			ltpo_extra_mask = 0u;
		}

		if (!v->is_external) {
			for (i = 0; i < count; i++) {
				if (modes[i].hdisplay == 0 || modes[i].vdisplay == 0 || modes[i].hskew != 0u)
					continue;
				if (modes[i].vrefresh == 30u || modes[i].vrefresh == 60u || modes[i].vrefresh == 120u) {
					has_smooth_tier = 1;
					break;
				}
			}
		}

		for (i = 0; i < count; i++) {
			uint32_t j;
			int dup_idx = -1;
			uint32_t hskew = modes[i].hskew;
			uint32_t ddic_mode = 0u;
			uint32_t eff_refresh = modes[i].vrefresh;
			uint32_t eff_vblank_hz = modes[i].vrefresh;

			if (modes[i].hdisplay == 0 || modes[i].vdisplay == 0)
				continue;
			/*
			 * (#11), LTPO Phase A & LTPO Phase B:
			 * 1. 绝不向 HGM 暴露 hskew != 0 档位，防止 6s 同步冻屏；
			 *    仅在内部 v->ddic_modes[] 缓存原始 DDIC 自刷新模式 (0xbc1e/0x5e0a/0x5e01/0x9e0a)
			 *    供底层 Phase B 异步 NONBLOCK 工作器内部调度；
			 * 2. 强制屏蔽 90Hz（TE=90Hz 不同于 120Hz TE 基频，切频易闪）；
			 * 3. 默认暴露同 120Hz TE 整除集 {120, 60, 30}Hz；仅当 /data/vendor/dijun/ltpo_modes.conf
			 *    显式开启 allow_24hz=1 / allow_40hz=1 时追加 24Hz (120/5) / 40Hz (120/3)。
			 */
			if (!v->is_external) {
				if (hskew != 0u) {
					if (modes[i].hdisplay == pref_w &&
					    modes[i].vdisplay == pref_h &&
					    v->ddic_mode_count < DIJUN_VDI_MAX_DDIC_MODES) {
						int dup_ddic = 0;
						uint32_t d;

						for (d = 0; d < v->ddic_mode_count; d++) {
							if (v->ddic_modes[d].hskew == (uint16_t)hskew) {
								dup_ddic = 1;
								break;
							}
						}
						if (!dup_ddic) {
							struct dijun_vdi_ddic_mode *dm =
								&v->ddic_modes[v->ddic_mode_count++];
							dm->width = modes[i].hdisplay;
							dm->height = modes[i].vdisplay;
							dm->sf_hz = modes[i].vrefresh;
							dm->ddic_min_hz = hskew & 0xFFu;
							dm->hskew = (uint16_t)hskew;
							dm->is_idle = ((hskew & 0xFF00u) == 0x5E00u) ? 1u : 0u;
							dm->blob_id = 0u;
							memcpy(dm->raw_bytes, &modes[i],
								sizeof(struct drm_mode_modeinfo));
						}
					}
					continue;
				}
				if (has_smooth_tier) {
					int allowed = (eff_refresh == 30u || eff_refresh == 60u ||
						       eff_refresh == 120u);
					if (!allowed && eff_refresh == 24u && (ltpo_extra_mask & 1u) != 0u)
						allowed = 1;
					if (!allowed && eff_refresh == 40u && (ltpo_extra_mask & 2u) != 0u)
						allowed = 1;
					if (!allowed)
						continue;
				}
			}
			for (j = 0; j < v->mode_count; j++) {
				if (v->modes[j].width == modes[i].hdisplay &&
					v->modes[j].height == modes[i].vdisplay &&
					v->modes[j].refresh == eff_refresh) {
					dup_idx = (int)j;
					break;
				}
			}
			if (dup_idx >= 0) {
				int new_pref = (modes[i].type & DRM_MODE_TYPE_PREFERRED) != 0;
				int old_pref = (v->modes[dup_idx].type & DRM_MODE_TYPE_PREFERRED) != 0;
				int replace_idle = (v->modes[dup_idx].ddic_mode != 0u && ddic_mode == 0u);
				int is_preferred_pick = (i == preferred);

				if ((new_pref && !old_pref) || replace_idle || is_preferred_pick) {
					v->modes[dup_idx].vblank_hz = eff_vblank_hz;
					v->modes[dup_idx].ddic_mode = ddic_mode;
					v->modes[dup_idx].type = modes[i].type;
					v->modes[dup_idx].clock = modes[i].clock;
					memcpy(v->modes[dup_idx].raw_bytes, &modes[i],
						sizeof(struct drm_mode_modeinfo));
					if (is_preferred_pick)
						v->selected_mode = (uint32_t)dup_idx;
				}
				continue;
			}
			if (v->mode_count >= DIJUN_VDI_MAX_MODES)
				break;
			v->modes[v->mode_count].width = modes[i].hdisplay;
			v->modes[v->mode_count].height = modes[i].vdisplay;
			v->modes[v->mode_count].refresh = eff_refresh;
			v->modes[v->mode_count].vblank_hz = eff_vblank_hz;
			v->modes[v->mode_count].ddic_mode = ddic_mode;
			v->modes[v->mode_count].id = v->mode_count;
			v->modes[v->mode_count].type = modes[i].type;
			v->modes[v->mode_count].clock = modes[i].clock;
			memcpy(v->modes[v->mode_count].raw_bytes, &modes[i],
				sizeof(struct drm_mode_modeinfo));
			if (i == preferred)
				v->selected_mode = v->mode_count;
			v->mode_count++;
		}
		if (!v->is_external && (ltpo_extra_mask & 4u) != 0u) {
			static const uint32_t k_ddic_targets[2] = {10u, 1u};
			uint32_t ti;

			for (ti = 0u; ti < 2u && v->mode_count < DIJUN_VDI_MAX_MODES; ti++) {
				uint32_t want_hz = k_ddic_targets[ti];
				int best_d = -1;
				int already = 0;
				uint32_t d;

				for (d = 0u; d < v->mode_count; d++) {
					if (v->modes[d].width == pref_w &&
					    v->modes[d].height == pref_h &&
					    v->modes[d].refresh == want_hz) {
						already = 1;
						break;
					}
				}
				if (already)
					continue;
				for (d = 0u; d < v->ddic_mode_count; d++) {
					if (v->ddic_modes[d].ddic_min_hz == want_hz) {
						if (best_d < 0 || v->ddic_modes[d].is_idle)
							best_d = (int)d;
					}
				}
				if (best_d >= 0) {
					const struct dijun_vdi_ddic_mode *dm = &v->ddic_modes[best_d];
					struct dijun_vdi_mode *dst = &v->modes[v->mode_count];

					dst->width = dm->width;
					dst->height = dm->height;
					dst->refresh = want_hz;
					dst->vblank_hz = dm->sf_hz > 0u ? dm->sf_hz : 60u;
					dst->ddic_mode = dm->hskew;
					dst->id = v->mode_count;
					dst->type = 0u;
					dst->clock = 600000u;
					memcpy(dst->raw_bytes, dm->raw_bytes,
						sizeof(struct drm_mode_modeinfo));
					v->mode_count++;
				}
			}
		}
	}
	if (v->mode_count == 0)
		return -ENOENT;
	if (!v->is_external) {
		/* 内屏优先锁定原生分辨率 120Hz -> 60Hz -> PREFERRED，确保冷启/热启直出高刷无 1Hz 驻留 */
		static const uint32_t k_internal_hz[2] = {120u, 60u};
		uint32_t h_idx;
		int picked_in = -1;

		for (h_idx = 0; h_idx < 2u && picked_in < 0; h_idx++) {
			for (i = 0; i < v->mode_count; i++) {
				if (v->modes[i].width == pref_w &&
					v->modes[i].height == pref_h &&
					v->modes[i].refresh == k_internal_hz[h_idx]) {
					picked_in = (int)i;
					break;
				}
			}
		}
		if (picked_in >= 0)
			v->selected_mode = (uint32_t)picked_in;
	}
	if (v->is_external) {
		/* DP-1 外接屏优先级：3840x2160@60 -> 2560x1440@60 -> 1920x1080@60 -> PREFERRED -> <=60Hz 最大像素率 */
		static const uint32_t k_dp_targets[3][2] = {
			{3840u, 2160u},
			{2560u, 1440u},
			{1920u, 1080u}
		};
		uint32_t t;
		int picked = -1;

		for (t = 0; t < 3u && picked < 0; t++) {
			for (i = 0; i < v->mode_count; i++) {
				if (v->modes[i].width == k_dp_targets[t][0] &&
					v->modes[i].height == k_dp_targets[t][1] &&
					(v->modes[i].refresh == 60u || v->modes[i].refresh == 59u)) {
					picked = (int)i;
					break;
				}
			}
		}
		if (picked < 0) {
			for (i = 0; i < v->mode_count; i++) {
				if ((v->modes[i].type & DRM_MODE_TYPE_PREFERRED) != 0 &&
					v->modes[i].refresh <= 60u) {
					picked = (int)i;
					break;
				}
			}
		}
		if (picked < 0) {
			uint64_t best_score = 0;

			for (i = 0; i < v->mode_count; i++) {
				if (v->modes[i].refresh <= 60u) {
					uint64_t score = (uint64_t)v->modes[i].width *
						(uint64_t)v->modes[i].height *
						(uint64_t)(v->modes[i].refresh ? v->modes[i].refresh : 60u);
					if (score > best_score) {
						best_score = score;
						picked = (int)i;
					}
				}
			}
		}
		if (picked >= 0)
			v->selected_mode = (uint32_t)picked;
	}
	return 0;
}

/* ---------- 连接器就绪的有界等待 ---------- */

static int wait_state_read_streak(void)
{
	char buffer[32];
	char *end = NULL;
	long n;
	long value;
	int fd;

	const char *wait_path = allow_local_tmp_fallback() ?
		DIJUN_VDI_WAIT_STATE_PATH : DIJUN_VDI_WAIT_STATE_VENDOR_PATH;

	fd = dijun_sys_open_ro(wait_path);
	if (fd < 0)
		return 0;
	n = dijun_read_conf_full(fd, buffer, sizeof(buffer), "wait_state", NULL);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return 0;
	if (strncmp(buffer, "streak=", 7) != 0)
		return 0;
	value = strtol(buffer + 7, &end, 10);
	if (end == buffer + 7 || value < 0)
		return 0;
	if (value > 100)
		value = 100;
	return (int)value;
}

static void wait_state_write_streak(int streak)
{
	char buffer[32];
	int n;
	int fd;

	const char *wait_path = allow_local_tmp_fallback() ?
		DIJUN_VDI_WAIT_STATE_PATH : DIJUN_VDI_WAIT_STATE_VENDOR_PATH;

	fd = dijun_sys_open(wait_path, O_WRONLY | O_CREAT | O_TRUNC);
	if (fd < 0)
		return;
	n = snprintf(buffer, sizeof(buffer), "streak=%d\n", streak);
	if (n > 0)
		(void)dijun_sys_write(fd, buffer, (size_t)n);
	(void)dijun_sys_close(fd);
}

uint32_t dijun_vdi_wait_budget_ms(void)
{
	return wait_state_read_streak() > 0 ? DIJUN_VDI_WAIT_BUDGET_DEGRADED_MS
		: DIJUN_VDI_WAIT_BUDGET_MS;
}

struct dijun_res {
	struct drm_mode_get_resources_compat {
		uint64_t fb;
		uint64_t crtc;
		uint64_t connector;
		uint64_t encoder;
		uint32_t count_fbs;
		uint32_t count_crtcs;
		uint32_t count_connectors;
		uint32_t count_encoders;
		uint32_t min_width;
		uint32_t max_width;
		uint32_t min_height;
		uint32_t max_height;
	} res;
	uint32_t fbs[16];
	uint32_t crtcs[DIJUN_MAX_OBJECTS];
	uint32_t connectors[32];
	uint32_t encoders[32];
};

struct dijun_conn_entry {
	uint32_t id;
	uint32_t type;
	uint32_t status;
	uint32_t modes;
	uint32_t encoders;
};

struct dijun_conn_probe {
	int resources_errno;
	uint32_t count;
	struct dijun_conn_entry entries[DIJUN_VDI_MAX_CONNECTORS];
	int ready_index;
	int force_index;
};

struct dijun_conn_data {
	struct drm_mode_get_connector conn;
	struct drm_mode_modeinfo *modes;
	uint32_t *props;
	uint64_t *prop_values;
	uint32_t *encoders;
	uint32_t cap_modes;
	uint32_t cap_props;
	uint32_t cap_encoders;
	uint32_t attempts;
	uint32_t phase1_modes;
	uint32_t phase1_props;
	uint32_t phase1_encoders;
	int last_errno;
};

static void conn_data_free(struct dijun_conn_data *d)
{
	free(d->modes);
	free(d->props);
	free(d->prop_values);
	free(d->encoders);
	memset(d, 0, sizeof(*d));
}

static int fetch_connector_ex(struct dijun_vdi *v, uint32_t connector_id, const char *tag,
	int verbose, struct dijun_conn_data *out);

static int fetch_connector(struct dijun_vdi *v, uint32_t connector_id, const char *tag,
	struct dijun_conn_data *out)
{
	return fetch_connector_ex(v, connector_id, tag, 1, out);
}

static int fetch_connector_ex(struct dijun_vdi *v, uint32_t connector_id, const char *tag,
	int verbose, struct dijun_conn_data *out)
{
	struct dijun_conn_data d;
	uint32_t want_modes, want_props, want_enc;
	unsigned attempt;
	int last_errno = 0;
	int err = 0;
	int rc;

	memset(&d, 0, sizeof(d));
	memset(out, 0, sizeof(*out));
	memset(&d.conn, 0, sizeof(d.conn));
	d.conn.connector_id = connector_id;
	err = 0;
	rc = io(v->fd, DRM_IOCTL_MODE_GETCONNECTOR, &d.conn, &err);
	d.phase1_modes = rc == 0 ? d.conn.count_modes : 0;
	d.phase1_props = rc == 0 ? d.conn.count_props : 0;
	d.phase1_encoders = rc == 0 ? d.conn.count_encoders : 0;
	if (verbose || rc != 0)
		vdi_log("%s getconn id=%u phase=1 count_modes=%u count_props=%u count_encoders=%u "
			"ret=%d errno=%d", tag, connector_id, d.phase1_modes, d.phase1_props,
			d.phase1_encoders, rc, rc == 0 ? 0 : err);
	if (rc != 0)
		return -err;

	if (d.phase1_modes > DIJUN_VDI_MAX_CONN_MODES ||
		d.phase1_props > DIJUN_VDI_MAX_CONN_PROPS ||
		d.phase1_encoders > DIJUN_VDI_MAX_CONN_ENCODERS) {
		vdi_log("%s getconn id=%u phase=1 count-clamped modes=%u props=%u enc=%u "
			"limit=%u/%u/%u", tag, connector_id, d.phase1_modes, d.phase1_props,
			d.phase1_encoders, DIJUN_VDI_MAX_CONN_MODES, DIJUN_VDI_MAX_CONN_PROPS,
			DIJUN_VDI_MAX_CONN_ENCODERS);
		if (d.phase1_modes > DIJUN_VDI_MAX_CONN_MODES)
			d.phase1_modes = DIJUN_VDI_MAX_CONN_MODES;
		if (d.phase1_props > DIJUN_VDI_MAX_CONN_PROPS)
			d.phase1_props = DIJUN_VDI_MAX_CONN_PROPS;
		if (d.phase1_encoders > DIJUN_VDI_MAX_CONN_ENCODERS)
			d.phase1_encoders = DIJUN_VDI_MAX_CONN_ENCODERS;
	}
	want_modes = d.phase1_modes;
	want_props = d.phase1_props;
	want_enc = d.phase1_encoders;

	for (attempt = 0; attempt < DIJUN_VDI_2PHASE_ATTEMPTS; attempt++) {
		d.cap_modes = want_modes + DIJUN_VDI_2PHASE_SLACK;
		d.cap_props = want_props + DIJUN_VDI_2PHASE_SLACK;
		d.cap_encoders = want_enc + DIJUN_VDI_2PHASE_SLACK;
		free(d.modes);
		free(d.props);
		free(d.prop_values);
		free(d.encoders);
		d.modes = calloc(d.cap_modes, sizeof(*d.modes));
		d.props = calloc(d.cap_props, sizeof(*d.props));
		d.prop_values = calloc(d.cap_props, sizeof(*d.prop_values));
		d.encoders = calloc(d.cap_encoders, sizeof(*d.encoders));
		if (d.modes == NULL || d.props == NULL || d.prop_values == NULL ||
			d.encoders == NULL) {
			conn_data_free(&d);
			return -ENOMEM;
		}

		memset(&d.conn, 0, sizeof(d.conn));
		d.conn.connector_id = connector_id;
		d.conn.count_modes = d.cap_modes;
		d.conn.count_props = d.cap_props;
		d.conn.count_encoders = d.cap_encoders;
		d.conn.modes_ptr = (uint64_t)(uintptr_t)d.modes;
		d.conn.props_ptr = (uint64_t)(uintptr_t)d.props;
		d.conn.prop_values_ptr = (uint64_t)(uintptr_t)d.prop_values;
		d.conn.encoders_ptr = (uint64_t)(uintptr_t)d.encoders;
		err = 0;
		rc = io(v->fd, DRM_IOCTL_MODE_GETCONNECTOR, &d.conn, &err);
		d.attempts = attempt + 1u;
		if (verbose || rc != 0)
			vdi_log("%s getconn id=%u phase=2 attempt=%u cap_modes=%u cap_props=%u "
				"cap_enc=%u ret=%d errno=%d", tag, connector_id, attempt + 1u,
				d.cap_modes, d.cap_props, d.cap_encoders, rc, rc ? err : 0);
		if (rc == 0) {
			if (d.conn.count_modes <= d.cap_modes &&
				d.conn.count_props <= d.cap_props &&
				d.conn.count_encoders <= d.cap_encoders) {
				last_errno = 0;
				break;
			}
			last_errno = ENOSPC;
			want_modes = d.conn.count_modes;
			want_props = d.conn.count_props;
			want_enc = d.conn.count_encoders;
			vdi_log("%s getconn id=%u phase=2 short cap=%u/%u/%u ret_count=%u/%u/%u "
				"errno=%d note=grow", tag, connector_id, d.cap_modes, d.cap_props,
				d.cap_encoders, d.conn.count_modes, d.conn.count_props,
				d.conn.count_encoders, ENOSPC);
			continue;
		}
		last_errno = err;
		if (!twophase_retryable(err)) {
			vdi_log("%s getconn id=%u phase=2 giveup attempts=%u errno=%d (%s) "
				"note=not-retryable", tag, connector_id, d.attempts, err,
				strerror(err));
			break;
		}
		{
			struct drm_mode_get_connector again;

			memset(&again, 0, sizeof(again));
			again.connector_id = connector_id;
			if (io(v->fd, DRM_IOCTL_MODE_GETCONNECTOR, &again, &err) == 0) {
				want_modes = again.count_modes;
				want_props = again.count_props;
				want_enc = again.count_encoders;
				if (want_modes > DIJUN_VDI_MAX_CONN_MODES)
					want_modes = DIJUN_VDI_MAX_CONN_MODES;
				if (want_props > DIJUN_VDI_MAX_CONN_PROPS)
					want_props = DIJUN_VDI_MAX_CONN_PROPS;
				if (want_enc > DIJUN_VDI_MAX_CONN_ENCODERS)
					want_enc = DIJUN_VDI_MAX_CONN_ENCODERS;
			}
		}
	}
	if (last_errno != 0) {
		conn_data_free(&d);
		return -last_errno;
	}
	*out = d;
	return 0;
}

#define DIJUN_MAX_FBS 16
#define DIJUN_MAX_ENCODERS 32

static int fetch_resources(struct dijun_vdi *v, struct dijun_res *r)
{
	uint32_t want_crtcs = 0;
	uint32_t want_conns = 0;
	uint32_t want_encs = 0;
	uint32_t want_fbs = 0;
	unsigned attempt;
	int last_errno = 0;
	int err = 0;
	int rc;

	memset(r, 0, sizeof(*r));
	for (attempt = 0; attempt < DIJUN_VDI_2PHASE_ATTEMPTS; attempt++) {
		memset(&r->res, 0, sizeof(r->res));
		err = 0;
		if (io(v->fd, DRM_IOCTL_MODE_GETRESOURCES, &r->res, &err) != 0) {
			last_errno = err;
			if (!twophase_retryable(err))
				break;
			continue;
		}
		want_crtcs = r->res.count_crtcs;
		want_conns = r->res.count_connectors;
		want_encs = r->res.count_encoders;
		want_fbs = r->res.count_fbs;
		if (want_crtcs > DIJUN_MAX_OBJECTS) {
			vdi_log("resources: count-clamped count_crtcs=%u limit=%u", want_crtcs,
				DIJUN_MAX_OBJECTS);
			want_crtcs = DIJUN_MAX_OBJECTS;
		}
		if (want_conns > DIJUN_VDI_MAX_CONNECTORS * 4u) {
			vdi_log("resources: count-clamped count_connectors=%u limit=%u",
				want_conns, DIJUN_VDI_MAX_CONNECTORS * 4u);
			want_conns = DIJUN_VDI_MAX_CONNECTORS * 4u;
		}
		if (want_encs > DIJUN_MAX_ENCODERS) {
			vdi_log("resources: count-clamped count_encoders=%u limit=%u",
				want_encs, DIJUN_MAX_ENCODERS);
			want_encs = DIJUN_MAX_ENCODERS;
		}
		if (want_fbs > DIJUN_MAX_FBS) {
			vdi_log("resources: count-clamped count_fbs=%u limit=%u", want_fbs,
				DIJUN_MAX_FBS);
			want_fbs = DIJUN_MAX_FBS;
		}
		if (want_crtcs == 0 || want_conns == 0) {
			vdi_log("resources: crtcs=%u connectors=%u note=no-usable-resources",
				r->res.count_crtcs, r->res.count_connectors);
			return -EINVAL;
		}
		r->res.count_fbs = want_fbs ? want_fbs + DIJUN_VDI_2PHASE_SLACK
			: DIJUN_VDI_2PHASE_SLACK;
		r->res.count_crtcs = want_crtcs + DIJUN_VDI_2PHASE_SLACK;
		r->res.count_connectors = want_conns + DIJUN_VDI_2PHASE_SLACK;
		r->res.count_encoders = want_encs + DIJUN_VDI_2PHASE_SLACK;
		r->res.fb = (uint64_t)(uintptr_t)r->fbs;
		r->res.crtc = (uint64_t)(uintptr_t)r->crtcs;
		r->res.connector = (uint64_t)(uintptr_t)r->connectors;
		r->res.encoder = (uint64_t)(uintptr_t)r->encoders;
		err = 0;
		rc = io(v->fd, DRM_IOCTL_MODE_GETRESOURCES, &r->res, &err);
		if (rc != 0) {
			last_errno = err;
			if (twophase_retryable(err))
				continue;
			break;
		}
		if (r->res.count_crtcs > DIJUN_MAX_OBJECTS ||
			r->res.count_connectors > DIJUN_VDI_MAX_CONNECTORS * 4u ||
			r->res.count_encoders > DIJUN_MAX_ENCODERS ||
			r->res.count_fbs > DIJUN_MAX_FBS) {
			last_errno = ENOSPC;
			continue;
		}
		if (r->res.count_crtcs == 0 || r->res.count_connectors == 0) {
			vdi_log("resources: crtcs=%u connectors=%u note=no-usable-resources",
				r->res.count_crtcs, r->res.count_connectors);
			return -EINVAL;
		}
		return 0;
	}
	vdi_log("resources: giveup attempts=%u errno=%d (%s) crtcs=%u conns=%u enc=%u fbs=%u",
		attempt, last_errno, strerror(last_errno), want_crtcs, want_conns, want_encs,
		want_fbs);
	return -(last_errno ? last_errno : EIO);
}

static int probe_connectors(struct dijun_vdi *v, const char *tag,
	struct dijun_conn_probe *probe)
{
	struct dijun_res r;
	uint32_t i;
	int rc;

	memset(probe, 0, sizeof(*probe));
	probe->ready_index = -1;
	probe->force_index = -1;
	rc = fetch_resources(v, &r);
	if (rc != 0) {
		probe->resources_errno = -rc;
		vdi_log("%s res fail errno=%d (%s)", tag, probe->resources_errno,
			strerror(probe->resources_errno));
		return rc;
	}
	for (i = 0; i < r.res.count_connectors; i++) {
		struct dijun_conn_data data;
		struct dijun_conn_entry *entry;

		if (probe->count >= DIJUN_VDI_MAX_CONNECTORS)
			break;
		rc = fetch_connector(v, r.connectors[i], tag, &data);
		if (rc != 0) {
			vdi_log("%s getconn id=%u fail errno=%d (%s)", tag, r.connectors[i],
				-rc, strerror(-rc));
			continue;
		}
		entry = &probe->entries[probe->count++];
		entry->id = data.conn.connector_id;
		entry->type = data.conn.connector_type;
		entry->status = data.conn.connection;
		entry->modes = data.conn.count_modes;
		entry->encoders = data.conn.count_encoders;

		if (data.conn.connector_type != DRM_MODE_CONNECTOR_WRITEBACK &&
		    data.conn.connection == DRM_MODE_CONNECTED && data.conn.count_modes >= 1) {
			if (probe->ready_index < 0)
				probe->ready_index = (int)(probe->count - 1);
			if (data.conn.connector_type == DRM_MODE_CONNECTOR_DSI)
				probe->ready_index = (int)(probe->count - 1);
		}
		if (data.conn.connection != DRM_MODE_CONNECTED && data.conn.count_modes >= 1 &&
			data.conn.connector_type == DRM_MODE_CONNECTOR_DSI) {
			if (probe->force_index < 0)
				probe->force_index = (int)(probe->count - 1);
		}
		conn_data_free(&data);
	}
	return 0;
}

static int wait_for_connector(struct dijun_vdi *v, struct dijun_conn_probe *last)
{
	uint32_t step = v->wait_step_ms ? v->wait_step_ms : DIJUN_VDI_WAIT_STEP_MS;
	uint32_t budget = v->wait_budget_ms ? v->wait_budget_ms : DIJUN_VDI_WAIT_BUDGET_MS;
	uint32_t max_polls = (budget + step - 1u) / step;
	int start_ms = dijun_sys_now_ms();
	uint32_t n;

	if (max_polls == 0)
		max_polls = 1;
	if (max_polls > 1000)
		max_polls = 1000;
	memset(last, 0, sizeof(*last));
	last->ready_index = -1;
	last->force_index = -1;
	v->wait_polls = 0;
	for (n = 0; n < max_polls; n++) {
		struct dijun_conn_probe probe;
		uint32_t elapsed;
		int rc;
		int i;

		{
			char tag[32];

			(void)snprintf(tag, sizeof(tag), "poll n=%u", n);
			rc = probe_connectors(v, tag, &probe);
		}
		if (rc == 0) {
			for (i = 0; i < (int)probe.count; i++) {
				vdi_log("poll n=%u connector=%s status=%u modes=%u id=%u enc=%u",
					n, connector_type_name(probe.entries[i].type),
					probe.entries[i].status, probe.entries[i].modes,
					probe.entries[i].id, probe.entries[i].encoders);
			}
			*last = probe;
			v->wait_polls = (int)n + 1;
			if (probe.ready_index >= 0) {
				wait_state_write_streak(0);
				vdi_log("connector-wait ready polls=%u status=%u modes=%u budget_ms=%u",
					(uint32_t)n + 1u, probe.entries[probe.ready_index].status,
					probe.entries[probe.ready_index].modes, budget);
				return 0;
			}
		}
		elapsed = (uint32_t)(dijun_sys_now_ms() - start_ms);
		if (elapsed >= budget)
			break;
		if (n + 1u < max_polls)
			(void)usleep((useconds_t)step * 1000u);
	}
	vdi_log("connector-wait timeout polls=%u budget_ms=%u elapsed_ms=%u "
		"note=keep-last-poll-snapshot", v->wait_polls, budget,
		(uint32_t)(dijun_sys_now_ms() - start_ms));
	return -ETIMEDOUT;
}

static int attach_connector(struct dijun_vdi *v, uint32_t connector_id)
{
	struct dijun_res r;
	struct dijun_conn_data data;
	uint32_t selected_crtc = 0;
	int found = 0;
	int err = 0;
	int rc;
	uint32_t e;
	uint32_t k;

	rc = fetch_resources(v, &r);
	if (rc != 0) {
		vdi_log("attach id=%u res fail errno=%d (%s)", connector_id, -rc,
			strerror(-rc));
		return fail(v, DIJUN_STAGE_GET_RESOURCES, -rc);
	}

	rc = fetch_connector(v, connector_id, "attach", &data);
	if (rc != 0) {
		vdi_log("attach id=%u getconn fail errno=%d (%s)", connector_id, -rc,
			strerror(-rc));
		return fail(v, DIJUN_STAGE_GET_CONNECTOR, -rc);
	}
	vdi_log("connector=%s status=%u modes=%u id=%u type=%u mm=%ux%u",
		connector_type_name(data.conn.connector_type), data.conn.connection,
		data.conn.count_modes, data.conn.connector_id, data.conn.connector_type,
		data.conn.mm_width, data.conn.mm_height);
	if (data.conn.count_modes == 0) {
		conn_data_free(&data);
		return fail(v, DIJUN_STAGE_NO_MODES, ENODEV);
	}

	for (e = 0; e < data.conn.count_encoders && !found; e++) {
		struct drm_mode_get_encoder enc;

		memset(&enc, 0, sizeof(enc));
		enc.encoder_id = data.encoders[e];
		if (io(v->fd, DRM_IOCTL_MODE_GETENCODER, &enc, &err) != 0) {
			vdi_log("attach id=%u getenc id=%u fail errno=%d (%s)", connector_id,
				data.encoders[e], err, strerror(err));
			continue;
		}
		for (k = 0; k < r.res.count_crtcs; k++) {
			if ((v->reserved_crtc_mask & (1u << k)) != 0u)
				continue;
			if (enc.possible_crtcs & (1u << k)) {
				selected_crtc = r.crtcs[k];
				v->crtc_index = k;
				v->encoder_id = enc.encoder_id;
				found = 1;
				break;
			}
		}
	}
	if (!found) {
		conn_data_free(&data);
		return fail(v, DIJUN_STAGE_GET_ENCODER, ENODEV);
	}
	rc = pick_mode(v, data.modes, data.conn.count_modes);
	if (rc != 0) {
		conn_data_free(&data);
		return fail(v, DIJUN_STAGE_NO_MODES, ENODEV);
	}
	v->connector_id = data.conn.connector_id;
	v->connector_type = data.conn.connector_type;
	v->crtc_id = selected_crtc;
	v->mm_width = data.conn.mm_width;
	v->mm_height = data.conn.mm_height;
	v->conn_status = (int)data.conn.connection;
	v->conn_modes = data.conn.count_modes;
	conn_data_free(&data);
	return 0;
}

static int discover_connector(struct dijun_vdi *v)
{
	struct dijun_conn_probe last;
	int rc;
	int streak;

	v->force_modeset = 0;
	rc = wait_for_connector(v, &last);
	if (rc == 0) {
		int index = last.ready_index;

		return attach_connector(v, last.entries[index].id);
	}

	streak = wait_state_read_streak() + 1;
	wait_state_write_streak(streak);
	vdi_log("wait-budget degraded streak=%d budget_ms=%u note=next-instance-uses-%u-ms",
		streak, v->wait_budget_ms, DIJUN_VDI_WAIT_BUDGET_DEGRADED_MS);

	if (v->force_disabled || last.force_index < 0)
		return fail(v, DIJUN_STAGE_NO_CONNECTED_DSI_TIMEOUT, ETIMEDOUT);

	v->force_modeset = 1;
	v->conn_status = (int)last.entries[last.force_index].status;
	v->conn_modes = last.entries[last.force_index].modes;
	vdi_log("force-modeset armed conn=%s modes=%u status=%u id=%u note=inline-wait-timeout",
		connector_type_name(last.entries[last.force_index].type),
		last.entries[last.force_index].modes,
		last.entries[last.force_index].status,
		last.entries[last.force_index].id);
	return attach_connector(v, last.entries[last.force_index].id);
}

/* ---------- Plane 发现（5 层 Overlay + RCH_V_3） ---------- */

static int plane_formats_fetch(struct dijun_vdi *v, uint32_t plane_id,
	uint32_t *out_rgb, uint32_t *out_10bit, uint32_t *out_yuv,
	uint32_t *out_count, uint32_t *out_possible_crtcs, int *out_errno)
{
	unsigned attempt;
	uint32_t want = 0;
	int last_errno = 0;
	int err = 0;

	*out_rgb = 0;
	if (out_10bit != NULL)
		*out_10bit = 0;
	if (out_yuv != NULL)
		*out_yuv = 0;
	*out_count = 0;
	*out_errno = 0;
	if (out_possible_crtcs != NULL)
		*out_possible_crtcs = 0;
	for (attempt = 0; attempt < DIJUN_VDI_2PHASE_ATTEMPTS; attempt++) {
		struct drm_mode_get_plane plane;
		uint32_t *formats;
		uint32_t capacity;
		uint32_t f;

		memset(&plane, 0, sizeof(plane));
		plane.plane_id = plane_id;
		err = 0;
		if (io(v->fd, DRM_IOCTL_MODE_GETPLANE, &plane, &err) != 0) {
			*out_errno = err;
			return -err;
		}
		if (out_possible_crtcs != NULL)
			*out_possible_crtcs = plane.possible_crtcs;
		want = plane.count_format_types;
		if (want == 0)
			return 0;
		if (want > 128) {
			vdi_log("plane id=%u formats count-clamped count=%u limit=128", plane_id,
				want);
			want = 128;
		}
		capacity = want + DIJUN_VDI_2PHASE_SLACK;
		formats = calloc(capacity, sizeof(*formats));
		if (formats == NULL) {
			*out_errno = ENOMEM;
			return -ENOMEM;
		}
		plane.count_format_types = capacity;
		plane.format_type_ptr = (uint64_t)(uintptr_t)formats;
		err = 0;
		if (io(v->fd, DRM_IOCTL_MODE_GETPLANE, &plane, &err) != 0) {
			free(formats);
			last_errno = err;
			if (!twophase_retryable(err)) {
				*out_errno = err;
				return -err;
			}
			continue;
		}
		if (plane.count_format_types > capacity) {
			free(formats);
			last_errno = ENOSPC;
			continue;
		}
		if (out_possible_crtcs != NULL)
			*out_possible_crtcs = plane.possible_crtcs;
		for (f = 0; f < plane.count_format_types; f++) {
			if (formats[f] == DRM_FORMAT_XRGB8888 ||
				formats[f] == DRM_FORMAT_ABGR8888 ||
				formats[f] == DRM_FORMAT_ARGB8888)
				*out_rgb = 1;
			if (out_10bit != NULL &&
				(formats[f] == DRM_FORMAT_ABGR2101010 ||
				 formats[f] == DRM_FORMAT_ARGB2101010 ||
				 formats[f] == DRM_FORMAT_P010))
				*out_10bit = 1;
			if (out_yuv != NULL &&
				(formats[f] == DRM_FORMAT_NV12 ||
				 formats[f] == DRM_FORMAT_NV21 ||
				 formats[f] == DRM_FORMAT_P010))
				*out_yuv = 1;
		}
		*out_count = plane.count_format_types;
		free(formats);
		return 0;
	}
	*out_errno = last_errno;
	return -(last_errno ? last_errno : EAGAIN);
}

static int plane_ids_fetch(struct dijun_vdi *v, uint32_t *planes, uint32_t capacity,
	uint32_t *out_count)
{
	unsigned attempt;
	uint32_t want = 0;
	int last_errno = 0;
	int err = 0;

	*out_count = 0;
	for (attempt = 0; attempt < DIJUN_VDI_2PHASE_ATTEMPTS; attempt++) {
		struct drm_mode_get_plane_res plane_res;

		memset(&plane_res, 0, sizeof(plane_res));
		err = 0;
		if (io(v->fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &plane_res, &err) != 0) {
			last_errno = err;
			if (!twophase_retryable(err))
				break;
			continue;
		}
		want = plane_res.count_planes;
		if (want == 0)
			return -ENODEV;
		if (want > capacity) {
			vdi_log("planes: count-clamped count=%u capacity=%u", want, capacity);
			want = capacity;
		}
		plane_res.count_planes = capacity;
		plane_res.plane_id_ptr = (uint64_t)(uintptr_t)planes;
		err = 0;
		if (io(v->fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &plane_res, &err) != 0) {
			last_errno = err;
			if (twophase_retryable(err))
				continue;
			break;
		}
		if (plane_res.count_planes > capacity) {
			last_errno = ENOSPC;
			continue;
		}
		*out_count = plane_res.count_planes;
		return 0;
	}
	vdi_log("planes: giveup attempts=%u errno=%d (%s) want=%u capacity=%u", attempt,
		last_errno, strerror(last_errno), want, capacity);
	return -(last_errno ? last_errno : EIO);
}

static int plane_id_is_reserved(const struct dijun_vdi *v, uint32_t plane_id)
{
	uint32_t i;

	for (i = 0; i < v->reserved_plane_count && i < DIJUN_VDI_MAX_PLANES; i++) {
		if (v->reserved_plane_ids[i] == plane_id)
			return 1;
	}
	return 0;
}

static int rch_id_is_video(uint32_t rch_id)
{
	return rch_id < DIJUN_RCH_COUNT &&
		((DIJUN_DPU_VIDEO_RCH_MASK >> rch_id) & 1u) != 0u;
}

static void plane_clear_resident_fd(struct dijun_vdi_plane *p)
{
	if (p == NULL)
		return;
	if (p->resident_fd_valid != 0u && p->resident_fd_owned != 0u && p->resident_fd >= 0)
		(void)dijun_sys_close(p->resident_fd);
	p->resident_fd = -1;
	p->resident_fd_valid = 0u;
	p->resident_fd_owned = 0u;
}

static void plane_set_resident_fd(const struct dijun_vdi *v,
	struct dijun_vdi_plane *p, int32_t src_fd)
{
	if (p == NULL)
		return;
	if (v != NULL && !v->is_external && src_fd >= 0) {
		if (v->entry_managed_layers != 0u) {
			plane_clear_resident_fd(p);
			p->resident_fd = src_fd;
			p->resident_fd_valid = 1u;
			p->resident_fd_owned = 0u;
			return;
		}
		if (p->resident_fd_valid != 0u && p->resident_fd_owned != 0u &&
		    p->resident_fd == src_fd)
			return;
		plane_clear_resident_fd(p);
		{
			int dup_fd = dijun_sys_dup_cloexec(src_fd);

			if (dup_fd >= 0) {
				p->resident_fd = dup_fd;
				p->resident_fd_valid = 1u;
				p->resident_fd_owned = 1u;
			}
		}
		return;
	}
	plane_clear_resident_fd(p);
}

static void vdi_clear_active_client_fd(struct dijun_vdi *v)
{
	if (v == NULL)
		return;
	if (v->active_client_fd_valid != 0u && v->active_client_fd_owned != 0u &&
	    v->active_client_fd >= 0)
		(void)dijun_sys_close(v->active_client_fd);
	v->active_client_fd = -1;
	v->active_client_fd_valid = 0u;
	v->active_client_fd_owned = 0u;
}

static void vdi_set_active_client_fd(struct dijun_vdi *v, int32_t src_fd)
{
	if (v == NULL)
		return;
	if (!v->is_external && src_fd >= 0) {
		if (v->entry_managed_layers != 0u) {
			vdi_clear_active_client_fd(v);
			v->active_client_fd = src_fd;
			v->active_client_fd_valid = 1u;
			v->active_client_fd_owned = 0u;
			return;
		}
		if (v->active_client_fd_valid != 0u && v->active_client_fd_owned != 0u &&
		    v->active_client_fd == src_fd)
			return;
		vdi_clear_active_client_fd(v);
		{
			int dup_fd = dijun_sys_dup_cloexec(src_fd);

			if (dup_fd >= 0) {
				v->active_client_fd = dup_fd;
				v->active_client_fd_valid = 1u;
				v->active_client_fd_owned = 1u;
			}
		}
		return;
	}
	vdi_clear_active_client_fd(v);
}

void dijun_vdi_invalidate_borrowed_fd(struct dijun_vdi *v, int32_t closing_fd)
{
	uint32_t i;

	if (v == NULL || closing_fd < 0)
		return;
	if (v->active_client_fd_valid != 0u && v->active_client_fd_owned == 0u &&
	    v->active_client_fd == closing_fd) {
		v->active_client_fd = -1;
		v->active_client_fd_valid = 0u;
	}
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++) {
		struct dijun_vdi_plane *p = &v->hw_planes[i];

		if (p->resident_fd_valid != 0u && p->resident_fd_owned == 0u &&
		    p->resident_fd == closing_fd) {
			p->resident_fd = -1;
			p->resident_fd_valid = 0u;
		}
	}
}

static int discover_plane(struct dijun_vdi *v)
{
	uint32_t planes[64];
	uint32_t count_planes = 0;
	uint32_t i;
	struct dijun_vdi_plane candidates[DIJUN_VDI_MAX_PLANES];
	uint32_t cand_count = 0;
	int primary_idx = -1;
	int any_cmdlist_prop = 0;
	int rc;

	rc = plane_ids_fetch(v, planes, (uint32_t)(sizeof(planes) / sizeof(planes[0])),
		&count_planes);
	if (rc != 0)
		return fail(v, DIJUN_STAGE_GET_PLANE, -rc);

	vdi_log("planes=%u (UNIVERSAL_PLANES 已置位后枚举)", count_planes);
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++)
		plane_clear_resident_fd(&v->hw_planes[i]);
	memset(candidates, 0, sizeof(candidates));
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++)
		candidates[i].resident_fd = -1;
	memset(v->hw_planes, 0, sizeof(v->hw_planes));
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++)
		v->hw_planes[i].resident_fd = -1;
	v->hw_plane_count = 0;
	v->video_plane_idx = -1;
	v->has_cmdlist_rch_pool = 0;
	v->plane_id = 0;

	for (i = 0; i < count_planes && cand_count < DIJUN_VDI_MAX_PLANES; i++) {
		uint32_t type_prop = 0;
		uint64_t type_value = 0;
		uint32_t rch_prop = 0;
		uint64_t rch_value = 0;
		uint32_t cmdlist_prop = 0;
		uint32_t count_format = 0;
		uint32_t argb = 0, tenbit = 0, yuv = 0;
		int fmt_errno = 0;
		uint32_t possible_crtcs = 0;
		int primary = 0;
		struct dijun_vdi_plane *slot;

		if (plane_id_is_reserved(v, planes[i]))
			continue;
		rc = plane_formats_fetch(v, planes[i], &argb, &tenbit, &yuv, &count_format,
			&possible_crtcs, &fmt_errno);
		if (rc != 0) {
			vdi_log("plane id=%u formats fail errno=%d (%s)", planes[i], fmt_errno,
				strerror(fmt_errno));
			continue;
		}
		if ((!argb && !yuv) || !(possible_crtcs & (1u << v->crtc_index)))
			continue;
		if (object_prop_lookup(v->fd, planes[i], DRM_MODE_OBJECT_PLANE,
				"type", &type_prop, &type_value) != 0)
			type_value = 0;
		primary = (type_value == DRM_PLANE_TYPE_PRIMARY);
		/* 保留其他 CRTC 的 PRIMARY 平面供外接 DP-1 / Writeback 独立绑定 */
		if (primary && primary_idx >= 0)
			continue;
		slot = &candidates[cand_count];
		slot->id = planes[i];
		slot->possible_crtcs = possible_crtcs;
		slot->type = (uint32_t)type_value;
		slot->supports_rgb = (int)argb;
		slot->supports_10bit = (int)tenbit;
		slot->supports_yuv = (int)yuv;
		slot->active_rch_id = -1;
		if (object_prop_lookup(v->fd, planes[i], DRM_MODE_OBJECT_PLANE,
				"rch_id", &rch_prop, &rch_value) == 0 && rch_prop != 0u) {
			slot->has_rch_id = 1;
			slot->rch_id = (uint32_t)rch_value;
			slot->rch_id_prop = rch_prop;
		}
		if (object_prop_id(v->fd, planes[i], DRM_MODE_OBJECT_PLANE,
				"cmdlist_node_id", &cmdlist_prop) == 0 && cmdlist_prop != 0u) {
			slot->has_cmdlist_node_id = 1;
			slot->cmdlist_node_id_prop = cmdlist_prop;
			any_cmdlist_prop = 1;
		}
		slot->is_video = slot->has_cmdlist_node_id ||
			(slot->has_rch_id && rch_id_is_video(slot->rch_id)) || yuv;
		vdi_log("plane id=%u primary=%d possible_crtcs=0x%x xrgb=%d yuv=%d rch=%u rch_prop=%u cmdlist=%d formats=%u",
			planes[i], primary, possible_crtcs, argb, yuv,
			slot->has_rch_id ? slot->rch_id : 0u, slot->rch_id_prop,
			slot->has_cmdlist_node_id, count_format);
		if (primary && primary_idx < 0)
			primary_idx = (int)cand_count;
		cand_count++;
	}

	if (primary_idx < 0)
		return fail(v, DIJUN_STAGE_GET_PLANE, ENODEV);

	v->has_cmdlist_rch_pool = any_cmdlist_prop;
	/* slot 0 固定为主平面，其余平面依序填满最多 10 层；OS4 6.18 具备 cmdlist_node_id 时解除 DP-1 单平面封顶 */
	v->hw_planes[0] = candidates[primary_idx];
	v->hw_plane_count = 1;
	if (v->is_external && !v->hw_planes[0].has_rch_id && !v->has_cmdlist_rch_pool) {
		vdi_log("dp-os4-lite-rch: capping external planes to primary id=%u (rch_id & cmdlist_node_id absent)",
			v->hw_planes[0].id);
	} else {
		for (i = 0; i < cand_count; i++) {
			if ((int)i == primary_idx)
				continue;
			if (v->hw_plane_count < DIJUN_VDI_MAX_PLANES)
				v->hw_planes[v->hw_plane_count++] = candidates[i];
		}
	}
	v->plane_id = v->hw_planes[0].id;
	for (i = 0; i < v->hw_plane_count; i++) {
		if (v->hw_planes[i].has_rch_id && v->hw_planes[i].rch_id == DIJUN_RCH_V_3) {
			v->video_plane_idx = (int)i;
			break;
		}
	}
	if (v->video_plane_idx < 0) {
		for (i = 1; i < v->hw_plane_count; i++) {
			if (v->hw_planes[i].is_video) {
				v->video_plane_idx = (int)i;
				break;
			}
		}
	}
	if (v->video_plane_idx < 0 && v->hw_planes[0].is_video)
		v->video_plane_idx = 0;
	vdi_log("planes bound count=%u primary=%u video_idx=%d cmdlist_pool=%d",
		v->hw_plane_count, v->plane_id, v->video_plane_idx, v->has_cmdlist_rch_pool);
	return 0;
}

static int discover_one_plane_props(struct dijun_vdi *v, struct dijun_vdi_plane *p)
{
	int status;

	status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "FB_ID", &p->fb_id_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "CRTC_ID", &p->crtc_id_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "SRC_X", &p->src_x_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "SRC_Y", &p->src_y_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "SRC_W", &p->src_w_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "SRC_H", &p->src_h_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "CRTC_X", &p->crtc_x_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "CRTC_Y", &p->crtc_y_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "CRTC_W", &p->crtc_w_prop);
	if (status == 0)
		status = object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "CRTC_H", &p->crtc_h_prop);
	if (status != 0)
		return status;

	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "zpos", &p->zpos_prop) != 0)
		p->zpos_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "alpha", &p->alpha_prop) != 0)
		p->alpha_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "pixel blend mode", &p->blend_mode_prop) != 0)
		p->blend_mode_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "rotation", &p->rotation_prop) != 0) {
		p->rotation_prop = 0;
		p->rotation_supported_mask = DRM_MODE_ROTATE_0;
	} else {
		struct drm_mode_get_property prop;
		uint64_t vals[32];
		uint32_t mask = 0;
		int rerr = 0;

		memset(&prop, 0, sizeof(prop));
		prop.prop_id = p->rotation_prop;
		if (io(v->fd, DRM_IOCTL_MODE_GETPROPERTY, &prop, &rerr) == 0 &&
		    (prop.flags & DRM_MODE_PROP_BITMASK) != 0 &&
		    prop.count_values > 0) {
			uint32_t cnt = prop.count_values > 32u ? 32u : prop.count_values;
			uint32_t k;

			memset(vals, 0, sizeof(vals));
			memset(&prop, 0, sizeof(prop));
			prop.prop_id = p->rotation_prop;
			prop.count_values = cnt;
			prop.values_ptr = (uint64_t)(uintptr_t)vals;
			if (io(v->fd, DRM_IOCTL_MODE_GETPROPERTY, &prop, &rerr) == 0) {
				for (k = 0; k < cnt && k < prop.count_values; k++) {
					if (vals[k] < 32u)
						mask |= (1u << (uint32_t)vals[k]);
				}
			}
		}
		p->rotation_supported_mask = mask != 0u ? mask : DRM_MODE_ROTATE_0;
	}
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "acquire_fence_fd",
			&p->acquire_fence_fd_prop) != 0)
		p->acquire_fence_fd_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "plane_ext_state",
			&p->ext_state_prop) != 0)
		p->ext_state_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "rch_protected_buffer",
			&p->protected_prop) != 0)
		p->protected_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "sharefd",
			&p->sharefd_prop) != 0)
		p->sharefd_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "sram",
			&p->sram_prop) != 0)
		p->sram_prop = 0;
	{
		uint64_t rch_val = 0;

		if (object_prop_lookup(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "rch_id",
				&p->rch_id_prop, &rch_val) != 0 || p->rch_id_prop == 0u) {
			p->rch_id_prop = 0u;
			p->has_rch_id = 0;
		} else {
			p->has_rch_id = 1;
			p->rch_id = (uint32_t)rch_val;
		}
	}
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "cmdlist_node_id",
			&p->cmdlist_node_id_prop) != 0) {
		p->cmdlist_node_id_prop = 0;
		p->has_cmdlist_node_id = 0;
	} else {
		p->has_cmdlist_node_id = (p->cmdlist_node_id_prop != 0u) ? 1 : 0;
	}
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_Y2R_EN",
			&p->prepq_y2r_en_prop) != 0)
		p->prepq_y2r_en_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_Y2R",
			&p->prepq_y2r_prop) != 0)
		p->prepq_y2r_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_SCALER_EN",
			&p->prepq_scaler_en_prop) != 0)
		p->prepq_scaler_en_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_SCALER",
			&p->prepq_scaler_prop) != 0)
		p->prepq_scaler_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_TM_EN",
			&p->prepq_tm_en_prop) != 0)
		p->prepq_tm_en_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_TM",
			&p->prepq_tm_prop) != 0)
		p->prepq_tm_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_LUT3D_EN",
			&p->prepq_lut3d_en_prop) != 0)
		p->prepq_lut3d_en_prop = 0;
	if (object_prop_id(v->fd, p->id, DRM_MODE_OBJECT_PLANE, "PLANE_COLOR_LUT3D",
			&p->prepq_lut3d_prop) != 0)
		p->prepq_lut3d_prop = 0;
	return 0;
}

static int discover_properties(struct dijun_vdi *v)
{
	int status;
	uint32_t i;

	status = object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "ACTIVE",
		&v->crtc_active_prop);
	if (status != 0)
		return fail(v, DIJUN_STAGE_CRTC_PROP, -status);
	status = object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "MODE_ID",
		&v->crtc_mode_id_prop);
	if (status != 0)
		return fail(v, DIJUN_STAGE_CRTC_PROP, -status);
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "OUT_FENCE_PTR",
			&v->crtc_out_fence_prop) != 0)
		v->crtc_out_fence_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "present_fence_ptr",
			&v->crtc_present_fence_prop) != 0)
		v->crtc_present_fence_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "release_fence_ptr",
			&v->crtc_release_fence_prop) != 0)
		v->crtc_release_fence_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_MUL_MATRIX",
			&v->crtc_mul_matrix_prop) != 0)
		v->crtc_mul_matrix_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_MUL_MATRIX_EN",
			&v->crtc_mul_matrix_en_prop) != 0)
		v->crtc_mul_matrix_en_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_COLOR_MATRIX",
			&v->crtc_color_matrix_prop) != 0)
		v->crtc_color_matrix_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_COLOR_MATRIX_EN",
			&v->crtc_color_matrix_en_prop) != 0)
		v->crtc_color_matrix_en_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_3DLUT",
			&v->crtc_post_3dlut_prop) != 0)
		v->crtc_post_3dlut_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_3DLUT_EN",
			&v->crtc_post_3dlut_en_prop) != 0)
		v->crtc_post_3dlut_en_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_USR_GAMMA",
			&v->crtc_post_gamma_prop) != 0)
		v->crtc_post_gamma_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_USR_GAMMA_EN",
			&v->crtc_post_gamma_en_prop) != 0)
		v->crtc_post_gamma_en_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_DITHER",
			&v->crtc_post_dither_prop) != 0)
		v->crtc_post_dither_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_DITHER_EN",
			&v->crtc_post_dither_en_prop) != 0)
		v->crtc_post_dither_en_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_HIST",
			&v->crtc_post_hist_prop) != 0)
		v->crtc_post_hist_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_POSTPQ_HIST_READ_MODE",
			&v->crtc_post_hist_read_mode_prop) != 0)
		v->crtc_post_hist_read_mode_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "update_en",
			&v->crtc_update_en_prop) != 0)
		v->crtc_update_en_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "crtc_ext_state",
			&v->crtc_ext_state_prop) != 0 &&
		object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "ext_state",
			&v->crtc_ext_state_prop) != 0)
		v->crtc_ext_state_prop = 0;
	if (object_prop_id(v->fd, v->crtc_id, DRM_MODE_OBJECT_CRTC, "DPU_CRTC_FRAME_NUMBER",
			&v->crtc_frame_no_prop) != 0)
		v->crtc_frame_no_prop = 0;

	status = object_prop_id(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
		"CRTC_ID", &v->conn_crtc_id_prop);
	if (status != 0)
		return fail(v, DIJUN_STAGE_CONNECTOR_PROP, -status);
	if (object_prop_id(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"power_mode", &v->conn_power_mode_prop) != 0 &&
		object_prop_id(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"dpu_drm_pm_mode", &v->conn_power_mode_prop) != 0)
		v->conn_power_mode_prop = 0;
	v->conn_panel_caps_blob_id = 0;
	if (object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"PANEL_CAPS", &v->conn_panel_caps_prop, &v->conn_panel_caps_blob_id) != 0 &&
		object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"panel_caps", &v->conn_panel_caps_prop, &v->conn_panel_caps_blob_id) != 0) {
		v->conn_panel_caps_prop = 0;
		v->conn_panel_caps_blob_id = 0;
	}
	v->conn_edid_blob_id = 0;
	if (object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"EDID", &v->conn_edid_prop, &v->conn_edid_blob_id) != 0) {
		v->conn_edid_prop = 0;
		v->conn_edid_blob_id = 0;
	}
	if (object_prop_id(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"HDR_OUTPUT_METADATA", &v->conn_hdr_output_meta_prop) != 0)
		v->conn_hdr_output_meta_prop = 0;
	v->conn_dp_hdr_caps_blob_id = 0;
	if (object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"dp_hdr_caps", &v->conn_dp_hdr_caps_prop, &v->conn_dp_hdr_caps_blob_id) != 0 &&
		object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"hdr_caps", &v->conn_dp_hdr_caps_prop, &v->conn_dp_hdr_caps_blob_id) != 0) {
		v->conn_dp_hdr_caps_prop = 0;
		v->conn_dp_hdr_caps_blob_id = 0;
	}
	if (object_prop_id(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"dp_hdr_metadata", &v->conn_dp_hdr_meta_prop) != 0 &&
		object_prop_id(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"hdr_metadata", &v->conn_dp_hdr_meta_prop) != 0)
		v->conn_dp_hdr_meta_prop = 0;

	for (i = 0; i < v->hw_plane_count; i++) {
		status = discover_one_plane_props(v, &v->hw_planes[i]);
		if (status != 0)
			return fail(v, DIJUN_STAGE_PLANE_PROP, -status);
	}
	if (v->hw_plane_count > 0) {
		v->plane_fb_id_prop = v->hw_planes[0].fb_id_prop;
		v->plane_crtc_id_prop = v->hw_planes[0].crtc_id_prop;
		v->plane_src_x_prop = v->hw_planes[0].src_x_prop;
		v->plane_src_y_prop = v->hw_planes[0].src_y_prop;
		v->plane_src_w_prop = v->hw_planes[0].src_w_prop;
		v->plane_src_h_prop = v->hw_planes[0].src_h_prop;
		v->plane_crtc_x_prop = v->hw_planes[0].crtc_x_prop;
		v->plane_crtc_y_prop = v->hw_planes[0].crtc_y_prop;
		v->plane_crtc_w_prop = v->hw_planes[0].crtc_w_prop;
		v->plane_crtc_h_prop = v->hw_planes[0].crtc_h_prop;
		v->plane_ext_state_prop = v->hw_planes[0].ext_state_prop;
		v->plane_sharefd_prop = v->hw_planes[0].sharefd_prop;
	}
	vdi_log("xring-props crtc[update_en=%u ext=%u frame_no=%u fence=%u rel_fence=%u] "
		"conn[power_mode=%u] plane0[ext=%u sharefd=%u acq=%u rch=%u cmdlist=%u]",
		v->crtc_update_en_prop, v->crtc_ext_state_prop, v->crtc_frame_no_prop,
		v->crtc_present_fence_prop, v->crtc_release_fence_prop,
		v->conn_power_mode_prop,
		v->plane_ext_state_prop, v->plane_sharefd_prop,
		v->hw_plane_count > 0 ? v->hw_planes[0].acquire_fence_fd_prop : 0u,
		v->hw_plane_count > 0 ? v->hw_planes[0].rch_id_prop : 0u,
		v->hw_plane_count > 0 ? v->hw_planes[0].cmdlist_node_id_prop : 0u);
	if (v->hw_plane_count > 0u && v->hw_planes[0].rch_id_prop == 0u &&
	    !v->rch_id_prop_absent_logged) {
		v->rch_id_prop_absent_logged = 1u;
		vdi_log("plane-rch-id-prop absent (fail-soft skip rch_id write; cmdlist_pool=%d ext=%d)",
			v->has_cmdlist_rch_pool, v->is_external);
	}
	return 0;
}

/* ---------- mode blob ---------- */

static void invalidate_and_destroy_mode_blob(struct dijun_vdi *v, uint32_t blob_id)
{
	uint32_t k;

	if (v == NULL || blob_id == 0)
		return;
	for (k = 0; k < DIJUN_VDI_MAX_MODES; k++) {
		if (v->mode_blobs[k] == blob_id)
			v->mode_blobs[k] = 0;
	}
	if (v->hw_mode_blob == blob_id)
		v->hw_mode_blob = 0;
	if (v->mode_blob == blob_id)
		v->mode_blob = 0;
	if (v->fd >= 0)
		destroy_blob_safe(v->fd, blob_id);
}

/*
 * 按指定 mode_id 获取或创建 MODE_ID blob（缓存在 v->mode_blobs[mode_id]），
 * 绝不改写 v->hw_mode / v->hw_mode_blob / v->mode_blob，杜绝去抖或试算期间状态撕裂。
 */
static int ensure_mode_blob_for_id(struct dijun_vdi *v, uint32_t mode_id, uint32_t *out_blob)
{
	struct drm_mode_create_blob blob;
	int err = 0;

	if (out_blob != NULL)
		*out_blob = 0;
	if (v == NULL || mode_id >= v->mode_count || mode_id >= DIJUN_VDI_MAX_MODES)
		return -EINVAL;
	if (v->mode_blobs[mode_id] != 0u) {
		if (out_blob != NULL)
			*out_blob = v->mode_blobs[mode_id];
		return 0;
	}
	memset(&blob, 0, sizeof(blob));
	blob.data = (uint64_t)(uintptr_t)v->modes[mode_id].raw_bytes;
	blob.length = sizeof(struct drm_mode_modeinfo);
	if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0)
		return fail(v, DIJUN_STAGE_MODE_BLOB, err);
	v->mode_blobs[mode_id] = blob.blob_id;
	if (out_blob != NULL)
		*out_blob = blob.blob_id;
	return 0;
}

/*
 * 确保当前内核 CRTC 已生效模式 v->hw_mode 对应的 v->hw_mode_blob 有效。
 * 供常规 TEST_ONLY 与 flags=0 (client / overlay) 帧提交唯一调用，确保永远不出现
 * "携带未 modeset 新 MODE_ID 却无 ALLOW_MODESET" 的 errno=22 (EINVAL) 冻屏。
 */
static int ensure_hw_mode_blob(struct dijun_vdi *v, uint32_t *out_blob)
{
	uint32_t active_id;
	uint32_t blob_id = 0;
	int rc;

	if (out_blob != NULL)
		*out_blob = 0;
	if (v == NULL || v->mode_count == 0u)
		return -EINVAL;
	active_id = v->hw_mode < v->mode_count ? v->hw_mode : v->selected_mode;
	if (active_id < DIJUN_VDI_MAX_MODES && v->hw_mode_blob != 0u &&
		v->mode_blobs[active_id] == v->hw_mode_blob) {
		v->mode_blob = v->hw_mode_blob;
		if (out_blob != NULL)
			*out_blob = v->hw_mode_blob;
		return 0;
	}
	rc = ensure_mode_blob_for_id(v, active_id, &blob_id);
	if (rc != 0)
		return rc;
	v->hw_mode = active_id;
	v->hw_mode_blob = blob_id;
	v->mode_blob = blob_id;
	if (out_blob != NULL)
		*out_blob = blob_id;
	return 0;
}

/* 仅用于初始化、灭屏上电 (power_on) 与 ALLOW_MODESET 电源跃迁：准备 selected_mode 的 blob */
static int ensure_mode_blob(struct dijun_vdi *v)
{
	struct dijun_conn_data data;
	struct drm_mode_create_blob blob;
	uint32_t mode_index = 0;
	uint32_t i;
	int matched = 0;
	int err = 0;
	int rc;

	if (v->selected_mode < v->mode_count && v->selected_mode < DIJUN_VDI_MAX_MODES) {
		if (v->mode_blobs[v->selected_mode] != 0) {
			v->mode_blob = v->mode_blobs[v->selected_mode];
			if (!v->powered_on)
				v->hw_mode_blob = v->mode_blob;
			v->fb_width = v->modes[v->selected_mode].width;
			v->fb_height = v->modes[v->selected_mode].height;
			return 0;
		}
		if (!v->powered_on)
			v->mode_blob = 0;
	} else if (v->mode_blob != 0) {
		return 0;
	}
	rc = fetch_connector(v, v->connector_id, "mode-blob", &data);
	if (rc != 0)
		return fail(v, DIJUN_STAGE_MODE_BLOB, -rc);
	vdi_log("mode-blob connector=%s status=%u modes=%u id=%u",
		connector_type_name(data.conn.connector_type), data.conn.connection,
		data.conn.count_modes, data.conn.connector_id);
	if (data.conn.count_modes == 0) {
		conn_data_free(&data);
		return fail(v, DIJUN_STAGE_NO_MODES, ENODEV);
	}
	if (v->selected_mode >= v->mode_count) {
		conn_data_free(&data);
		return fail(v, DIJUN_STAGE_NO_MODES, EINVAL);
	}
	for (i = 0; i < data.conn.count_modes; i++) {
		if (memcmp(&data.modes[i], v->modes[v->selected_mode].raw_bytes,
				sizeof(struct drm_mode_modeinfo)) == 0) {
			mode_index = i;
			matched = 1;
			break;
		}
	}
	if (!matched) {
		for (i = 0; i < data.conn.count_modes; i++) {
			if (data.modes[i].hdisplay == v->modes[v->selected_mode].width &&
				data.modes[i].vdisplay == v->modes[v->selected_mode].height &&
				data.modes[i].vrefresh == v->modes[v->selected_mode].refresh) {
				mode_index = i;
				matched = 1;
				break;
			}
		}
	}
	if (!matched)
		mode_index = 0;

	memset(&blob, 0, sizeof(blob));
	blob.data = (uint64_t)(uintptr_t)&data.modes[mode_index];
	blob.length = sizeof(struct drm_mode_modeinfo);
	rc = io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err);
	if (rc != 0) {
		conn_data_free(&data);
		return fail(v, DIJUN_STAGE_MODE_BLOB, err);
	}
	v->fb_width = data.modes[mode_index].hdisplay;
	v->fb_height = data.modes[mode_index].vdisplay;
	v->mode_blob = blob.blob_id;
	if (!v->powered_on)
		v->hw_mode_blob = blob.blob_id;
	if (v->selected_mode < DIJUN_VDI_MAX_MODES)
		v->mode_blobs[v->selected_mode] = blob.blob_id;
	vdi_log("mode-blob id=%u %ux%u@%u name=%.*s", blob.blob_id, v->fb_width,
		v->fb_height, v->modes[v->selected_mode].refresh, DRM_DISPLAY_MODE_LEN,
		data.modes[mode_index].name);
	conn_data_free(&data);
	return 0;
}

/* ---------- dumb buffer ---------- */

static void fill_pattern(void *base, uint32_t width, uint32_t height, uint32_t pitch)
{
	uint32_t y, x, stride = pitch / 4;

	for (y = 0; y < height; y++) {
		uint32_t *row = (uint32_t *)((uint8_t *)base + (size_t)y * pitch);

		for (x = 0; x < width && x < stride; x++)
			row[x] = 0x00000000u;
	}
}

static int ensure_dumb_fb(struct dijun_vdi *v, uint32_t index)
{
	struct drm_mode_create_dumb create;
	struct drm_mode_map_dumb map;
	struct drm_mode_fb_cmd2 fb;
	void *base;
	int err = 0;
	int rc;

	if (v->fb_id[index] != 0)
		return 0;
	if (v->fb_width == 0 || v->fb_height == 0)
		return fail(v, DIJUN_STAGE_CREATE_DUMB, EINVAL);

	memset(&create, 0, sizeof(create));
	create.width = v->fb_width;
	create.height = v->fb_height;
	create.bpp = 32;
	create.flags = 0;
	rc = io(v->fd, DRM_IOCTL_MODE_CREATEDUMB, &create, &err);
	if (rc != 0)
		return fail(v, DIJUN_STAGE_CREATE_DUMB, err);

	memset(&map, 0, sizeof(map));
	map.handle = create.handle;
	rc = io(v->fd, DRM_IOCTL_MODE_MAP_DUMB, &map, &err);
	if (rc != 0) {
		struct drm_mode_destroy_dumb destroy;

		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = create.handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		return fail(v, DIJUN_STAGE_MAP_DUMB, err);
	}
	base = dijun_sys_mmap(NULL, (size_t)create.size, PROT_READ | PROT_WRITE,
		MAP_SHARED, v->fd, (long)map.offset);
	if (base == MAP_FAILED)
		return fail(v, DIJUN_STAGE_MAP_DUMB, errno);
	fill_pattern(base, create.width, create.height, create.pitch);
	(void)dijun_sys_munmap(base, (size_t)create.size);

	memset(&fb, 0, sizeof(fb));
	fb.width = create.width;
	fb.height = create.height;
	fb.pixel_format = DRM_FORMAT_XRGB8888;
	fb.handles[0] = create.handle;
	fb.pitches[0] = create.pitch;
	rc = io(v->fd, DRM_IOCTL_MODE_ADDFB2, &fb, &err);
	if (rc != 0) {
		struct drm_mode_destroy_dumb destroy;

		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = create.handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		return fail(v, DIJUN_STAGE_ADD_FB, err);
	}
	v->gem_handle[index] = create.handle;
	v->pitch[index] = create.pitch;
	v->fb_id[index] = fb.fb_id;
	vdi_log("dumb fb[%u] fb_id=%u handle=%u pitch=%u %ux%u XRGB8888",
		index, fb.fb_id, create.handle, create.pitch, create.width, create.height);
	return 0;
}

static void destroy_splash_fb(struct dijun_vdi *v)
{
	uint32_t i;
	int err = 0;
	int had_any = 0;

	if (v == NULL || v->fd < 0)
		return;
	for (i = 0; i < 2u; i++) {
		if (v->splash_fb_id[i] != 0u) {
			rmfb_safe(v, v->splash_fb_id[i]);
			v->splash_fb_id[i] = 0u;
			had_any = 1;
		}
	}
	if (v->splash_gem_handle != 0u) {
		struct drm_mode_destroy_dumb destroy;

		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = v->splash_gem_handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		v->splash_gem_handle = 0u;
		had_any = 1;
	}
	v->splash_pitch = 0u;
	v->splash_dumb_size = 0ull;
	if (had_any) {
		v->splash_reclaimed_count++;
		vdi_log("boot-splash reclaimed frames=%u", v->frame_commit_count);
	}
}

static void unmap_aod_fp_slots(struct dijun_vdi *v)
{
	uint32_t i;

	if (v == NULL)
		return;
	for (i = 0u; i < 2u; i++) {
		if (v->aod_fp_map[i] != NULL) {
			(void)dijun_sys_munmap(v->aod_fp_map[i], v->aod_fp_map_size[i]);
			v->aod_fp_map[i] = NULL;
			v->aod_fp_map_size[i] = 0u;
		}
	}
}

static void destroy_aod_and_solid_fbs(struct dijun_vdi *v)
{
	uint32_t i;
	int err = 0;

	if (v == NULL)
		return;
	unmap_aod_fp_slots(v);
	if (v->fd < 0)
		return;
	destroy_splash_fb(v);
	for (i = 0; i < 2u; i++) {
		if (v->aod_fb_id[i] != 0u) {
			rmfb_safe(v, v->aod_fb_id[i]);
			v->aod_fb_id[i] = 0u;
		}
		if (v->aod_gem_handle[i] != 0u) {
			struct drm_mode_destroy_dumb destroy;

			memset(&destroy, 0, sizeof(destroy));
			destroy.handle = v->aod_gem_handle[i];
			(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
			v->aod_gem_handle[i] = 0u;
		}
		v->aod_pitch[i] = 0u;
		v->aod_dumb_size[i] = 0ull;
		v->fp_anim_base_valid[i] = 0u;
		v->fp_anim_dirty_valid[i] = 0u;
	}
	for (i = 0; i < DIJUN_VDI_MAX_SOLID_FBS; i++) {
		uint32_t b;

		for (b = 0; b < DIJUN_VDI_SOLID_RING; b++) {
			if (v->solid_fb_id[i][b] != 0u) {
				rmfb_safe(v, v->solid_fb_id[i][b]);
				v->solid_fb_id[i][b] = 0u;
			}
			if (v->solid_gem_handle[i][b] != 0u) {
				struct drm_mode_destroy_dumb destroy;

				memset(&destroy, 0, sizeof(destroy));
				destroy.handle = v->solid_gem_handle[i][b];
				(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
				v->solid_gem_handle[i][b] = 0u;
			}
			v->solid_pitch[i][b] = 0u;
			v->solid_dumb_size[i][b] = 0ull;
			v->solid_color_argb[i][b] = 0u;
			v->solid_color_valid[i][b] = 0u;
		}
		v->solid_active_idx[i] = 0u;
		v->solid_last_committed_idx[i] = 0u;
		v->solid_last_committed_valid[i] = 0u;
	}
}

static void sync_solid_committed_slots(struct dijun_vdi *v)
{
	uint32_t s;
	uint32_t b;
	uint32_t p;

	if (v == NULL)
		return;
	for (s = 0u; s < DIJUN_VDI_MAX_SOLID_FBS; s++) {
		for (p = 0u; p < v->hw_plane_count && p < DIJUN_VDI_MAX_PLANES; p++) {
			uint32_t afb = v->hw_planes[p].active_fb_id;

			if (afb == 0u)
				continue;
			for (b = 0u; b < DIJUN_VDI_SOLID_RING; b++) {
				if (v->solid_fb_id[s][b] != 0u && v->solid_fb_id[s][b] == afb) {
					v->solid_last_committed_idx[s] = (uint8_t)b;
					v->solid_last_committed_valid[s] = 1u;
					v->solid_active_idx[s] = (uint8_t)b;
					p = DIJUN_VDI_MAX_PLANES;
					break;
				}
			}
		}
	}
}

int dijun_vdi_ensure_solid_color_fb(struct dijun_vdi *v, uint32_t slot_idx,
	uint32_t argb8888, uint32_t *out_fb_id)
{
	struct drm_mode_create_dumb create;
	struct drm_mode_map_dumb map;
	struct drm_mode_fb_cmd2 fb;
	void *base;
	uint32_t cur;
	uint32_t next;
	uint32_t b;
	uint32_t y;
	uint32_t x;
	int err = 0;

	if (out_fb_id != NULL)
		*out_fb_id = 0u;
	if (v == NULL || v->fd < 0 || slot_idx >= DIJUN_VDI_MAX_SOLID_FBS)
		return -EINVAL;

	for (b = 0u; b < DIJUN_VDI_SOLID_RING; b++) {
		if (v->solid_fb_id[slot_idx][b] != 0u &&
		    v->solid_color_valid[slot_idx][b] != 0u &&
		    v->solid_color_argb[slot_idx][b] == argb8888) {
			if (v->solid_last_committed_valid[slot_idx] == 0u)
				v->solid_active_idx[slot_idx] = (uint8_t)b;
			if (out_fb_id != NULL)
				*out_fb_id = v->solid_fb_id[slot_idx][b];
			return 0;
		}
	}

	/* Ping-pong away from the last committed (scanning-out) dumb FB. */
	if (v->solid_last_committed_valid[slot_idx] != 0u) {
		cur = v->solid_last_committed_idx[slot_idx] % DIJUN_VDI_SOLID_RING;
		next = (cur + 1u) % DIJUN_VDI_SOLID_RING;
	} else {
		cur = v->solid_active_idx[slot_idx] % DIJUN_VDI_SOLID_RING;
		next = (v->solid_fb_id[slot_idx][cur] == 0u) ? cur :
			((cur + 1u) % DIJUN_VDI_SOLID_RING);
	}

	if (v->solid_fb_id[slot_idx][next] == 0u) {
		memset(&create, 0, sizeof(create));
		create.width = DIJUN_VDI_SOLID_FB_DIM;
		create.height = DIJUN_VDI_SOLID_FB_DIM;
		create.bpp = 32u;
		create.flags = 0u;
		if (io(v->fd, DRM_IOCTL_MODE_CREATEDUMB, &create, &err) != 0)
			return -(err ? err : ENOMEM);

		memset(&fb, 0, sizeof(fb));
		fb.width = create.width;
		fb.height = create.height;
		fb.pixel_format = DRM_FORMAT_ARGB8888;
		fb.handles[0] = create.handle;
		fb.pitches[0] = create.pitch;
		if (io(v->fd, DRM_IOCTL_MODE_ADDFB2, &fb, &err) != 0) {
			struct drm_mode_destroy_dumb destroy;

			memset(&destroy, 0, sizeof(destroy));
			destroy.handle = create.handle;
			(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
			return -(err ? err : EINVAL);
		}
		v->solid_gem_handle[slot_idx][next] = create.handle;
		v->solid_pitch[slot_idx][next] = create.pitch;
		v->solid_dumb_size[slot_idx][next] = create.size;
		v->solid_fb_id[slot_idx][next] = fb.fb_id;
	}

	memset(&map, 0, sizeof(map));
	map.handle = v->solid_gem_handle[slot_idx][next];
	if (io(v->fd, DRM_IOCTL_MODE_MAP_DUMB, &map, &err) != 0)
		return -(err ? err : EIO);
	base = dijun_sys_mmap(NULL, (size_t)v->solid_dumb_size[slot_idx][next],
		PROT_READ | PROT_WRITE, MAP_SHARED, v->fd, (long)map.offset);
	if (base == MAP_FAILED)
		return -errno;
	for (y = 0; y < DIJUN_VDI_SOLID_FB_DIM; y++) {
		uint32_t *row = (uint32_t *)((uint8_t *)base +
			(size_t)y * v->solid_pitch[slot_idx][next]);
		uint32_t row_cap = v->solid_pitch[slot_idx][next] / 4u;

		for (x = 0; x < DIJUN_VDI_SOLID_FB_DIM && x < row_cap; x++)
			row[x] = argb8888;
	}
	(void)dijun_sys_munmap(base, (size_t)v->solid_dumb_size[slot_idx][next]);
	v->solid_color_argb[slot_idx][next] = argb8888;
	v->solid_color_valid[slot_idx][next] = 1u;
	if (v->solid_last_committed_valid[slot_idx] == 0u)
		v->solid_active_idx[slot_idx] = (uint8_t)next;
	if (out_fb_id != NULL)
		*out_fb_id = v->solid_fb_id[slot_idx][next];
	return 0;
}

static const char *native_aod_frame_path(const struct dijun_vdi *v)
{
	const char *env;

	if (v != NULL && v->native_aod_frame_path_override[0] != '\0')
		return v->native_aod_frame_path_override;
	env = getenv(DIJUN_NATIVE_AOD_FRAME_ENV);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_NATIVE_AOD_FRAME_PATH;
}

static const char *native_aod_status_path(const struct dijun_vdi *v)
{
	const char *env;

	if (v != NULL && v->native_aod_status_path_override[0] != '\0')
		return v->native_aod_status_path_override;
	env = getenv(DIJUN_NATIVE_AOD_STATUS_ENV);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_NATIVE_AOD_STATUS_PATH;
}

void dijun_vdi_native_aod_set_paths(struct dijun_vdi *v, const char *frame_path,
	const char *status_path)
{
	if (v == NULL)
		return;
	if (frame_path != NULL && frame_path[0] != '\0')
		(void)snprintf(v->native_aod_frame_path_override,
			sizeof(v->native_aod_frame_path_override), "%s", frame_path);
	else
		v->native_aod_frame_path_override[0] = '\0';
	if (status_path != NULL && status_path[0] != '\0')
		(void)snprintf(v->native_aod_status_path_override,
			sizeof(v->native_aod_status_path_override), "%s", status_path);
	else
		v->native_aod_status_path_override[0] = '\0';
}

void dijun_vdi_native_aod_get_config(const struct dijun_vdi *v,
	char *out_frame_path, size_t frame_cap,
	char *out_status_path, size_t status_cap,
	uint32_t *out_max_opr_ppm, uint64_t *out_max_age_ns)
{
	const char *fp = native_aod_frame_path(v);
	const char *sp = native_aod_status_path(v);
	uint32_t max_opr = (v != NULL && v->native_aod_max_opr_ppm > 0u) ?
		v->native_aod_max_opr_ppm : DIJUN_NATIVE_AOD_OPR_MAX_PPM;
	uint64_t max_age = (v != NULL && v->native_aod_max_age_ns > 0ull) ?
		v->native_aod_max_age_ns : DIJUN_NATIVE_AOD_MAX_AGE_NS;

	if (max_opr > DIJUN_NATIVE_AOD_OPR_HARD_PPM)
		max_opr = DIJUN_NATIVE_AOD_OPR_HARD_PPM;
	if (out_frame_path != NULL && frame_cap > 0u)
		(void)snprintf(out_frame_path, frame_cap, "%s", fp != NULL ? fp : "");
	if (out_status_path != NULL && status_cap > 0u)
		(void)snprintf(out_status_path, status_cap, "%s", sp != NULL ? sp : "");
	if (out_max_opr_ppm != NULL)
		*out_max_opr_ppm = max_opr;
	if (out_max_age_ns != NULL)
		*out_max_age_ns = max_age;
}

void dijun_vdi_native_aod_stage_free(struct dijun_native_aod_staged_frame *staged)
{
	if (staged == NULL)
		return;
	if (staged->pixels != NULL) {
		free(staged->pixels);
		staged->pixels = NULL;
	}
	staged->valid = 0u;
}

int dijun_vdi_native_aod_stage_frame_unlocked(const char *frame_path,
	uint32_t max_opr_ppm, uint64_t max_age_ns, uint64_t now_ns,
	struct dijun_native_aod_staged_frame *out)
{
	struct stat st;
	struct dijun_native_aod_file_hdr hdr;
	void *mapped;
	const uint32_t *src_pixels;
	uint32_t *copy_pixels;
	uint32_t max_opr;
	uint64_t eff_age_ns;
	uint64_t lit_pixels = 0ull;
	uint64_t luma_sum = 0ull;
	uint32_t actual_opr_ppm;
	uint32_t y, x;
	uint32_t bx0 = DIJUN_NATIVE_AOD_WIDTH;
	uint32_t by0 = DIJUN_NATIVE_AOD_HEIGHT;
	uint32_t bx1 = 0u;
	uint32_t by1 = 0u;
	int fd;
	int rc;

	if (out == NULL)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (frame_path == NULL || frame_path[0] != '/') {
		out->stage_rc = -EINVAL;
		return -EINVAL;
	}

	fd = open(frame_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		out->stage_rc = -errno;
		return out->stage_rc;
	}
	if (fstat(fd, &st) != 0) {
		rc = -errno;
		(void)close(fd);
		out->stage_rc = rc;
		return rc;
	}
	if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size != DIJUN_NATIVE_AOD_FILE_BYTES) {
		(void)close(fd);
		out->stage_rc = -EINVAL;
		return -EINVAL;
	}

	mapped = mmap(NULL, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES, PROT_READ, MAP_PRIVATE, fd, 0);
	if (mapped == MAP_FAILED) {
		rc = -errno;
		(void)close(fd);
		out->stage_rc = rc;
		return rc;
	}
	(void)close(fd);

	memcpy(&hdr, mapped, sizeof(hdr));
	if (hdr.magic != DIJUN_NATIVE_AOD_MAGIC ||
	    hdr.version != DIJUN_NATIVE_AOD_VERSION ||
	    hdr.width != DIJUN_NATIVE_AOD_WIDTH ||
	    hdr.height != DIJUN_NATIVE_AOD_HEIGHT ||
	    hdr.stride_bytes != DIJUN_NATIVE_AOD_STRIDE_BYTES ||
	    dijun_native_aod_hdr_crc32(&hdr) != hdr.header_crc32) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -EBADMSG;
		return -EBADMSG;
	}
	if ((hdr.flags & DIJUN_NATIVE_AOD_FLAG_PAUSED) != 0u ||
	    hdr.lit_pixels == 0u ||
	    hdr.fp_core_radius_px < DIJUN_NATIVE_AOD_FP_CORE_RADIUS) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -ENODATA;
		return -ENODATA;
	}

	max_opr = max_opr_ppm > 0u ? max_opr_ppm : DIJUN_NATIVE_AOD_OPR_MAX_PPM;
	if (max_opr > DIJUN_NATIVE_AOD_OPR_HARD_PPM)
		max_opr = DIJUN_NATIVE_AOD_OPR_HARD_PPM;
	if (hdr.opr_ppm == 0u || hdr.opr_ppm > max_opr) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -E2BIG;
		return -E2BIG;
	}

	eff_age_ns = max_age_ns > 0ull ? max_age_ns : DIJUN_NATIVE_AOD_MAX_AGE_NS;
	if (hdr.timestamp_ns > 0ull && now_ns > hdr.timestamp_ns &&
	    (now_ns - hdr.timestamp_ns) > eff_age_ns) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -ETIMEDOUT;
		return -ETIMEDOUT;
	}

	src_pixels = (const uint32_t *)((const uint8_t *)mapped + sizeof(hdr));
	if (dijun_native_aod_crc32_update(0u, src_pixels, DIJUN_NATIVE_AOD_PIXEL_BYTES) !=
	    hdr.pixel_crc32) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -EBADMSG;
		return -EBADMSG;
	}
	if (!dijun_native_aod_verify_fp_core_black(src_pixels,
	    DIJUN_NATIVE_AOD_WIDTH, DIJUN_NATIVE_AOD_HEIGHT,
	    DIJUN_NATIVE_AOD_STRIDE_BYTES,
	    DIJUN_NATIVE_AOD_FP_CX, DIJUN_NATIVE_AOD_FP_CY,
	    DIJUN_NATIVE_AOD_FP_CORE_RADIUS)) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -EACCES;
		return -EACCES;
	}

	copy_pixels = (uint32_t *)malloc(DIJUN_NATIVE_AOD_PIXEL_BYTES);
	if (copy_pixels == NULL) {
		(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
		out->stage_rc = -ENOMEM;
		return -ENOMEM;
	}

	/* Single-pass fused copy + 64-bit zero-skip OPR scan + tight non-zero bbox */
	for (y = 0u; y < DIJUN_NATIVE_AOD_HEIGHT; y++) {
		const uint32_t *srow = src_pixels + (size_t)y * DIJUN_NATIVE_AOD_WIDTH;
		uint32_t *drow = copy_pixels + (size_t)y * DIJUN_NATIVE_AOD_WIDTH;
		uint32_t row_lit = 0u;

		for (x = 0u; x < DIJUN_NATIVE_AOD_WIDTH; x += 2u) {
			uint64_t pair;
			uint32_t p0, p1;

			memcpy(&pair, srow + x, sizeof(pair));
			memcpy(drow + x, &pair, sizeof(pair));
			if ((pair & 0x00FFFFFF00FFFFFFull) == 0ull)
				continue;
			p0 = srow[x] & 0x00FFFFFFu;
			p1 = srow[x + 1u] & 0x00FFFFFFu;
			if (p0 != 0u) {
				uint32_t r = (p0 >> 16) & 0xFFu;
				uint32_t g = (p0 >> 8) & 0xFFu;
				uint32_t b = p0 & 0xFFu;
				uint32_t luma = (r * 77u + g * 150u + b * 29u) >> 8;
				lit_pixels++;
				luma_sum += (uint64_t)(luma > 0u ? luma : 1u);
				if (x < bx0) bx0 = x;
				if (x + 1u > bx1) bx1 = x + 1u;
				row_lit = 1u;
			}
			if (p1 != 0u) {
				uint32_t r = (p1 >> 16) & 0xFFu;
				uint32_t g = (p1 >> 8) & 0xFFu;
				uint32_t b = p1 & 0xFFu;
				uint32_t luma = (r * 77u + g * 150u + b * 29u) >> 8;
				lit_pixels++;
				luma_sum += (uint64_t)(luma > 0u ? luma : 1u);
				if (x + 1u < bx0) bx0 = x + 1u;
				if (x + 2u > bx1) bx1 = x + 2u;
				row_lit = 1u;
			}
		}
		if (row_lit) {
			if (y < by0) by0 = y;
			by1 = y + 1u;
		}
	}
	(void)munmap(mapped, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);

	if (lit_pixels == 0ull) {
		free(copy_pixels);
		out->stage_rc = -ENODATA;
		return -ENODATA;
	}
	actual_opr_ppm = (uint32_t)((luma_sum * 1000000ull) /
		((uint64_t)DIJUN_NATIVE_AOD_PIXEL_COUNT * 255ull));
	if (actual_opr_ppm == 0u)
		actual_opr_ppm = 1u;
	if (actual_opr_ppm > max_opr) {
		free(copy_pixels);
		out->stage_rc = -E2BIG;
		return -E2BIG;
	}

	out->valid = 1u;
	out->frame_seq = hdr.frame_seq;
	out->opr_ppm = actual_opr_ppm;
	out->lit_pixels = (uint32_t)lit_pixels;
	out->timestamp_ns = hdr.timestamp_ns;
	out->stage_rc = 0;
	out->pixels = copy_pixels;
	if (bx0 < bx1 && by0 < by1) {
		out->bbox_valid = 1u;
		out->bbox_x0 = bx0;
		out->bbox_y0 = by0;
		out->bbox_x1 = bx1;
		out->bbox_y1 = by1;
	}
	return 0;
}

void dijun_vdi_native_aod_write_status_unlocked(const char *dst_path,
	const struct dijun_native_aod_status_snap *snap)
{
	const char *slash;
	char dir_path[384];
	char tmp_path[512];
	size_t dir_len;
	int fd;
	size_t off = 0u;
	int rc = 0;

	if (dst_path == NULL || dst_path[0] != '/' || snap == NULL)
		return;
	slash = strrchr(dst_path, '/');
	if (slash == NULL || slash == dst_path)
		return;
	dir_len = (size_t)(slash - dst_path);
	if (dir_len >= sizeof(dir_path))
		return;
	memcpy(dir_path, dst_path, dir_len);
	dir_path[dir_len] = '\0';

	if (snprintf(tmp_path, sizeof(tmp_path), "%s/.native_aod_status.tmp.%ld.%u",
	    dir_path, (long)getpid(), snap->latched_seq) >= (int)sizeof(tmp_path))
		return;

	(void)unlink(tmp_path);
	fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	while (off < sizeof(*snap)) {
		ssize_t n = write(fd, (const uint8_t *)snap + off, sizeof(*snap) - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			rc = -errno;
			break;
		}
		if (n == 0) {
			rc = -EIO;
			break;
		}
		off += (size_t)n;
	}
	/* Volatile 64B runtime status snapshot: atomic O_EXCL+rename without UFS fsync barrier */
	(void)close(fd);
	if (rc != 0 || rename(tmp_path, dst_path) != 0)
		(void)unlink(tmp_path);
}

static void write_native_aod_status_snap(struct dijun_vdi *v)
{
	const char *dst_path;
	struct dijun_native_aod_status_snap snap;

	if (v == NULL || v->is_external)
		return;
	/* Zero disk side-effects unless native AOD has been activated or overridden */
	if (v->native_aod_frame_active == 0u && v->native_aod_latched_seq == 0u &&
	    v->native_aod_status_path_override[0] == '\0')
		return;
	dst_path = native_aod_status_path(v);
	if (dst_path == NULL || dst_path[0] != '/')
		return;

	memset(&snap, 0, sizeof(snap));
	snap.magic = DIJUN_NATIVE_AOD_STATUS_MAGIC;
	snap.version = DIJUN_NATIVE_AOD_STATUS_VERSION;
	snap.show_status = (v->aod_active &&
		(v->power_mode == DPU_POWER_MODE_DOZE ||
		 v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND)) ? 1u : 0u;
	snap.doze_bl_mode = (v->aod_doze_bl_mode == DIJUN_DOZE_BL_HBM ||
		v->aod_doze_bl_mode == DIJUN_DOZE_BL_LBM) ?
		v->aod_doze_bl_mode : v->aod_pref_doze_bl_mode;
	snap.clock_dx = v->aod_last_stats.clock_dx & ~1;
	snap.clock_dy = v->aod_last_stats.clock_dy & ~1;
	snap.shift_step = v->aod_shift_step;
	snap.latched_seq = v->native_aod_latched_seq;
	snap.opr_ppm = v->aod_last_opr_ppm;
	snap.power_mode = v->power_mode;
	snap.timestamp_ns = dijun_sys_now_ns();
	snap.crc32 = dijun_native_aod_status_crc32(&snap);

	if (v->native_aod_defer_status_write != 0u) {
		/* R4P10 P1-05: Defer synchronous fsync+rename until after state.lock release */
		v->native_aod_pending_status = snap;
		(void)snprintf(v->native_aod_pending_status_path,
			sizeof(v->native_aod_pending_status_path), "%s", dst_path);
		v->native_aod_status_dirty = 1u;
		return;
	}
	dijun_vdi_native_aod_write_status_unlocked(dst_path, &snap);
}

/*
 * Self-contained even Lissajous & Goodix ultrasonic FP ring overlay helpers inside
 * dijun_drm.c so standalone link targets (e.g. test_d1_r4_ltpo_and_isolation.c) that
 * link dijun_drm.c without dijun_aod_renderer.c stay 100% link-compatible.
 */
static void native_aod_lissajous_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy)
{
	static const int8_t k_liss_16[16][2] = {
		{   0,   0 }, {   6,   8 }, {  12,  14 }, {  16,  16 },
		{  14,  10 }, {   8,   2 }, {   0,  -6 }, {  -8, -14 },
		{ -14, -16 }, { -16, -12 }, { -12,  -4 }, {  -6,   4 },
		{   2,  12 }, {  10,  16 }, {  16,  10 }, {  10,   2 }
	};
	uint32_t idx = step & 15u;

	if (out_dx != NULL)
		*out_dx = (int32_t)k_liss_16[idx][0];
	if (out_dy != NULL)
		*out_dy = (int32_t)k_liss_16[idx][1];
}

static void native_aod_fp_micro_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy)
{
	static const int8_t k_micro_8[8][2] = {
		{  0,  0 }, {  2,  0 }, {  2,  2 }, {  0,  2 },
		{ -2,  0 }, { -2, -2 }, {  0, -2 }, {  2, -2 }
	};
	uint32_t idx = step & 7u;

	if (out_dx != NULL)
		*out_dx = (int32_t)k_micro_8[idx][0];
	if (out_dy != NULL)
		*out_dy = (int32_t)k_micro_8[idx][1];
}

static inline uint32_t aod_pixel_luma_nz(uint32_t px)
{
	uint32_t r = (px >> 16) & 0xFFu;
	uint32_t g = (px >> 8) & 0xFFu;
	uint32_t b = px & 0xFFu;
	uint32_t luma = (r * 77u + g * 150u + b * 29u) >> 8;

	return luma > 0u ? luma : 1u;
}

static int native_aod_overlay_ultrasonic_fp_ring(uint32_t *pixels, uint32_t width,
	uint32_t height, uint32_t stride_bytes, uint32_t shift_step, int show_fp_ring,
	const uint32_t *cached_src, int32_t src_dx, int32_t src_dy,
	uint64_t base_lit_px, uint64_t base_luma_sum,
	struct dijun_aod_render_stats *out_stats)
{
	uint32_t row_elems;
	int32_t clk_dx = 0, clk_dy = 0;
	int32_t fp_dx = 0, fp_dy = 0;
	int32_t fp_base_cx = DIJUN_AOD_FP_REF_CX;
	int32_t fp_base_cy = DIJUN_AOD_FP_REF_CY;
	int32_t fp_r = DIJUN_AOD_FP_REF_RADIUS;
	int32_t fp_thick = 3;
	int32_t fp_cx, fp_cy;
	int32_t dy, dx;
	uint64_t total_px;
	uint64_t lit_px = base_lit_px;
	uint64_t luma_sum = base_luma_sum;

	if (pixels == NULL || width != DIJUN_NATIVE_AOD_WIDTH ||
	    height != DIJUN_NATIVE_AOD_HEIGHT ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u)
		return -EINVAL;

	row_elems = stride_bytes / 4u;
	total_px = (uint64_t)width * (uint64_t)height;
	native_aod_lissajous_offset(shift_step, &clk_dx, &clk_dy);
	native_aod_fp_micro_offset(shift_step, &fp_dx, &fp_dy);
	fp_cx = fp_base_cx + fp_dx;
	fp_cy = fp_base_cy + fp_dy;

	if (show_fp_ring) {
		int32_t r_min = fp_r - fp_thick;
		int32_t r_min_sq = r_min * r_min;
		int32_t r_max_sq = fp_r * fp_r;
		int32_t w1_r = (fp_r * 66) / 100;
		int32_t w2_r = (fp_r * 42) / 100;
		int32_t r_w1_min_sq = (w1_r - 1) * (w1_r - 1);
		int32_t r_w1_max_sq = w1_r * w1_r;
		int32_t r_w2_min_sq = (w2_r - 1) * (w2_r - 1);
		int32_t r_w2_max_sq = w2_r * w2_r;
		int32_t core_r2 = DIJUN_NATIVE_AOD_FP_CORE_RADIUS * DIJUN_NATIVE_AOD_FP_CORE_RADIUS;
		uint32_t phase = shift_step & 15u;

		for (dy = -fp_r; dy <= fp_r; dy++) {
			int32_t py = fp_cy + dy;
			uint32_t *row;

			if (py < 0 || (uint32_t)py >= height)
				continue;
			row = pixels + (size_t)(uint32_t)py * row_elems;
			for (dx = -fp_r; dx <= fp_r; dx++) {
				int32_t px = fp_cx + dx;
				int32_t d2 = dx * dx + dy * dy;
				uint32_t new_col = 0u;

				if (px < 0 || (uint32_t)px >= width)
					continue;
				if (d2 >= r_min_sq && d2 <= r_max_sq) {
					uint32_t adx = (uint32_t)(dx >= 0 ? dx : -dx);
					uint32_t ady = (uint32_t)(dy >= 0 ? dy : -dy);
					uint32_t oct;
					uint32_t sub;
					uint32_t sec;

					if (dx >= 0 && dy >= 0)
						oct = (adx >= ady) ? 0u : 1u;
					else if (dx < 0 && dy >= 0)
						oct = (ady >= adx) ? 2u : 3u;
					else if (dx < 0 && dy < 0)
						oct = (adx >= ady) ? 4u : 5u;
					else
						oct = (ady >= adx) ? 6u : 7u;
					sub = ((adx + ady) >> 4) & 1u;
					sec = ((oct * 2u + sub) + phase) & 3u;
					if (sec != 3u &&
					    (((uint32_t)(px + py + (int32_t)shift_step) & 1u) == 0u))
						new_col = 0x0078B8DCu;
				} else if (d2 >= r_w1_min_sq && d2 <= r_w1_max_sq) {
					int32_t adx = dx >= 0 ? dx : -dx;
					int32_t ady = dy >= 0 ? dy : -dy;
					if (ady > adx &&
					    (((uint32_t)(dx + dy + (int32_t)shift_step) & 1u) == 0u))
						new_col = 0x00487898u;
				} else if (d2 >= r_w2_min_sq && d2 <= r_w2_max_sq) {
					int32_t adx = dx >= 0 ? dx : -dx;
					int32_t ady = dy >= 0 ? dy : -dy;
					if (ady > (adx * 3) / 2 &&
					    (((uint32_t)(dx + dy + (int32_t)shift_step) & 1u) == 0u))
						new_col = 0x00487898u;
				}
				if (new_col != 0u) {
					int32_t cdx = px - fp_base_cx;
					int32_t cdy = py - fp_base_cy;
					/* Avoid writing inside core disc (clamped to 0 right below) */
					if (cdx * cdx + cdy * cdy <= core_r2)
						continue;
					row[(uint32_t)px] = new_col;
					if (out_stats != NULL) {
						uint32_t prev_px = 0u;
						if (cached_src != NULL) {
							int32_t sx = px - src_dx;
							int32_t sy = py - src_dy;
							if (sx >= 0 && sx < (int32_t)width &&
							    sy >= 0 && sy < (int32_t)height)
								prev_px = cached_src[(size_t)(uint32_t)sy * width +
									(uint32_t)sx] & 0x00FFFFFFu;
						}
						if (prev_px != 0u) {
							uint64_t prev_l = (uint64_t)aod_pixel_luma_nz(prev_px);
							if (luma_sum >= prev_l)
								luma_sum -= prev_l;
						} else {
							lit_px++;
						}
						luma_sum += (uint64_t)aod_pixel_luma_nz(new_col);
					}
				}
			}
		}
	}

	/* Enforce pure black ultrasonic sensor core (720, 2502) r=24px (oled_hbm_spot == 0) */
	dijun_native_aod_clamp_fp_core_black(pixels, width, height, stride_bytes,
		fp_base_cx, fp_base_cy, DIJUN_NATIVE_AOD_FP_CORE_RADIUS);

	/* Zero WC dumb-buffer readback: stats computed strictly from cached RAM + ring delta */
	if (out_stats != NULL) {
		memset(out_stats, 0, sizeof(*out_stats));
		out_stats->total_pixels = total_px;
		out_stats->lit_pixels = lit_px;
		out_stats->opr_ppm = lit_px > 0ull ?
			(uint32_t)((luma_sum * 1000000ull) / (total_px * 255ull)) : 0u;
		if (lit_px > 0ull && out_stats->opr_ppm == 0u)
			out_stats->opr_ppm = 1u;
		out_stats->clock_dx = clk_dx;
		out_stats->clock_dy = clk_dy;
		out_stats->fp_cx = fp_cx;
		out_stats->fp_cy = fp_cy;
		out_stats->fp_dx = fp_dx;
		out_stats->fp_dy = fp_dy;
		out_stats->fp_radius = fp_r;
		out_stats->center_pixel = 0u;
	}
	return 0;
}

static int try_render_native_aod_frame_to_fb(struct dijun_vdi *v, uint32_t slot,
	uint32_t *dst_pixels, uint32_t stride_bytes, int show_fp_ring,
	struct dijun_aod_render_stats *out_stats)
{
	struct dijun_native_aod_staged_frame local_staged;
	const struct dijun_native_aod_staged_frame *staged = NULL;
	int owns_local = 0;
	const uint32_t *src_pixels;
	uint32_t max_opr;
	uint32_t dst_row_elems;
	int32_t clk_dx = 0, clk_dy = 0;
	uint32_t y, x;
	uint32_t blit_y0, blit_y1, blit_x0, blit_x1;
	uint32_t new_dirty_y0, new_dirty_y1;
	uint64_t lit_pixels = 0ull;
	uint64_t luma_sum = 0ull;
	uint32_t actual_opr_ppm;
	int rc;

	if (v == NULL || slot >= 2u || dst_pixels == NULL ||
	    v->fb_width != DIJUN_NATIVE_AOD_WIDTH ||
	    v->fb_height != DIJUN_NATIVE_AOD_HEIGHT ||
	    stride_bytes < DIJUN_NATIVE_AOD_STRIDE_BYTES ||
	    (stride_bytes & 3u) != 0u)
		return -EINVAL;

	max_opr = v->native_aod_max_opr_ppm > 0u ?
		v->native_aod_max_opr_ppm : DIJUN_NATIVE_AOD_OPR_MAX_PPM;
	if (max_opr > DIJUN_NATIVE_AOD_OPR_HARD_PPM)
		max_opr = DIJUN_NATIVE_AOD_OPR_HARD_PPM;

	if (v->native_aod_staged != NULL) {
		/* R4P10 P1-05 fast path: 18MB read/CRC already verified outside state.lock */
		staged = v->native_aod_staged;
		if (!staged->valid || staged->pixels == NULL)
			return staged->stage_rc != 0 ? staged->stage_rc : -ENOENT;
		if (v->native_aod_frame_seq != 0u && staged->frame_seq < v->native_aod_frame_seq)
			return -ESTALE;
	} else {
		uint64_t max_age_ns = v->native_aod_max_age_ns > 0ull ?
			v->native_aod_max_age_ns : DIJUN_NATIVE_AOD_MAX_AGE_NS;
		memset(&local_staged, 0, sizeof(local_staged));
		rc = dijun_vdi_native_aod_stage_frame_unlocked(native_aod_frame_path(v),
			max_opr, max_age_ns, dijun_sys_now_ns(), &local_staged);
		if (rc != 0)
			return rc;
		staged = &local_staged;
		owns_local = 1;
	}

	src_pixels = staged->pixels;

	/* Blit with even-aligned Lissajous anti-burn-in offset; only clear/write dirty bands */
	native_aod_lissajous_offset(v->aod_shift_step, &clk_dx, &clk_dy);
	clk_dx &= ~1;
	clk_dy &= ~1;
	dst_row_elems = stride_bytes / 4u;

	if (!v->aod_fb_cleared[slot] || !v->aod_native_dirty_valid[slot]) {
		for (y = 0u; y < DIJUN_NATIVE_AOD_HEIGHT; y++)
			memset(dst_pixels + (size_t)y * dst_row_elems, 0,
				(size_t)DIJUN_NATIVE_AOD_WIDTH * sizeof(uint32_t));
		v->aod_fb_cleared[slot] = 1u;
	} else {
		uint32_t cy0 = v->aod_native_dirty_y0[slot];
		uint32_t cy1 = v->aod_native_dirty_y1[slot];
		if (cy1 > DIJUN_NATIVE_AOD_HEIGHT)
			cy1 = DIJUN_NATIVE_AOD_HEIGHT;
		for (y = cy0; y < cy1; y++)
			memset(dst_pixels + (size_t)y * dst_row_elems, 0,
				(size_t)DIJUN_NATIVE_AOD_WIDTH * sizeof(uint32_t));
	}

	if (staged->bbox_valid && staged->bbox_x0 < staged->bbox_x1 &&
	    staged->bbox_y0 < staged->bbox_y1) {
		int32_t sy0 = (int32_t)staged->bbox_y0 + clk_dy;
		int32_t sy1 = (int32_t)staged->bbox_y1 + clk_dy;
		int32_t sx0 = (int32_t)staged->bbox_x0 + clk_dx;
		int32_t sx1 = (int32_t)staged->bbox_x1 + clk_dx;
		blit_y0 = sy0 > 0 ? (uint32_t)sy0 : 0u;
		blit_y1 = sy1 < (int32_t)DIJUN_NATIVE_AOD_HEIGHT ?
			(sy1 > 0 ? (uint32_t)sy1 : 0u) : DIJUN_NATIVE_AOD_HEIGHT;
		blit_x0 = sx0 > 0 ? (uint32_t)sx0 : 0u;
		blit_x1 = sx1 < (int32_t)DIJUN_NATIVE_AOD_WIDTH ?
			(sx1 > 0 ? (uint32_t)sx1 : 0u) : DIJUN_NATIVE_AOD_WIDTH;
	} else {
		blit_y0 = 0u;
		blit_y1 = DIJUN_NATIVE_AOD_HEIGHT;
		blit_x0 = 0u;
		blit_x1 = DIJUN_NATIVE_AOD_WIDTH;
	}

	for (y = blit_y0; y < blit_y1; y++) {
		int32_t sy = (int32_t)y - clk_dy;
		const uint32_t *srow;
		uint32_t *drow;

		if (sy < 0 || sy >= (int32_t)DIJUN_NATIVE_AOD_HEIGHT)
			continue;
		srow = src_pixels + (size_t)(uint32_t)sy * DIJUN_NATIVE_AOD_WIDTH;
		drow = dst_pixels + (size_t)y * dst_row_elems;
		for (x = blit_x0; x < blit_x1; x++) {
			int32_t sx = (int32_t)x - clk_dx;
			uint32_t px;

			if (sx < 0 || sx >= (int32_t)DIJUN_NATIVE_AOD_WIDTH)
				continue;
			px = srow[(uint32_t)sx] & 0x00FFFFFFu;
			if (px != 0u) {
				drow[x] = px;
				lit_pixels++;
				luma_sum += (uint64_t)aod_pixel_luma_nz(px);
			}
		}
	}

	/* Re-clamp Goodix ultrasonic FP center (720, 2502) r=24px after Lissajous shift */
	dijun_native_aod_clamp_fp_core_black(dst_pixels,
		DIJUN_NATIVE_AOD_WIDTH, DIJUN_NATIVE_AOD_HEIGHT, stride_bytes,
		DIJUN_NATIVE_AOD_FP_CX, DIJUN_NATIVE_AOD_FP_CY,
		DIJUN_NATIVE_AOD_FP_CORE_RADIUS);

	new_dirty_y0 = blit_y0;
	new_dirty_y1 = blit_y1;
	if (show_fp_ring) {
		uint32_t ring_y0 = (uint32_t)(DIJUN_AOD_FP_REF_CY - DIJUN_AOD_FP_REF_RADIUS - 4);
		uint32_t ring_y1 = (uint32_t)(DIJUN_AOD_FP_REF_CY + DIJUN_AOD_FP_REF_RADIUS + 5);
		if (ring_y1 > DIJUN_NATIVE_AOD_HEIGHT)
			ring_y1 = DIJUN_NATIVE_AOD_HEIGHT;
		if (ring_y0 < new_dirty_y0) new_dirty_y0 = ring_y0;
		if (ring_y1 > new_dirty_y1) new_dirty_y1 = ring_y1;
	}
	v->aod_native_dirty_valid[slot] = (new_dirty_y0 < new_dirty_y1) ? 1u : 0u;
	v->aod_native_dirty_y0[slot] = new_dirty_y0;
	v->aod_native_dirty_y1[slot] = new_dirty_y1;

	if (lit_pixels == 0ull) {
		if (owns_local)
			dijun_vdi_native_aod_stage_free(&local_staged);
		return -ENODATA;
	}
	actual_opr_ppm = (uint32_t)((luma_sum * 1000000ull) /
		((uint64_t)DIJUN_NATIVE_AOD_PIXEL_COUNT * 255ull));
	if (actual_opr_ppm == 0u)
		actual_opr_ppm = 1u;
	if (actual_opr_ppm > max_opr) {
		if (owns_local)
			dijun_vdi_native_aod_stage_free(&local_staged);
		return -E2BIG;
	}

	rc = native_aod_overlay_ultrasonic_fp_ring(dst_pixels,
		DIJUN_NATIVE_AOD_WIDTH, DIJUN_NATIVE_AOD_HEIGHT,
		stride_bytes, v->aod_shift_step, show_fp_ring,
		src_pixels, clk_dx, clk_dy, lit_pixels, luma_sum, out_stats);
	if (rc != 0) {
		if (owns_local)
			dijun_vdi_native_aod_stage_free(&local_staged);
		return rc;
	}

	v->native_aod_latched_seq = staged->frame_seq;
	v->native_aod_last_used = 1u;
	v->native_aod_hit_count++;
	if (!owns_local)
		v->native_aod_staged_hit_count++;
	if (owns_local)
		dijun_vdi_native_aod_stage_free(&local_staged);
	return 0;
}

static int is_urgent_wake_pending(const struct dijun_vdi *v);

static int ensure_aod_rendered_fb_ex(struct dijun_vdi *v, int include_aod_base,
	int include_fp_anim, uint32_t fp_frame_idx, uint32_t *out_fb_id)
{
	struct drm_mode_create_dumb create;
	struct drm_mode_map_dumb map;
	struct drm_mode_fb_cmd2 fb;
	struct dijun_aod_frame_info info;
	struct dijun_aod_render_stats stats;
	struct dijun_aod_fp_anim_stats fp_stats;
	uint32_t slot;
	void *base;
	int err = 0;
	int rrc;

	if (out_fb_id != NULL)
		*out_fb_id = 0u;
	if (v == NULL || v->fd < 0 || v->fb_width < 64u || v->fb_height < 64u)
		return -EINVAL;
	if (include_fp_anim && is_urgent_wake_pending(v))
		return -ECANCELED;

	slot = (v->aod_front_idx + 1u) & 1u;
	if (v->aod_fb_id[slot] == 0u) {
		memset(&create, 0, sizeof(create));
		create.width = v->fb_width;
		create.height = v->fb_height;
		create.bpp = 32u;
		create.flags = 0u;
		if (io(v->fd, DRM_IOCTL_MODE_CREATEDUMB, &create, &err) != 0)
			return -(err ? err : ENOMEM);

		memset(&fb, 0, sizeof(fb));
		fb.width = create.width;
		fb.height = create.height;
		fb.pixel_format = DRM_FORMAT_XRGB8888;
		fb.handles[0] = create.handle;
		fb.pitches[0] = create.pitch;
		if (io(v->fd, DRM_IOCTL_MODE_ADDFB2, &fb, &err) != 0) {
			struct drm_mode_destroy_dumb destroy;

			memset(&destroy, 0, sizeof(destroy));
			destroy.handle = create.handle;
			(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
			return -(err ? err : EINVAL);
		}
		v->aod_gem_handle[slot] = create.handle;
		v->aod_pitch[slot] = create.pitch;
		v->aod_dumb_size[slot] = create.size;
		v->aod_fb_id[slot] = fb.fb_id;
		v->aod_fb_cleared[slot] = 0u;
		v->aod_native_dirty_valid[slot] = 0u;
		v->fp_anim_base_valid[slot] = 0u;
		v->fp_anim_dirty_valid[slot] = 0u;
	}

	int keep_fp_map = 0;

	if (include_fp_anim && v->aod_fp_map[slot] != NULL &&
	    v->aod_fp_map_size[slot] == (size_t)v->aod_dumb_size[slot]) {
		base = v->aod_fp_map[slot];
		keep_fp_map = 1;
	} else {
		if (v->aod_fp_map[slot] != NULL) {
			(void)dijun_sys_munmap(v->aod_fp_map[slot], v->aod_fp_map_size[slot]);
			v->aod_fp_map[slot] = NULL;
			v->aod_fp_map_size[slot] = 0u;
		}
		memset(&map, 0, sizeof(map));
		map.handle = v->aod_gem_handle[slot];
		if (io(v->fd, DRM_IOCTL_MODE_MAP_DUMB, &map, &err) != 0)
			return -(err ? err : EIO);
		base = dijun_sys_mmap(NULL, (size_t)v->aod_dumb_size[slot],
			PROT_READ | PROT_WRITE, MAP_SHARED, v->fd, (long)map.offset);
		if (base == MAP_FAILED)
			return -errno;
		if (include_fp_anim) {
			v->aod_fp_map[slot] = base;
			v->aod_fp_map_size[slot] = (size_t)v->aod_dumb_size[slot];
			keep_fp_map = 1;
		}
	}

	memset(&info, 0, sizeof(info));
	memset(&stats, 0, sizeof(stats));
	memset(&fp_stats, 0, sizeof(fp_stats));
	if (include_fp_anim) {
		uint32_t env_key = 0u;
		int can_partial = 0;
		int32_t nx0 = 0, ny0 = 0, nx1 = 0, ny1 = 0;

		if (include_aod_base) {
			if (v->fp_anim_base_valid[slot] && v->aod_battery_pct > 0u &&
			    v->aod_battery_pct <= 100u) {
				time_t now_sec = time(NULL);
				struct tm tm_val;

				info.month = 1u;
				info.mday = 1u;
				info.battery_pct = v->aod_battery_pct;
				info.charging = v->aod_charging <= 1u ? v->aod_charging : 0u;
				info.show_fp_ring = 0u;
				info.shift_step = v->aod_shift_step;
				if (now_sec > 0 && localtime_r(&now_sec, &tm_val) != NULL) {
					info.hour = (uint8_t)(tm_val.tm_hour >= 0 ? (tm_val.tm_hour % 24) : 0);
					info.minute = (uint8_t)(tm_val.tm_min >= 0 ? (tm_val.tm_min % 60) : 0);
					info.month = (uint8_t)((tm_val.tm_mon >= 0 && tm_val.tm_mon < 12) ? (tm_val.tm_mon + 1) : 1);
					info.mday = (uint8_t)((tm_val.tm_mday >= 1 && tm_val.tm_mday <= 31) ? tm_val.tm_mday : 1);
					info.wday = (uint8_t)((tm_val.tm_wday >= 0 && tm_val.tm_wday <= 6) ? tm_val.tm_wday : 0);
				}
			} else {
				dijun_aod_sample_env_info(v->aod_shift_step, &info);
				if (v->aod_battery_pct > 0u && v->aod_battery_pct <= 100u)
					info.battery_pct = v->aod_battery_pct;
				if (v->aod_charging <= 1u)
					info.charging = v->aod_charging;
				info.show_fp_ring = 0u;
			}
			env_key = ((uint32_t)info.hour << 24u) | ((uint32_t)info.minute << 16u) |
				((uint32_t)info.battery_pct << 8u) |
				(((uint32_t)(info.mday & 0x3Fu)) << 2u) |
				((uint32_t)info.charging & 0x03u);
		}
		can_partial = (v->fp_anim_base_valid[slot] != 0u &&
			v->fp_anim_dirty_valid[slot] != 0u &&
			v->fp_anim_base_with_aod[slot] == (uint8_t)(include_aod_base ? 1u : 0u) &&
			v->fp_anim_base_shift_step[slot] == v->aod_shift_step &&
			v->fp_anim_base_width[slot] == v->fb_width &&
			v->fp_anim_base_height[slot] == v->fb_height &&
			v->fp_anim_base_native_seq[slot] ==
				(v->native_aod_frame_active ? v->native_aod_frame_seq : 0u) &&
			(!include_aod_base ||
			 (v->fp_anim_base_env_key[slot] == env_key &&
			  v->fp_anim_dirty_y0[slot] > (int32_t)((v->fb_height * 45u) / 100u)))) ? 1 : 0;
		if (can_partial) {
			rrc = dijun_aod_fp_anim_composite_dirty_xrgb8888(&v->fp_anim_cache,
				fp_frame_idx, (uint32_t *)base, v->fb_width, v->fb_height,
				v->aod_pitch[slot], 1,
				v->fp_anim_dirty_x0[slot], v->fp_anim_dirty_y0[slot],
				v->fp_anim_dirty_x1[slot], v->fp_anim_dirty_y1[slot],
				&nx0, &ny0, &nx1, &ny1, &fp_stats);
			if (rrc == 0) {
				v->fp_anim_dirty_x0[slot] = nx0;
				v->fp_anim_dirty_y0[slot] = ny0;
				v->fp_anim_dirty_x1[slot] = nx1;
				v->fp_anim_dirty_y1[slot] = ny1;
				v->fp_anim_partial_blits++;
				if (include_aod_base)
					stats = v->aod_last_stats;
			} else {
				v->fp_anim_base_valid[slot] = 0u;
				v->fp_anim_dirty_valid[slot] = 0u;
			}
		} else {
			if (include_aod_base) {
				info.show_fp_ring = 0u;
				if (v->native_aod_frame_active != 0u) {
					rrc = try_render_native_aod_frame_to_fb(v, slot, (uint32_t *)base,
						v->aod_pitch[slot], 0, &stats);
					if (rrc != 0) {
						v->aod_native_dirty_valid[slot] = 0u;
						v->native_aod_fallback_count++;
						v->native_aod_last_used = 0u;
						vdi_log("native-aod-fallback fp_anim=1 rc=%d -> pure-black-clock", rrc);
						rrc = dijun_aod_render_frame((uint32_t *)base, v->fb_width, v->fb_height,
							v->aod_pitch[slot], &info, &stats);
					}
				} else {
					v->aod_native_dirty_valid[slot] = 0u;
					v->native_aod_last_used = 0u;
					rrc = dijun_aod_render_frame((uint32_t *)base, v->fb_width, v->fb_height,
						v->aod_pitch[slot], &info, &stats);
				}
			} else {
				uint32_t y;
				uint32_t row_elems = v->aod_pitch[slot] / 4u;
				v->aod_native_dirty_valid[slot] = 0u;
				for (y = 0u; y < v->fb_height; y++)
					memset((uint32_t *)base + (size_t)y * row_elems, 0,
						(size_t)v->fb_width * sizeof(uint32_t));
				rrc = 0;
			}
			if (rrc == 0) {
				v->aod_native_dirty_valid[slot] = 0u;
				rrc = dijun_aod_fp_anim_composite_dirty_xrgb8888(&v->fp_anim_cache,
					fp_frame_idx, (uint32_t *)base, v->fb_width, v->fb_height,
					v->aod_pitch[slot], 0, 0, 0, 0, 0,
					&nx0, &ny0, &nx1, &ny1, &fp_stats);
			}
			if (rrc == 0) {
				v->fp_anim_base_valid[slot] = 1u;
				v->fp_anim_base_with_aod[slot] = include_aod_base ? 1u : 0u;
				v->fp_anim_base_shift_step[slot] = v->aod_shift_step;
				v->fp_anim_base_width[slot] = v->fb_width;
				v->fp_anim_base_height[slot] = v->fb_height;
				v->fp_anim_base_env_key[slot] = env_key;
				v->fp_anim_base_native_seq[slot] =
					v->native_aod_frame_active ? v->native_aod_frame_seq : 0u;
				v->fp_anim_dirty_valid[slot] = 1u;
				v->fp_anim_dirty_x0[slot] = nx0;
				v->fp_anim_dirty_y0[slot] = ny0;
				v->fp_anim_dirty_x1[slot] = nx1;
				v->fp_anim_dirty_y1[slot] = ny1;
			} else {
				v->fp_anim_base_valid[slot] = 0u;
				v->fp_anim_dirty_valid[slot] = 0u;
			}
		}
	} else {
		v->fp_anim_base_valid[slot] = 0u;
		v->fp_anim_dirty_valid[slot] = 0u;
		v->fp_anim_base_native_seq[slot] = 0u;
		if (v->native_aod_frame_active != 0u) {
			rrc = try_render_native_aod_frame_to_fb(v, slot, (uint32_t *)base,
				v->aod_pitch[slot], 1, &stats);
			if (rrc != 0) {
				v->aod_native_dirty_valid[slot] = 0u;
				v->native_aod_fallback_count++;
				v->native_aod_last_used = 0u;
				vdi_log("native-aod-fallback fp_anim=0 rc=%d -> pure-black-clock", rrc);
				dijun_aod_sample_env_info(v->aod_shift_step, &info);
				if (v->aod_battery_pct > 0u && v->aod_battery_pct <= 100u)
					info.battery_pct = v->aod_battery_pct;
				if (v->aod_charging <= 1u)
					info.charging = v->aod_charging;
				info.show_fp_ring = 1u;
				rrc = dijun_aod_render_frame((uint32_t *)base, v->fb_width, v->fb_height,
					v->aod_pitch[slot], &info, &stats);
			}
		} else {
			v->aod_native_dirty_valid[slot] = 0u;
			v->native_aod_last_used = 0u;
			dijun_aod_sample_env_info(v->aod_shift_step, &info);
			if (v->aod_battery_pct > 0u && v->aod_battery_pct <= 100u)
				info.battery_pct = v->aod_battery_pct;
			if (v->aod_charging <= 1u)
				info.charging = v->aod_charging;
			info.show_fp_ring = 1u;
			rrc = dijun_aod_render_frame((uint32_t *)base, v->fb_width, v->fb_height,
				v->aod_pitch[slot], &info, &stats);
		}
	}
	/*
	 * R4P10 P0-11: Final unconditional pre-commit ultrasonic FP core disc guard.
	 * After ALL dynamic FP animations, dirty-rect composites, native AOD overlays,
	 * and anti-burn-in shifts complete, enforce pure black 0x00000000 across the
	 * entire r=24px disc at physical (720, 2502) before munmap & DRM atomic commit.
	 */
	if (rrc == 0) {
		int32_t fcx = (v->fb_width == DIJUN_AOD_PANEL_REF_W &&
			v->fb_height == DIJUN_AOD_PANEL_REF_H) ?
			DIJUN_AOD_FP_REF_CX : (int32_t)(v->fb_width / 2u);
		int32_t fcy = (v->fb_width == DIJUN_AOD_PANEL_REF_W &&
			v->fb_height == DIJUN_AOD_PANEL_REF_H) ?
			DIJUN_AOD_FP_REF_CY :
			(int32_t)(((uint64_t)v->fb_height * DIJUN_AOD_FP_CENTER_Y_THOUSANDTH +
				500ull) / 1000ull);
		int32_t fcr = (v->fb_width == DIJUN_AOD_PANEL_REF_W &&
			v->fb_height == DIJUN_AOD_PANEL_REF_H) ?
			DIJUN_NATIVE_AOD_FP_CORE_RADIUS :
			(int32_t)(((uint64_t)v->fb_width * (uint64_t)DIJUN_NATIVE_AOD_FP_CORE_RADIUS +
				(uint64_t)(DIJUN_AOD_PANEL_REF_W / 2u)) /
				(uint64_t)DIJUN_AOD_PANEL_REF_W);
		if (fcr < 1)
			fcr = 1;
		dijun_native_aod_clamp_fp_core_black((uint32_t *)base,
			v->fb_width, v->fb_height, v->aod_pitch[slot], fcx, fcy, fcr);
		stats.center_pixel = 0u;
		fp_stats.center_pixel = 0u;
	}
	if (!keep_fp_map)
		(void)dijun_sys_munmap(base, (size_t)v->aod_dumb_size[slot]);
	if (rrc != 0)
		return rrc;

	v->aod_front_idx = slot;
	if (!include_fp_anim || include_aod_base) {
		v->aod_last_stats = stats;
		v->aod_last_opr_ppm = stats.opr_ppm;
	}
	if (include_fp_anim)
		v->fp_anim_last_stats = fp_stats;
	if (out_fb_id != NULL)
		*out_fb_id = v->aod_fb_id[slot];
	return 0;
}

static int ensure_aod_rendered_fb(struct dijun_vdi *v, uint32_t *out_fb_id)
{
	return ensure_aod_rendered_fb_ex(v, 1, 0, 0u, out_fb_id);
}

/* ---------- atomic ---------- */

static int request_add(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t obj, uint32_t prop, uint64_t value)
{
	int i;
	int obj_idx = -1;
	int insert_pos = 0;

	if (prop == 0)
		return 0;
	if (req->prop_count >= DIJUN_VDI_REQ_PROP)
		return fail(v, DIJUN_STAGE_COMMIT, E2BIG);
	for (i = 0; i < req->obj_count; i++) {
		insert_pos += (int)req->counts[i];
		if (req->objs[i] == obj) {
			obj_idx = i;
			break;
		}
	}
	if (obj_idx >= 0) {
		/* 同一个 obj 的属性必须连续存放以符合 DRM_IOCTL_MODE_ATOMIC ABI */
		int tail = req->prop_count - insert_pos;

		if (tail > 0) {
			memmove(&req->props[insert_pos + 1], &req->props[insert_pos],
				(size_t)tail * sizeof(req->props[0]));
			memmove(&req->values[insert_pos + 1], &req->values[insert_pos],
				(size_t)tail * sizeof(req->values[0]));
		}
		req->counts[obj_idx]++;
		req->props[insert_pos] = prop;
		req->values[insert_pos] = value;
		req->prop_count++;
		return 0;
	}
	if (req->obj_count >= DIJUN_VDI_REQ_OBJ)
		return fail(v, DIJUN_STAGE_COMMIT, E2BIG);
	req->objs[req->obj_count] = obj;
	req->counts[req->obj_count] = 1;
	req->obj_count++;
	req->props[req->prop_count] = prop;
	req->values[req->prop_count] = value;
	req->prop_count++;
	return 0;
}

/* ---------- R4P10-W5 P2 / R4P10-S2 P1-16 & P2-04: 4 KiB Lockless Seqlock Frame Telemetry ---------- */

#define DIJUN_FT_RETRY_COOLDOWN_NS 5000000000ULL /* 5s backoff if /data/vendor/dijun unavailable */
#define DIJUN_FT_MIN_FRAME_NS 1000000ULL         /* 1 ms lower bound */
#define DIJUN_FT_MAX_FRAME_NS 500000000ULL       /* 500 ms idle gap reset threshold */

static pthread_mutex_t g_frame_telemetry_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_frame_telemetry_gen = 0u;
static struct dijun_vdi *g_frame_telemetry_owner = NULL;
static char g_frame_telemetry_owner_path[256] = {0};

static const char *frame_telemetry_path_for(const struct dijun_vdi *v)
{
	if (v != NULL && v->frame_telemetry_path_override[0] != '\0')
		return v->frame_telemetry_path_override;
	return DIJUN_FRAME_TELEMETRY_PATH;
}

static uint32_t frame_telemetry_make_epoch_locked(void)
{
	uint32_t pid_part = ((uint32_t)getpid()) & 0xFFFFu;
	uint32_t gen_part;

	g_frame_telemetry_gen++;
	gen_part = g_frame_telemetry_gen & 0xFFFFu;
	if (gen_part == 0u) {
		g_frame_telemetry_gen++;
		gen_part = 1u;
	}
	return (pid_part << 16) | gen_part;
}

static void frame_telemetry_write_monotonic_locked(struct dijun_vdi *v,
	struct dijun_frame_telemetry_page *page,
	const struct dijun_frame_telemetry_sample *s)
{
	uint32_t cur_seq;
	uint32_t base_seq;

	if (v == NULL || page == NULL || s == NULL)
		return;

	cur_seq = __atomic_load_n(&page->seq, __ATOMIC_ACQUIRE);
	base_seq = ((cur_seq & 1u) != 0u) ? (cur_seq + 1u) : cur_seq;
	if (v->frame_telemetry_last_seq != 0u && base_seq < v->frame_telemetry_last_seq)
		base_seq = v->frame_telemetry_last_seq;
	if (base_seq >= 0xFFFFFFFCu)
		base_seq = 0u;

	__atomic_store_n(&page->seq, base_seq + 1u, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_ACQ_REL);

	__atomic_store_n(&page->magic, DIJUN_FRAME_TELEMETRY_MAGIC, __ATOMIC_RELAXED);
	__atomic_store_n(&page->version, DIJUN_FRAME_TELEMETRY_VERSION, __ATOMIC_RELAXED);
	__atomic_store_n(&page->reserved0, v->frame_telemetry_writer_epoch, __ATOMIC_RELAXED);
	__atomic_store_n(&page->commit_ts_ns, s->commit_ts_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->present_ts_ns, s->present_ts_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->actual_frame_ns, s->actual_frame_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->target_period_ns, s->target_period_ns, __ATOMIC_RELAXED);
	__atomic_store_n(&page->active_refresh_hz, s->active_refresh_hz, __ATOMIC_RELAXED);
	__atomic_store_n(&page->jank_streak, s->jank_streak, __ATOMIC_RELAXED);
	__atomic_store_n(&page->surface_layer_count, s->surface_layer_count, __ATOMIC_RELAXED);
	__atomic_store_n(&page->display_power_on, s->display_power_on, __ATOMIC_RELAXED);
	__atomic_store_n(&page->total_commits, s->total_commits, __ATOMIC_RELAXED);
	__atomic_store_n(&page->total_janks, s->total_janks, __ATOMIC_RELAXED);

	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&page->seq, base_seq + 2u, __ATOMIC_RELEASE);
	v->frame_telemetry_last_seq = base_seq + 2u;
}

static void frame_telemetry_publish_power_off_locked(struct dijun_vdi *v)
{
	struct dijun_frame_telemetry_sample s;
	uint64_t now_ns;

	if (v == NULL || v->is_external || v->frame_telemetry_page == NULL)
		return;
	now_ns = dijun_sys_now_ns();
	memset(&s, 0, sizeof(s));
	s.commit_ts_ns = now_ns;
	s.present_ts_ns = now_ns;
	s.active_refresh_hz = 0u;
	s.jank_streak = 0u;
	s.surface_layer_count = 0u;
	s.display_power_on = 0u;
	s.total_commits = v->frame_telemetry_total_commits;
	s.total_janks = v->frame_telemetry_total_janks;
	v->frame_telemetry_jank_streak = 0u;
	frame_telemetry_write_monotonic_locked(v, v->frame_telemetry_page, &s);
}

static void frame_telemetry_unmap(struct dijun_vdi *v)
{
	if (v == NULL)
		return;
	pthread_mutex_lock(&g_frame_telemetry_mu);
	if (v->frame_telemetry_page != NULL) {
		frame_telemetry_publish_power_off_locked(v);
		(void)munmap(v->frame_telemetry_page, DIJUN_FRAME_TELEMETRY_PAGE_BYTES);
		v->frame_telemetry_page = NULL;
	}
	if (g_frame_telemetry_owner == v) {
		g_frame_telemetry_owner = NULL;
		g_frame_telemetry_owner_path[0] = '\0';
	}
	v->frame_telemetry_last_try_ns = 0ULL;
	v->frame_telemetry_last_present_ns = 0ULL;
	v->frame_telemetry_total_commits = 0ULL;
	v->frame_telemetry_total_janks = 0ULL;
	v->frame_telemetry_jank_streak = 0u;
	v->frame_telemetry_writer_epoch = 0u;
	v->frame_telemetry_last_seq = 0u;
	pthread_mutex_unlock(&g_frame_telemetry_mu);
}

void dijun_vdi_set_frame_telemetry_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	frame_telemetry_unmap(v);
	pthread_mutex_lock(&g_frame_telemetry_mu);
	if (path != NULL && path[0] != '\0') {
		(void)snprintf(v->frame_telemetry_path_override,
			sizeof(v->frame_telemetry_path_override), "%s", path);
	} else {
		v->frame_telemetry_path_override[0] = '\0';
	}
	pthread_mutex_unlock(&g_frame_telemetry_mu);
}

static struct dijun_frame_telemetry_page *frame_telemetry_ensure_mapped_locked(
	struct dijun_vdi *v, uint64_t now_ns)
{
	const char *path;
	int fd;
	struct stat st;
	struct stat lst;
	void *mapped;
	struct dijun_frame_telemetry_page *page;
	struct dijun_frame_telemetry_sample clean_reset;

	if (v == NULL || v->is_external)
		return NULL;
	if (v->frame_telemetry_page != NULL)
		return v->frame_telemetry_page;
	if (v->frame_telemetry_last_try_ns != 0ULL &&
	    now_ns >= v->frame_telemetry_last_try_ns &&
	    (now_ns - v->frame_telemetry_last_try_ns) < DIJUN_FT_RETRY_COOLDOWN_NS) {
		return NULL;
	}
	v->frame_telemetry_last_try_ns = now_ns > 0ULL ? now_ns : 1ULL;

	path = frame_telemetry_path_for(v);
	if (path == NULL || path[0] != '/')
		return NULL;

	/* R4P10 P1-16: Single-writer guard for the same telemetry path inside the process */
	if (g_frame_telemetry_owner != NULL && g_frame_telemetry_owner != v &&
	    strcmp(g_frame_telemetry_owner_path, path) == 0) {
		v->frame_telemetry_write_errors++;
		return NULL;
	}

	/* R4P10 P2-04: Never mutate process-global umask(); apply file-level 0640 after identity check */
	fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0640);
	if (fd < 0) {
		v->frame_telemetry_write_errors++;
		return NULL;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		(void)close(fd);
		v->frame_telemetry_write_errors++;
		return NULL;
	}
	if ((st.st_mode & 07777u) != 0640u) {
		if (lstat(path, &lst) == 0 && !S_ISLNK(lst.st_mode) &&
		    lst.st_dev == st.st_dev && lst.st_ino == st.st_ino) {
			(void)chmod(path, 0640);
		}
	}
	if ((uint64_t)st.st_size != DIJUN_FRAME_TELEMETRY_PAGE_BYTES) {
		if (ftruncate(fd, (off_t)DIJUN_FRAME_TELEMETRY_PAGE_BYTES) != 0) {
			(void)close(fd);
			v->frame_telemetry_write_errors++;
			return NULL;
		}
	}
	mapped = mmap(NULL, DIJUN_FRAME_TELEMETRY_PAGE_BYTES,
		PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	(void)close(fd);
	if (mapped == MAP_FAILED) {
		v->frame_telemetry_write_errors++;
		return NULL;
	}

	page = (struct dijun_frame_telemetry_page *)mapped;
	v->frame_telemetry_page = page;
	v->frame_telemetry_writer_epoch = frame_telemetry_make_epoch_locked();
	v->frame_telemetry_last_seq = 0u;
	g_frame_telemetry_owner = v;
	(void)snprintf(g_frame_telemetry_owner_path, sizeof(g_frame_telemetry_owner_path), "%s", path);

	/* R4P10 P1-16: Startup reset clears any stale cross-boot telemetry payload while keeping
	 * seqlock counter strictly monotonic (no regression and no residual odd torn state). */
	memset(&clean_reset, 0, sizeof(clean_reset));
	frame_telemetry_write_monotonic_locked(v, page, &clean_reset);
	return page;
}

int dijun_vdi_publish_frame_telemetry_now(struct dijun_vdi *v,
	uint64_t commit_ts_ns, uint64_t present_ts_ns,
	uint32_t refresh_hz, uint32_t layer_count, uint32_t power_on)
{
	struct dijun_frame_telemetry_page *page;
	struct dijun_frame_telemetry_sample s;
	uint32_t hz = refresh_hz;
	uint64_t target_ns;
	uint64_t actual_ns;

	if (v == NULL || v->is_external)
		return 0;

	pthread_mutex_lock(&g_frame_telemetry_mu);
	page = frame_telemetry_ensure_mapped_locked(v, present_ts_ns);
	if (page == NULL) {
		pthread_mutex_unlock(&g_frame_telemetry_mu);
		return -ENOENT;
	}

	if (power_on == 0u) {
		memset(&s, 0, sizeof(s));
		s.commit_ts_ns = commit_ts_ns;
		s.present_ts_ns = present_ts_ns;
		s.active_refresh_hz = 0u;
		s.jank_streak = 0u;
		s.surface_layer_count = 0u;
		s.display_power_on = 0u;
		s.total_commits = v->frame_telemetry_total_commits;
		s.total_janks = v->frame_telemetry_total_janks;
		v->frame_telemetry_jank_streak = 0u;
		frame_telemetry_write_monotonic_locked(v, page, &s);
		pthread_mutex_unlock(&g_frame_telemetry_mu);
		return 0;
	}

	if (hz < 24u || hz > 144u)
		hz = 60u;
	target_ns = 1000000000ULL / (uint64_t)hz;

	if (v->frame_telemetry_last_present_ns > 0ULL &&
	    present_ts_ns > v->frame_telemetry_last_present_ns) {
		uint64_t delta = present_ts_ns - v->frame_telemetry_last_present_ns;
		if (delta > DIJUN_FT_MAX_FRAME_NS) {
			actual_ns = target_ns;
			v->frame_telemetry_jank_streak = 0u;
		} else {
			if (delta < DIJUN_FT_MIN_FRAME_NS)
				delta = DIJUN_FT_MIN_FRAME_NS;
			actual_ns = delta;
		}
	} else {
		actual_ns = target_ns;
		v->frame_telemetry_jank_streak = 0u;
	}
	v->frame_telemetry_last_present_ns = present_ts_ns;
	v->frame_telemetry_total_commits++;

	if (actual_ns > target_ns + (target_ns / 10ULL)) {
		v->frame_telemetry_jank_streak++;
		v->frame_telemetry_total_janks++;
	} else {
		v->frame_telemetry_jank_streak = 0u;
	}

	s.commit_ts_ns = commit_ts_ns;
	s.present_ts_ns = present_ts_ns;
	s.actual_frame_ns = actual_ns;
	s.target_period_ns = target_ns;
	s.active_refresh_hz = hz;
	s.jank_streak = v->frame_telemetry_jank_streak;
	s.surface_layer_count = layer_count;
	s.display_power_on = 1u;
	s.total_commits = v->frame_telemetry_total_commits;
	s.total_janks = v->frame_telemetry_total_janks;
	frame_telemetry_write_monotonic_locked(v, page, &s);
	pthread_mutex_unlock(&g_frame_telemetry_mu);
	return 0;
}

static void frame_telemetry_on_commit_ok(struct dijun_vdi *v, uint64_t commit_ts_ns)
{
	uint64_t present_ts_ns;
	uint64_t period_ns;
	uint32_t hz = 60u;
	uint32_t layers;

	if (v == NULL || v->is_external)
		return;
	present_ts_ns = dijun_sys_now_ns();
	if (commit_ts_ns == 0ULL)
		commit_ts_ns = present_ts_ns;
	period_ns = dijun_vdi_get_vblank_period_ns(v);
	if (period_ns >= 5000000ULL && period_ns <= 50000000ULL)
		hz = (uint32_t)((1000000000ULL + (period_ns / 2ULL)) / period_ns);
	layers = v->last_commit_was_layers ? v->last_layer_count : 1u;
	(void)dijun_vdi_publish_frame_telemetry_now(v, commit_ts_ns, present_ts_ns,
		hz, layers, (v->powered_on && !v->aod_active) ? 1u : 0u);
}

static int request_commit(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t flags, const char *tag)
{
	struct drm_mode_atomic atomic;
	int err = 0;
	int rc;
	int before = (int)v->commit_count;
	uint64_t commit_ts_ns = 0ULL;

	memset(&atomic, 0, sizeof(atomic));
	atomic.flags = flags;
	atomic.count_objs = (uint32_t)req->obj_count;
	atomic.objs_ptr = (uint64_t)(uintptr_t)req->objs;
	atomic.count_props_ptr = (uint64_t)(uintptr_t)req->counts;
	atomic.props_ptr = (uint64_t)(uintptr_t)req->props;
	atomic.prop_values_ptr = (uint64_t)(uintptr_t)req->values;
	atomic.user_data = 0;

	if ((flags & DRM_MODE_ATOMIC_TEST_ONLY) == 0) {
		v->commit_count = (uint32_t)before + 1;
		if (!v->is_external &&
		    (strcmp(tag, "overlay") == 0 || strcmp(tag, "client") == 0 ||
		     strcmp(tag, "overlay-modeset") == 0 || strcmp(tag, "client-modeset") == 0))
			commit_ts_ns = dijun_sys_now_ns();
	}
	rc = io(v->fd, DRM_IOCTL_MODE_ATOMIC, &atomic, &err);
	if (rc != 0) {
		v->commit_count = (uint32_t)before;
		if (err == EINVAL && (flags & DRM_MODE_ATOMIC_TEST_ONLY) == 0)
			v->errno_22_count++;
		if (strcmp(tag, "overlay-test") == 0) {
			v->test_only_fail_count++;
			if (v->test_only_fail_count <= DIJUN_VDI_FRAME_LOG_BURST ||
				(v->test_only_fail_count % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
				vdi_log("atomic test-only fallback errno=%d (%s) objects=%d props=%d fails=%u",
					err, strerror(err), req->obj_count, req->prop_count,
					v->test_only_fail_count);
			}
			return -(err ? err : EINVAL);
		}
		vdi_log("commit %s seq=%u flags=0x%x FAILED errno=%d (%s) objects=%d props=%d",
			tag, v->commit_count + 1, flags, err, strerror(err),
			req->obj_count, req->prop_count);
		return fail(v, DIJUN_STAGE_COMMIT, err);
	}
	if ((flags & DRM_MODE_ATOMIC_TEST_ONLY) != 0) {
		if (strcmp(tag, "overlay-test") == 0)
			v->test_only_pass_count++;
		return 0;
	}
	if (strcmp(tag, "overlay") == 0 || strcmp(tag, "client") == 0 ||
	    strcmp(tag, "overlay-modeset") == 0 || strcmp(tag, "client-modeset") == 0) {
		v->frame_commit_count++;
		frame_telemetry_on_commit_ok(v, commit_ts_ns);
		if (v->frame_commit_count <= DIJUN_VDI_FRAME_LOG_BURST ||
			(v->frame_commit_count % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u) {
			vdi_log("commit %s seq=%u frames=%u flags=0x%x ok objects=%d props=%d mode=%ux%u modesets=%u coalesced=%u",
				tag, v->commit_count, v->frame_commit_count, flags, req->obj_count,
				req->prop_count, v->fb_width, v->fb_height,
				v->modeset_exec_count, v->modeset_coalesced_count);
		}
		return 0;
	}
	if (strcmp(tag, "mode-switch") == 0) {
		if (v->modeset_exec_count < 10u || (v->modeset_exec_count % 50u) == 0u) {
			vdi_log("commit %s seq=%u flags=0x%x ok objects=%d props=%d mode=%ux%u",
				tag, v->commit_count, flags, req->obj_count, req->prop_count,
				v->fb_width, v->fb_height);
		}
		return 0;
	}
	if (strcmp(tag, "release-verify") == 0)
		vdi_log("release-verify seq=%u flags=0x%x ok objects=%d props=%d mode=%ux%u",
			v->commit_count, flags, req->obj_count, req->prop_count,
			v->fb_width, v->fb_height);
	else
		vdi_log("commit %s seq=%u flags=0x%x ok objects=%d props=%d mode=%ux%u",
			tag, v->commit_count, flags, req->obj_count, req->prop_count,
			v->fb_width, v->fb_height);
	return 0;
}

static uint32_t calc_xring_bandwidth_mbs(uint32_t width, uint32_t height,
	uint32_t refresh, uint32_t layer_count, int has_linear)
{
	uint32_t hz = refresh > 0u ? refresh : 60u;
	uint32_t eff_layers = layer_count < 2u ? 2u : (layer_count > 6u ? 6u : layer_count);
	uint64_t raw;

	if (width == 0u || height == 0u)
		return 0u;
	raw = ((uint64_t)width * (uint64_t)height * 4ull *
		(uint64_t)hz * (uint64_t)eff_layers);
	if (has_linear)
		raw = (raw * 5ull) / 4ull;
	else
		raw = (raw * 5ull) / 4ull;
	raw /= 1000000ull;
	if (raw < 1200ull)
		raw = 1200ull;
	if (raw > 16384ull)
		raw = 16384ull;
	return (uint32_t)raw;
}

static void vote_xring_bandwidth_layers(struct dijun_vdi *v, uint32_t width, uint32_t height,
	uint32_t refresh, uint32_t layer_count, int has_linear, int enable, int monotonic_raise)
{
	uint32_t bw_mbs = 0;
	uint32_t prev_bw = 0;
	int err = 0;

	if (v == NULL || v->fd < 0 || v->bw_unsupported)
		return;
	prev_bw = v->bw_voted ? v->last_voted_bw_mbs : 0u;
	if (enable && width > 0u && height > 0u)
		bw_mbs = calc_xring_bandwidth_mbs(width, height, refresh, layer_count, has_linear);
	if (v->bw_voted && v->last_voted_bw_mbs == bw_mbs)
		return;
	if (enable && monotonic_raise && v->bw_voted && bw_mbs <= v->last_voted_bw_mbs)
		return;
	if (io(v->fd, DRM_IOCTL_DPU_BANDWIDTH, &bw_mbs, &err) != 0) {
		if (err == ENOTTY || err == ENOSYS)
			v->bw_unsupported = 1;
		return;
	}
	v->bw_voted = 1;
	v->last_voted_bw_mbs = bw_mbs;
	if (v->bw_log_count < 64u || prev_bw == 0u || bw_mbs == 0u || bw_mbs > prev_bw) {
		v->bw_log_count++;
		vdi_log("xring-bw vote=%u MB/s %ux%u@%u layers=%u linear=%d enable=%d",
			bw_mbs, width, height, refresh, layer_count, has_linear, enable);
	}
}

static void vote_xring_bandwidth(struct dijun_vdi *v, uint32_t width, uint32_t height,
	uint32_t refresh, int enable)
{
	uint32_t layers = (enable && v != NULL && v->last_layer_count >= 2u) ?
		v->last_layer_count : 2u;

	vote_xring_bandwidth_layers(v, width, height, refresh, layers, 1, enable, 0);
}

static int add_xring_crtc_props_ex(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t width, uint32_t height, uint32_t update_en,
	int bypass_postpq_pos_offset, int has_protected_layer)
{
	int rc = 0;

	if (width > 0 && height > 0) {
		memset(&v->crtc_ext, 0, sizeof(v->crtc_ext));
		/* OS4 dpu_res_get_crtc_type_default 将 DSI-1(0) 映射为 PRIMARY(1)，DP-1 显式置 SECONDARY(2) */
		v->crtc_ext.mixer_type = v->is_external ? DPU_CRTC_SECONDARY : DPU_CRTC_NONE;
		v->crtc_ext.lm_width = width <= 4096u ? (uint16_t)width : 4096u;
		v->crtc_ext.lm_height = height <= 4096u ? (uint16_t)height : 4096u;
	}
	if (v->crtc_update_en_prop != 0)
		rc = request_add(v, req, v->crtc_id, v->crtc_update_en_prop, update_en);
	if (rc == 0 && v->crtc_ext_state_prop != 0 && width > 0 && height > 0)
		rc = request_add(v, req, v->crtc_id, v->crtc_ext_state_prop,
			(uint64_t)(uintptr_t)&v->crtc_ext);
	if (rc == 0 && !v->is_external && width > 0 && height > 0 &&
	    (bypass_postpq_pos_offset || v->color_transform_en || v->color_transform_dirty)) {
		/* F-06 & b000026-T1: 单级硬件 PostPQ 仅启用 MUL_MATRIX (48B, OS4 xring-drm.ko::0xa2d0)。
		 * COLOR_MATRIX 在 OS4 xring-drm.ko::0x5098 要求 0x7c8 (1992B) 且 ops 为空桩，严禁对其挂 48B blob。
		 * DOZE/DOZE_SUSPEND 硬件 AOD 帧强制全量旁路 MUL_MATRIX（含零偏移护眼/色域矩阵与残留态），
		 * 保证中性灰 #FFAFAFAF 经 DPU 后 R:G:B 保持严格 1:1:1，并在回到 ON 时由 commit_activate 恢复。 */
		int use_mul = (v->crtc_mul_matrix_prop != 0u && v->crtc_mul_matrix_en_prop != 0u);
		uint64_t mul_en = (use_mul && v->color_transform_en && v->matrix_blob != 0u &&
			!bypass_postpq_pos_offset) ? 1ull : 0ull;

		if (v->crtc_mul_matrix_en_prop != 0u) {
			rc = request_add(v, req, v->crtc_id, v->crtc_mul_matrix_en_prop, mul_en);
			if (rc == 0 && mul_en != 0ull && v->crtc_mul_matrix_prop != 0u)
				rc = request_add(v, req, v->crtc_id, v->crtc_mul_matrix_prop,
					(uint64_t)v->matrix_blob);
		}
		if (rc == 0 && v->crtc_color_matrix_en_prop != 0u)
			rc = request_add(v, req, v->crtc_id, v->crtc_color_matrix_en_prop, 0ull);
	}
	if (rc == 0 && !v->is_external && width > 0 && height > 0 &&
	    (bypass_postpq_pos_offset || v->post_3dlut_en || v->post_3dlut_dirty) &&
	    v->crtc_post_3dlut_en_prop != 0u) {
		int hdr_bypass = ((v->color_gamut >= 8 && v->color_gamut <= 10) ||
			v->hdr_meta_active || v->spatial_dap_vision_active ||
			v->hdr_vivid_active || v->peak_hdr_hw_enabled) ? 1 : 0;
		uint64_t lut_en = (v->post_3dlut_en && v->post_3dlut_blob != 0u &&
			v->crtc_post_3dlut_prop != 0u &&
			!bypass_postpq_pos_offset && !hdr_bypass) ? 1ull : 0ull;

		rc = request_add(v, req, v->crtc_id, v->crtc_post_3dlut_en_prop, lut_en);
		if (rc == 0 && lut_en != 0ull)
			rc = request_add(v, req, v->crtc_id, v->crtc_post_3dlut_prop,
				(uint64_t)v->post_3dlut_blob);
	}
	if (rc == 0 && !v->is_external && width > 0 && height > 0 &&
	    (bypass_postpq_pos_offset || has_protected_layer ||
	     v->post_gamma_en || v->post_gamma_dirty) &&
	    v->crtc_post_gamma_en_prop != 0u) {
		/* Wave A-W2 Widevine L1: force SDR2HDR USR_GAMMA off when any protected layer present. */
		uint64_t gamma_en = (v->post_gamma_en && v->post_gamma_blob != 0u &&
			v->crtc_post_gamma_prop != 0u && !bypass_postpq_pos_offset &&
			!has_protected_layer) ? 1ull : 0ull;

		rc = request_add(v, req, v->crtc_id, v->crtc_post_gamma_en_prop, gamma_en);
		if (rc == 0 && gamma_en != 0ull)
			rc = request_add(v, req, v->crtc_id, v->crtc_post_gamma_prop,
				(uint64_t)v->post_gamma_blob);
	}
	if (rc == 0 && !v->is_external && width > 0 && height > 0 &&
	    (bypass_postpq_pos_offset || v->post_dither_en || v->post_dither_dirty) &&
	    v->crtc_post_dither_en_prop != 0u) {
		uint64_t dither_en = (v->post_dither_en && !bypass_postpq_pos_offset) ? 1ull : 0ull;
		rc = request_add(v, req, v->crtc_id, v->crtc_post_dither_en_prop, dither_en);
	}
	if (rc == 0 && !v->is_external && width > 0 && height > 0 &&
	    (bypass_postpq_pos_offset || has_protected_layer ||
	     v->post_hist_read_mode != DIJUN_HIST_READ_DISABLE ||
	     v->post_hist_dirty) &&
	    v->crtc_post_hist_read_mode_prop != 0u) {
		/* Wave A-W2 Widevine L1: force DPU HIST read disabled when any protected layer present. */
		uint64_t rmode = (!bypass_postpq_pos_offset && !has_protected_layer &&
			v->post_hist_read_mode != DIJUN_HIST_READ_DISABLE &&
			v->post_hist_cfg_blob != 0u &&
			v->crtc_post_hist_prop != 0u) ? (uint64_t)v->post_hist_read_mode :
			(uint64_t)DIJUN_HIST_READ_DISABLE;

		if (rmode != (uint64_t)DIJUN_HIST_READ_DISABLE)
			rc = request_add(v, req, v->crtc_id, v->crtc_post_hist_prop,
				(uint64_t)v->post_hist_cfg_blob);
		if (rc == 0)
			rc = request_add(v, req, v->crtc_id, v->crtc_post_hist_read_mode_prop,
				rmode);
	}
	if (rc == 0 && v->crtc_frame_no_prop != 0) {
		v->xring_frame_no++;
		rc = request_add(v, req, v->crtc_id, v->crtc_frame_no_prop,
			v->xring_frame_no);
	}
	return rc;
}

static int add_xring_crtc_props(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t width, uint32_t height, uint32_t update_en)
{
	int in_doze = (v->power_mode == DPU_POWER_MODE_DOZE ||
		v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) ? 1 : 0;

	return add_xring_crtc_props_ex(v, req, width, height, update_en, in_doze, 0);
}

static int add_hdr_connector_props(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req)
{
	int rc = 0;

	if (!v->hdr_meta_active)
		return 0;
	if (v->conn_dp_hdr_meta_prop != 0 && v->dp_hdr_meta_pkt.buffer != NULL &&
		v->dp_hdr_meta_pkt.size > 0u) {
		rc = request_add(v, req, v->connector_id, v->conn_dp_hdr_meta_prop,
			(uint64_t)(uintptr_t)&v->dp_hdr_meta_pkt);
	}
	if (rc == 0 && v->conn_hdr_output_meta_prop != 0 && v->hdr_output_blob != 0u) {
		rc = request_add(v, req, v->connector_id, v->conn_hdr_output_meta_prop,
			v->hdr_output_blob);
	}
	return rc;
}

static int dijun_protected_modifier_allowed(uint64_t modifier, int is_yuv)
{
	uint64_t payload;
	uint64_t blk;
	uint64_t allowed;

	if (modifier == DRM_FORMAT_MOD_LINEAR)
		return 1;
	if (modifier == DRM_FORMAT_MOD_INVALID)
		return 0;
	if ((modifier >> 56) != DRM_FORMAT_MOD_VENDOR_ARM)
		return 0;
	if ((modifier & (0xfull << 52)) != (DRM_FORMAT_MOD_ARM_TYPE_AFBC << 52))
		return 0;
	/* Stage 4B CPA contract forbids AFBC_FORMAT_MOD_SPARSE, YUV+YTR, and YUV+AFBC (vpu_afbc=0). */
	payload = modifier & 0x000fffffffffffffull;
	allowed = AFBC_FORMAT_MOD_BLOCK_SIZE_MASK | AFBC_FORMAT_MOD_YTR |
		AFBC_FORMAT_MOD_SPLIT | AFBC_FORMAT_MOD_TILED;
	if ((payload & ~allowed) != 0ull)
		return 0;
	blk = payload & AFBC_FORMAT_MOD_BLOCK_SIZE_MASK;
	if (blk != AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 && blk != AFBC_FORMAT_MOD_BLOCK_SIZE_32x8)
		return 0;
	if (is_yuv)
		return 0;
	return 1;
}

static int add_xring_plane_props_full(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t plane_idx, uint32_t plane_id, uint32_t ext_prop, uint32_t protected_prop,
	uint32_t sharefd_prop, uint32_t sram_prop, uint32_t rch_id_prop, uint32_t cmdlist_prop,
	int32_t rch_id, uint16_t active_rch_mask, int is_linear_planar_yuv, int is_10bit,
	int is_protected, int32_t width, int32_t dma_fd)
{
	uint32_t slot = plane_idx < DIJUN_VDI_MAX_PLANES ? plane_idx : 0u;
	int rc = 0;

	if (is_protected && (ext_prop == 0u || protected_prop == 0u))
		return -EACCES;

	memset(&v->plane_ext[slot], 0, sizeof(v->plane_ext[slot]));
	v->plane_ext[slot].axi_id = (v->is_external || width >= 3840 || is_10bit) ? 1u : 0u;
	/* Synchronize plane_ext_state.protected_en (+0x0f) with rch_protected_buffer so
	 * kernel dpu_plane.c:1263 never clobbers is_protected_buffer back to 0. */
	v->plane_ext[slot].protected_en = is_protected ? 1u : 0u;
	if (protected_prop != 0u)
		rc = request_add(v, req, plane_id, protected_prop, is_protected ? 1ull : 0ull);
	if (rc == 0 && ext_prop != 0u)
		rc = request_add(v, req, plane_id, ext_prop,
			(uint64_t)(uintptr_t)&v->plane_ext[slot]);
	if (rch_id >= (int32_t)DIJUN_RCH_COUNT) {
		vdi_log("plane-rch-id out-of-range plane=%u rch=%d", plane_id, rch_id);
		return -EINVAL;
	}
	if (rc == 0 && rch_id >= 0) {
		if (rch_id_prop != 0u) {
			rc = request_add(v, req, plane_id, rch_id_prop, (uint64_t)(uint32_t)rch_id);
		} else if (!v->rch_id_prop_absent_logged) {
			v->rch_id_prop_absent_logged = 1u;
			vdi_log("plane-rch-id-prop absent on commit plane=%u rch=%d (fail-soft skip)",
				plane_id, rch_id);
		}
	}
	if (rc == 0 && cmdlist_prop != 0 && rch_id >= 0)
		rc = request_add(v, req, plane_id, cmdlist_prop,
			dijun_dpu_encode_rch_cmdlist_prop((uint8_t)rch_id));
	if (rc == 0 && sharefd_prop != 0)
		rc = request_add(v, req, plane_id, sharefd_prop,
			dma_fd >= 0 ? (uint64_t)(int64_t)dma_fd : (uint64_t)(int64_t)-1);
	if (rc == 0 && sram_prop != 0) {
		dijun_dpu_compute_plane_sram(rch_id, active_rch_mask,
			is_linear_planar_yuv, &v->plane_sram[slot]);
		rc = request_add(v, req, plane_id, sram_prop,
			(uint64_t)(uintptr_t)&v->plane_sram[slot]);
	}
	return rc;
}

static int build_plane_rects_rch(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t fb_id, int32_t dma_fd, int32_t rch_id, int is_linear_planar_yuv, int is_10bit)
{
	int rc;
	uint32_t rch_prop = v->hw_plane_count > 0 ? v->hw_planes[0].rch_id_prop : 0u;
	uint32_t cmdlist_prop = v->hw_plane_count > 0 ? v->hw_planes[0].cmdlist_node_id_prop : 0u;
	uint32_t sram_prop = v->hw_plane_count > 0 ? v->hw_planes[0].sram_prop : 0u;
	uint16_t active_mask = (rch_id >= 0 && rch_id < (int32_t)DIJUN_RCH_COUNT) ?
		(uint16_t)(1u << (uint32_t)rch_id) : 0u;

	rc = request_add(v, req, v->plane_id, v->plane_fb_id_prop, fb_id);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_id_prop, v->crtc_id);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_x_prop, 0);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_y_prop, 0);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_w_prop,
			((uint64_t)v->fb_width << 16));
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_h_prop,
			((uint64_t)v->fb_height << 16));
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_x_prop, 0);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_y_prop, 0);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_w_prop, v->fb_width);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_h_prop, v->fb_height);
	if (rc == 0) {
		uint32_t prot_prop = v->hw_plane_count > 0 ? v->hw_planes[0].protected_prop : 0u;

		rc = add_xring_plane_props_full(v, req, 0u, v->plane_id, v->plane_ext_state_prop,
			prot_prop, v->plane_sharefd_prop, sram_prop, rch_prop, cmdlist_prop, rch_id,
			active_mask, is_linear_planar_yuv, is_10bit, 0, (int32_t)v->fb_width, dma_fd);
	}
	if (rc == 0 && v->hw_plane_count > 0 && v->hw_planes[0].id == v->plane_id) {
		const struct dijun_vdi_plane *p0 = &v->hw_planes[0];

		if (p0->alpha_prop != 0)
			rc = request_add(v, req, p0->id, p0->alpha_prop, 65535ull);
		if (rc == 0 && p0->blend_mode_prop != 0)
			rc = request_add(v, req, p0->id, p0->blend_mode_prop,
				DRM_MODE_BLEND_PIXEL_NONE);
		if (rc == 0 && p0->rotation_prop != 0)
			rc = request_add(v, req, p0->id, p0->rotation_prop, DRM_MODE_ROTATE_0);
	}
	return rc;
}

static int commit_activate(struct dijun_vdi *v, uint32_t fb_id, int32_t rch_id)
{
	struct dijun_vdi_atomic_req req;
	uint32_t i;
	int rc;

	memset(&req, 0, sizeof(req));
	rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, 1);
	if (rc == 0)
		rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop, v->mode_blob);
	if (rc == 0)
		rc = add_xring_crtc_props_ex(v, &req, v->fb_width, v->fb_height, 1u, 0, 0);
	if (rc == 0)
		rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
	if (rc == 0 && v->conn_power_mode_prop != 0)
		rc = request_add(v, &req, v->connector_id, v->conn_power_mode_prop,
			DPU_POWER_MODE_ON);
	if (rc == 0)
		rc = build_plane_rects_rch(v, &req, fb_id, -1, rch_id, 0, 0);
	for (i = 1; i < v->hw_plane_count && rc == 0; i++) {
		if (v->hw_planes[i].active_fb_id != 0) {
			rc = request_add(v, &req, v->hw_planes[i].id, v->hw_planes[i].fb_id_prop, 0);
			if (rc == 0)
				rc = request_add(v, &req, v->hw_planes[i].id,
					v->hw_planes[i].crtc_id_prop, 0);
		}
	}
	if (rc != 0)
		return rc;
	return request_commit(v, &req, DRM_MODE_ATOMIC_ALLOW_MODESET, "modeset");
}

static int commit_flip(struct dijun_vdi *v, uint32_t fb_id, int32_t rch_id, const char *tag)
{
	struct dijun_vdi_atomic_req req;
	int rc;

	memset(&req, 0, sizeof(req));
	rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, 1);
	if (rc == 0)
		rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop, v->mode_blob);
	if (rc == 0)
		rc = add_xring_crtc_props(v, &req, v->fb_width, v->fb_height, 1u);
	if (rc == 0)
		rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
	if (rc == 0)
		rc = build_plane_rects_rch(v, &req, fb_id, -1, rch_id, 0, 0);
	if (rc != 0)
		return rc;
	return request_commit(v, &req, 0, tag);
}

static void sleep_settle(struct dijun_vdi *v)
{
	if (v->settle_ms > 0)
		(void)usleep(v->settle_ms * 1000u);
}

/* ---------- 超时保护（首帧 + 交接窗口） ---------- */

static volatile sig_atomic_t g_handoff_alarm;
static struct sigaction g_saved_sigalrm;
static struct itimerval g_saved_itimer;
static int g_watchdog_installed;
static int g_watchdog_armed;

static void handoff_alarm_handler(int sig)
{
	g_handoff_alarm = 1;
	(void)sig;
}

static void watchdog_arm(struct dijun_vdi *v)
{
	struct sigaction sa;
	struct itimerval it;

	if (v->handoff_budget_ms == 0)
		return;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handoff_alarm_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	if (sigaction(SIGALRM, &sa, &g_saved_sigalrm) != 0) {
		vdi_log("watchdog: unavailable step=sigaction errno=%d (%s) fallback=deadline-only",
			errno, strerror(errno));
		return;
	}
	g_watchdog_installed = 1;
	memset(&it, 0, sizeof(it));
	it.it_value.tv_sec = (time_t)(v->handoff_budget_ms / 1000u);
	it.it_value.tv_usec = (suseconds_t)((v->handoff_budget_ms % 1000u) * 1000u);
	if (setitimer(ITIMER_REAL, &it, &g_saved_itimer) != 0) {
		vdi_log("watchdog: unavailable step=setitimer errno=%d (%s) fallback=deadline-only",
			errno, strerror(errno));
		(void)sigaction(SIGALRM, &g_saved_sigalrm, NULL);
		g_watchdog_installed = 0;
		return;
	}
	g_watchdog_armed = 1;
}

static void watchdog_disarm(void)
{
	if (g_watchdog_armed) {
		(void)setitimer(ITIMER_REAL, &g_saved_itimer, NULL);
		g_watchdog_armed = 0;
	}
	if (g_watchdog_installed) {
		(void)sigaction(SIGALRM, &g_saved_sigalrm, NULL);
		g_watchdog_installed = 0;
	}
}

static int handoff_expired(struct dijun_vdi *v, uint32_t next_seq)
{
	int now = dijun_sys_now_ms();
	uint32_t elapsed = (uint32_t)(now - (int)v->handoff_start_ms);
	int alarm = g_handoff_alarm ? 1 : 0;
	int over;

	if (v->handoff_budget_ms == 0 && !alarm)
		return 0;
	over = v->handoff_budget_ms != 0 && elapsed > v->handoff_budget_ms;
	if (!alarm && !over)
		return 0;
	vdi_log("handoff-timeout next_seq=%u elapsed_ms=%u budget_ms=%u alarm=%d note=stop-before-next-commit",
		next_seq, elapsed, v->handoff_budget_ms, alarm);
	fail(v, DIJUN_STAGE_HANDOFF_TIMEOUT, ETIMEDOUT);
	return 1;
}

static int is_oled_blank_locked(void);

static inline uint16_t splash_rd_u16(const uint8_t *p)
{
	return (uint16_t)((unsigned int)p[0] | ((unsigned int)p[1] << 8));
}

static inline uint32_t splash_rd_u32(const uint8_t *p)
{
	return (uint32_t)p[0] |
		((uint32_t)p[1] << 8) |
		((uint32_t)p[2] << 16) |
		((uint32_t)p[3] << 24);
}

static int splash_qoi_rgb_decode(const uint8_t *in, size_t in_len, uint8_t *rgb, size_t npx)
{
	uint8_t index[64][3];
	uint8_t r = 0u;
	uint8_t g = 0u;
	uint8_t b = 0u;
	size_t p = 0u;
	size_t run = 0u;
	size_t i;

	memset(index, 0, sizeof(index));
	for (i = 0u; i < npx; i++) {
		if (run > 0u) {
			run--;
		} else if (p < in_len) {
			uint8_t b1 = in[p++];
			unsigned int h;

			if (b1 == 0xFEu) {
				if (p + 3u > in_len)
					return -EINVAL;
				r = in[p++];
				g = in[p++];
				b = in[p++];
			} else if ((b1 & 0xC0u) == 0x00u) {
				r = index[b1][0];
				g = index[b1][1];
				b = index[b1][2];
			} else if ((b1 & 0xC0u) == 0x40u) {
				r = (uint8_t)(r + ((int)((b1 >> 4) & 0x03u) - 2));
				g = (uint8_t)(g + ((int)((b1 >> 2) & 0x03u) - 2));
				b = (uint8_t)(b + ((int)(b1 & 0x03u) - 2));
			} else if ((b1 & 0xC0u) == 0x80u) {
				uint8_t b2;
				int vg;

				if (p >= in_len)
					return -EINVAL;
				b2 = in[p++];
				vg = (int)(b1 & 0x3Fu) - 32;
				r = (uint8_t)(r + vg - 8 + (int)((b2 >> 4) & 0x0Fu));
				g = (uint8_t)(g + vg);
				b = (uint8_t)(b + vg - 8 + (int)(b2 & 0x0Fu));
			} else {
				run = (size_t)(b1 & 0x3Fu);
			}
			h = ((unsigned int)r * 3u + (unsigned int)g * 5u +
			     (unsigned int)b * 7u + 255u * 11u) & 63u;
			index[h][0] = r;
			index[h][1] = g;
			index[h][2] = b;
		} else {
			return -EINVAL;
		}
		rgb[i * 3u + 0u] = r;
		rgb[i * 3u + 1u] = g;
		rgb[i * 3u + 2u] = b;
	}
	return 0;
}

static uint32_t blit_splash_roi_xrgb8888(void *base, uint32_t fb_w, uint32_t fb_h, uint32_t pitch,
	uint16_t cw, uint16_t ch, uint16_t dx, uint16_t dy, uint16_t dw, uint16_t dh,
	uint16_t tw, uint16_t th, const uint8_t *rgb)
{
	uint32_t stride_px = pitch / 4u;
	uint32_t nonzero = 0u;

	if (fb_w == (uint32_t)cw && fb_h == (uint32_t)ch && dw == tw && dh == th) {
		uint32_t ry;

		for (ry = 0u; ry < (uint32_t)th; ry++) {
			uint32_t py = (uint32_t)dy + ry;
			uint32_t *row;
			const uint8_t *src_row;
			uint32_t rx;

			if (py >= fb_h)
				break;
			row = (uint32_t *)((uint8_t *)base + (size_t)py * pitch);
			src_row = rgb + (size_t)ry * (size_t)tw * 3u;
			for (rx = 0u; rx < (uint32_t)tw; rx++) {
				uint32_t px = (uint32_t)dx + rx;
				uint32_t r;
				uint32_t g;
				uint32_t b;
				uint32_t pix;

				if (px >= fb_w || px >= stride_px)
					break;
				r = src_row[rx * 3u + 0u];
				g = src_row[rx * 3u + 1u];
				b = src_row[rx * 3u + 2u];
				pix = (r << 16) | (g << 8) | b;
				row[px] = pix;
				if (pix != 0u)
					nonzero++;
			}
		}
		return nonzero;
	}

	{
		float fw = (float)fb_w;
		float fh = (float)fb_h;
		float sx = fw / (float)cw;
		float sy = fh / (float)ch;
		float fit = sx < sy ? sx : sy;
		float ox = 0.5f * (fw - (float)cw * fit);
		float oy = 0.5f * (fh - (float)ch * fit);
		float px_l = ox + (float)dx * fit;
		float px_r = ox + (float)(dx + dw) * fit;
		float px_t = oy + (float)dy * fit;
		float px_b = oy + (float)(dy + dh) * fit;
		int32_t x0 = px_l > 0.0f ? (int32_t)(px_l + 0.5f) : 0;
		int32_t y0 = px_t > 0.0f ? (int32_t)(px_t + 0.5f) : 0;
		int32_t x1 = px_r > 0.0f ? (int32_t)(px_r + 0.5f) : 0;
		int32_t y1 = px_b > 0.0f ? (int32_t)(px_b + 0.5f) : 0;
		int32_t out_w = x1 - x0;
		int32_t out_h = y1 - y0;
		int32_t py;

		if (out_w <= 0 || out_h <= 0)
			return 0u;
		if (x1 > (int32_t)fb_w)
			x1 = (int32_t)fb_w;
		if (y1 > (int32_t)fb_h)
			y1 = (int32_t)fb_h;
		for (py = y0; py < y1; py++) {
			uint32_t *row = (uint32_t *)((uint8_t *)base + (size_t)(uint32_t)py * pitch);
			uint32_t sy_idx = (uint32_t)(((uint64_t)(uint32_t)(py - y0) * (uint64_t)th) /
				(uint64_t)(uint32_t)out_h);
			const uint8_t *src_row;
			int32_t px;

			if (sy_idx >= (uint32_t)th)
				sy_idx = (uint32_t)th - 1u;
			src_row = rgb + (size_t)sy_idx * (size_t)tw * 3u;
			for (px = x0; px < x1; px++) {
				uint32_t sx_idx;
				uint32_t pix;

				if ((uint32_t)px >= stride_px)
					break;
				sx_idx = (uint32_t)(((uint64_t)(uint32_t)(px - x0) * (uint64_t)tw) /
					(uint64_t)(uint32_t)out_w);
				if (sx_idx >= (uint32_t)tw)
					sx_idx = (uint32_t)tw - 1u;
				pix = ((uint32_t)src_row[sx_idx * 3u + 0u] << 16) |
					((uint32_t)src_row[sx_idx * 3u + 1u] << 8) |
					(uint32_t)src_row[sx_idx * 3u + 2u];
				row[px] = pix;
				if (pix != 0u)
					nonzero++;
			}
		}
	}
	return nonzero;
}

static int ensure_coldboot_splash_fb(struct dijun_vdi *v)
{
	struct drm_mode_create_dumb create;
	struct drm_mode_map_dumb map;
	struct drm_mode_fb_cmd2 fb0;
	struct drm_mode_fb_cmd2 fb1;
	int ba_started = 0;
	int ba_finished = 0;
	int fd = -1;
	uint8_t *fbuf = NULL;
	uint8_t *rgb = NULL;
	size_t flen = 0u;
	uint16_t cw, ch, fps, max_tw, max_th;
	uint32_t nframe, st_off;
	uint16_t dx, dy, w_enc, dh, dw, sdiv, tw, th;
	uint32_t boff, blen, nonzero;
	void *base;
	int err = 0;

	if (v == NULL || v->fd < 0 || v->is_external)
		return -EINVAL;
	if (v->splash_fb_id[0] != 0u && v->splash_fb_id[1] != 0u)
		return 0;
	if (v->splash_done || v->handoff_done || v->frame_commit_count > 0u)
		return -EALREADY;
	if (v->fb_width < 64u || v->fb_height < 64u)
		return -EINVAL;
	if (is_oled_blank_locked()) {
		v->splash_done = 1u;
		return -EPERM;
	}
	/* Default OFF for pure PaeoniaOS cold-boot (black handoff straight into PaeoniaOS);
	 * explicit boot_splash=1 in overlay.conf opts back into 15th Anniversary Frame-90 splash. */
	if (read_overlay_bool_flag("boot_splash=", 0) == 0) {
		v->splash_done = 1u;
		return -ECANCELED;
	}
	if (dijun_sys_bootanim_window_state(&ba_started, &ba_finished) == 0 && ba_finished != 0) {
		v->splash_done = 1u;
		vdi_log("boot-splash skip (bootanimation.finished=true)");
		return -ECANCELED;
	}

	fd = dijun_sys_open_ro(DIJUN_BOOT_SPLASH_DATA_PATH);
	if (fd < 0)
		fd = dijun_sys_open_ro(DIJUN_BOOT_SPLASH_RO_PATH);
	if (fd < 0)
		return -ENOENT;

	v->splash_done = 1u;
	fbuf = (uint8_t *)malloc(DIJUN_BOOT_SPLASH_MAX_BYTES + 1u);
	if (fbuf == NULL) {
		(void)dijun_sys_close(fd);
		return -ENOMEM;
	}
	while (flen <= DIJUN_BOOT_SPLASH_MAX_BYTES) {
		long n = dijun_sys_read(fd, (char *)(fbuf + flen),
			(DIJUN_BOOT_SPLASH_MAX_BYTES + 1u) - flen);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(fbuf);
			(void)dijun_sys_close(fd);
			return -EIO;
		}
		if (n == 0)
			break;
		flen += (size_t)n;
	}
	(void)dijun_sys_close(fd);

	if (flen < 48u || flen > DIJUN_BOOT_SPLASH_MAX_BYTES || memcmp(fbuf, "UOB1", 4u) != 0) {
		free(fbuf);
		vdi_log("boot-splash invalid header len=%zu", flen);
		return -EINVAL;
	}
	cw = splash_rd_u16(fbuf + 4u);
	ch = splash_rd_u16(fbuf + 6u);
	fps = splash_rd_u16(fbuf + 8u);
	nframe = splash_rd_u32(fbuf + 12u);
	max_tw = splash_rd_u16(fbuf + 20u);
	max_th = splash_rd_u16(fbuf + 22u);
	st_off = splash_rd_u32(fbuf + 24u);
	if (cw == 0u || ch == 0u || fps == 0u || nframe == 0u || nframe > 1024u ||
	    max_tw == 0u || max_th == 0u || max_tw > 2048u || max_th > 2048u ||
	    st_off != 0u || 32u + (size_t)nframe * 16u > flen) {
		free(fbuf);
		vdi_log("boot-splash invalid dims cw=%u ch=%u nframe=%u", cw, ch, nframe);
		return -EINVAL;
	}

	dx = splash_rd_u16(fbuf + 32u + 0u);
	dy = splash_rd_u16(fbuf + 32u + 2u);
	w_enc = splash_rd_u16(fbuf + 32u + 4u);
	dh = splash_rd_u16(fbuf + 32u + 6u);
	boff = splash_rd_u32(fbuf + 32u + 8u);
	blen = splash_rd_u32(fbuf + 32u + 12u);
	dw = (uint16_t)(w_enc & 0x7FFFu);
	sdiv = (w_enc & 0x8000u) ? 2u : 1u;
	tw = (uint16_t)(dw / sdiv);
	th = (uint16_t)(dh / sdiv);
	if (blen == 0u || dw == 0u || dh == 0u || tw == 0u || th == 0u ||
	    tw > max_tw || th > max_th ||
	    (uint32_t)dx + (uint32_t)dw > (uint32_t)cw ||
	    (uint32_t)dy + (uint32_t)dh > (uint32_t)ch ||
	    (size_t)boff + (size_t)blen > flen) {
		free(fbuf);
		vdi_log("boot-splash invalid frame0 roi=%u,%u %ux%u", dx, dy, dw, dh);
		return -EINVAL;
	}

	rgb = (uint8_t *)malloc((size_t)tw * (size_t)th * 3u);
	if (rgb == NULL) {
		free(fbuf);
		return -ENOMEM;
	}
	if (splash_qoi_rgb_decode(fbuf + boff, blen, rgb, (size_t)tw * (size_t)th) != 0) {
		free(rgb);
		free(fbuf);
		vdi_log("boot-splash qoi decode failed");
		return -EINVAL;
	}
	free(fbuf);
	fbuf = NULL;

	memset(&create, 0, sizeof(create));
	create.width = v->fb_width;
	create.height = v->fb_height;
	create.bpp = 32u;
	create.flags = 0u;
	if (io(v->fd, DRM_IOCTL_MODE_CREATEDUMB, &create, &err) != 0) {
		free(rgb);
		return -(err ? err : ENOMEM);
	}

	memset(&map, 0, sizeof(map));
	map.handle = create.handle;
	if (io(v->fd, DRM_IOCTL_MODE_MAP_DUMB, &map, &err) != 0) {
		struct drm_mode_destroy_dumb destroy;

		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = create.handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		free(rgb);
		return -(err ? err : EIO);
	}
	base = dijun_sys_mmap(NULL, (size_t)create.size, PROT_READ | PROT_WRITE,
		MAP_SHARED, v->fd, (long)map.offset);
	if (base == MAP_FAILED) {
		struct drm_mode_destroy_dumb destroy;

		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = create.handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		free(rgb);
		return -errno;
	}

	fill_pattern(base, create.width, create.height, create.pitch);
	nonzero = blit_splash_roi_xrgb8888(base, create.width, create.height, create.pitch,
		cw, ch, dx, dy, dw, dh, tw, th, rgb);
	(void)dijun_sys_munmap(base, (size_t)create.size);
	free(rgb);

	memset(&fb0, 0, sizeof(fb0));
	fb0.width = create.width;
	fb0.height = create.height;
	fb0.pixel_format = DRM_FORMAT_XRGB8888;
	fb0.handles[0] = create.handle;
	fb0.pitches[0] = create.pitch;
	if (io(v->fd, DRM_IOCTL_MODE_ADDFB2, &fb0, &err) != 0) {
		struct drm_mode_destroy_dumb destroy;

		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = create.handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		return -(err ? err : EINVAL);
	}

	memset(&fb1, 0, sizeof(fb1));
	fb1.width = create.width;
	fb1.height = create.height;
	fb1.pixel_format = DRM_FORMAT_XRGB8888;
	fb1.handles[0] = create.handle;
	fb1.pitches[0] = create.pitch;
	if (io(v->fd, DRM_IOCTL_MODE_ADDFB2, &fb1, &err) != 0) {
		struct drm_mode_destroy_dumb destroy;

		rmfb_safe(v, fb0.fb_id);
		memset(&destroy, 0, sizeof(destroy));
		destroy.handle = create.handle;
		(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
		return -(err ? err : EINVAL);
	}

	v->splash_gem_handle = create.handle;
	v->splash_pitch = create.pitch;
	v->splash_dumb_size = create.size;
	v->splash_fb_id[0] = fb0.fb_id;
	v->splash_fb_id[1] = fb1.fb_id;
	v->splash_loaded_count++;
	v->splash_nonzero_pixels = nonzero;
	vdi_log("boot-splash loaded %ux%u roi=%u,%u %ux%u nonzero=%u fb=[%u,%u] handle=%u",
		create.width, create.height, dx, dy, dw, dh, nonzero,
		fb0.fb_id, fb1.fb_id, create.handle);
	return 0;
}

static int handoff_sequence(struct dijun_vdi *v, int32_t init_rch)
{
	const uint32_t *handoff_fbs = v->fb_id;
	uint32_t seq;
	uint32_t i;
	int rc;

	if (!v->is_external && ensure_coldboot_splash_fb(v) == 0 &&
	    v->splash_fb_id[0] != 0u && v->splash_fb_id[1] != 0u) {
		handoff_fbs = v->splash_fb_id;
	}

	rc = commit_activate(v, handoff_fbs[0], init_rch);
	if (rc != 0)
		return rc;
	if (handoff_expired(v, 2))
		return -ETIMEDOUT;
	sleep_settle(v);

	for (seq = 2; seq <= 4; seq++) {
		rc = commit_flip(v, handoff_fbs[(seq - 1) & 1u], init_rch, "cont-flip");
		if (rc != 0)
			return rc;
		if (handoff_expired(v, seq + 1u))
			return -ETIMEDOUT;
		sleep_settle(v);
	}

	for (i = 0; i < v->handoff_extra_frames; i++) {
		rc = commit_flip(v, handoff_fbs[i & 1u], init_rch, "release-verify");
		if (rc != 0)
			return rc;
		if (handoff_expired(v, 5u + i + 1u))
			return -ETIMEDOUT;
		sleep_settle(v);
	}
	return 0;
}

/* ---------- 对外 API ---------- */

static int open_and_setup(struct dijun_vdi *v)
{
	struct drm_set_client_cap cap;
	uint64_t value = 1;
	int err = 0;

	if (v->fd < 0) {
		v->fd = dijun_sys_open(DIJUN_VDI_CARD_PATH, O_RDWR);
		if (v->fd < 0) {
			v->fail_stage = DIJUN_STAGE_OPEN;
			v->fail_errno = errno;
			vdi_log("stage=%s errno=%d (%s) path=%s", dijun_vdi_stage_name(DIJUN_STAGE_OPEN),
				errno, strerror(errno), DIJUN_VDI_CARD_PATH);
			return -errno;
		}
	}
	if (!v->caps_set) {
		memset(&cap, 0, sizeof(cap));
		cap.capability = DRM_CLIENT_CAP_UNIVERSAL_PLANES;
		cap.value = value;
		if (io(v->fd, DRM_IOCTL_SET_CLIENT_CAP, &cap, &err) != 0)
			return fail(v, DIJUN_STAGE_SET_CLIENT_CAP, err);
		memset(&cap, 0, sizeof(cap));
		cap.capability = DRM_CLIENT_CAP_ATOMIC;
		cap.value = value;
		if (io(v->fd, DRM_IOCTL_SET_CLIENT_CAP, &cap, &err) != 0)
			return fail(v, DIJUN_STAGE_SET_CLIENT_CAP, err);
		/* SPEC §3.2: 开启 Writeback 连接器暴露（旧内核不支持时平稳忽略，不阻断启动） */
		memset(&cap, 0, sizeof(cap));
		cap.capability = DRM_CLIENT_CAP_WRITEBACK_CONNECTORS;
		cap.value = value;
		(void)io(v->fd, DRM_IOCTL_SET_CLIENT_CAP, &cap, &err);
		v->caps_set = 1;
	}
	if (!v->master_set) {
		if (io(v->fd, DRM_IOCTL_SET_MASTER, NULL, &err) != 0)
			return fail(v, DIJUN_STAGE_SET_MASTER, err);
		v->master_set = 1;
	}
	return 0;
}

int dijun_vdi_init(struct dijun_vdi *v)
{
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->init_state > 0)
		return 0;
	if (v->init_state < 0 && v->wait_budget_ms > v->wait_step_ms)
		v->wait_budget_ms = v->wait_step_ms;

	if (!v->caps_set && !v->master_set) {
		v->fd = -1;
		v->power_mode = DPU_POWER_MODE_OFF;
	}
	v->handoff_extra_frames = 1;
	v->settle_ms = 34;
	v->handoff_budget_ms = 1500;

	v->wait_step_ms = v->wait_step_ms ? v->wait_step_ms : DIJUN_VDI_WAIT_STEP_MS;
	if (v->wait_budget_ms == 0) {
		v->wait_streak = wait_state_read_streak();
		v->wait_budget_ms = dijun_vdi_wait_budget_ms();
	}

	log_session_identity();

	vdi_log("loaded pid=%d uid=%d card=%s budget_ms=%u", dijun_sys_getpid(),
		dijun_sys_getuid(), DIJUN_VDI_CARD_PATH, v->handoff_budget_ms);
	vdi_log("connector-wait budget_ms=%u step_ms=%u streak=%d force=%d state_file=%s",
		v->wait_budget_ms, v->wait_step_ms, v->wait_streak,
		v->force_disabled ? 0 : 1, DIJUN_VDI_WAIT_STATE_PATH);

	rc = open_and_setup(v);
	if (rc != 0) {
		v->init_state = -1;
		return rc;
	}
	if (discover_connector(v) != 0) {
		v->init_state = -1;
		return -ENODEV;
	}
	if (discover_plane(v) != 0) {
		v->init_state = -1;
		return -ENODEV;
	}
	if (discover_properties(v) != 0) {
		v->init_state = -1;
		return -ENODEV;
	}
	if (ensure_mode_blob(v) != 0) {
		v->init_state = -1;
		return -ENODEV;
	}
	v->hw_mode = v->selected_mode;
	v->hw_mode_blob = v->mode_blob;
	v->has_pending_mode = 0;
	v->deferred_modeset_pending = 0u;
	v->deferred_mode_id = 0u;
	v->deferred_mode_blob = 0u;
	vdi_clear_active_client_fd(v);
	if (!v->mode_down_debounce_configured && v->mode_down_debounce_ms == 0u)
		v->mode_down_debounce_ms = DIJUN_VDI_MODE_DOWN_COALESCE_MS;
	v->hw_vsync_event_enabled = read_overlay_bool_flag("hw_vsync_event=", 1);
	v->thermal_bl_cap_pct = 100u;
	v->thermal_hz_cap = 0u;
	v->thermal_cap_active = 0u;
	v->thermal_unclamped_mode_valid = 0u;
	v->mi_disp_unverified_hdr_feat_enabled = 0u;
	v->wb0_buf.fd = -1;
	v->wb0_buf_fd_owned = 0u;
	(void)dijun_veu_init(&v->veu_ctx, NULL);
	(void)dijun_hist_sdr2hdr_init(&v->hist_sdr2hdr);
	(void)dijun_cb1_bridge_init(&v->cb1_bridge);
	v->b6_sre_acad_asset_mode = -1;
	v->b6_hdr_lut_asset_mode = -1;
	v->b6_paper_classic_cct_k = 6500u;
	v->sre_delta_c = 2.0f;
	v->rhythm_local_hour_24 = 12.0f;
	v->cie2015_cached_raw_14739 = NULL;
	v->cie2015_cached_raw_file[0] = '\0';
	v->cie2015_cached_raw_valid = 0u;
	v->b6_asset_dir_override[0] = '\0';
	v->b6_prepq_staged_plane_mask = 0u;
	v->b6_prepq_last_used_seeded = 0u;
	v->b6_tt2_last_mode_wp_valid = 0u;
	{
		uint32_t pi;
		for (pi = 0u; pi < DIJUN_VDI_MAX_PLANES; pi++) {
			v->b6_prepq_cached_lut_id[pi] = -1;
			v->b6_prepq_cached_mode[pi] = -2;
		}
	}
	dijun_tt2_state_init(&v->tt2_state);
	dijun_rhythm_state_init(&v->rhythm_state);
	{
		/* SPEC default: probe read-only seeded_o2s safely, Fail-Closed to oss_analytic. */
		int acad_seeded = 0;
		int hdr_seeded = 0;
		uint32_t tmp_presets[DIJUN_SDR2HDR_PRESET_COUNT][DIJUN_SDR2HDR_LUT_STRIDE];
		(void)dijun_b6_load_acad_ltm_assets(-1, NULL, &v->acad_ltm_data, &acad_seeded);
		if (dijun_b6_load_sdr2hdr_4x385_asset(-1, NULL, tmp_presets, &hdr_seeded) == 0 &&
		    hdr_seeded) {
			pthread_mutex_lock(&v->hist_sdr2hdr.mu);
			memcpy(v->hist_sdr2hdr.presets, tmp_presets, sizeof(tmp_presets));
			pthread_mutex_unlock(&v->hist_sdr2hdr.mu);
			v->b6_sdr2hdr_presets_seeded = 1u;
		} else {
			v->b6_sdr2hdr_presets_seeded = 0u;
		}
	}
	v->adaptive_hdr_last_lut_id = -1;
	cross_crtc_destroy_slot(v, v->crtc_id);
	v->init_state = 1;
	vdi_log("init ok connector=%u crtc=%u plane=%u modes=%u selected=%ux%u@%u",
		v->connector_id, v->crtc_id, v->plane_id, v->mode_count,
		v->modes[v->selected_mode].width, v->modes[v->selected_mode].height,
		v->modes[v->selected_mode].refresh);
	return 0;
}

static int format_is_planar_yuv_multiplane(uint32_t drm_fmt);

/*
 * 小米 XRING 内核 dpu_crtc_mixer_commit (dpu_crtc.c:461-470) 铁律：
 * 每次 CRTC 提交都会执行 hw_mixer->ops.reset()，且仅当 plane_mask != 0 && planes_changed
 * 时才重编程图层；若单独提交 2 对象 (CRTC+CONNECTOR) 裸 mode-switch，硬件 Mixer 会被清空黑屏！
 * 因此同分辨率切频时必须把当前屏幕上活跃驻留的 Plane FB 状态一并附入原子请求。
 */
static int attach_resident_planes_for_modeset(struct dijun_vdi *v,
	struct dijun_vdi_atomic_req *req,
	uint16_t *out_reserved_mask,
	int32_t *out_fallback_rch,
	uint64_t *out_token)
{
	uint32_t i;
	int rc = 0;

	if (out_reserved_mask != NULL)
		*out_reserved_mask = 0u;
	if (out_fallback_rch != NULL)
		*out_fallback_rch = -1;
	if (out_token != NULL)
		*out_token = 0ull;

	if (v->last_commit_was_layers && v->last_layer_count > 0u) {
		int plane_used[DIJUN_VDI_MAX_PLANES];
		int scan_used[DIJUN_VDI_MAX_PLANES];
		uint16_t resident_rch_mask = 0u;
		int attached_any = 0;
		uint64_t res_token = 0ull;

		memset(scan_used, 0, sizeof(scan_used));
		for (i = 0; i < v->last_layer_count; i++) {
			const struct dijun_vdi_layer_commit *lc = &v->last_layers[i];
			const struct dijun_vdi_plane *p;
			int32_t rch_id;

			if (lc->plane_index >= v->hw_plane_count || scan_used[lc->plane_index])
				continue;
			if (v->hw_planes[lc->plane_index].active_fb_id == 0u)
				continue;
			scan_used[lc->plane_index] = 1;
			p = &v->hw_planes[lc->plane_index];
			if (v->has_cmdlist_rch_pool) {
				rch_id = p->active_rch_id;
				if (rch_id < 0 || rch_id >= (int32_t)DIJUN_RCH_COUNT)
					return -EINVAL;
				if ((resident_rch_mask & (uint16_t)(1u << (uint32_t)rch_id)) != 0u)
					return -EINVAL;
			} else {
				rch_id = p->active_rch_id >= 0 ? p->active_rch_id :
					(p->has_rch_id ? (int32_t)p->rch_id :
					 (v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0));
			}
			if (rch_id >= 0 && rch_id < (int32_t)DIJUN_RCH_COUNT)
				resident_rch_mask |= (uint16_t)(1u << (uint32_t)rch_id);
		}
		if (resident_rch_mask != 0u) {
			rc = cross_crtc_try_reserve_mask(v, v->crtc_id, resident_rch_mask, 0u,
				&res_token);
			if (rc != 0)
				return rc;
		}

		memset(plane_used, 0, sizeof(plane_used));
		for (i = 0; i < v->last_layer_count && rc == 0; i++) {
			const struct dijun_vdi_layer_commit *lc = &v->last_layers[i];
			const struct dijun_vdi_plane *p;
			uint32_t fb_id;
			uint32_t drm_fmt;
			int is_linear_planar_yuv;
			int is_10bit;
			int32_t rch_id;
			int32_t res_fd;

			if (lc->plane_index >= v->hw_plane_count || plane_used[lc->plane_index])
				continue;
			fb_id = v->hw_planes[lc->plane_index].active_fb_id;
			if (fb_id == 0u)
				continue;
			plane_used[lc->plane_index] = 1;
			attached_any = 1;
			p = &v->hw_planes[lc->plane_index];
			drm_fmt = dijun_vdi_pixel_format_to_drm(lc->format, NULL);
			is_linear_planar_yuv = (lc->modifier == 0ull) &&
				format_is_planar_yuv_multiplane(drm_fmt);
			is_10bit = dijun_vdi_format_is_10bit(lc->format);
			rch_id = v->has_cmdlist_rch_pool ? p->active_rch_id :
				(p->active_rch_id >= 0 ? p->active_rch_id :
				 (p->has_rch_id ? (int32_t)p->rch_id :
				  (v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0)));
			res_fd = (p->resident_fd_valid != 0u && p->resident_fd >= 0) ?
				p->resident_fd : -1;

			rc = request_add(v, req, p->id, p->fb_id_prop, fb_id);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->crtc_id_prop, v->crtc_id);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->src_x_prop, (uint64_t)lc->src_x << 16);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->src_y_prop, (uint64_t)lc->src_y << 16);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->src_w_prop, (uint64_t)lc->src_w << 16);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->src_h_prop, (uint64_t)lc->src_h << 16);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->crtc_x_prop, (uint64_t)(uint32_t)lc->dst_x);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->crtc_y_prop, (uint64_t)(uint32_t)lc->dst_y);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->crtc_w_prop, (uint64_t)(uint32_t)lc->dst_w);
			if (rc == 0)
				rc = request_add(v, req, p->id, p->crtc_h_prop, (uint64_t)(uint32_t)lc->dst_h);
			if (rc == 0 && p->zpos_prop != 0)
				rc = request_add(v, req, p->id, p->zpos_prop, lc->zpos);
			if (rc == 0 && p->alpha_prop != 0)
				rc = request_add(v, req, p->id, p->alpha_prop, lc->alpha);
			if (rc == 0 && p->blend_mode_prop != 0)
				rc = request_add(v, req, p->id, p->blend_mode_prop, lc->blend_mode);
			if (rc == 0 && p->rotation_prop != 0)
				rc = request_add(v, req, p->id, p->rotation_prop, lc->rotation);
			if (rc == 0 && p->acquire_fence_fd_prop != 0)
				rc = request_add(v, req, p->id, p->acquire_fence_fd_prop,
					(uint64_t)(int64_t)-1);
			if (rc == 0 && p->prepq_y2r_en_prop != 0u) {
				uint32_t y2r_blob = p->prepq_y2r_prop != 0u ? p->active_y2r_blob : 0u;

				rc = request_add(v, req, p->id, p->prepq_y2r_en_prop,
					y2r_blob ? 1ull : 0ull);
				if (rc == 0 && y2r_blob != 0u)
					rc = request_add(v, req, p->id, p->prepq_y2r_prop, y2r_blob);
			}
			if (rc == 0 && p->prepq_scaler_en_prop != 0u) {
				uint32_t sc_blob = p->prepq_scaler_prop != 0u ?
					p->active_scaler_blob : 0u;

				rc = request_add(v, req, p->id, p->prepq_scaler_en_prop,
					sc_blob ? 1ull : 0ull);
				if (rc == 0 && sc_blob != 0u)
					rc = request_add(v, req, p->id, p->prepq_scaler_prop, sc_blob);
			}
			if (rc == 0 && p->prepq_tm_en_prop != 0u) {
				uint32_t tm_blob = p->prepq_tm_prop != 0u ? p->active_tm_blob : 0u;

				rc = request_add(v, req, p->id, p->prepq_tm_en_prop,
					tm_blob ? 1ull : 0ull);
				if (rc == 0 && tm_blob != 0u)
					rc = request_add(v, req, p->id, p->prepq_tm_prop, tm_blob);
			}
			if (rc == 0)
				rc = add_xring_plane_props_full(v, req, lc->plane_index, p->id,
					p->ext_state_prop, p->protected_prop, p->sharefd_prop,
					p->sram_prop, p->rch_id_prop, p->cmdlist_node_id_prop, rch_id,
					resident_rch_mask, is_linear_planar_yuv, is_10bit,
					lc->is_protected != 0u, lc->width, res_fd);
		}
		if (attached_any) {
			if (rc != 0) {
				if (res_token != 0ull)
					cross_crtc_abort_reserved(v, v->crtc_id, res_token);
				return rc;
			}
			if (out_reserved_mask != NULL)
				*out_reserved_mask = resident_rch_mask;
			if (out_token != NULL)
				*out_token = res_token;
			return 0;
		}
		if (res_token != 0ull)
			cross_crtc_abort_reserved(v, v->crtc_id, res_token);
	}

	if (v->active_client_fb != 0u) {
		int32_t res_fd = (v->active_client_fd_valid != 0u && v->active_client_fd >= 0) ?
			v->active_client_fd : -1;
		int is_10bit = dijun_vdi_format_is_10bit(v->last_client_format);
		uint32_t client_drm_fmt = dijun_vdi_pixel_format_to_drm(v->last_client_format, NULL);
		int client_lin_yuv = (v->last_client_modifier == 0ull) &&
			format_is_planar_yuv_multiplane(client_drm_fmt);
		int32_t eff_rch = v->last_client_rch_id >= 0 ? v->last_client_rch_id :
			((v->hw_plane_count > 0u && !v->has_cmdlist_rch_pool &&
			  v->hw_planes[0].has_rch_id) ?
				(int32_t)v->hw_planes[0].rch_id :
				(v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0));
		uint16_t eff_mask;
		uint64_t res_token = 0ull;

		if (eff_rch < 0 || eff_rch >= (int32_t)DIJUN_RCH_COUNT)
			return -EINVAL;
		eff_mask = (uint16_t)(1u << (uint32_t)eff_rch);
		rc = cross_crtc_try_reserve_mask(v, v->crtc_id, eff_mask, 0u, &res_token);
		if (rc != 0)
			return rc;

		rc = build_plane_rects_rch(v, req, v->active_client_fb, res_fd, eff_rch,
			client_lin_yuv, is_10bit);
		if (rc == 0 && v->hw_plane_count > 0u) {
			const struct dijun_vdi_plane *p0 = &v->hw_planes[0];

			if (p0->zpos_prop != 0)
				rc = request_add(v, req, p0->id, p0->zpos_prop, 0);
			if (rc == 0 && p0->acquire_fence_fd_prop != 0)
				rc = request_add(v, req, p0->id, p0->acquire_fence_fd_prop,
					(uint64_t)(int64_t)-1);
			if (p0->prepq_y2r_en_prop != 0u && rc == 0)
				rc = request_add(v, req, p0->id, p0->prepq_y2r_en_prop, 0ull);
			if (rc == 0 && p0->prepq_scaler_en_prop != 0u) {
				uint32_t sc_blob = p0->prepq_scaler_prop != 0u ?
					p0->active_scaler_blob : 0u;

				rc = request_add(v, req, p0->id, p0->prepq_scaler_en_prop,
					sc_blob ? 1ull : 0ull);
				if (rc == 0 && sc_blob != 0u)
					rc = request_add(v, req, p0->id, p0->prepq_scaler_prop, sc_blob);
			}
			if (rc == 0 && p0->prepq_tm_en_prop != 0u)
				rc = request_add(v, req, p0->id, p0->prepq_tm_en_prop, 0ull);
		}
		if (rc != 0) {
			cross_crtc_abort_reserved(v, v->crtc_id, res_token);
			return rc;
		}
		if (out_reserved_mask != NULL)
			*out_reserved_mask = eff_mask;
		if (out_token != NULL)
			*out_token = res_token;
		return 0;
	}

	if ((v->splash_fb_id[0] != 0u && v->frame_commit_count == 0u) || v->fb_id[0] != 0u) {
		uint32_t fallback_fb = (v->splash_fb_id[0] != 0u && v->frame_commit_count == 0u) ?
			v->splash_fb_id[0] : v->fb_id[0];
		int32_t def_rch = v->last_client_rch_id >= 0 ? v->last_client_rch_id :
			((v->hw_plane_count > 0u && !v->has_cmdlist_rch_pool &&
			  v->hw_planes[0].has_rch_id) ?
				(int32_t)v->hw_planes[0].rch_id :
				(v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0));
		int32_t picked_rch = -1;
		uint64_t res_token = 0ull;

		/* P0-2 (R3): Two-phase atomic reserve under g_cross_crtc_mu; non-cmdlist hardware
		 * MUST strictly pin its fixed default RCH and reject (-EBUSY) on cross-CRTC pair conflict. */
		rc = cross_crtc_pick_single_and_reserve(v, v->crtc_id, def_rch,
			v->has_cmdlist_rch_pool ? 0 : 1, 0, 0,
			(int32_t)v->fb_width, (int32_t)v->fb_height,
			(int32_t)v->fb_width, (int32_t)v->fb_height, &picked_rch, &res_token);
		if (rc != 0)
			return rc;
		rc = build_plane_rects_rch(v, req, fallback_fb, -1, picked_rch, 0, 0);
		if (rc != 0) {
			cross_crtc_abort_reserved(v, v->crtc_id, res_token);
			return rc;
		}
		if (out_reserved_mask != NULL)
			*out_reserved_mask = (uint16_t)(1u << (uint32_t)picked_rch);
		if (out_fallback_rch != NULL)
			*out_fallback_rch = picked_rch;
		if (out_token != NULL)
			*out_token = res_token;
		return 0;
	}
	return 0;
}

static int apply_live_mode_commit(struct dijun_vdi *v, uint32_t mode_id)
{
	struct drm_mode_create_blob blob;
	struct dijun_vdi_atomic_req req;
	uint32_t new_blob = 0;
	int created_blob = 0;
	uint32_t new_w;
	uint32_t new_h;
	uint32_t new_hz;
	uint32_t bw_hz;
	uint32_t cur_bw_hz;
	uint64_t saved_frame_no;
	int same_res;
	uint16_t modeset_rch_mask = 0u;
	int32_t modeset_fallback_rch = -1;
	uint64_t modeset_token = 0ull;
	int err = 0;
	int rc;

	if (mode_id >= v->mode_count)
		return -EINVAL;

	new_w = v->modes[mode_id].width;
	new_h = v->modes[mode_id].height;
	new_hz = v->modes[mode_id].refresh;
	bw_hz = v->modes[mode_id].vblank_hz > 0u ? v->modes[mode_id].vblank_hz : new_hz;
	cur_bw_hz = v->hw_mode < v->mode_count ?
		(v->modes[v->hw_mode].vblank_hz > 0u ?
			v->modes[v->hw_mode].vblank_hz : v->modes[v->hw_mode].refresh) : 60u;
	same_res = (new_w == v->fb_width && new_h == v->fb_height);
	saved_frame_no = v->xring_frame_no;

	if (bw_hz > cur_bw_hz || new_w > v->fb_width || new_h > v->fb_height)
		vote_xring_bandwidth(v, new_w, new_h, bw_hz, 1);

	/* 亮屏态变频：优先复用按 mode_id 缓存的 MODE_ID blob，消除重复 CREATE/DESTROY ioctl */
	if (mode_id < DIJUN_VDI_MAX_MODES && v->mode_blobs[mode_id] != 0) {
		new_blob = v->mode_blobs[mode_id];
	} else {
		memset(&blob, 0, sizeof(blob));
		blob.data = (uint64_t)(uintptr_t)v->modes[mode_id].raw_bytes;
		blob.length = sizeof(struct drm_mode_modeinfo);
		if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0)
			return fail(v, DIJUN_STAGE_MODE_BLOB, err);
		new_blob = blob.blob_id;
		created_blob = 1;
	}

	memset(&req, 0, sizeof(req));
	rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, 1);
	if (rc == 0)
		rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop, new_blob);
	if (rc == 0)
		rc = add_xring_crtc_props(v, &req, new_w, new_h, same_res ? 1u : 0u);
	if (rc == 0)
		rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
	if (rc == 0)
		rc = add_hdr_connector_props(v, &req);
	/* 同分辨率无缝 timing_switch 始终附带当前活跃驻留平面，确保 planes_changed==true 零黑屏 */
	if (rc == 0 && same_res) {
		rc = attach_resident_planes_for_modeset(v, &req,
			&modeset_rch_mask, &modeset_fallback_rch, &modeset_token);
	}
	const int is_ddic_hskew = (!v->is_external && same_res &&
		v->modes[mode_id].ddic_mode != 0u) ? 1 : 0;
	uint32_t commit_flags = DRM_MODE_ATOMIC_ALLOW_MODESET;

	/* 仅分辨率变化时先跑 TEST_ONLY；同分辨率切频统一同步阻塞提交并附带完整驻留平面状态 */
	if (rc == 0 && !same_res)
		rc = request_commit(v, &req,
			DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_ATOMIC_TEST_ONLY,
			"mode-test");
	if (rc == 0) {
		if (v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 1, 1);
		rc = request_commit(v, &req, commit_flags, "mode-switch");
	}
	if (rc != 0 && !created_blob && mode_id < DIJUN_VDI_MAX_MODES) {
		int idx;

		/* 缓存 MODE_ID blob 失效自愈：清零当前槽位并从 raw_bytes 重建新 blob 重试一次 */
		v->mode_blobs[mode_id] = 0;
		if (v->hw_mode_blob == new_blob)
			v->hw_mode_blob = 0;
		if (v->mode_blob == new_blob)
			v->mode_blob = 0;
		v->xring_frame_no = saved_frame_no;
		memset(&blob, 0, sizeof(blob));
		blob.data = (uint64_t)(uintptr_t)v->modes[mode_id].raw_bytes;
		blob.length = sizeof(struct drm_mode_modeinfo);
		if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0) {
			new_blob = blob.blob_id;
			created_blob = 1;
			for (idx = 0; idx < req.prop_count; idx++) {
				if (req.props[idx] == v->crtc_mode_id_prop) {
					req.values[idx] = new_blob;
				} else if (v->crtc_frame_no_prop != 0 &&
					   req.props[idx] == v->crtc_frame_no_prop) {
					v->xring_frame_no = saved_frame_no + 1ull;
					req.values[idx] = v->xring_frame_no;
				}
			}
			vdi_log("mode-switch retry id=%u rebuilt_blob=%u", mode_id, new_blob);
			rc = request_commit(v, &req, commit_flags, "mode-switch");
		}
	}
	if (v->vblank_gate_cb != NULL)
		v->vblank_gate_cb(v->vblank_gate_user, 0, v->powered_on);
	if (rc != 0) {
		if (modeset_token != 0ull)
			cross_crtc_abort_reserved(v, v->crtc_id, modeset_token);
		v->xring_frame_no = saved_frame_no;
		if (v->fb_width > 0 && v->fb_height > 0) {
			v->crtc_ext.lm_width = v->fb_width <= 4096u ? (uint16_t)v->fb_width : 4096u;
			v->crtc_ext.lm_height = v->fb_height <= 4096u ? (uint16_t)v->fb_height : 4096u;
		}
		if (created_blob)
			destroy_blob_safe(v->fd, new_blob);
		return rc;
	}

	if (modeset_token != 0ull) {
		v->active_rch_mask = modeset_rch_mask;
		if (modeset_fallback_rch >= 0)
			v->last_client_rch_id = modeset_fallback_rch;
		cross_crtc_commit_reserved(v, v->crtc_id, modeset_token, modeset_rch_mask);
	}

	if (mode_id < DIJUN_VDI_MAX_MODES)
		v->mode_blobs[mode_id] = new_blob;
	v->hw_mode = mode_id;
	v->hw_mode_blob = new_blob;
	v->mode_blob = new_blob;
	v->deferred_modeset_pending = 0u;
	v->deferred_mode_id = mode_id;
	v->deferred_mode_blob = 0u;
	v->deferred_modeset_set_ms = 0;
	v->fb_width = new_w;
	v->fb_height = new_h;
	if (!v->is_external) {
		if (is_ddic_hskew) {
			v->phase_b_active_hskew = (uint16_t)v->modes[mode_id].ddic_mode;
			v->phase_b_active_ddic_hz = new_hz;
		} else {
			if (v->phase_b_active)
				phaseb_record_leave_dwell(v);
			phaseb_clear_active_fields(v);
		}
		dijun_vdi_phaseb_note_activity(v);
	}
	v->modeset_exec_count++;
	vote_xring_bandwidth(v, new_w, new_h, bw_hz, 1);
	if (v->modeset_exec_count <= 10u || (v->modeset_exec_count % 50u) == 0u) {
		vdi_log("set-mode id=%u %ux%u@%u vblank_hz=%u (live-modeset ok exec=%u coalesced=%u)",
			mode_id, new_w, new_h, new_hz, bw_hz,
			v->modeset_exec_count, v->modeset_coalesced_count);
	}
	return 0;
}

#define DIJUN_MODE_OSC_WINDOW_MS 2000
#define DIJUN_MODE_OSC_THRESHOLD 2u
#define DIJUN_MODE_OSC_DEBOUNCE_MS 400u

int dijun_vdi_flush_pending_mode(struct dijun_vdi *v)
{
	int now_ms;
	uint32_t target;
	uint32_t prev_hz;
	uint32_t next_hz;
	int rc;

	if (v == NULL || !v->powered_on || !v->has_pending_mode)
		return 0;
	now_ms = dijun_sys_now_ms();
	if ((int32_t)(now_ms - v->pending_mode_due_ms) < 0)
		return 0;
	target = v->pending_mode_id;
	v->has_pending_mode = 0;
	if (target >= v->mode_count || target == v->hw_mode)
		return 0;
	prev_hz = v->hw_mode < v->mode_count ? v->modes[v->hw_mode].refresh : 60u;
	next_hz = v->modes[target].refresh;
	rc = apply_live_mode_commit(v, target);
	if (rc == 0 && now_ms > 0 && next_hz != prev_hz) {
		v->mode_last_dir = (next_hz > prev_hz) ? 1 : -1;
		v->mode_last_change_ms = now_ms;
	}
	return rc;
}

static int is_active_frame_stream(const struct dijun_vdi *v, int now_ms)
{
	if (v == NULL || v->is_external || !v->powered_on ||
	    v->power_mode != DPU_POWER_MODE_ON || v->aod_active || v->fp_anim_active)
		return 0;
	if (v->frame_prepare_in_flight != 0u)
		return 1;
	if (v->frame_commit_count > 0u &&
	    (v->last_commit_was_layers != 0 || v->active_client_fb != 0u)) {
		if (v->entry_managed_layers != 0u && v->active_stream_has_layers == 0u)
			return 0;
		if (now_ms > 0 && v->last_frame_commit_ms > 0 &&
		    now_ms >= v->last_frame_commit_ms &&
		    ((uint32_t)now_ms - (uint32_t)v->last_frame_commit_ms) <= 50u)
			return 1;
	}
	return 0;
}

static int prepare_commit_mode_target(struct dijun_vdi *v, int *out_merge_modeset,
	uint32_t *out_target_mode, uint32_t *out_mode_blob)
{
	int rc;

	if (v == NULL || out_merge_modeset == NULL ||
	    out_target_mode == NULL || out_mode_blob == NULL)
		return -EINVAL;
	if (v->powered_on && v->has_pending_mode) {
		int now_ms = dijun_sys_now_ms();

		if ((int32_t)(now_ms - v->pending_mode_due_ms) >= 0) {
			uint32_t target = v->pending_mode_id;

			v->has_pending_mode = 0;
			if (!v->is_external && target < v->mode_count && target != v->hw_mode &&
			    v->modes[target].width == v->fb_width &&
			    v->modes[target].height == v->fb_height) {
				v->deferred_modeset_pending = 1u;
				v->deferred_mode_id = target;
				v->deferred_modeset_set_ms = now_ms;
			} else if (v->is_external && target < v->mode_count && target != v->hw_mode) {
				(void)apply_live_mode_commit(v, target);
			}
		}
	}
	if (!v->is_external && v->powered_on && v->deferred_modeset_pending != 0u) {
		uint32_t target = v->deferred_mode_id;

		if (target < v->mode_count && target != v->hw_mode &&
		    v->modes[target].width == v->fb_width &&
		    v->modes[target].height == v->fb_height) {
			rc = ensure_mode_blob_for_id(v, target, out_mode_blob);
			if (rc != 0)
				return rc;
			v->deferred_mode_blob = *out_mode_blob;
			*out_merge_modeset = 1;
			*out_target_mode = target;
			return 0;
		}
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_blob = 0u;
	}
	*out_merge_modeset = 0;
	*out_target_mode = v->hw_mode;
	return ensure_hw_mode_blob(v, out_mode_blob);
}

static void finalize_merged_commit_modeset(struct dijun_vdi *v, uint32_t target_mode,
	uint32_t target_blob)
{
	uint32_t prev_hz;
	uint32_t new_w;
	uint32_t new_h;
	uint32_t new_hz;
	uint32_t bw_hz;
	int is_ddic_hskew;
	int now_ms;

	if (v == NULL || target_mode >= v->mode_count)
		return;
	prev_hz = v->hw_mode < v->mode_count ?
		dijun_vdi_sanitize_refresh_hz(v, v->modes[v->hw_mode].refresh) : 120u;
	new_w = v->modes[target_mode].width;
	new_h = v->modes[target_mode].height;
	new_hz = dijun_vdi_sanitize_refresh_hz(v, v->modes[target_mode].refresh);
	bw_hz = v->modes[target_mode].vblank_hz > 0u ?
		v->modes[target_mode].vblank_hz : new_hz;
	is_ddic_hskew = (!v->is_external && v->modes[target_mode].ddic_mode != 0u) ? 1 : 0;

	if (target_mode < DIJUN_VDI_MAX_MODES)
		v->mode_blobs[target_mode] = target_blob;
	v->hw_mode = target_mode;
	v->hw_mode_blob = target_blob;
	v->mode_blob = target_blob;
	v->deferred_modeset_pending = 0u;
	v->deferred_mode_id = target_mode;
	v->deferred_mode_blob = 0u;
	v->deferred_modeset_set_ms = 0;
	v->fb_width = new_w;
	v->fb_height = new_h;
	if (!v->is_external) {
		if (is_ddic_hskew) {
			v->phase_b_active_hskew = (uint16_t)v->modes[target_mode].ddic_mode;
			v->phase_b_active_ddic_hz = new_hz;
		} else {
			if (v->phase_b_active)
				phaseb_record_leave_dwell(v);
			phaseb_clear_active_fields(v);
		}
		dijun_vdi_phaseb_note_activity(v);
	}
	v->modeset_exec_count++;
	now_ms = dijun_sys_now_ms();
	if (now_ms > 0 && new_hz != prev_hz) {
		v->mode_last_dir = (new_hz > prev_hz) ? 1 : -1;
		v->mode_last_change_ms = now_ms;
	}
	if (v->modeset_exec_count <= 10u || (v->modeset_exec_count % 50u) == 0u) {
		vdi_log("set-mode id=%u %ux%u@%u vblank_hz=%u (frame-merged-modeset ok exec=%u coalesced=%u)",
			target_mode, new_w, new_h, new_hz, bw_hz,
			v->modeset_exec_count, v->modeset_coalesced_count);
	}
}

/*
 * R4P9 P1-04: Roll back a failed deferred/merged modeset so logical target_mode
 * (selected_mode) and physical active_mode (hw_mode) never remain permanently desynced.
 */
static void rollback_failed_deferred_modeset(struct dijun_vdi *v, int rc)
{
	if (v == NULL)
		return;
	v->deferred_modeset_pending = 0u;
	v->deferred_mode_id = v->hw_mode;
	v->deferred_mode_blob = 0u;
	v->deferred_modeset_set_ms = 0;
	v->selected_mode = v->hw_mode;
	v->deferred_modeset_fail_count++;
	vdi_log("set-mode deferred-rollback active_mode=%u rc=%d fail_count=%u",
		v->hw_mode, rc, v->deferred_modeset_fail_count);
}

#define DIJUN_DEFERRED_MODESET_FLUSH_MS 55u

int dijun_vdi_flush_deferred_mode(struct dijun_vdi *v, int force_now)
{
	uint32_t target;
	int now_ms;
	int rc;

	if (v == NULL || v->is_external || !v->powered_on || !v->deferred_modeset_pending)
		return 0;
	if (v->power_mode != DPU_POWER_MODE_ON || v->aod_active || v->fp_anim_active)
		return 0;
	now_ms = dijun_sys_now_ms();
	if (!force_now && v->deferred_modeset_set_ms > 0 && now_ms > 0 &&
	    now_ms >= v->deferred_modeset_set_ms &&
	    ((uint32_t)now_ms - (uint32_t)v->deferred_modeset_set_ms) < DIJUN_DEFERRED_MODESET_FLUSH_MS)
		return 0;

	target = v->deferred_mode_id;
	if (target >= v->mode_count || target == v->hw_mode) {
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_id = v->hw_mode;
		v->deferred_mode_blob = 0u;
		v->deferred_modeset_set_ms = 0;
		v->selected_mode = v->hw_mode;
		return 0;
	}
	rc = apply_live_mode_commit(v, target);
	if (rc == 0) {
		v->selected_mode = target;
		v->deferred_modeset_timeout_flushes++;
		return 0;
	}
	rollback_failed_deferred_modeset(v, rc);
	return rc;
}

int dijun_vdi_get_active_mode(const struct dijun_vdi *v, uint32_t *out_active_mode,
	uint32_t *out_target_mode, uint8_t *out_deferred)
{
	if (v == NULL || v->init_state <= 0 || v->mode_count == 0u)
		return -ENODEV;
	if (out_active_mode != NULL)
		*out_active_mode = v->hw_mode < v->mode_count ?
			v->modes[v->hw_mode].id : v->modes[0].id;
	if (out_target_mode != NULL) {
		uint32_t tidx = (v->deferred_modeset_pending != 0u &&
			v->deferred_mode_id < v->mode_count) ?
			v->deferred_mode_id :
			(v->selected_mode < v->mode_count ? v->selected_mode : v->hw_mode);
		*out_target_mode = tidx < v->mode_count ? v->modes[tidx].id : v->modes[0].id;
	}
	if (out_deferred != NULL)
		*out_deferred = v->deferred_modeset_pending;
	return 0;
}

int dijun_vdi_set_mode(struct dijun_vdi *v, uint32_t mode_id)
{
	uint32_t old_blob;
	uint32_t new_w;
	uint32_t new_h;
	uint32_t new_hz;
	uint32_t hw_hz;
	int same_res;
	int now_ms;
	int req_dir;
	uint32_t eff_debounce_ms;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->init_state <= 0)
		return -ENODEV;
	if (mode_id >= v->mode_count)
		return -EINVAL;

	/* R4P10-S2 P1-21: Screen-ON thermal refresh-rate cap (exempt in OFF / AOD / FP_ANIM).
	 * Always record user/HGM unclamped intent so refresh rate restores when cap clears. */
	if (!v->is_external && v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
	    !v->aod_active && !v->fp_anim_active) {
		uint32_t hz_cap = dijun_vdi_thermal_effective_hz_cap(v);
		uint32_t req_hz = dijun_vdi_sanitize_refresh_hz(v, v->modes[mode_id].refresh);

		if (hz_cap == 0u || req_hz > hz_cap) {
			v->thermal_unclamped_mode_id = mode_id;
			v->thermal_unclamped_mode_valid = 1u;
		}
		if (hz_cap > 0u && req_hz > hz_cap) {
			uint32_t best_id = mode_id;
			uint32_t best_hz = 0u;
			uint32_t req_w = v->modes[mode_id].width;
			uint32_t req_h = v->modes[mode_id].height;
			uint32_t m;

			for (m = 0u; m < v->mode_count; m++) {
				uint32_t mhz = dijun_vdi_sanitize_refresh_hz(v, v->modes[m].refresh);
				if (v->modes[m].width == req_w && v->modes[m].height == req_h &&
				    mhz <= hz_cap && mhz > best_hz) {
					best_hz = mhz;
					best_id = m;
				}
			}
			if (best_hz > 0u && best_id != mode_id) {
				v->thermal_hz_clamp_count++;
				mode_id = best_id;
			}
		}
	}

	if (!v->powered_on) {
		old_blob = v->mode_blob;
		invalidate_and_destroy_mode_blob(v, old_blob);
		v->selected_mode = mode_id;
		v->hw_mode = mode_id;
		v->hw_mode_blob = 0;
		v->has_pending_mode = 0;
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_id = 0u;
		v->deferred_mode_blob = 0u;
		v->mode_blob = 0;
		v->mode_last_dir = 0;
		v->mode_last_change_ms = 0;
		v->mode_flipflop_count = 0u;
		vdi_log("set-mode id=%u %ux%u@%u (off)", mode_id, v->modes[mode_id].width,
			v->modes[mode_id].height, v->modes[mode_id].refresh);
		return 0;
	}

	/* 幂等无变更短路：已处于目标逻辑模式且无待决变更（若当前在 Phase B DDIC 自刷新态则先退回正常态） */
	if (mode_id == v->selected_mode && v->hw_mode_blob != 0 &&
		(!v->has_pending_mode || v->pending_mode_id == mode_id) &&
		(!v->deferred_modeset_pending || v->deferred_mode_id == mode_id)) {
		if (!v->is_external && (v->phase_b_active || v->phase_b_need_sync_restore)) {
			(void)dijun_vdi_phaseb_restore_normal(v, 0, "set-mode-same");
			dijun_vdi_phaseb_note_activity(v);
		}
		return 0;
	}

	/* 目标与当前硬件实际 timing 完全一致：取消任何挂起降频，零 modeset 返回 */
	if (v->hw_mode_blob != 0 && v->hw_mode < v->mode_count &&
		(mode_id == v->hw_mode ||
		 memcmp(v->modes[mode_id].raw_bytes, v->modes[v->hw_mode].raw_bytes,
			sizeof(struct drm_mode_modeinfo)) == 0)) {
		if (v->has_pending_mode || v->deferred_modeset_pending) {
			int cancel_now = dijun_sys_now_ms();

			v->has_pending_mode = 0;
			v->deferred_modeset_pending = 0u;
			v->deferred_mode_id = v->hw_mode;
			v->deferred_mode_blob = 0u;
			v->deferred_modeset_set_ms = 0;
			v->modeset_coalesced_count++;
			/* R2-Kill #4B: refresh oscillation window timestamp on caught bounce-back
			 * so sustained thrash storms cannot decay and leak raw flickers every 2s. */
			if (cancel_now > 0)
				v->mode_last_change_ms = cancel_now;
		}
		if (!v->is_external && (v->phase_b_active || v->phase_b_need_sync_restore)) {
			(void)dijun_vdi_phaseb_restore_normal(v, 0, "set-mode-match");
			dijun_vdi_phaseb_note_activity(v);
		}
		v->selected_mode = mode_id;
		return 0;
	}

	new_w = v->modes[mode_id].width;
	new_h = v->modes[mode_id].height;
	new_hz = dijun_vdi_sanitize_refresh_hz(v, v->modes[mode_id].refresh);
	hw_hz = v->hw_mode < v->mode_count ?
		dijun_vdi_sanitize_refresh_hz(v, v->modes[v->hw_mode].refresh) :
		(v->is_external ? 60u : 120u);
	same_res = (new_w == v->fb_width && new_h == v->fb_height);
	now_ms = dijun_sys_now_ms();

	/*
	 * 低亮度 PWM/IC 调光区红线 (o2s_phone_overlay.dts: 0x19b = 411):
	 * 当物理背光 < 411 (或 BRI == 0) 且处于 ON 态时，禁止将硬件下切至 24Hz，
	 * 自动改走 >= 60Hz 安全分频档（并退出任何 Phase B DDIC 态）。
	 */
	if (!v->is_external && v->power_mode == DPU_POWER_MODE_ON && new_hz < 30u) {
		uint32_t hw_bl = 0u;
		int bl_known = (read_hw_backlight_raw(&hw_bl) == 0);
		uint32_t min_bl = v->phase_b_min_bl_threshold >= DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD ?
			v->phase_b_min_bl_threshold : DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;

		if ((v->cur_backlight_known && v->cur_backlight_level == 0u) ||
		    (bl_known && hw_bl < min_bl)) {
			const int is_bri0 = (v->cur_backlight_known && v->cur_backlight_level == 0u) ||
				(bl_known && hw_bl == 0u);
			uint32_t safe_id = v->hw_mode;
			uint32_t k;

			v->phase_b_low_bl_blocks++;
			if (!is_bri0 && hw_hz < 60u) {
				for (k = 0; k < v->mode_count; k++) {
					if (v->modes[k].width == new_w && v->modes[k].height == new_h &&
					    v->modes[k].refresh == 60u) {
						safe_id = k;
						break;
					}
				}
			} else if (!is_bri0 && hw_hz >= 60u) {
				for (k = 0; k < v->mode_count; k++) {
					if (v->modes[k].width == new_w && v->modes[k].height == new_h &&
					    v->modes[k].refresh == 60u) {
						safe_id = k;
						break;
					}
				}
			}
			vdi_log("ltpo-low-bl-guard req_hz=%u hw_bl=%u min_bl=%u clamp_mode=%u bri0=%d",
				new_hz, hw_bl, min_bl, safe_id, is_bri0);
			if (v->phase_b_active || v->phase_b_need_sync_restore)
				(void)dijun_vdi_phaseb_restore_normal(v, 0, "low-bl-24hz-guard");
			v->selected_mode = safe_id;
			if (!is_bri0 && safe_id != v->hw_mode) {
				if (is_active_frame_stream(v, now_ms)) {
					uint32_t dblob = 0u;
					int drc = ensure_mode_blob_for_id(v, safe_id, &dblob);

					if (drc != 0)
						return drc;
					v->has_pending_mode = 0;
					v->deferred_modeset_pending = 1u;
					v->deferred_mode_id = safe_id;
					v->deferred_mode_blob = dblob;
					v->deferred_modeset_set_ms = now_ms;
					v->modeset_coalesced_count++;
					return 0;
				}
				return apply_live_mode_commit(v, safe_id);
			}
			return 0;
		}
	}

	/* 默认 mode_down_debounce_ms=1500ms 降频防抖（ltpo_modes.conf 可覆盖），升频即时零延迟且严禁改写 hw_mode / hw_mode_blob；
	 * 当 mode_down_debounce_ms=0 时，单调切换保持 0ms 即时响应，但若 2000ms 内连续发生 >=2 次高频
	 * 升降频拉锯（如 totemweather 16ms BufferQueue 断流引起的 120<->60 抖动），动态启用 400ms 防闪降频防抖。 */
	req_dir = (new_hz > hw_hz) ? 1 : ((new_hz < hw_hz) ? -1 : 0);
	eff_debounce_ms = v->mode_down_debounce_ms;
	if (same_res && now_ms > 0) {
		if (v->mode_last_change_ms > 0 &&
		    (now_ms < v->mode_last_change_ms ||
		     ((uint32_t)now_ms - (uint32_t)v->mode_last_change_ms) > (uint32_t)DIJUN_MODE_OSC_WINDOW_MS)) {
			v->mode_flipflop_count = 0u;
			v->mode_last_dir = 0;
		}
		if (req_dir < 0 && eff_debounce_ms == 0u &&
		    v->mode_flipflop_count >= DIJUN_MODE_OSC_THRESHOLD &&
		    v->mode_last_dir > 0) {
			eff_debounce_ms = DIJUN_MODE_OSC_DEBOUNCE_MS;
			v->mode_osc_guard_blocks++;
		}
	}
	if (same_res && new_hz < hw_hz && now_ms > 0 && eff_debounce_ms > 0u) {
		v->selected_mode = mode_id;
		v->pending_mode_id = mode_id;
		v->has_pending_mode = 1;
		v->pending_mode_due_ms = (int)((uint32_t)now_ms + eff_debounce_ms);
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_blob = 0u;
		v->modeset_coalesced_count++;
		return 0;
	}

	v->has_pending_mode = 0;
	if (same_res && !v->is_external && is_active_frame_stream(v, now_ms)) {
		uint32_t dblob = 0u;

		rc = ensure_mode_blob_for_id(v, mode_id, &dblob);
		if (rc != 0)
			return rc;
		if (v->phase_b_active || v->phase_b_need_sync_restore) {
			(void)dijun_vdi_phaseb_restore_normal(v, 0, "set-mode-defer");
			dijun_vdi_phaseb_note_activity(v);
		}
		v->deferred_modeset_pending = 1u;
		v->deferred_mode_id = mode_id;
		v->deferred_mode_blob = dblob;
		v->deferred_modeset_set_ms = now_ms;
		v->selected_mode = mode_id;
		v->modeset_coalesced_count++;
		rc = 0;
	} else {
		rc = apply_live_mode_commit(v, mode_id);
	}
	if (rc == 0) {
		v->selected_mode = mode_id;
		if (same_res && req_dir != 0 && now_ms > 0) {
			if (v->mode_last_dir != 0 && v->mode_last_dir != req_dir &&
			    v->mode_last_change_ms > 0 && now_ms >= v->mode_last_change_ms &&
			    ((uint32_t)now_ms - (uint32_t)v->mode_last_change_ms) <= (uint32_t)DIJUN_MODE_OSC_WINDOW_MS) {
				if (v->mode_flipflop_count < 16u)
					v->mode_flipflop_count++;
			} else if (v->mode_last_change_ms == 0 ||
				   now_ms < v->mode_last_change_ms ||
				   ((uint32_t)now_ms - (uint32_t)v->mode_last_change_ms) > (uint32_t)DIJUN_MODE_OSC_WINDOW_MS) {
				v->mode_flipflop_count = 0u;
			}
			v->mode_last_dir = req_dir;
			v->mode_last_change_ms = now_ms;
		}
	}
	return rc;
}

static int write_mi_doze_brightness(struct dijun_vdi *v, uint32_t mode);
static int write_hw_backlight(uint32_t hw_val);
static int read_hw_backlight_raw(uint32_t *out_hw);
static int read_hw_actual_or_cur_backlight(uint32_t *out_hw);

static int is_oled_blank_locked(void)
{
	char buf[64];
	int fd = dijun_sys_open_ro(DIJUN_OLED_BLANK_LOCK_PATH);
	long n;

	if (fd < 0)
		return 0;
	n = dijun_read_conf_full(fd, buf, sizeof(buf), "oled_blank.lock", NULL);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return 1;
	return (buf[0] != '0') ? 1 : 0;
}

/*
 * baseline-R7B DEF-01: Active Boot-Animation Window Sustained Brightness Guard.
 * Under OLED_BLANK=0 and absent /data/vendor/dijun/oled_blank.lock:
 *   1. Retries 2400 HW backlight if early dsi_backlight_set returned uninitialized (actual_bl < 1800).
 *   2. Restores 2400 HW backlight (throttled >= 250ms) if mid-animation dimming drops actual_bl < 1800.
 *   3. Immediately closes permanently on bootevent.bootanimation.finished==true or >= 60s ceiling,
 *      handing 100% of brightness control back to DisplayPowerMgr and BRI=0 seal.
 */
void dijun_vdi_bootanim_backlight_tick(struct dijun_vdi *v, int from_commit)
{
	int ba_started = 0;
	int ba_finished = 0;
	int param_rc;
	uint64_t now_ms;
	uint32_t cur_hw_bl = 0u;
	int wrc;

	if (v == NULL || v->is_external || v->bootanim_window_closed)
		return;
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON ||
	    v->aod_active || v->pre_on_active || v->early_pre_on_active)
		return;
	if (is_oled_blank_locked()) {
		if (!from_commit && !v->coldboot_bl_applied) {
			v->coldboot_bl_applied = 1;
			vdi_log("coldboot-bl-boost skip-lock (oled-blank-lock)");
		}
		return;
	}

	now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
	param_rc = dijun_sys_bootanim_window_state(&ba_started, &ba_finished);

	if (param_rc != 0) {
		/* Legacy/standalone fallback when OHOS GetParameter is unavailable: strict one-shot */
		if (v->coldboot_bl_applied || v->cur_backlight_known)
			return;
		v->coldboot_bl_applied = 1;
		v->bootanim_window_closed = 1;
		if (read_hw_actual_or_cur_backlight(&cur_hw_bl) == 0 && cur_hw_bl == 0u) {
			if (write_hw_backlight(DIJUN_COLDBOOT_STARTUP_HW_BL) == 0)
				vdi_log("coldboot-bl-boost ok hw_bl=%u", DIJUN_COLDBOOT_STARTUP_HW_BL);
			else
				vdi_log("coldboot-bl-boost skip-ro (oled-blank-guard)");
		}
		return;
	}

	if (ba_finished) {
		v->bootanim_window_closed = 1;
		v->coldboot_bl_applied = 1;
		vdi_log("bootanim-bl-window closed reason=finished ms=%llu",
			(unsigned long long)now_ms);
		if (v->bootanim_clamped_user_bl && v->cur_backlight_known && v->cur_backlight_level > 0u) {
			v->bootanim_clamped_user_bl = 0;
			(void)dijun_vdi_backlight_set(v->cur_backlight_level);
		}
		return;
	}

	if (ba_started && !v->bootanim_window_started) {
		v->bootanim_window_started = 1;
		v->bootanim_window_start_ms = now_ms;
		v->bootanim_last_check_ms = 0ull;
	}

	if (!v->bootanim_window_started) {
		if (!v->coldboot_bl_applied && !v->cur_backlight_known) {
			if (!v->bootanim_pre_started) {
				v->bootanim_pre_started = 1;
				v->bootanim_pre_start_ms = now_ms;
			} else if (now_ms >= v->bootanim_pre_start_ms + DIJUN_BOOTANIM_MAX_WINDOW_MS) {
				v->bootanim_window_closed = 1;
				return;
			}
		} else {
			return;
		}
	} else if (now_ms >= v->bootanim_window_start_ms + DIJUN_BOOTANIM_MAX_WINDOW_MS) {
		v->bootanim_window_closed = 1;
		v->coldboot_bl_applied = 1;
		vdi_log("bootanim-bl-window closed reason=max-60s ms=%llu",
			(unsigned long long)now_ms);
		if (v->bootanim_clamped_user_bl && v->cur_backlight_known && v->cur_backlight_level > 0u) {
			v->bootanim_clamped_user_bl = 0;
			(void)dijun_vdi_backlight_set(v->cur_backlight_level);
		}
		return;
	}

	if (from_commit && v->bootanim_last_check_ms != 0ull &&
	    now_ms < v->bootanim_last_check_ms + DIJUN_BOOTANIM_RETRY_THROTTLE_MS)
		return;
	v->bootanim_last_check_ms = now_ms > 0ull ? now_ms : 1ull;

	if (!ba_started) {
		/* Pre-bootanimation early handoff: boost 0 -> 2400, retry if panel was uninitialized */
		if (v->cur_backlight_known)
			return;
		if (read_hw_actual_or_cur_backlight(&cur_hw_bl) == 0 && cur_hw_bl == 0u) {
			wrc = write_hw_backlight(DIJUN_COLDBOOT_STARTUP_HW_BL);
			if (wrc == 0) {
				v->coldboot_bl_applied = 1;
				vdi_log("coldboot-bl-boost ok hw_bl=%u", DIJUN_COLDBOOT_STARTUP_HW_BL);
			} else if (wrc == -EROFS) {
				v->coldboot_bl_applied = 1;
				v->bootanim_window_closed = 1;
				vdi_log("coldboot-bl-boost skip-ro (oled-blank-guard)");
			}
		}
		return;
	}

	/* Active bootanimation window (started==true && finished==false && elapsed < 60s) */
	if (read_hw_actual_or_cur_backlight(&cur_hw_bl) == 0 &&
	    cur_hw_bl < DIJUN_BOOTANIM_MIN_HW_BL) {
		wrc = write_hw_backlight(DIJUN_COLDBOOT_STARTUP_HW_BL);
		if (wrc == 0) {
			v->coldboot_bl_applied = 1;
			vdi_log("bootanim-bl-guard floor-restore prev_hw=%u want_hw=%u",
				cur_hw_bl, DIJUN_COLDBOOT_STARTUP_HW_BL);
		} else if (wrc == -EROFS) {
			v->coldboot_bl_applied = 1;
			v->bootanim_window_closed = 1;
			vdi_log("bootanim-bl-guard skip-ro (oled-blank-guard)");
		}
	}
}

static uint64_t wake_gate_now_ms(void)
{
#ifdef DIJUN_HOST_TEST
	return (uint64_t)(uint32_t)dijun_sys_now_ms();
#else
	return dijun_sys_now_ns() / 1000000ULL;
#endif
}

static void release_wb0_clone_pending(struct dijun_vdi *v)
{
	if (v == NULL)
		return;
	if (v->wb0_buf_fd_owned != 0u && v->wb0_buf.fd >= 0)
		(void)dijun_sys_close(v->wb0_buf.fd);
	v->wb0_buf.fd = -1;
	v->wb0_buf_fd_owned = 0u;
	v->wb0_clone_pending = 0;
	v->wb0_out_fence_ptr = NULL;
}

static void sync_mi_disp_flat_mode(struct dijun_vdi *v, int want_flat);
static void sync_mi_disp_ctrl_all(struct dijun_vdi *v, uint32_t hw_bl, int force_off);
static void sync_multipanel_color_and_mi_disp_on_power_on(struct dijun_vdi *v);
static void sync_ambient_cct_subscription(struct dijun_vdi *v);
static int apply_smoothed_ambient_cct(struct dijun_vdi *v, uint32_t raw_cct_k,
	uint32_t lux, uint64_t ts_ns);
static void als_roi_on_client_commit_ok(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, uint64_t modifier);
static void als_roi_on_layers_commit_ok(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count);
static int write_hw_backlight(uint32_t hw_val);
static int read_hw_backlight_raw(uint32_t *out_hw);
static void destroy_plane_prepq_blobs(struct dijun_vdi *v, struct dijun_vdi_plane *p);

static int dijun_vdi_power_on_ex_flags(struct dijun_vdi *v, int is_pre_on, int is_early_zero_bl)
{
	uint32_t cur_hz;
	uint32_t bw_hz;
	uint32_t prev_doze_mode = DIJUN_DOZE_BL_NORMAL;
	uint32_t prev_power_mode = DPU_POWER_MODE_OFF;
	int from_aod_doze = 0;
	uint32_t pre_on_fp_fb = 0u;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (!v->is_external && v->fp_anim_active) {
		if (is_pre_on && v->aod_front_idx < 2u && v->aod_fb_id[v->aod_front_idx] != 0u)
			pre_on_fp_fb = v->aod_fb_id[v->aod_front_idx];
		/* R10-FOD-Display: Immediately stop fp-anim on BOTH PRE_ON and ON so the LTPO
		 * worker thread never re-acquires state.lock to step fp-anim during wake handoff.
		 * The last rendered aod_fb_id stays valid as pre_on_fp_fb for flash-free activate. */
		(void)dijun_vdi_fp_anim_stop(v, 0);
	} else if (!v->is_external && v->fp_anim_cache.loaded) {
		dijun_aod_fp_anim_release(&v->fp_anim_cache);
	}
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) {
		if (!is_pre_on) {
			unmap_aod_fp_slots(v);
			if (v->early_pre_on_active) {
				uint64_t now_ms = wake_gate_now_ms();
				v->early_pre_on_active = 0u;
				v->early_pre_on_speculative = 0u;
				v->early_pre_on_from_aod = 0u;
				v->early_pre_on_prev_power_mode = 0u;
				v->early_pre_on_deadline_ms = 0ULL;
				v->early_pre_on_promoted_count++;
				v->pre_on_active = 0u;
				v->pre_on_bl_fallback_applied = 0u;
				if (!v->is_external) {
					sync_multipanel_color_and_mi_disp_on_power_on(v);
					v->wake_bl_gate_armed = 1u;
					v->wake_bl_gate_commits_left = 2u;
					v->wake_bl_gate_deadline_ms = now_ms + 120ULL;
				}
				vdi_log("power-on promote from early-pre-on ok commits=%u promoted=%u",
					v->commit_count, v->early_pre_on_promoted_count);
			} else if (v->pre_on_active) {
				v->pre_on_active = 0u;
				v->pre_on_bl_fallback_applied = 0u;
				if (!v->is_external)
					sync_multipanel_color_and_mi_disp_on_power_on(v);
				vdi_log("power-on promote from pre-on ok commits=%u", v->commit_count);
			}
		} else if (!is_early_zero_bl && v->early_pre_on_active) {
			/* R11: PowerManager PRE_ON seamlessly adopts the already-powered DDIC with
			 * ZERO extra DRM modeset, retiring the early-pre-on anti-ghost TTL and
			 * freshly arming wake_bl_gate from promotion time. */
			uint64_t now_ms = wake_gate_now_ms();
			v->early_pre_on_active = 0u;
			v->early_pre_on_speculative = 0u;
			v->early_pre_on_from_aod = 0u;
			v->early_pre_on_prev_power_mode = 0u;
			v->early_pre_on_deadline_ms = 0ULL;
			v->early_pre_on_promoted_count++;
			v->pre_on_active = 1u;
			v->pre_on_bl_fallback_applied = 0u;
			if (!v->is_external) {
				v->wake_bl_gate_armed = 1u;
				v->wake_bl_gate_commits_left = 1u;
				v->wake_bl_gate_deadline_ms = now_ms + (uint64_t)DIJUN_PRE_ON_WAKE_GATE_MS;
			}
			vdi_log("power-pre-on promote from early-pre-on ok commits=%u promoted=%u",
				v->commit_count, v->early_pre_on_promoted_count);
		} else if (!v->pre_on_active) {
			vdi_log("power-pre-on noop already-on commits=%u", v->commit_count);
		}
		return 0;
	}
	rc = dijun_vdi_init(v);
	if (rc != 0)
		return rc;
	prev_doze_mode = v->aod_doze_bl_mode;
	prev_power_mode = v->power_mode;
	from_aod_doze = (!v->is_external &&
		(v->aod_doze_bl_mode != DIJUN_DOZE_BL_NORMAL ||
		 v->power_mode == DPU_POWER_MODE_DOZE ||
		 v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND ||
		 v->aod_active != 0u)) ? 1 : 0;
	/* W43 Addon #2: normal ON exits DOZE/DOZE_SUSPEND immediately; PRE_ON defers
	 * doze_brightness reset until after commit_activate + transition DBV bridge so
	 * AOD -> PRE_ON never dips through a 0-DBV black flash vacuum. */
	if (from_aod_doze && !is_pre_on)
		(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
	if (v->aod_has_pre_doze_mode) {
		if (v->aod_pre_doze_mode_id < v->mode_count)
			v->selected_mode = v->aod_pre_doze_mode_id;
		v->aod_has_pre_doze_mode = 0;
	}
	v->aod_active = 0u;
	v->aod_hw_gram_mode = 0u;
	v->aod_doze_bl_latched = 0u;
	v->aod_tap_session = 0u;
	v->aod_timed_out = 0u;
	v->aod_shift_x = 0;
	v->aod_shift_y = 0;
	if (!v->is_external) {
		phaseb_clear_active_fields(v);
		dijun_vdi_phaseb_note_activity(v);
	}
	rc = ensure_mode_blob(v);
	if (rc != 0)
		return rc;
	rc = ensure_dumb_fb(v, 0);
	if (rc != 0)
		return rc;
	if (!v->is_external) {
		rc = ensure_dumb_fb(v, 1);
		if (rc != 0)
			return rc;
	} else {
		/* 外接 DP-1 无 UEFI cont-display 占用，单次 ALLOW_MODESET 即点亮 */
		v->handoff_done = 1;
	}

	cur_hz = v->selected_mode < v->mode_count ? v->modes[v->selected_mode].refresh : 60u;
	bw_hz = v->selected_mode < v->mode_count && v->modes[v->selected_mode].vblank_hz > 0u ?
		v->modes[v->selected_mode].vblank_hz : cur_hz;
	vote_xring_bandwidth(v, v->fb_width, v->fb_height, bw_hz, 1);

	/* 已完成首轮 UEFI cont-display 交接后的灭屏重亮：单次完整 ALLOW_MODESET 点亮，不重复 5 帧空转 */
	if (v->handoff_done) {
		int32_t req_rch = v->last_client_rch_id >= 0 ? v->last_client_rch_id :
			((v->hw_plane_count > 0u && !v->has_cmdlist_rch_pool && v->hw_planes[0].has_rch_id) ?
				(int32_t)v->hw_planes[0].rch_id :
				(v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0));
		int32_t init_rch = -1;
		uint64_t init_token = 0ull;

		rc = cross_crtc_pick_single_and_reserve(v, v->crtc_id, req_rch,
			v->has_cmdlist_rch_pool ? 0 : 1, 0, 0,
			(int32_t)v->fb_width, (int32_t)v->fb_height,
			(int32_t)v->fb_width, (int32_t)v->fb_height, &init_rch, &init_token);
		if (rc != 0)
			return rc;

		if (v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 1, 1);
		{
			uint32_t activate_fb = v->fb_id[0];

			if (pre_on_fp_fb != 0u)
				activate_fb = pre_on_fp_fb;
			rc = commit_activate(v, activate_fb, init_rch);
		}
		if (rc != 0) {
			cross_crtc_abort_reserved(v, v->crtc_id, init_token);
			if (v->vblank_gate_cb != NULL)
				v->vblank_gate_cb(v->vblank_gate_user, 0, v->powered_on);
			return rc;
		}
		v->powered_on = 1;
		v->power_mode = DPU_POWER_MODE_ON;
		v->pre_on_active = is_pre_on ? 1u : 0u;
		v->pre_on_bl_fallback_applied = 0u;
		if (is_early_zero_bl) {
			v->early_pre_on_active = 1u;
			v->early_pre_on_from_aod = from_aod_doze ? 1u : 0u;
			v->early_pre_on_prev_power_mode = (uint8_t)prev_power_mode;
		} else {
			v->early_pre_on_active = 0u;
			v->early_pre_on_speculative = 0u;
			v->early_pre_on_from_aod = 0u;
			v->early_pre_on_prev_power_mode = 0u;
			v->early_pre_on_deadline_ms = 0ULL;
		}
		v->hw_mode = v->selected_mode;
		v->hw_mode_blob = v->mode_blob;
		v->has_pending_mode = 0;
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_id = 0u;
		v->deferred_mode_blob = 0u;
		vdi_clear_active_client_fd(v);
		{
			uint32_t k;

			v->last_commit_was_layers = 0;
			v->last_layer_count = 0;
			for (k = 0; k < v->hw_plane_count; k++) {
				if (v->hw_planes[k].active_fb_id != 0) {
					rmfb_transient_safe(v, v->hw_planes[k].active_fb_id);
					v->hw_planes[k].active_fb_id = 0;
				}
				v->hw_planes[k].active_rch_id = -1;
				plane_clear_resident_fd(&v->hw_planes[k]);
				destroy_plane_prepq_blobs(v, &v->hw_planes[k]);
			}
		}
		v->last_client_rch_id = init_rch;
		if (init_rch >= 0 && init_rch < (int32_t)DIJUN_RCH_COUNT)
			v->active_rch_mask = (uint16_t)(1u << (uint32_t)init_rch);
		else
			v->active_rch_mask = 0u;
		cross_crtc_commit_reserved(v, v->crtc_id, init_token, v->active_rch_mask);
		if (v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 0, 1);
		vdi_log("power-on resume ok commits=%u mode=%ux%u@%u", v->commit_count,
			v->fb_width, v->fb_height, cur_hz);
		if (!v->is_external) {
			uint64_t now_ms = wake_gate_now_ms();

			if (is_pre_on && from_aod_doze) {
				/* R11: Early PRE_ON must keep STRICTLY ZERO backlight writes;
				 * only framework PRE_ON writes the AOD transition DBV bridge. */
				if (!is_early_zero_bl && !is_oled_blank_locked()) {
					uint32_t cur_hw = 0u;
					uint32_t bridge_bl = (prev_doze_mode == DIJUN_DOZE_BL_HBM) ?
						DIJUN_AOD_DOZE_HBM_DBV : DIJUN_AOD_DOZE_LBM_DBV;
					if (read_hw_backlight_raw(&cur_hw) != 0 || cur_hw == 0u)
						(void)write_hw_backlight(bridge_bl);
				}
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
			}

			/* Defer blocking flat_mode / mi_disp_ctrl / CIE 2015 sync out of PRE_ON
			 * into PRE_ON -> ON promotion so SetPowerStatus(5) returns fast enough
			 * for ScreenOffVm PRE_BRIGHT_STATE handoff before fingerprint auth. */
			if (!is_pre_on) {
				unmap_aod_fp_slots(v);
				sync_multipanel_color_and_mi_disp_on_power_on(v);
			}

			/* Module #02.5 wake_bl_gate: normal ON defers 2 commits / 120ms to hide
			 * stale desktop frames; PRE_ON tightens to 1 commit / 50ms so FOD anim
			 * appears immediately after the first rendered frame.
			 * R11: Early zero-BL PRE_ON holds STRICTLY BRI=0 and does NOT arm
			 * wake_bl_gate until PowerManager promotes to PRE_ON/ON (prevents both
			 * ghost backlight flush on unpromoted commit/timeout and stale expired
			 * gate deadline after 35-198ms IPC delay). */
			if (is_early_zero_bl) {
				v->wake_bl_gate_armed = 0u;
				v->wake_bl_gate_commits_left = 0u;
				v->wake_bl_gate_deadline_ms = 0ULL;
			} else {
				v->wake_bl_gate_armed = 1u;
				v->wake_bl_gate_commits_left = is_pre_on ? 1u : 2u;
				v->wake_bl_gate_deadline_ms = now_ms +
					(is_pre_on ? (uint64_t)DIJUN_PRE_ON_WAKE_GATE_MS : 120ULL);
				vdi_log("wake-bl-gate armed pre_on=%d commits=%u deadline_ms=%llu pending_bl=%d cur_bl=%u",
					is_pre_on,
					(unsigned)v->wake_bl_gate_commits_left,
					(unsigned long long)v->wake_bl_gate_deadline_ms,
					v->pending_backlight_restore, v->cur_backlight_level);
			}
		}
		return 0;
	}

	v->handoff_release_frame = v->handoff_release_frame ? v->handoff_release_frame : 4;
	vdi_log("handoff start: 目标是在 %u 次成功提交后触发 dpu_cont_display_res_release budget_ms=%u",
		v->handoff_release_frame, v->handoff_budget_ms);

	if (v->force_modeset) {
		v->force_attempted++;
		vdi_log("force-modeset attempt conn=%s modes=%u crtc=%u status=%d "
			"note=ACTIVE=1-atomic-commit", connector_type_name(v->connector_type),
			v->conn_modes, v->crtc_id, v->conn_status);
	}

	{
		int32_t req_rch = v->last_client_rch_id >= 0 ? v->last_client_rch_id :
			((v->hw_plane_count > 0u && !v->has_cmdlist_rch_pool && v->hw_planes[0].has_rch_id) ?
				(int32_t)v->hw_planes[0].rch_id :
				(v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0));
		int32_t handoff_rch = -1;
		uint64_t handoff_token = 0ull;

		rc = cross_crtc_pick_single_and_reserve(v, v->crtc_id, req_rch,
			v->has_cmdlist_rch_pool ? 0 : 1, 0, 0,
			(int32_t)v->fb_width, (int32_t)v->fb_height,
			(int32_t)v->fb_width, (int32_t)v->fb_height, &handoff_rch, &handoff_token);
		if (rc != 0)
			return rc;

		v->handoff_start_ms = (uint32_t)dijun_sys_now_ms();
		g_handoff_alarm = 0;
		if (v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 1, 1);
		watchdog_arm(v);
		rc = handoff_sequence(v, handoff_rch);
		watchdog_disarm();
		if (rc != 0) {
			cross_crtc_abort_reserved(v, v->crtc_id, handoff_token);
			if (v->vblank_gate_cb != NULL)
				v->vblank_gate_cb(v->vblank_gate_user, 0, v->powered_on);
			vdi_log("handoff abort commits=%u elapsed_ms=%u stage=%s errno=%d",
				v->commit_count,
				(uint32_t)((uint32_t)dijun_sys_now_ms() - v->handoff_start_ms),
				dijun_vdi_stage_name(v->fail_stage), v->fail_errno);
			if (v->force_modeset)
				vdi_log("force-modeset result=fail commits=%u stage=%s errno=%d rc=%d",
					v->commit_count, dijun_vdi_stage_name(v->fail_stage),
					v->fail_errno, rc);
			return rc;
		}

		v->powered_on = 1;
		v->power_mode = DPU_POWER_MODE_ON;
		v->pre_on_active = is_pre_on ? 1u : 0u;
		v->pre_on_bl_fallback_applied = 0u;
		v->handoff_done = 1;
		v->hw_mode = v->selected_mode;
		v->hw_mode_blob = v->mode_blob;
		v->has_pending_mode = 0;
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_id = 0u;
		v->deferred_mode_blob = 0u;
		v->last_client_rch_id = handoff_rch;
		if (handoff_rch >= 0 && handoff_rch < (int32_t)DIJUN_RCH_COUNT)
			v->active_rch_mask = (uint16_t)(1u << (uint32_t)handoff_rch);
		else
			v->active_rch_mask = 0u;
		cross_crtc_commit_reserved(v, v->crtc_id, handoff_token, v->active_rch_mask);
	}
	if (v->vblank_gate_cb != NULL)
		v->vblank_gate_cb(v->vblank_gate_user, 0, 1);
	write_native_aod_status_snap(v);
	if (v->force_modeset)
		vdi_log("force-modeset result=ok commits=%u seq=1..%u note=active-frame-accepted",
			v->commit_count, v->commit_count);
	vdi_log("handoff done commits=%u elapsed_ms=%u expect kmsg 'release cont display res' after seq=4",
		v->commit_count,
		(uint32_t)((uint32_t)dijun_sys_now_ms() - v->handoff_start_ms));
	if (!v->is_external && is_pre_on && from_aod_doze) {
		if (!is_early_zero_bl && !is_oled_blank_locked()) {
			uint32_t cur_hw = 0u;
			uint32_t bridge_bl = (prev_doze_mode == DIJUN_DOZE_BL_HBM) ?
				DIJUN_AOD_DOZE_HBM_DBV : DIJUN_AOD_DOZE_LBM_DBV;
			if (read_hw_backlight_raw(&cur_hw) != 0 || cur_hw == 0u)
				(void)write_hw_backlight(bridge_bl);
		}
		(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
	}
	if (!v->is_external && !is_pre_on)
		sync_multipanel_color_and_mi_disp_on_power_on(v);
	if (!v->is_external && !is_pre_on && v->pending_backlight_restore && v->cur_backlight_level > 0u) {
		uint32_t restore_bl = v->cur_backlight_level;

		v->pending_backlight_restore = 0;
		(void)dijun_vdi_backlight_set_for_vdi(v, restore_bl);
	} else if (!v->is_external && !is_pre_on && !v->bootanim_window_closed) {
		dijun_vdi_bootanim_backlight_tick(v, 0);
	}
	return 0;
}

static int dijun_vdi_power_on_ex(struct dijun_vdi *v, int is_pre_on)
{
	return dijun_vdi_power_on_ex_flags(v, is_pre_on, 0);
}

int dijun_vdi_power_on(struct dijun_vdi *v)
{
	return dijun_vdi_power_on_ex(v, 0);
}

static void sync_mi_disp_peak_hdr(struct dijun_vdi *v, int force_off);

static void destroy_plane_prepq_blobs(struct dijun_vdi *v, struct dijun_vdi_plane *p)
{
	if (v == NULL || p == NULL || v->fd < 0)
		return;
	if (p->active_y2r_blob != 0u) {
		destroy_blob_safe(v->fd, p->active_y2r_blob);
		p->active_y2r_blob = 0u;
	}
	if (p->active_scaler_blob != 0u) {
		destroy_blob_safe(v->fd, p->active_scaler_blob);
		p->active_scaler_blob = 0u;
	}
	if (p->active_tm_blob != 0u) {
		destroy_blob_safe(v->fd, p->active_tm_blob);
		p->active_tm_blob = 0u;
	}
	if (p->active_lut3d_blob != 0u) {
		destroy_blob_safe(v->fd, p->active_lut3d_blob);
		p->active_lut3d_blob = 0u;
	}
	p->cached_y2r_valid = 0u;
	p->cached_scaler_valid = 0u;
	p->cached_tm_valid = 0u;
	p->cached_lut3d_valid = 0u;
	p->cached_lut3d_hash = 0ULL;
}

static void release_active_plane_fbs(struct dijun_vdi *v)
{
	uint32_t cfb = v->active_client_fb;
	uint32_t i;

	v->last_commit_was_layers = 0;
	v->last_layer_count = 0;
	v->active_rch_mask = 0u;
	cross_crtc_clear_slot(v, v->crtc_id);
	vdi_clear_active_client_fd(v);
	if (cfb != 0) {
		rmfb_transient_safe(v, cfb);
		v->active_client_fb = 0;
	}
	if (v->active_wb0_fb_id != 0) {
		rmfb_transient_safe(v, v->active_wb0_fb_id);
		v->active_wb0_fb_id = 0;
	}
	release_wb0_clone_pending(v);
	for (i = 0; i < DIJUN_VDI_MAX_SOLID_FBS; i++) {
		v->solid_last_committed_idx[i] = 0u;
		v->solid_last_committed_valid[i] = 0u;
	}
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++) {
		if (i < v->hw_plane_count) {
			if (v->hw_planes[i].active_fb_id != 0) {
				if (v->hw_planes[i].active_fb_id != cfb)
					rmfb_transient_safe(v, v->hw_planes[i].active_fb_id);
				v->hw_planes[i].active_fb_id = 0;
			}
			v->hw_planes[i].active_rch_id = -1;
			destroy_plane_prepq_blobs(v, &v->hw_planes[i]);
		}
		plane_clear_resident_fd(&v->hw_planes[i]);
	}
}

static int write_hw_backlight(uint32_t hw_val);
static int read_hw_backlight_raw(uint32_t *out_hw);
static int read_mi_doze_brightness(uint32_t *out_mode);
static void sync_mi_disp_hbm(struct dijun_vdi *v, uint32_t hw_bl, int force_off);
static void verify_post_off_backlight_zero(struct dijun_vdi *v, int force_write_once,
	int force_doze_reset);

int dijun_vdi_power_off(struct dijun_vdi *v)
{
	struct dijun_vdi_atomic_req req;
	uint32_t pre_off_hw_bl = 0u;
	int has_pre_off_bl = 0;
	int zeroed_bl_before_off = 0;
	uint32_t pre_off_doze_mode = DIJUN_DOZE_BL_NORMAL;
	int pre_off_bl_latched = 0;
	int reset_doze_before_off = 0;
	int had_hbm = 0;
	int was_doze = 0;
	uint32_t i;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (!v->is_external) {
		if (v->truetone_cct_subscribed) {
			dijun_sys_ambient_cct_unsubscribe();
			v->truetone_cct_subscribed = 0u;
		}
		if (v->fp_anim_active || v->fp_anim_cache.loaded)
			(void)dijun_vdi_fp_anim_stop(v, 0);
		unmap_aod_fp_slots(v);
		had_hbm = v->mi_disp_hbm_enabled;
		sync_mi_disp_peak_hdr(v, 1);
		sync_mi_disp_hbm(v, 0u, 1);
		if (v->mi_disp_ctrl.dbi_hw_val != DIJUN_MI_DISP_DBI_OFF ||
		    (v->mi_disp_ctrl.dbi_temp_valid != 0u && v->mi_disp_ctrl.dbi_raw_setter_calls == 0u))
			(void)dijun_vdi_set_mi_disp_dbi_raw(v, DIJUN_MI_DISP_DBI_OFF);
		sync_mi_disp_ctrl_all(v, 0u, 1);
		dijun_als_roi_invalidate(&v->als_roi, dijun_sys_now_ns());
		(void)dijun_veu_set_power_mode(&v->veu_ctx, 0);
	}
	if (!v->powered_on && v->power_mode == DPU_POWER_MODE_OFF) {
		v->pre_on_active = 0u;
		v->pre_on_bl_fallback_applied = 0u;
		v->early_pre_on_active = 0u;
		v->early_pre_on_speculative = 0u;
		v->early_pre_on_from_aod = 0u;
		v->early_pre_on_prev_power_mode = 0u;
		v->early_pre_on_deadline_ms = 0ULL;
		release_wb0_clone_pending(v);
		v->active_rch_mask = 0u;
		cross_crtc_clear_slot(v, v->crtc_id);
		if (!v->is_external) {
			v->mi_disp_flat_mode_known = 0;
			verify_post_off_backlight_zero(v, 0, 0);
		}
		return 0;
	}
	pre_off_bl_latched = v->aod_hw_bl_latched != 0u ? 1 : 0;
	was_doze = (v->power_mode == DPU_POWER_MODE_DOZE ||
		    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND ||
		    v->aod_active != 0u ||
		    pre_off_bl_latched != 0 ||
		    v->aod_doze_bl_mode != DIJUN_DOZE_BL_NORMAL) ? 1 : 0;

	memset(&req, 0, sizeof(req));
	rc = 0;
	for (i = 0; i < v->hw_plane_count && rc == 0; i++) {
		rc = request_add(v, &req, v->hw_planes[i].id, v->hw_planes[i].fb_id_prop, 0);
		if (rc == 0)
			rc = request_add(v, &req, v->hw_planes[i].id, v->hw_planes[i].crtc_id_prop, 0);
	}
	if (rc == 0 && v->conn_power_mode_prop != 0)
		rc = request_add(v, &req, v->connector_id, v->conn_power_mode_prop,
			DPU_POWER_MODE_OFF);
	if (rc == 0)
		rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, 0);
	if (rc == 0)
		rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, 0);
	if (rc == 0)
		rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop, 0);
	if (rc == 0)
		rc = add_xring_crtc_props(v, &req, 0u, 0u, 0u);
	if (rc != 0) {
		if (!v->is_external && had_hbm && v->powered_on &&
		    v->power_mode == DPU_POWER_MODE_ON) {
			uint32_t cur_hw = 0u;
			if (read_hw_backlight_raw(&cur_hw) == 0 && cur_hw > DIJUN_BL_NORMAL_MAX)
				sync_mi_disp_hbm(v, cur_hw, 0);
		}
		return rc;
	}

	/* Zero primary backlight while panel is still initialized (before DRM commit disables DSI).
	 * Skip pre-commit brightness=0 while in DOZE/DOZE_SUSPEND: kernel mi_dsi_display.c rejects
	 * backlight=0 in DOZE ("[W]not allow set backlight zero in DOZE"); reset doze_brightness=0
	 * while initialized, then verify post-off readback after DPU_POWER_MODE_OFF. */
	if (!v->is_external) {
		int in_doze_pm = (v->power_mode == DPU_POWER_MODE_DOZE ||
			v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) ? 1 : 0;

		has_pre_off_bl = (read_hw_backlight_raw(&pre_off_hw_bl) == 0);
		if (!in_doze_pm && (!has_pre_off_bl || pre_off_hw_bl > 0u || v->aod_hw_bl_latched)) {
			(void)write_hw_backlight(0u);
			zeroed_bl_before_off = 1;
		}
		if (v->aod_doze_bl_mode != DIJUN_DOZE_BL_NORMAL || v->aod_hw_bl_latched) {
			pre_off_doze_mode = v->aod_doze_bl_mode;
			(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
			reset_doze_before_off = 1;
		}
	}

	if (v->vblank_gate_cb != NULL)
		v->vblank_gate_cb(v->vblank_gate_user, 1, 0);
	rc = request_commit(v, &req, DRM_MODE_ATOMIC_ALLOW_MODESET, "power-off");
	if (rc == 0) {
		v->pending_backlight_restore = 0;
		v->wake_bl_gate_armed = 0u;
		v->wake_bl_gate_commits_left = 0u;
		v->wake_bl_gate_deadline_ms = 0ULL;
		v->bootanim_window_closed = 1;
		v->bootanim_clamped_user_bl = 0;
		if (v->aod_has_pre_doze_mode) {
			if (v->aod_pre_doze_mode_id < v->mode_count)
				v->selected_mode = v->aod_pre_doze_mode_id;
			v->aod_has_pre_doze_mode = 0;
		}
		v->powered_on = 0;
		v->power_mode = DPU_POWER_MODE_OFF;
		v->pre_on_active = 0u;
		v->pre_on_bl_fallback_applied = 0u;
		v->early_pre_on_active = 0u;
		v->early_pre_on_speculative = 0u;
		v->early_pre_on_from_aod = 0u;
		v->early_pre_on_prev_power_mode = 0u;
		v->early_pre_on_deadline_ms = 0ULL;
		v->has_pending_mode = 0;
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_id = 0u;
		v->deferred_mode_blob = 0u;
		v->frame_prepare_in_flight = 0u;
		v->hw_mode = v->selected_mode;
		v->mode_blob = v->selected_mode < DIJUN_VDI_MAX_MODES ?
			v->mode_blobs[v->selected_mode] : 0u;
		v->hw_mode_blob = v->mode_blob;
		v->aod_active = 0u;
		v->aod_hw_gram_mode = 0u;
		v->aod_doze_bl_latched = 0u;
		v->aod_tap_session = 0u;
		v->aod_shift_x = 0;
		v->aod_shift_y = 0;
		if (!v->is_external) {
			v->mi_disp_flat_mode_known = 0;
			phaseb_clear_active_fields(v);
			/* F-04 OLED 硬红线: DOZE/DOZE_SUSPEND 下内核拒绝 pre-commit bl=0，
			 * 必须在 DPU_POWER_MODE_OFF commit 完成后补写 BRI=0 并回读校验与重试。 */
			verify_post_off_backlight_zero(v, was_doze,
				was_doze || reset_doze_before_off || pre_off_bl_latched);
		}
		release_active_plane_fbs(v);
		destroy_aod_and_solid_fbs(v);
		vote_xring_bandwidth(v, 0u, 0u, 0u, 0);
		write_native_aod_status_snap(v);
		if (!v->is_external) {
			pthread_mutex_lock(&g_frame_telemetry_mu);
			frame_telemetry_publish_power_off_locked(v);
			pthread_mutex_unlock(&g_frame_telemetry_mu);
		}
	} else if (!v->is_external) {
		if (reset_doze_before_off)
			(void)write_mi_doze_brightness(v, pre_off_doze_mode);
		if (zeroed_bl_before_off && has_pre_off_bl && pre_off_hw_bl > 0u)
			(void)write_hw_backlight(pre_off_hw_bl);
		if (had_hbm && has_pre_off_bl && pre_off_hw_bl > DIJUN_BL_NORMAL_MAX &&
		    v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
			sync_mi_disp_hbm(v, pre_off_hw_bl, 0);
	}
	if (v->vblank_gate_cb != NULL)
		v->vblank_gate_cb(v->vblank_gate_user, 0, rc == 0 ? 0 : v->powered_on);
	return rc;
}

static int find_backlight(char *root, size_t size);
static int read_uint_file(const char *path, uint32_t *value);

static int write_hw_backlight(uint32_t hw_val)
{
	char root[96];
	char path[128];
	char buffer[32];
	int fd;
	int n;
	int err = 0;

	if (find_backlight(root, sizeof(root)) != 0)
		return -ENOENT;
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	fd = dijun_sys_open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	n = (int)snprintf(buffer, sizeof(buffer), "%u\n", hw_val);
	if (dijun_sys_write(fd, buffer, (size_t)n) != n)
		err = errno;
	(void)dijun_sys_close(fd);
	return err != 0 ? -err : 0;
}

static uint32_t aod_compute_hw_cap(uint32_t hw_max, uint32_t configured_cap)
{
	uint32_t cap = (hw_max * DIJUN_AOD_MAX_PERCENT) / 100u;

	if (configured_cap > 0u && configured_cap < cap)
		cap = configured_cap;
	if (cap > DIJUN_AOD_MAX_HW_BL)
		cap = DIJUN_AOD_MAX_HW_BL;
	return cap;
}

static void aod_enforce_backlight_safe(struct dijun_vdi *v, int is_on)
{
	char root[96];
	char path[128];
	uint32_t max = 0;
	uint32_t cur = 0;
	uint32_t cap;

	if (find_backlight(root, sizeof(root)) != 0)
		return;
	(void)snprintf(path, sizeof(path), "%s/max_brightness", root);
	if (read_uint_file(path, &max) != 0 || max == 0u)
		return;
	if (!is_on || !v->aod_enabled || v->aod_timed_out) {
		(void)write_hw_backlight(0u);
		return;
	}
	cap = aod_compute_hw_cap(max, v->aod_max_hw_bl);
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	if (read_uint_file(path, &cur) == 0) {
		if (cur > cap)
			(void)write_hw_backlight(cap);
	} else {
		(void)write_hw_backlight(cap);
	}
}

static int write_mi_disp_param(const char *cmd)
{
	size_t len;
	int fd;
	int err = 0;

	if (cmd == NULL || cmd[0] == '\0')
		return -EINVAL;
	len = strlen(cmd);
	fd = dijun_sys_open(DIJUN_MI_DISP_PARAM_PATH, O_WRONLY);
	if (fd < 0)
		return -(errno != 0 ? errno : EIO);
	if (dijun_sys_write(fd, cmd, len) != (long)len)
		err = errno != 0 ? errno : EIO;
	(void)dijun_sys_close(fd);
	return err != 0 ? -err : 0;
}

static int mi_disp_param_id_allowed(uint32_t feature_id)
{
	switch (feature_id) {
	case DIJUN_MI_DISP_PARAM_HBM:
	case DIJUN_MI_DISP_PARAM_DOZE_BRIGHTNESS:
	case DIJUN_MI_DISP_PARAM_FLAT_MODE:
	case DIJUN_MI_DISP_PARAM_DC:
	case DIJUN_MI_DISP_PARAM_SENSOR_LUX:
	case DIJUN_MI_DISP_PARAM_DC_BACKLIGHT:
	case DIJUN_MI_DISP_PARAM_GIR:
	case DIJUN_MI_DISP_PARAM_DBI:
	case DIJUN_MI_DISP_PARAM_FULLSCREEN_AOD_STATUS:
	case DIJUN_DISP_FEATURE_APL_DIMMING:
		return 1;
	default:
		return 0;
	}
}

/* F-01: OS4.0.5.0 disp_param_store 严格按 base 10 解析，严禁输出 0x 十六进制 */
static int write_mi_disp_param_u32(struct dijun_vdi *v, uint32_t feature_id, uint32_t feature_val)
{
	char cmd[32];
	int n;
	int rc;

	if (v != NULL && v->is_external)
		return 0;
	if (!mi_disp_param_id_allowed(feature_id))
		return -EINVAL;
	if (feature_val > 2147483647u) /* kernel disp_param_store uses signed kstrtoint(..., 10) */
		return -EINVAL;
	if (feature_id == DIJUN_MI_DISP_PARAM_DOZE_BRIGHTNESS &&
	    feature_val != DIJUN_DOZE_BL_HBM && feature_val != DIJUN_DOZE_BL_LBM)
		return -EINVAL; /* 绝不发出 "3 0\n" (防内核 xring-drm.ko::0x10acb0 误发 cmd 17) */
	if ((feature_id == DIJUN_MI_DISP_PARAM_DC ||
	     feature_id == DIJUN_MI_DISP_PARAM_DC_BACKLIGHT ||
	     feature_id == DIJUN_MI_DISP_PARAM_GIR ||
	     feature_id == DIJUN_MI_DISP_PARAM_DBI ||
	     feature_id == DIJUN_DISP_FEATURE_APL_DIMMING) &&
	    dijun_mi_disp_ctrl_validate_param(feature_id, feature_val) != 0)
		return -EINVAL;
	n = (int)snprintf(cmd, sizeof(cmd), "%u %u\n", feature_id, feature_val);
	if (n <= 0 || (size_t)n >= sizeof(cmd))
		return -EINVAL;
	rc = write_mi_disp_param(cmd);
	if (rc != 0) {
		uint32_t cnt = v != NULL ? v->mi_disp_param_err_count : 0u;
		if (v != NULL)
			v->mi_disp_param_err_count++;
		if (cnt < DIJUN_VDI_FRAME_LOG_BURST || (cnt % DIJUN_VDI_FRAME_LOG_PERIOD) == 0u)
			vdi_log("mi-disp-param-err feat=%u val=%u rc=%d count=%u",
				feature_id, feature_val, rc, cnt + 1u);
	}
	return rc;
}

static void sync_mi_disp_hbm(struct dijun_vdi *v, uint32_t hw_bl, int force_off)
{
	int want_hbm;
	int rc;

	if (v == NULL || v->is_external)
		return;
	want_hbm = (!force_off && v->powered_on &&
		    v->power_mode == DPU_POWER_MODE_ON &&
		    hw_bl > DIJUN_BL_NORMAL_MAX) ? 1 : 0;
	if (want_hbm == v->mi_disp_hbm_enabled)
		return;
	rc = write_mi_disp_param_u32(v, DIJUN_MI_DISP_PARAM_HBM, want_hbm ? 1u : 0u);
	if (rc == 0)
		v->mi_disp_hbm_enabled = want_hbm;
	else if (force_off)
		v->mi_disp_hbm_enabled = 0;
}

int dijun_vdi_sync_sensor_lux(struct dijun_vdi *v, uint32_t lux)
{
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	if (lux > DIJUN_MI_DISP_PARAM_MAX_LUX)
		lux = DIJUN_MI_DISP_PARAM_MAX_LUX;
	if (v->mi_disp_lux_known && v->mi_disp_last_lux == lux)
		return 0;
	rc = write_mi_disp_param_u32(v, DIJUN_MI_DISP_PARAM_SENSOR_LUX, lux);
	if (rc == 0) {
		v->mi_disp_last_lux = lux;
		v->mi_disp_lux_known = 1;
	}
	return rc;
}

static int read_mi_doze_brightness(uint32_t *out_mode)
{
	return read_uint_file(DIJUN_MI_DISP_DOZE_BL_PATH, out_mode);
}

static int is_urgent_wake_pending(const struct dijun_vdi *v)
{
	if (v != NULL && v->urgent_wake_cb != NULL)
		return v->urgent_wake_cb(v->urgent_wake_user) != 0 ? 1 : 0;
	return 0;
}

static int is_unattended_mode_active(void);

static void verify_post_off_backlight_zero(struct dijun_vdi *v, int force_write_once,
	int force_doze_reset)
{
	uint32_t rb_bl = 0u;
	uint32_t rb_doze = 0u;
	int bl_rc;
	int dz_rc;
	int bl_bad;
	int dz_bad;
	int attempt;
	int o2s_ro_doze_latched = 0;

	if (v == NULL || v->is_external)
		return;
	bl_rc = read_hw_backlight_raw(&rb_bl);
	dz_rc = read_mi_doze_brightness(&rb_doze);
	bl_bad = (bl_rc == 0) ? (rb_bl != 0u) : (bl_rc != -ENOENT);
	dz_bad = (dz_rc == 0) ? (rb_doze != DIJUN_DOZE_BL_NORMAL) : (dz_rc != -ENOENT);
	if (force_write_once && (bl_bad || dz_bad)) {
		if (dz_bad && (force_doze_reset || v->aod_doze_bl_mode != DIJUN_DOZE_BL_NORMAL ||
		    v->aod_hw_bl_latched != 0u))
			(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
		if (bl_bad || dz_bad)
			(void)write_hw_backlight(0u);
		bl_rc = read_hw_backlight_raw(&rb_bl);
		dz_rc = read_mi_doze_brightness(&rb_doze);
		bl_bad = (bl_rc == 0) ? (rb_bl != 0u) : (bl_rc != -ENOENT);
		dz_bad = (dz_rc == 0) ? (rb_doze != DIJUN_DOZE_BL_NORMAL) : (dz_rc != -ENOENT);
	}
	for (attempt = 0; attempt < 3 && (bl_bad || dz_bad); attempt++) {
		uint32_t prev_doze = rb_doze;
		int dz_wrc = 0;

		if (!bl_bad && bl_rc == 0 && rb_bl == 0u && is_urgent_wake_pending(v)) {
			v->post_off_preempt_yields++;
			vdi_log("power-off-post-commit yield-urgent-wake bl=0 doze=%u attempt=%d",
				rb_doze, attempt);
			break;
		}
		v->post_off_bl_retry_count++;
		vdi_log("power-off-post-commit residual attempt=%d bl=%u(rc=%d) doze=%u(rc=%d) retry-zero",
			attempt + 1, rb_bl, bl_rc, rb_doze, dz_rc);
		if (dz_bad)
			dz_wrc = write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
		/* o2s panel+0x899==1 跳过 doze_brightness sysfs，dz_bad 时亦同步重写 brightness=0 */
		if (bl_bad || dz_bad)
			(void)write_hw_backlight(0u);
		bl_rc = read_hw_backlight_raw(&rb_bl);
		dz_rc = read_mi_doze_brightness(&rb_doze);
		bl_bad = (bl_rc == 0) ? (rb_bl != 0u) : (bl_rc != -ENOENT);
		dz_bad = (dz_rc == 0) ? (rb_doze != DIJUN_DOZE_BL_NORMAL) : (dz_rc != -ENOENT);
		/*
		 * Xiaomi o2s (+0x899==1) latches mi_display/doze_brightness as read-only non-zero
		 * while panel0-backlight/brightness is already verified 0. Once a full write-zero
		 * pass confirms bl==0 and doze_brightness accepted write (rc==0) yet readback stays
		 * immutable, stop repeating non-critical doze retries so PRE_ON/ON is never blocked.
		 */
		if (!bl_bad && bl_rc == 0 && rb_bl == 0u && dz_bad && dz_rc == 0 &&
		    dz_wrc == 0 && rb_doze == prev_doze &&
		    (is_urgent_wake_pending(v) || !is_unattended_mode_active())) {
			o2s_ro_doze_latched = 1;
			if (is_urgent_wake_pending(v))
				v->post_off_preempt_yields++;
			vdi_log("power-off-post-commit o2s-doze-ro-latch bl=0 doze=%u retries=%d",
				rb_doze, attempt + 1);
			break;
		}
	}
	if (bl_bad || (dz_bad && !o2s_ro_doze_latched && !is_urgent_wake_pending(v))) {
		v->post_off_bl_residual_warn_count++;
		vdi_log("power-off-post-commit ALERT residual bl=%u(rc=%d) doze=%u(rc=%d) retries=%d",
			rb_bl, bl_rc, rb_doze, dz_rc, attempt);
	}
	v->aod_hw_bl_latched = 0u;
	if (dz_rc == 0)
		v->aod_doze_bl_mode = rb_doze;
}

static int write_mi_doze_brightness(struct dijun_vdi *v, uint32_t mode)
{
	char buffer[16];
	uint32_t rb_mode = 0u;
	int fd;
	int n;
	int err = 0;

	if (v != NULL && v->is_external)
		return 0;
	if (mode > DIJUN_DOZE_BL_LBM)
		mode = DIJUN_DOZE_BL_NORMAL;
	if (mode != DIJUN_DOZE_BL_NORMAL) {
		/* F-01: 十进制重置 fullscreen_aod_status ("35 0\n"，原 "0x23 0\n" 返回 -EAGAIN) */
		int dp_rc = write_mi_disp_param_u32(v,
			DIJUN_MI_DISP_PARAM_FULLSCREEN_AOD_STATUS, 0u);
		(void)dp_rc;
	}
	fd = dijun_sys_open(DIJUN_MI_DISP_DOZE_BL_PATH, O_WRONLY);
	if (fd < 0) {
		if (v != NULL) {
			v->aod_doze_bl_latched = 0u;
			if (mode == DIJUN_DOZE_BL_NORMAL) {
				v->aod_doze_bl_mode = DIJUN_DOZE_BL_NORMAL;
				v->aod_hw_bl_latched = 0u;
			}
		}
		return -errno;
	}
	n = (int)snprintf(buffer, sizeof(buffer), "%u\n", mode);
	if (dijun_sys_write(fd, buffer, (size_t)n) != n)
		err = errno != 0 ? errno : EIO;
	(void)dijun_sys_close(fd);
	if (err != 0)
		return -err;

	/*
	 * W49G-T2 + #09 F-04 Xiaomi o2s (mi,hwc-set-doze-brightness) hardware latch:
	 * 路径 1 (doze_brightness sysfs) 在 +0x899==1 时静默跳过返 0；
	 * 路径 2 写 panel0-backlight/brightness (35<=150 -> LBM=2, 300>150 -> HBM=1)；
	 * 路径 3 备援：严格仅在 DOZE 态且 mode in {1,2} 下，若路径 2 失败或回读仍 != mode，
	 * 再发十进制 disp_param "3 1\n" / "3 2\n"（严禁 val==0 或非 DOZE 态发送，防内核误发 cmd 17）。
	 */
	if (mode != DIJUN_DOZE_BL_NORMAL &&
	    read_mi_doze_brightness(&rb_mode) == 0 && rb_mode != mode) {
		uint32_t max_cap = (v != NULL && v->aod_max_hw_bl > 0u &&
			v->aod_max_hw_bl <= DIJUN_AOD_MAX_HW_BL) ?
			v->aod_max_hw_bl : DIJUN_AOD_MAX_HW_BL;
		uint32_t doze_dbv = (mode == DIJUN_DOZE_BL_HBM) ?
			DIJUN_AOD_DOZE_HBM_DBV : DIJUN_AOD_DOZE_LBM_DBV;
		int bl_wrc;
		int rb_ok = -1;

		uint32_t target_latch;
		if (doze_dbv > max_cap)
			doze_dbv = max_cap;
		if (doze_dbv == 0u)
			doze_dbv = 1u;
		/* 若 aod_max_hw_bl 主动限制 <= 150，内核按 0x106f18 锁定 LBM(2)，不得绕过上限强发 "3 1" */
		target_latch = (mode == DIJUN_DOZE_BL_HBM && doze_dbv <= 150u) ?
			DIJUN_DOZE_BL_LBM : mode;
		bl_wrc = write_hw_backlight(doze_dbv);
		if (bl_wrc == 0) {
			if (v != NULL)
				v->aod_hw_bl_latched = 1u;
			rb_ok = read_mi_doze_brightness(&rb_mode);
		}
		if ((bl_wrc != 0 || (rb_ok == 0 && rb_mode != target_latch)) &&
		    v != NULL && !v->is_external &&
		    v->power_mode == DPU_POWER_MODE_DOZE &&
		    (target_latch == DIJUN_DOZE_BL_HBM || target_latch == DIJUN_DOZE_BL_LBM)) {
			int p3_rc = write_mi_disp_param_u32(v,
				DIJUN_MI_DISP_PARAM_DOZE_BRIGHTNESS, target_latch);
			(void)read_mi_doze_brightness(&rb_mode);
			vdi_log("aod-o2s-disp-param3-fallback mode=%u target=%u bl_wrc=%d p3_rc=%d rb=%u",
				mode, target_latch, bl_wrc, p3_rc, rb_mode);
			if (bl_wrc != 0 && p3_rc != 0)
				return bl_wrc;
		} else if (bl_wrc != 0) {
			return bl_wrc;
		}
		mode = target_latch;
		vdi_log("aod-o2s-hwc-doze latched mode=%u dbv=%u rb=%u", mode, doze_dbv, rb_mode);
	} else if (mode == DIJUN_DOZE_BL_NORMAL && v != NULL) {
		v->aod_hw_bl_latched = 0u;
	}

	if (v != NULL) {
		v->aod_doze_bl_mode = mode;
		v->aod_doze_bl_latched = (mode != DIJUN_DOZE_BL_NORMAL) ? 1u : 0u;
		v->aod_doze_bl_writes++;
	}
	return 0;
}

uint32_t dijun_vdi_pick_doze_mode_id(const struct dijun_vdi *v)
{
	uint32_t best;
	uint32_t best_hz;
	uint32_t cur_w;
	uint32_t cur_h;
	uint32_t i;

	if (v == NULL || v->mode_count == 0u)
		return 0u;
	best = v->selected_mode < v->mode_count ? v->selected_mode : 0u;
	if (v->is_external)
		return best;
	cur_w = v->modes[best].width;
	cur_h = v->modes[best].height;
	best_hz = v->modes[best].refresh ? v->modes[best].refresh : 120u;
	/* XRING o2s panel: dsi-panel-hw-ulps-max-refresh-rate = <30>; choose lowest smooth mode (30Hz) */
	for (i = 0; i < v->mode_count; i++) {
		uint32_t hz = v->modes[i].refresh;

		if (v->modes[i].width != cur_w || v->modes[i].height != cur_h)
			continue;
		if (hz >= 30u && hz < best_hz) {
			best = i;
			best_hz = hz;
		}
	}
	return best;
}

static int aod_kv_val_delim(const char *p, const char *line_end)
{
	return (p >= line_end || *p == ' ' || *p == '\t' || *p == '#');
}

static int aod_match_kv(const char *p, const char *line_end, const char *key,
	const char **out_val)
{
	size_t klen = strlen(key);
	const char *q;

	if ((size_t)(line_end - p) <= klen || strncmp(p, key, klen) != 0)
		return 0;
	q = p + klen;
	while (q < line_end && (*q == ' ' || *q == '\t'))
		q++;
	if (q >= line_end || *q != '=')
		return 0;
	q++;
	while (q < line_end && (*q == ' ' || *q == '\t'))
		q++;
	*out_val = q;
	return 1;
}

static int aod_kv_val_eq(const char *val, const char *line_end, const char *lit)
{
	size_t vlen = strlen(lit);

	return ((size_t)(line_end - val) >= vlen &&
		strncmp(val, lit, vlen) == 0 &&
		aod_kv_val_delim(val + vlen, line_end));
}

#define DIJUN_AOD_CONF_MAX_BYTES 65536u
#define DIJUN_AOD_CONF_CHUNK_BYTES 4096u
#define DIJUN_AOD_CONF_LINE_MAX 512u

struct aod_conf_parse_state {
	int en;
	int saw_en;
	int forced_off;
	int is_v2_factory_ver;
	int explicit_lbm_force;
	int screen_off_fp_anim;
	uint32_t max_hw;
	uint32_t max_dwell;
	uint32_t pref_doze;
};

static int aod_parse_u32_strict(const char *val, const char *line_end, unsigned long *out_num)
{
	char tmp[24];
	size_t n;
	char *ep = NULL;

	if (val >= line_end || *val < '0' || *val > '9')
		return 0;
	n = (size_t)(line_end - val);
	if (n >= sizeof(tmp))
		n = sizeof(tmp) - 1u;
	memcpy(tmp, val, n);
	tmp[n] = '\0';
	*out_num = strtoul(tmp, &ep, 10);
	return (ep != tmp && aod_kv_val_delim(ep, tmp + n)) ? 1 : 0;
}

static int aod_line_is_hard_off(const char *p, const char *line_end)
{
	const char *val = NULL;

	return ((aod_match_kv(p, line_end, "force_aod_off", &val) &&
		 aod_kv_val_eq(val, line_end, "1")) ||
		(aod_match_kv(p, line_end, "force_off", &val) &&
		 aod_kv_val_eq(val, line_end, "1")) ||
		(aod_match_kv(p, line_end, "aod_enabled", &val) &&
		 aod_kv_val_eq(val, line_end, "0")) ||
		(aod_match_kv(p, line_end, "enable", &val) &&
		 aod_kv_val_eq(val, line_end, "0")) ||
		(aod_match_kv(p, line_end, "AOD", &val) &&
		 (aod_kv_val_eq(val, line_end, "0") ||
		  aod_kv_val_eq(val, line_end, "OFF")))) ? 1 : 0;
}

static int aod_conf_line_cb(const char *p, const char *line_end, int overflowed, void *ctx)
{
	struct aod_conf_parse_state *st = (struct aod_conf_parse_state *)ctx;
	const char *val = NULL;

	if (overflowed) {
		/* Never partially parse an overlong line into enable=1; still honor delimited hard-off. */
		if (aod_line_is_hard_off(p, line_end))
			st->forced_off = 1;
		return 0;
	}
	if (aod_match_kv(p, line_end, "enable", &val) ||
	    aod_match_kv(p, line_end, "aod_enabled", &val)) {
		if (aod_kv_val_eq(val, line_end, "1")) {
			st->en = 1;
			st->saw_en = 1;
		} else if (aod_kv_val_eq(val, line_end, "0")) {
			st->en = 0;
			st->saw_en = 1;
		}
	} else if (aod_match_kv(p, line_end, "AOD", &val)) {
		if (aod_kv_val_eq(val, line_end, "OFF")) {
			st->forced_off = 1;
		} else if (aod_kv_val_eq(val, line_end, "1")) {
			st->en = 1;
			st->saw_en = 1;
		} else if (aod_kv_val_eq(val, line_end, "0")) {
			st->en = 0;
			st->saw_en = 1;
		}
	} else if ((aod_match_kv(p, line_end, "force_off", &val) &&
		    aod_kv_val_eq(val, line_end, "1")) ||
		   (aod_match_kv(p, line_end, "force_aod_off", &val) &&
		    aod_kv_val_eq(val, line_end, "1"))) {
		st->forced_off = 1;
	} else if (aod_match_kv(p, line_end, "max_hw_bl", &val) ||
		   aod_match_kv(p, line_end, "aod_max_bri_hw", &val)) {
		unsigned long num = 0ul;

		if (aod_parse_u32_strict(val, line_end, &num) && num > 0ul) {
			if (num > DIJUN_AOD_MAX_HW_BL)
				num = DIJUN_AOD_MAX_HW_BL;
			st->max_hw = (uint32_t)num;
		}
	} else if (aod_match_kv(p, line_end, "max_dwell_ms", &val) ||
		   aod_match_kv(p, line_end, "aod_duration_ms", &val)) {
		unsigned long num = 0ul;

		if (aod_parse_u32_strict(val, line_end, &num) && num >= DIJUN_AOD_MIN_DWELL_MS) {
			if (num > DIJUN_AOD_MAX_DWELL_MS)
				num = DIJUN_AOD_MAX_DWELL_MS;
			st->max_dwell = (uint32_t)num;
		}
	} else if (aod_match_kv(p, line_end, "version", &val)) {
		if (aod_kv_val_eq(val, line_end, "r4p9_hw_aod_ondemand_v2"))
			st->is_v2_factory_ver = 1;
	} else if (aod_match_kv(p, line_end, "screen_off_fp_anim", &val) ||
		   aod_match_kv(p, line_end, "ultrasonic_screen_off_fp_anim", &val)) {
		if (aod_kv_val_eq(val, line_end, "1") || aod_kv_val_eq(val, line_end, "true"))
			st->screen_off_fp_anim = 1;
		else if (aod_kv_val_eq(val, line_end, "0") || aod_kv_val_eq(val, line_end, "false"))
			st->screen_off_fp_anim = 0;
	} else if (aod_match_kv(p, line_end, "doze_mode", &val)) {
		if (aod_kv_val_eq(val, line_end, "lbm_force")) {
			st->pref_doze = DIJUN_DOZE_BL_LBM;
			st->explicit_lbm_force = 1;
		} else if (aod_kv_val_eq(val, line_end, "lbm")) {
			st->pref_doze = DIJUN_DOZE_BL_LBM;
		} else {
			st->pref_doze = DIJUN_DOZE_BL_HBM;
		}
	}
	return 0;
}

static int aod_override_line_cb(const char *p, const char *line_end, int overflowed, void *ctx)
{
	int *forced = (int *)ctx;

	if (aod_line_is_hard_off(p, line_end)) {
		*forced = 1;
		return 1;
	}
	(void)overflowed;
	return 0;
}

static int aod_flush_stream_line(char *line, size_t llen, int first_line, int overflowed,
	int (*cb)(const char *, const char *, int, void *), void *ctx)
{
	const char *p = line;
	const char *line_end = line + llen;

	if (first_line && llen >= 3u &&
	    (unsigned char)p[0] == 0xEFu &&
	    (unsigned char)p[1] == 0xBBu &&
	    (unsigned char)p[2] == 0xBFu)
		p += 3;
	while (p < line_end && (*p == ' ' || *p == '\t'))
		p++;
	if (p < line_end && *p != '#')
		return cb(p, line_end, overflowed, ctx);
	return 0;
}

/* Bounded streaming line reader (no heap, up to 64 KiB): eliminates 2 KiB silent truncation
 * and split-line false-enable across chunk boundaries, while skipping arbitrarily long '#'
 * comments. Returns 0 on EOF/early-stop, -EFBIG on oversize (Fail-Closed), -EIO on read error. */
static int aod_stream_parse_fd(int fd, int *out_saw_bytes,
	int (*cb)(const char *, const char *, int, void *), void *ctx)
{
	char chunk[DIJUN_AOD_CONF_CHUNK_BYTES];
	char line[DIJUN_AOD_CONF_LINE_MAX];
	size_t llen = 0u;
	size_t total_bytes = 0u;
	int skip_to_eol = 0;
	int line_overflow = 0;
	int saw_nonws = 0;
	int first_line = 1;
	int allow_bom = 1;
	int eintr_left = 8;

	if (out_saw_bytes != NULL)
		*out_saw_bytes = 0;
	for (;;) {
		size_t req = (total_bytes < DIJUN_AOD_CONF_MAX_BYTES) ?
			sizeof(chunk) : 1u;
		long n;
		size_t i;

		if (total_bytes < DIJUN_AOD_CONF_MAX_BYTES &&
		    DIJUN_AOD_CONF_MAX_BYTES - total_bytes < req)
			req = DIJUN_AOD_CONF_MAX_BYTES - total_bytes;
		n = dijun_sys_read(fd, chunk, req);
		if (n < 0) {
			if (errno == EINTR && eintr_left > 0) {
				eintr_left--;
				continue;
			}
			return -EIO;
		}
		if (n == 0)
			break;
		if ((size_t)n > req)
			return -EFBIG;
		if (total_bytes >= DIJUN_AOD_CONF_MAX_BYTES)
			return -EFBIG;
		total_bytes += (size_t)n;
		if (out_saw_bytes != NULL)
			*out_saw_bytes = 1;
		for (i = 0u; i < (size_t)n; i++) {
			char c = chunk[i];

			if (c == '\n' || c == '\r') {
				if (llen > 0u &&
				    aod_flush_stream_line(line, llen, first_line && allow_bom,
					line_overflow, cb, ctx) != 0)
					return 0;
				llen = 0u;
				skip_to_eol = 0;
				line_overflow = 0;
				saw_nonws = 0;
				first_line = 0;
				allow_bom = 0;
				continue;
			}
			if (skip_to_eol)
				continue;
			if (!saw_nonws) {
				if (c == ' ' || c == '\t') {
					allow_bom = 0;
					continue;
				}
				if (c == '#') {
					allow_bom = 0;
					skip_to_eol = 1;
					continue;
				}
				saw_nonws = 1;
			}
			if (c == '#') {
				skip_to_eol = 1;
				continue;
			}
			if ((c == ' ' || c == '\t') && llen > 0u &&
			    (line[llen - 1u] == ' ' || line[llen - 1u] == '\t'))
				continue;
			if (llen < sizeof(line) - 1u) {
				line[llen++] = c;
			} else {
				line_overflow = 1;
				skip_to_eol = 1;
			}
		}
#ifdef DIJUN_HOST_TEST
		/* Legacy mock_drm.c serves small (<256B) buffers without advancing read offset;
		 * files >= req still stream full chunks (e.g. R3_DUAL_CONF_VFS oversize/split tests). */
		if ((size_t)n < req)
			break;
#endif
	}
	if (llen > 0u)
		(void)aod_flush_stream_line(line, llen, first_line && allow_bom,
			line_overflow, cb, ctx);
	return 0;
}

void dijun_vdi_aod_set_enabled(struct dijun_vdi *v, int enabled)
{
	if (v == NULL)
		return;
	v->aod_enable_override = enabled ? 2 : 1;
	v->aod_enabled = enabled ? 1u : 0u;
	if (v->aod_max_dwell_ms == 0u || v->aod_max_dwell_ms > DIJUN_AOD_MAX_DWELL_MS)
		v->aod_max_dwell_ms = DIJUN_AOD_MAX_DWELL_MS;
	if (v->aod_max_hw_bl == 0u || v->aod_max_hw_bl > DIJUN_AOD_MAX_HW_BL)
		v->aod_max_hw_bl = DIJUN_AOD_MAX_HW_BL;
	if (v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_HBM &&
	    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_LBM)
		v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
}

/* Line-anchored, comment-ignoring streaming parser for smart_aod.conf / aod_gesture.conf
 * hard-off overrides. Aligns with touch_aod_core (#246): ignores '#' comments, allows optional
 * spaces/tabs around '=', treats any active force_aod_off=1 / force_off=1 / aod_enabled=0 /
 * enable=0 / AOD=0 / AOD=OFF line in either file as explicit hard-off, and fails closed on
 * read error or >64 KiB oversize files. */
static int read_aod_override_forced_off_fd(int fd)
{
	int forced = 0;
	int rc = aod_stream_parse_fd(fd, NULL, aod_override_line_cb, &forced);

	if (rc < 0)
		return 1;
	return forced;
}

static int is_unattended_mode_active(void)
{
	int param_active = 0;
	char ubuf[256];
	int fd;
	int truncated = 0;
	long n;
	const char *p;
	const char *end;
	int valid_lines = 0;
	int saw_zero = 0;

	if (dijun_sys_unattended_mode_active(&param_active) == 0 && param_active != 0)
		return 1;
	errno = 0;
	fd = dijun_sys_open_ro(DIJUN_UNATTENDED_MODE_PATH);
	if (fd < 0)
		return (errno == ENOENT) ? 0 : 1;
	n = dijun_read_conf_full(fd, ubuf, sizeof(ubuf), "unattended_mode", &truncated);
	(void)dijun_sys_close(fd);
	if (truncated || n <= 0)
		return 1;
	p = ubuf;
	end = ubuf + n;
	while (p < end) {
		const char *line_end;
		const char *tok_end;

		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
			p++;
		if (p >= end)
			break;
		line_end = p;
		while (line_end < end && *line_end != '\n' && *line_end != '\r')
			line_end++;
		if (*p == '#') {
			p = line_end;
			continue;
		}
		valid_lines++;
		if (valid_lines > 1)
			return 1;
		tok_end = NULL;
		if ((size_t)(line_end - p) >= 1u && *p == '1' && aod_kv_val_delim(p + 1, line_end))
			return 1;
		if ((size_t)(line_end - p) >= 4u && strncmp(p, "true", 4) == 0 &&
		    aod_kv_val_delim(p + 4, line_end))
			return 1;
		if ((size_t)(line_end - p) >= 6u && strncmp(p, "enable", 6) == 0 &&
		    aod_kv_val_delim(p + 6, line_end))
			return 1;
		if ((size_t)(line_end - p) >= 1u && *p == '0' && aod_kv_val_delim(p + 1, line_end))
			tok_end = p + 1;
		else if ((size_t)(line_end - p) >= 5u && strncmp(p, "false", 5) == 0 &&
			 aod_kv_val_delim(p + 5, line_end))
			tok_end = p + 5;
		else if ((size_t)(line_end - p) >= 7u && strncmp(p, "disable", 7) == 0 &&
			 aod_kv_val_delim(p + 7, line_end))
			tok_end = p + 7;
		if (tok_end == NULL)
			return 1;
		while (tok_end < line_end && (*tok_end == ' ' || *tok_end == '\t'))
			tok_end++;
		if (tok_end < line_end && *tok_end != '#')
			return 1;
		saw_zero = 1;
		p = line_end;
	}
	return saw_zero ? 0 : 1;
}

static int aod_is_enabled_internal(struct dijun_vdi *v, int reload_tuning)
{
	char legacy_buf[64];
	int fd;
	long n;
	int en = 0;

	if (v == NULL)
		return 0;
	if (v->aod_force_off || is_oled_blank_locked() || is_unattended_mode_active()) {
		v->aod_enabled = 0u;
		return 0;
	}
	if (v->aod_enable_override == 2) {
		v->aod_enabled = 1u;
		if (v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_HBM &&
		    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_LBM)
			v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
		return 1;
	}
	if (v->aod_enable_override == 1) {
		v->aod_enabled = 0u;
		return 0;
	}
	/* Smart AOD hard override check: streaming line-anchored parser on smart_aod.conf / aod_gesture.conf */
	{
		const char *ov_paths[2] = { DIJUN_SMART_AOD_CONF_PATH, DIJUN_AOD_GESTURE_CONF_PATH };
		int oi;
		for (oi = 0; oi < 2; oi++) {
			fd = dijun_sys_open_ro(ov_paths[oi]);
			if (fd >= 0) {
				int forced = read_aod_override_forced_off_fd(fd);
				(void)dijun_sys_close(fd);
				if (forced) {
					v->aod_enabled = 0u;
					return 0;
				}
			}
		}
	}
	/* Primary opt-in config: /data/vendor/dijun/aod.conf (no RO default auto-enable).
	 * Check explicit hard-off in aod.conf BEFORE honoring aod_tap_session so an explicit
	 * enable=0 / aod_enabled=0 / AOD=0 / force_off=1 blocks TAP_WAKE as well, while an absent
	 * aod.conf still preserves the 5s single-tap wake session contract when OHOS param service
	 * is absent (-ENOSYS) or reports aod_service active. Pass reload_tuning=0 during active
	 * DOZE / tap sessions so live ALS hysteresis and runtime IPC dwell_ms are not clobbered. */
	fd = dijun_sys_open_ro(DIJUN_AOD_CONF_PATH);
	if (fd >= 0) {
		struct aod_conf_parse_state st;
		int saw_bytes = 0;
		int prc;

		st.en = 0;
		st.saw_en = 0;
		st.forced_off = 0;
		st.is_v2_factory_ver = 0;
		st.explicit_lbm_force = 0;
		st.screen_off_fp_anim = 0;
		st.max_hw = DIJUN_AOD_MAX_HW_BL;
		st.max_dwell = DIJUN_AOD_MAX_DWELL_MS;
		st.pref_doze = DIJUN_DOZE_BL_HBM;
		prc = aod_stream_parse_fd(fd, &saw_bytes, aod_conf_line_cb, &st);
		(void)dijun_sys_close(fd);
		if (prc < 0) {
			/* Fail-Closed on oversize (>64 KiB) or I/O error */
			v->aod_enabled = 0u;
			return 0;
		}
		if (saw_bytes) {
			int explicit_off = (st.forced_off || (st.saw_en && !st.en)) ? 1 : 0;
			int explicit_param_on = 0;

			/* P1-A1: Untouched r4p9_hw_aod_ondemand_v2 factory template carries
			 * doze_mode=lbm (5 nit, DBV 0x0554 < 412 Demura threshold) for
			 * dijun_onemirror_aod_seed factory-identity compatibility; promote it to
			 * HBM (60 nit, DBV 0x3FFF) to eliminate low-gray OLED blue-purple droop
			 * while still honoring explicit non-factory doze_mode=lbm or lbm_force. */
			if (st.is_v2_factory_ver && !st.saw_en && !st.explicit_lbm_force &&
			    st.pref_doze == DIJUN_DOZE_BL_LBM &&
			    st.max_hw == DIJUN_AOD_MAX_HW_BL &&
			    st.max_dwell == DIJUN_AOD_MAX_DWELL_MS) {
				st.pref_doze = DIJUN_DOZE_BL_HBM;
			}

			if (reload_tuning && !v->aod_tap_session) {
				v->aod_max_hw_bl = st.max_hw;
				v->aod_max_dwell_ms = st.max_dwell;
				v->aod_pref_doze_bl_mode = st.pref_doze;
				v->aod_explicit_lbm_force = st.explicit_lbm_force ? 1u : 0u;
			}
			if (explicit_off) {
				v->aod_enabled = 0u;
				return 0;
			}
			en = (v->aod_tap_session || v->native_aod_frame_active) ?
				1 : (st.forced_off ? 0 : st.en);
			/* When enable= is omitted, never auto-enter DOZE solely on aod_service PID;
			 * require native_aod_frame_active, aod_tap_session, or explicit param = 1. */
			if (!en && !st.saw_en && v->aod_enable_override == 0) {
				char psw[32];

				memset(psw, 0, sizeof(psw));
				if (dijun_sys_get_param("persist.dijun.aod.enable", "",
				    psw, (uint32_t)sizeof(psw)) >= 0 &&
				    (strcmp(psw, "1") == 0 || strcmp(psw, "true") == 0)) {
					en = 1;
					explicit_param_on = 1;
				}
			}
			if (en && v->aod_enable_override == 0) {
				if (dijun_sys_access(DIJUN_NATIVE_AOD_DISABLE_PATH, F_OK) == 0) {
					en = 0;
				} else if (v->native_aod_frame_active) {
					char psw[32];
					memset(psw, 0, sizeof(psw));
					if (dijun_sys_get_param("persist.dijun.aod.enable", "",
					    psw, (uint32_t)sizeof(psw)) >= 0 &&
					    (strcmp(psw, "0") == 0 || strcmp(psw, "false") == 0))
						en = 0;
				} else if (!explicit_param_on) {
					int svc_active = 0;

					/*
					 * Always verify SceneBoard's on-demand aod_service SA (or
					 * persist.dijun.aod.enable=1) when OHOS system parameters are
					 * available — for BOTH normal lock-screen AOD and TAP_WAKE —
					 * without waiting for cur_backlight_level==0: in OOBE and
					 * Settings-OFF paths SetPowerStatus(3) or single-tap KEY_GOTO
					 * must never wake/latch GRAM AOD when persist.dijun.aod.enable=0
					 * or aod_service is inactive.
					 */
					if (dijun_sys_aod_service_active(&svc_active) == 0 && !svc_active)
						en = 0;
				}
			}
			v->aod_enabled = en ? 1u : 0u;
			if (en && (v->aod_tap_session || v->native_aod_frame_active) &&
			    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_HBM &&
			    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_LBM)
				v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
			return en;
		}
		if (reload_tuning && !v->aod_tap_session)
			v->aod_explicit_lbm_force = 0u;
		if (v->aod_tap_session || v->native_aod_frame_active) {
			if (v->aod_enable_override == 0) {
				if (dijun_sys_access(DIJUN_NATIVE_AOD_DISABLE_PATH, F_OK) == 0) {
					v->aod_enabled = 0u;
					return 0;
				}
				if (v->native_aod_frame_active) {
					char psw[32];
					memset(psw, 0, sizeof(psw));
					if (dijun_sys_get_param("persist.dijun.aod.enable", "",
					    psw, (uint32_t)sizeof(psw)) >= 0 &&
					    (strcmp(psw, "0") == 0 || strcmp(psw, "false") == 0)) {
						v->aod_enabled = 0u;
						return 0;
					}
				} else {
					int svc_active = 0;
					if (dijun_sys_aod_service_active(&svc_active) == 0 && !svc_active) {
						v->aod_enabled = 0u;
						return 0;
					}
				}
			}
			v->aod_enabled = 1u;
			if (v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_HBM &&
			    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_LBM)
				v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
			return 1;
		}
		v->aod_enabled = 0u;
		return 0;
	}
	if (reload_tuning && !v->aod_tap_session)
		v->aod_explicit_lbm_force = 0u;
	if (v->aod_tap_session || v->native_aod_frame_active) {
		if (v->aod_enable_override == 0) {
			if (dijun_sys_access(DIJUN_NATIVE_AOD_DISABLE_PATH, F_OK) == 0) {
				v->aod_enabled = 0u;
				return 0;
			}
			if (v->native_aod_frame_active) {
				char psw[32];
				memset(psw, 0, sizeof(psw));
				if (dijun_sys_get_param("persist.dijun.aod.enable", "",
				    psw, (uint32_t)sizeof(psw)) >= 0 &&
				    (strcmp(psw, "0") == 0 || strcmp(psw, "false") == 0)) {
					v->aod_enabled = 0u;
					return 0;
				}
			} else {
				int svc_active = 0;
				if (dijun_sys_aod_service_active(&svc_active) == 0 && !svc_active) {
					v->aod_enabled = 0u;
					return 0;
				}
			}
		}
		v->aod_enabled = 1u;
		if (v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_HBM &&
		    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_LBM)
			v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
		return 1;
	}
	/* Legacy opt-in toggle fallback: /data/local/tmp/dijun_aod.enable (root/shell only) */
	if (!allow_local_tmp_fallback()) {
		v->aod_enabled = 0u;
		return 0;
	}
	fd = dijun_sys_open_ro(DIJUN_AOD_CONTROL_PATH);
	if (fd < 0) {
		v->aod_enabled = 0u;
		return 0;
	}
	n = dijun_read_conf_full(fd, legacy_buf, sizeof(legacy_buf), "dijun_aod.enable", NULL);
	(void)dijun_sys_close(fd);
	if (n > 0 && legacy_buf[0] == '1') {
		v->aod_enabled = 1u;
		if (v->aod_max_dwell_ms == 0u || v->aod_max_dwell_ms > DIJUN_AOD_MAX_DWELL_MS)
			v->aod_max_dwell_ms = DIJUN_AOD_MAX_DWELL_MS;
		if (v->aod_max_hw_bl == 0u || v->aod_max_hw_bl > DIJUN_AOD_MAX_HW_BL)
			v->aod_max_hw_bl = DIJUN_AOD_MAX_HW_BL;
		if (v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_HBM &&
		    v->aod_pref_doze_bl_mode != DIJUN_DOZE_BL_LBM)
			v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
		return 1;
	}
	v->aod_enabled = 0u;
	return 0;
}

int dijun_vdi_eval_aod_param_active(const char *persist_sw, const char *aod_svc_pid,
	int has_dev_aod)
{
	if (persist_sw != NULL && persist_sw[0] != '\0') {
		if (strcmp(persist_sw, "0") == 0 || strcmp(persist_sw, "false") == 0)
			return 0;
		if (strcmp(persist_sw, "1") == 0 || strcmp(persist_sw, "true") == 0)
			return 1;
	}
	if (has_dev_aod != 0 && aod_svc_pid != NULL &&
	    aod_svc_pid[0] >= '1' && aod_svc_pid[0] <= '9')
		return 1;
	return 0;
}

int dijun_vdi_aod_is_enabled(struct dijun_vdi *v)
{
	if (v == NULL)
		return 0;
	return aod_is_enabled_internal(v, v->aod_tap_session ? 0 : 1);
}

/* / +/-12x+/-16px even-aligned 1:1 zero-scale burn-in shift table */
static const int8_t kAodShiftTable[8][2] = {
	{  0,   0},
	{  6,   8},
	{ 12,   0},
	{  6,  -8},
	{  0, -16},
	{ -6,  -8},
	{-12,   0},
	{ -6,   8}
};

/*
 * SPEC §4.3: 公共 AOD 防烧屏像素漂移计算，同时覆盖 Client Buffer 与 Overlay 图层。
 * - 子矩形图层 (dst_w < fb_width / dst_h < fb_height): 直接平移目标坐标并做边界钳位；
 * - 全屏图层 / Client Buffer (dst_w == fb_width 或 dst_h == fb_height): 偶数对齐对称黑边
 *   源裁剪 + CRTC 目标平移，恒保 src_w == dst_w / src_h == dst_h（1:1 零缩放，免占 Video RCH）。
 */
static void apply_aod_shift_rect(const struct dijun_vdi *v,
	int32_t *src_x, int32_t *src_y, uint32_t *src_w, uint32_t *src_h,
	int32_t *dst_x, int32_t *dst_y, uint32_t *dst_w, uint32_t *dst_h)
{
	int32_t dx;
	int32_t dy;

	if (v == NULL || v->is_external || !v->aod_active ||
	    v->power_mode != DPU_POWER_MODE_DOZE)
		return;
	dx = v->aod_shift_x;
	dy = v->aod_shift_y;
	if (dx == 0 && dy == 0)
		return;

	if (dx != 0) {
		if (*dst_w < v->fb_width) {
			int32_t nx = *dst_x + dx;
			int32_t max_x = (int32_t)(v->fb_width - *dst_w);
			if (nx < 0)
				nx = 0;
			if (nx > max_x)
				nx = max_x;
			*dst_x = nx;
		} else {
			uint32_t adx = (uint32_t)(dx > 0 ? dx : -dx) & ~1u;
			if (adx > 0u && *src_w > adx && *dst_w > adx &&
			    *dst_x >= 0 && (uint32_t)(*dst_x) + *dst_w <= v->fb_width) {
				if (dx > 0)
					*dst_x += (int32_t)adx;
				else
					*src_x += (int32_t)adx;
				*src_w -= adx;
				*dst_w -= adx;
			}
		}
	}

	if (dy != 0) {
		if (*dst_h < v->fb_height) {
			int32_t ny = *dst_y + dy;
			int32_t max_y = (int32_t)(v->fb_height - *dst_h);
			if (ny < 0)
				ny = 0;
			if (ny > max_y)
				ny = max_y;
			*dst_y = ny;
		} else {
			uint32_t ady = (uint32_t)(dy > 0 ? dy : -dy) & ~1u;
			if (ady > 0u && *src_h > ady && *dst_h > ady &&
			    *dst_y >= 0 && (uint32_t)(*dst_y) + *dst_h <= v->fb_height) {
				if (dy > 0)
					*dst_y += (int32_t)ady;
				else
					*src_y += (int32_t)ady;
				*src_h -= ady;
				*dst_h -= ady;
			}
		}
	}
}

static int32_t pick_aod_plane_rch(const struct dijun_vdi *v)
{
	if (v != NULL) {
		if (v->has_cmdlist_rch_pool &&
		    v->last_client_rch_id >= 0 &&
		    v->last_client_rch_id < (int32_t)DIJUN_RCH_COUNT)
			return v->last_client_rch_id;
		if (v->hw_plane_count > 0u && v->hw_planes[0].has_rch_id &&
		    v->hw_planes[0].rch_id < DIJUN_RCH_COUNT)
			return (int32_t)v->hw_planes[0].rch_id;
	}
	return (int32_t)DIJUN_RCH_G_0;
}

static int attach_single_aod_plane_for_doze(struct dijun_vdi *v,
	struct dijun_vdi_atomic_req *req, uint32_t aod_fb_id, int32_t aod_rch)
{
	uint32_t rch_prop = v->hw_plane_count > 0u ? v->hw_planes[0].rch_id_prop : 0u;
	uint32_t cmd_prop = v->hw_plane_count > 0u ? v->hw_planes[0].cmdlist_node_id_prop : 0u;
	uint32_t sram_prop = v->hw_plane_count > 0u ? v->hw_planes[0].sram_prop : 0u;
	uint32_t i;
	int rc;

	rc = request_add(v, req, v->plane_id, v->plane_fb_id_prop, aod_fb_id);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_id_prop, v->crtc_id);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_x_prop, 0ull);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_y_prop, 0ull);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_w_prop,
			((uint64_t)v->fb_width << 16));
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_src_h_prop,
			((uint64_t)v->fb_height << 16));
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_x_prop, 0ull);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_y_prop, 0ull);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_w_prop, v->fb_width);
	if (rc == 0)
		rc = request_add(v, req, v->plane_id, v->plane_crtc_h_prop, v->fb_height);
	if (rc == 0) {
		uint16_t aod_mask = (aod_rch >= 0 && aod_rch < (int32_t)DIJUN_RCH_COUNT) ?
			(uint16_t)(1u << (uint32_t)aod_rch) : 0u;
		uint32_t prot_prop = v->hw_plane_count > 0u ? v->hw_planes[0].protected_prop : 0u;

		rc = add_xring_plane_props_full(v, req, 0u, v->plane_id,
			v->plane_ext_state_prop, prot_prop, v->plane_sharefd_prop, sram_prop,
			rch_prop, cmd_prop, aod_rch, aod_mask, 0, 0, 0, (int32_t)v->fb_width, -1);
	}
	if (rc == 0 && v->hw_plane_count > 0u) {
		const struct dijun_vdi_plane *p0 = &v->hw_planes[0];

		if (p0->zpos_prop != 0u)
			rc = request_add(v, req, p0->id, p0->zpos_prop, 0ull);
		if (rc == 0 && p0->alpha_prop != 0u)
			rc = request_add(v, req, p0->id, p0->alpha_prop, 65535ull);
		if (rc == 0 && p0->blend_mode_prop != 0u)
			rc = request_add(v, req, p0->id, p0->blend_mode_prop,
				DRM_MODE_BLEND_PIXEL_NONE);
		if (rc == 0 && p0->rotation_prop != 0u)
			rc = request_add(v, req, p0->id, p0->rotation_prop, DRM_MODE_ROTATE_0);
		if (rc == 0 && p0->acquire_fence_fd_prop != 0u)
			rc = request_add(v, req, p0->id, p0->acquire_fence_fd_prop,
				(uint64_t)(int64_t)-1);
		if (rc == 0 && p0->prepq_y2r_en_prop != 0u)
			rc = request_add(v, req, p0->id, p0->prepq_y2r_en_prop, 0ull);
		if (rc == 0 && p0->prepq_scaler_en_prop != 0u)
			rc = request_add(v, req, p0->id, p0->prepq_scaler_en_prop, 0ull);
		if (rc == 0 && p0->prepq_tm_en_prop != 0u)
			rc = request_add(v, req, p0->id, p0->prepq_tm_en_prop, 0ull);
	}
	/* AOD-BUG-03: Strictly detach all secondary planes 1..N-1 so desktop layers never freeze on OLED */
	for (i = 1u; i < v->hw_plane_count && rc == 0; i++) {
		rc = request_add(v, req, v->hw_planes[i].id, v->hw_planes[i].fb_id_prop, 0ull);
		if (rc == 0)
			rc = request_add(v, req, v->hw_planes[i].id, v->hw_planes[i].crtc_id_prop, 0ull);
	}
	return rc;
}

static int detach_all_planes_for_doze_suspend(struct dijun_vdi *v,
	struct dijun_vdi_atomic_req *req)
{
	uint32_t i;
	int rc = 0;

	if (v->hw_plane_count == 0u && v->plane_id != 0u) {
		rc = request_add(v, req, v->plane_id, v->plane_fb_id_prop, 0ull);
		if (rc == 0)
			rc = request_add(v, req, v->plane_id, v->plane_crtc_id_prop, 0ull);
		return rc;
	}
	for (i = 0u; i < v->hw_plane_count && rc == 0; i++) {
		rc = request_add(v, req, v->hw_planes[i].id, v->hw_planes[i].fb_id_prop, 0ull);
		if (rc == 0)
			rc = request_add(v, req, v->hw_planes[i].id, v->hw_planes[i].crtc_id_prop, 0ull);
	}
	return rc;
}

static void aod_sleep_us_bounded(uint32_t us)
{
	struct timespec ts;

	if (us == 0u)
		return;
	ts.tv_sec = (time_t)(us / 1000000u);
	ts.tv_nsec = (long)(us % 1000000u) * 1000L;
	(void)nanosleep(&ts, NULL);
}

static int aod_sleep_us_interruptible(struct dijun_vdi *v, uint32_t us)
{
	uint32_t rem = us;

	while (rem > 0u) {
		uint32_t step;

		if (is_urgent_wake_pending(v)) {
			if (v != NULL)
				v->post_off_preempt_yields++;
			return 1;
		}
		step = rem > 2000u ? 2000u : rem;
		aod_sleep_us_bounded(step);
		rem -= step;
	}
	return is_urgent_wake_pending(v);
}

static void aod_update_als_hysteresis(struct dijun_vdi *v, uint32_t ambient_lux)
{
	if (v == NULL || v->is_external)
		return;
	v->aod_ambient_lux = ambient_lux;
	(void)dijun_vdi_sync_sensor_lux(v, ambient_lux);
	if (ambient_lux >= DIJUN_AOD_ALS_HBM_ENTER_LUX)
		v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
	else if (ambient_lux <= DIJUN_AOD_ALS_LBM_RETURN_LUX &&
		 v->aod_explicit_lbm_force)
		v->aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
}

int dijun_vdi_aod_tick_and_guard(struct dijun_vdi *v)
{
	int raw_now;
	uint64_t now_ms;
	uint64_t limit_ms;

	if (v == NULL)
		return 0;
	if (v->power_mode != DPU_POWER_MODE_DOZE &&
	    v->power_mode != DPU_POWER_MODE_DOZE_SUSPEND) {
		v->aod_active = 0u;
		v->aod_hw_gram_mode = 0u;
		v->aod_shift_x = 0;
		v->aod_shift_y = 0;
		return 0;
	}
	{
		/* Preserve live ALS hysteresis (HBM/LBM) and runtime IPC dwell_ms while active */
		int en_now = aod_is_enabled_internal(v, v->aod_active ? 0 : 1);
		if (!en_now || v->aod_force_off ||
		    v->aod_pocket_occluded || v->aod_timed_out) {
			v->aod_active = 0u;
			v->aod_hw_gram_mode = 0u;
			v->aod_tap_session = 0u;
			v->aod_shift_x = 0;
			v->aod_shift_y = 0;
			if (!v->is_external && v->aod_doze_bl_mode != DIJUN_DOZE_BL_NORMAL)
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
			/* R3-H [2(c)]: Kernel rejects panel0-backlight=0 while in DOZE/DOZE_SUSPEND;
			 * exit DOZE via dijun_vdi_power_off(v) without doomed pre-off brightness=0 write. */
			if (dijun_vdi_power_off(v) == 0)
				return 1;
			aod_enforce_backlight_safe(v, 0);
			return 0;
		}
	}
	raw_now = dijun_sys_now_ms();
	if (raw_now <= 0)
		return 0;
	now_ms = (uint64_t)(uint32_t)raw_now;
	if (v->aod_enter_ms == 0ull || now_ms < v->aod_enter_ms)
		return 0;
	limit_ms = (v->aod_max_dwell_ms > 0u && v->aod_max_dwell_ms <= DIJUN_AOD_MAX_DWELL_MS) ?
		v->aod_max_dwell_ms : DIJUN_AOD_MAX_DWELL_MS;
	if ((now_ms - v->aod_enter_ms) >= limit_ms) {
		if (!v->is_external)
			(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
		v->aod_timed_out = 1u;
		v->aod_active = 0u;
		v->aod_hw_gram_mode = 0u;
		v->aod_tap_session = 0u;
		v->aod_timeout_blanks++;
		v->aod_shift_x = 0;
		v->aod_shift_y = 0;
		vdi_log("aod timeout dwell_ms=%llu limit_ms=%llu force_blank=1 bri=0 blanks=%u",
			(unsigned long long)(now_ms - v->aod_enter_ms),
			(unsigned long long)limit_ms, v->aod_timeout_blanks);
		(void)dijun_vdi_power_off(v);
		return 1;
	}
	if ((now_ms - v->aod_last_shift_ms) >= DIJUN_AOD_SHIFT_INTERVAL_MS) {
		v->aod_shift_step = (v->aod_shift_step + 1u) & 7u;
		v->aod_shift_x = (int32_t)kAodShiftTable[v->aod_shift_step][0];
		v->aod_shift_y = (int32_t)kAodShiftTable[v->aod_shift_step][1];
		v->aod_last_shift_ms = now_ms;
		vdi_log("aod shift step=%u x=%d y=%d", v->aod_shift_step,
			v->aod_shift_x, v->aod_shift_y);
	}
	/* AOD-BUG-02: Never write panel0-backlight while hardware AOD owns doze_brightness */
	return 0;
}

static int commit_power_mode_doze_ex(struct dijun_vdi *v, uint32_t target_mode, int active,
	int preserve_live)
{
	struct dijun_vdi_atomic_req req;
	uint32_t doze_mode_id = 0;
	uint32_t doze_blob = 0;
	uint32_t doze_hz = 30u;
	uint32_t aod_fb = 0u;
	int fresh_session;
	int reload_tuning;
	int aod_on;
	int had_hbm = 0;
	int raw_now;
	int rc;

	rc = dijun_vdi_init(v);
	if (rc != 0)
		return rc;
	/* 进入 DOZE / DOZE_SUSPEND 必须强制复位 HBM 状态 */
	if (!v->is_external) {
		if (v->truetone_cct_subscribed) {
			dijun_sys_ambient_cct_unsubscribe();
			v->truetone_cct_subscribed = 0u;
		}
		had_hbm = v->mi_disp_hbm_enabled;
		sync_mi_disp_peak_hdr(v, 1);
		sync_mi_disp_hbm(v, 0u, 1);
		sync_mi_disp_ctrl_all(v, 0u, 1);
		dijun_als_roi_invalidate(&v->als_roi, dijun_sys_now_ns());
	}

	fresh_session = (v->power_mode != DPU_POWER_MODE_DOZE &&
		v->power_mode != DPU_POWER_MODE_DOZE_SUSPEND) ? 1 : 0;
	if (fresh_session) {
		if (v->power_mode == DPU_POWER_MODE_ON)
			v->aod_timed_out = 0u;
		v->aod_shift_step = 0u;
		v->aod_shift_x = 0;
		v->aod_shift_y = 0;
		v->aod_enter_ms = 0ull;
		v->aod_last_shift_ms = 0ull;
	}
	reload_tuning = (!preserve_live && (fresh_session || !v->aod_active)) ? 1 : 0;
	aod_on = (!v->is_external && aod_is_enabled_internal(v, reload_tuning) &&
		!v->aod_force_off && !v->aod_pocket_occluded && !v->aod_timed_out) ? 1 : 0;
	if (!aod_on) {
		v->aod_active = 0u;
		v->aod_hw_gram_mode = 0u;
		v->aod_doze_bl_latched = 0u;
		v->aod_tap_session = 0u;
		v->aod_shift_x = 0;
		v->aod_shift_y = 0;
		vdi_log("doze-bypass-off target=%u reason=aod-disabled", target_mode);
		return dijun_vdi_power_off(v);
	}
	if (!v->is_external) {
		v->wake_bl_gate_armed = 0u;
		v->wake_bl_gate_commits_left = 0u;
		v->wake_bl_gate_deadline_ms = 0ULL;
		phaseb_clear_active_fields(v);
		dijun_vdi_phaseb_note_activity(v);
	}
	if (!v->handoff_done) {
		rc = dijun_vdi_power_on(v);
		if (rc != 0)
			return rc;
	}
	if (!v->aod_has_pre_doze_mode && v->power_mode == DPU_POWER_MODE_ON) {
		v->aod_pre_doze_mode_id = v->selected_mode;
		v->aod_has_pre_doze_mode = 1;
	}
	doze_mode_id = dijun_vdi_pick_doze_mode_id(v);
	if (doze_mode_id < v->mode_count && v->modes[doze_mode_id].refresh > 0u)
		doze_hz = v->modes[doze_mode_id].refresh;
	rc = ensure_mode_blob_for_id(v, doze_mode_id, &doze_blob);
	if (rc != 0) {
		if (!v->is_external && had_hbm && v->powered_on &&
		    v->power_mode == DPU_POWER_MODE_ON) {
			uint32_t cur_hw = 0u;
			if (read_hw_backlight_raw(&cur_hw) == 0 && cur_hw > DIJUN_BL_NORMAL_MAX)
				sync_mi_disp_hbm(v, cur_hw, 0);
		}
		return rc;
	}
	if (active) {
		if (ensure_aod_rendered_fb(v, &aod_fb) != 0 || aod_fb == 0u) {
			/* R3-H [2(c)] Fail-Closed: Never attach stale desktop/OOBE resident
			 * planes into GRAM DOZE when pure-black AOD FB is unavailable. */
			v->aod_active = 0u;
			v->aod_hw_gram_mode = 0u;
			v->aod_tap_session = 0u;
			v->aod_shift_x = 0;
			v->aod_shift_y = 0;
			vdi_log("doze-fail-closed target=%u reason=aod-fb-unavailable", target_mode);
			return dijun_vdi_power_off(v);
		}
	}
	int32_t doze_aod_rch = -1;
	uint64_t doze_token = 0ull;

	if (active) {
		rc = cross_crtc_pick_single_and_reserve(v, v->crtc_id, pick_aod_plane_rch(v),
			v->has_cmdlist_rch_pool ? 0 : 1, 0, 0,
			(int32_t)v->fb_width, (int32_t)v->fb_height,
			(int32_t)v->fb_width, (int32_t)v->fb_height, &doze_aod_rch, &doze_token);
		if (rc != 0) {
			if (!v->is_external && had_hbm && v->powered_on &&
			    v->power_mode == DPU_POWER_MODE_ON) {
				uint32_t cur_hw = 0u;
				if (read_hw_backlight_raw(&cur_hw) == 0 && cur_hw > DIJUN_BL_NORMAL_MAX)
					sync_mi_disp_hbm(v, cur_hw, 0);
			}
			return rc;
		}
		vote_xring_bandwidth(v, v->fb_width, v->fb_height, doze_hz, 1);
	}
	int is_live_doze_flip = (active && v->powered_on &&
		v->power_mode == DPU_POWER_MODE_DOZE &&
		v->hw_mode == doze_mode_id) ? 1 : 0;

	memset(&req, 0, sizeof(req));
	rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, active ? 1u : 0u);
	if (rc == 0)
		rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop, doze_blob);
	if (rc == 0)
		rc = add_xring_crtc_props_ex(v, &req, v->fb_width, v->fb_height,
			active ? 1u : 0u, 1, 0);
	if (rc == 0)
		rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
	if (rc == 0 && v->conn_power_mode_prop != 0 && !is_live_doze_flip)
		rc = request_add(v, &req, v->connector_id, v->conn_power_mode_prop, target_mode);
	if (rc == 0) {
		if (active)
			rc = attach_single_aod_plane_for_doze(v, &req, aod_fb, doze_aod_rch);
		else
			rc = detach_all_planes_for_doze_suspend(v, &req);
	}
	if (rc != 0) {
		if (doze_token != 0ull)
			cross_crtc_abort_reserved(v, v->crtc_id, doze_token);
		if (!v->is_external && had_hbm && v->powered_on &&
		    v->power_mode == DPU_POWER_MODE_ON) {
			uint32_t cur_hw = 0u;
			if (read_hw_backlight_raw(&cur_hw) == 0 && cur_hw > DIJUN_BL_NORMAL_MAX)
				sync_mi_disp_hbm(v, cur_hw, 0);
		}
		return rc;
	}

	uint32_t pre_doze_hw_bl = 0u;
	int has_pre_doze_bl = 0;
	int zeroed_bl_before_suspend = 0;
	uint32_t pre_doze_bl_mode = DIJUN_DOZE_BL_NORMAL;
	int reset_doze_before_suspend = 0;
	/*
	 * AOD-BUG-02 fix: ONLY zero panel0-backlight and reset doze_brightness=0 when
	 * AOD is DISABLED (!aod_on). When aod_on == 1, DOZE_SUSPEND keeps the DDIC
	 * latched in LBM(2)/HBM(1) 1Hz GRAM self-refresh without touching backlight!
	 */
	if (!active && !v->is_external && !aod_on) {
		has_pre_doze_bl = (read_hw_backlight_raw(&pre_doze_hw_bl) == 0);
		if (!has_pre_doze_bl || pre_doze_hw_bl > 0u) {
			(void)write_hw_backlight(0u);
			zeroed_bl_before_suspend = 1;
		}
		if (v->aod_doze_bl_mode != DIJUN_DOZE_BL_NORMAL) {
			pre_doze_bl_mode = v->aod_doze_bl_mode;
			(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
			reset_doze_before_suspend = 1;
		}
	}
	if (v->vblank_gate_cb != NULL)
		v->vblank_gate_cb(v->vblank_gate_user, 1, active ? 1 : 0);
	{
		uint32_t doze_commit_flags = is_live_doze_flip ? 0u : DRM_MODE_ATOMIC_ALLOW_MODESET;
		rc = request_commit(v, &req, doze_commit_flags,
			target_mode == DPU_POWER_MODE_DOZE ? "power-doze" : "power-doze-suspend");
	}
	if (rc == 0) {
		uint32_t prev_hw_mode = v->hw_mode;
		uint32_t pi;

		v->power_mode = target_mode;
		v->powered_on = active ? 1 : 0;
		v->pre_on_active = 0u;
		v->pre_on_bl_fallback_applied = 0u;
		v->early_pre_on_active = 0u;
		v->early_pre_on_speculative = 0u;
		v->early_pre_on_from_aod = 0u;
		v->early_pre_on_prev_power_mode = 0u;
		v->early_pre_on_deadline_ms = 0ULL;
		v->wake_bl_gate_armed = 0u;
		v->wake_bl_gate_commits_left = 0u;
		v->wake_bl_gate_deadline_ms = 0ULL;
		v->has_pending_mode = 0;
		v->hw_mode = doze_mode_id;
		v->hw_mode_blob = doze_blob;
		v->mode_blob = doze_blob;
		if (!v->is_external)
			phaseb_clear_active_fields(v);
		if (target_mode == DPU_POWER_MODE_DOZE) {
			v->aod_doze_entries++;
			if (doze_mode_id != prev_hw_mode)
				v->aod_doze_30hz_switches++;
			if (active && aod_on && aod_fb != 0u)
				v->aod_gram_flushes++;
		} else {
			v->aod_doze_suspend_entries++;
			if (!v->is_external)
				v->mi_disp_flat_mode_known = 0;
		}
		if (active) {
			int32_t aod_rch = doze_aod_rch;

			if (v->active_client_fb != 0u) {
				rmfb_transient_safe(v, v->active_client_fb);
				v->active_client_fb = 0u;
			}
			for (pi = 0u; pi < v->hw_plane_count; pi++) {
				uint32_t oldp = v->hw_planes[pi].active_fb_id;
				if (oldp != 0u && oldp != aod_fb)
					rmfb_transient_safe(v, oldp);
				destroy_plane_prepq_blobs(v, &v->hw_planes[pi]);
				v->hw_planes[pi].active_fb_id = (pi == 0u) ? aod_fb : 0u;
				v->hw_planes[pi].active_rch_id = (pi == 0u) ? aod_rch : -1;
			}
			v->last_commit_was_layers = 0;
			v->last_layer_count = 0u;
			v->last_client_rch_id = aod_rch;
			v->active_rch_mask = (aod_rch >= 0 && aod_rch < (int32_t)DIJUN_RCH_COUNT) ?
				(uint16_t)(1u << (uint32_t)aod_rch) : 0u;
			cross_crtc_commit_reserved(v, v->crtc_id, doze_token, v->active_rch_mask);
		} else {
			if (doze_token != 0ull)
				cross_crtc_abort_reserved(v, v->crtc_id, doze_token);
			if (v->active_client_fb != 0u) {
				rmfb_transient_safe(v, v->active_client_fb);
				v->active_client_fb = 0u;
			}
			for (pi = 0u; pi < v->hw_plane_count; pi++) {
				if (v->hw_planes[pi].active_fb_id != 0u) {
					rmfb_transient_safe(v, v->hw_planes[pi].active_fb_id);
					v->hw_planes[pi].active_fb_id = 0u;
				}
				v->hw_planes[pi].active_rch_id = -1;
				destroy_plane_prepq_blobs(v, &v->hw_planes[pi]);
			}
			v->last_commit_was_layers = 0;
			v->last_layer_count = 0u;
			v->active_rch_mask = 0u;
			cross_crtc_clear_slot(v, v->crtc_id);
		}
		if (!active)
			vote_xring_bandwidth(v, 0u, 0u, 0u, 0);
		if (aod_on) {
			uint32_t doze_bl = (v->aod_pref_doze_bl_mode == DIJUN_DOZE_BL_LBM) ?
				DIJUN_DOZE_BL_LBM : DIJUN_DOZE_BL_HBM;

			raw_now = dijun_sys_now_ms();
			v->aod_active = 1u;
			v->aod_hw_gram_mode = (target_mode == DPU_POWER_MODE_DOZE_SUSPEND) ? 1u : 0u;
			v->aod_timed_out = 0u;
			v->aod_max_dwell_ms = (v->aod_max_dwell_ms >= DIJUN_AOD_MIN_DWELL_MS &&
				v->aod_max_dwell_ms <= DIJUN_AOD_MAX_DWELL_MS) ?
				v->aod_max_dwell_ms : DIJUN_AOD_MAX_DWELL_MS;
			v->aod_max_hw_bl = (v->aod_max_hw_bl > 0u &&
				v->aod_max_hw_bl <= DIJUN_AOD_MAX_HW_BL) ?
				v->aod_max_hw_bl : DIJUN_AOD_MAX_HW_BL;
			if (v->aod_enter_ms == 0ull) {
				v->aod_enter_ms = raw_now > 0 ? (uint64_t)(uint32_t)raw_now : 0ull;
				v->aod_last_shift_ms = v->aod_enter_ms;
			}
			if (target_mode == DPU_POWER_MODE_DOZE && !v->is_external) {
				int bl_rc = 0;

				/* b000026-T1 P0-2: Skip redundant doze_brightness + fullscreen_aod_status sysfs
				 * roundtrip ONLY when prior latch succeeded (aod_doze_bl_latched==1 &&
				 * aod_last_doze_bl_rc==0 && mode matches). Any prior failure MUST retry! */
				if (!(preserve_live && v->aod_doze_bl_latched &&
				      v->aod_doze_bl_mode == doze_bl &&
				      v->aod_last_doze_bl_rc == 0)) {
					/* AOD-BUG-02 & BUG-GFX-10/11: Write mi_disp doze_brightness (LBM=2/HBM=1);
					 * if write fails (-EACCES/-ENOENT), retry once and fall back to active 30Hz
					 * capped low-nit backlight instead of blindly dropping CRTC_ACTIVE=0! */
					bl_rc = write_mi_doze_brightness(v, doze_bl);
					if (bl_rc != 0) {
						aod_sleep_us_bounded(2000u);
						bl_rc = write_mi_doze_brightness(v, doze_bl);
					}
					v->aod_last_doze_bl_rc = bl_rc;
					if (bl_rc == 0) {
						v->aod_doze_bl_latched = 1u;
					} else {
						v->aod_doze_bl_latched = 0u;
						v->aod_hw_gram_mode = 0u;
						aod_enforce_backlight_safe(v, 1);
						vdi_log("aod-doze doze_bl_err=%d fallback=active-30hz-low-bl max_hw=%u",
							bl_rc, v->aod_max_hw_bl);
					}
				}
			}
			vdi_log("aod-%s ok hz=%u doze_bl=%u gram=%u opr_ppm=%u max_dwell_ms=%u",
				target_mode == DPU_POWER_MODE_DOZE ? "doze" : "doze-suspend",
				doze_hz, v->aod_doze_bl_mode, v->aod_hw_gram_mode,
				v->aod_last_opr_ppm, v->aod_max_dwell_ms);
			write_native_aod_status_snap(v);
		} else {
			v->aod_active = 0u;
			v->aod_hw_gram_mode = 0u;
			v->aod_shift_x = 0;
			v->aod_shift_y = 0;
			if (active) {
				if (!v->is_external)
					(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				aod_enforce_backlight_safe(v, 0);
			} else if (!v->is_external) {
				verify_post_off_backlight_zero(v, 0, 0);
			}
		}
	} else {
		if (doze_token != 0ull)
			cross_crtc_abort_reserved(v, v->crtc_id, doze_token);
		if (!v->is_external) {
			if (!active) {
				if (reset_doze_before_suspend)
					(void)write_mi_doze_brightness(v, pre_doze_bl_mode);
				if (zeroed_bl_before_suspend && has_pre_doze_bl && pre_doze_hw_bl > 0u)
					(void)write_hw_backlight(pre_doze_hw_bl);
			}
			if (had_hbm && v->powered_on && v->power_mode == DPU_POWER_MODE_ON) {
				uint32_t cur_hw = has_pre_doze_bl ? pre_doze_hw_bl : 0u;
				if ((has_pre_doze_bl || read_hw_backlight_raw(&cur_hw) == 0) &&
				    cur_hw > DIJUN_BL_NORMAL_MAX)
					sync_mi_disp_hbm(v, cur_hw, 0);
			}
		}
	}
	if (v->vblank_gate_cb != NULL)
		v->vblank_gate_cb(v->vblank_gate_user, 0, v->powered_on);
	return rc;
}

static int commit_power_mode_doze(struct dijun_vdi *v, uint32_t target_mode, int active)
{
	return commit_power_mode_doze_ex(v, target_mode, active, 0);
}

static int enter_hw_aod_gram_ex(struct dijun_vdi *v, int preserve_live, int keep_live_doze)
{
	uint32_t settle_us;
	int rc;

	if (v == NULL || v->is_external)
		return -EINVAL;
	if (!aod_is_enabled_internal(v, preserve_live ? 0 : 1) || v->aod_force_off ||
	    v->aod_pocket_occluded || v->aod_timed_out) {
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 500u,
			"aod-gram-skip en=%u foff=%u pock=%u tout=%u nat=%u tap=%u",
			(unsigned)v->aod_enabled, (unsigned)v->aod_force_off,
			(unsigned)v->aod_pocket_occluded, (unsigned)v->aod_timed_out,
			(unsigned)v->native_aod_frame_active, (unsigned)v->aod_tap_session);
		v->aod_active = 0u;
		v->aod_hw_gram_mode = 0u;
		v->aod_doze_bl_latched = 0u;
		v->aod_tap_session = 0u;
		v->aod_shift_x = 0;
		v->aod_shift_y = 0;
		return dijun_vdi_power_off(v);
	}
	/* b000026-T1 P0-2: Do NOT clobber v->aod_last_doze_bl_rc on preserve_live!
	 * Preserve prior failure status so commit_power_mode_doze_ex retries doze_brightness. */
	if (!preserve_live) {
		v->aod_last_doze_bl_rc = 0;
		v->aod_doze_bl_latched = 0u;
	}
	/* Step 1-2: DOZE(1, 30Hz) + single-plane pure-black aod_fb_id + doze_brightness (LBM=2/HBM=1) */
	rc = commit_power_mode_doze_ex(v, DPU_POWER_MODE_DOZE, 1, preserve_live);
	if (rc != 0 || v->power_mode != DPU_POWER_MODE_DOZE) {
		if (rc != 0) {
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 200u,
				"aod-gram-err stage=doze rc=%d pm=%u", rc, (unsigned)v->power_mode);
		}
		return rc;
	}
	if (v->aod_last_doze_bl_rc != 0) {
		/* BUG-GFX-11: Never turn off CRTC_ACTIVE=0 when doze_brightness failed to latch! */
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 200u,
			"aod-gram-err stage=doze-bl rc=%d pm=%u",
			v->aod_last_doze_bl_rc, (unsigned)v->power_mode);
		v->aod_hw_gram_mode = 0u;
		return 0;
	}
	/* b000026-T1 P0-2: Live native AOD minute refresh stays in command-mode DOZE (CRTC_ACTIVE=1)
	 * with DDIC latched in 1Hz GRAM HBM/LBM and DDR BW released to 0. Subsequent minute ticks
	 * commit with flags=0 (ZERO ALLOW_MODESET, ZERO active_changed, ZERO dsi_encoder.c:326
	 * read_wp_info, ZERO 34ms bounce). Kernel dpu_pm_suspend (dpu_drv.c:1107) natively
	 * transitions DOZE -> DOZE_SUSPEND during AP deep sleep and restores DOZE on resume. */
	if (keep_live_doze && v->native_aod_last_used) {
		vote_xring_bandwidth(v, 0u, 0u, 0u, 0);
		v->aod_hw_gram_mode = 1u;
		write_native_aod_status_snap(v);
		return 0;
	}
	/* Step 3: Wait so o2s DDIC latches GRAM frame before DOZE_SUSPEND */
	settle_us = v->aod_settle_us > 0u ? v->aod_settle_us :
		(v->settle_ms == 0u ? 1000u :
		 (preserve_live ? DIJUN_AOD_LIVE_REFRESH_SETTLE_US : DIJUN_AOD_DEFAULT_SETTLE_US));
	if (aod_sleep_us_interruptible(v, settle_us)) {
		vdi_log("aod-gram-enter yield-urgent-wake skip-doze-suspend");
		return 0;
	}
	/* Step 4: DOZE_SUSPEND(2, CRTC_ACTIVE=0, planes=0, DDR BW=0), keeping DDIC 1Hz GRAM self-refresh */
	return commit_power_mode_doze_ex(v, DPU_POWER_MODE_DOZE_SUSPEND, 0, 1);
}

static int enter_hw_aod_gram_internal(struct dijun_vdi *v, int preserve_live)
{
	return enter_hw_aod_gram_ex(v, preserve_live, 0);
}

int dijun_vdi_enter_hw_aod_gram(struct dijun_vdi *v)
{
	int preserve_live;

	if (v == NULL || v->is_external)
		return -EINVAL;
	preserve_live = (v->aod_active &&
		(v->power_mode == DPU_POWER_MODE_DOZE ||
		 v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND)) ? 1 : 0;
	return enter_hw_aod_gram_internal(v, preserve_live);
}

#define DIJUN_FP_ANIM_MAX_DURATION_MS 3000u

void dijun_vdi_fp_anim_set_paths(struct dijun_vdi *v, const char *root_dir,
	const char *theme_override)
{
	if (v == NULL)
		return;
	if (root_dir != NULL && root_dir[0] != '\0')
		(void)snprintf(v->fp_anim_root_override, sizeof(v->fp_anim_root_override), "%s", root_dir);
	else
		v->fp_anim_root_override[0] = '\0';
	if (theme_override != NULL && theme_override[0] != '\0')
		(void)snprintf(v->fp_anim_theme_override, sizeof(v->fp_anim_theme_override), "%s", theme_override);
	else
		v->fp_anim_theme_override[0] = '\0';
	dijun_aod_fp_anim_release(&v->fp_anim_cache);
}

void dijun_vdi_fp_anim_set_screen_off_override(struct dijun_vdi *v, int override_mode)
{
	if (v == NULL)
		return;
	if (override_mode < 0 || override_mode > 2)
		override_mode = 0;
	v->fp_anim_screen_off_override = (int8_t)override_mode;
}

/* R10-FOD-Display: Ultrasonic FOD (oled_hbm_spot == 0) requires zero optical backlight
 * under pure black screen-off (OFF -> DOZE). Default OFF (skip blocking Suspend->Doze
 * modeset under state.lock); configurable via screen_off_fp_anim=1 in aod.conf or test override. */
int dijun_vdi_fp_anim_screen_off_enabled(const struct dijun_vdi *v)
{
	int fd;
	struct aod_conf_parse_state st;
	int saw_bytes = 0;
	int prc;

	if (v == NULL)
		return 0;
	if (v->fp_anim_screen_off_override == 1)
		return 0;
	if (v->fp_anim_screen_off_override == 2)
		return 1;
	fd = dijun_sys_open_ro(DIJUN_AOD_CONF_PATH);
	if (fd < 0)
		return 0;
	memset(&st, 0, sizeof(st));
	st.max_hw = DIJUN_AOD_MAX_HW_BL;
	st.max_dwell = DIJUN_AOD_MAX_DWELL_MS;
	st.pref_doze = DIJUN_DOZE_BL_HBM;
	prc = aod_stream_parse_fd(fd, &saw_bytes, aod_conf_line_cb, &st);
	(void)dijun_sys_close(fd);
	if (prc < 0 || !saw_bytes)
		return 0;
	return st.screen_off_fp_anim ? 1 : 0;
}

/* R11-FOD-Display: Ultrasonic FOD (oled_hbm_spot == 0) needs zero optical illumination in
 * BOTH pure black screen-off (OFF) and AOD GRAM suspend (DOZE_SUSPEND). Skip blocking
 * Suspend->Doze fp-anim modeset by default unless explicitly opted in via aod.conf
 * screen_off_fp_anim=1 or override==2. Normal AOD display & non-FP wakes are untouched. */
static int dijun_vdi_fp_anim_is_ultrasonic_skip_state(const struct dijun_vdi *v)
{
	if (v == NULL)
		return 0;
	if (!v->aod_active && !v->powered_on && v->power_mode == DPU_POWER_MODE_OFF)
		return 1;
	if (v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND)
		return 1;
	return 0;
}

int dijun_vdi_fp_anim_would_start_locked(const struct dijun_vdi *v)
{
	if (v == NULL || v->is_external)
		return 0;
	if (is_urgent_wake_pending(v))
		return 0;
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && !v->aod_active)
		return 0;
	if (is_oled_blank_locked() || v->aod_force_off || v->aod_pocket_occluded)
		return 0;
	if (dijun_vdi_fp_anim_is_ultrasonic_skip_state(v) &&
	    !dijun_vdi_fp_anim_screen_off_enabled(v))
		return 0;
	return 1;
}

void dijun_vdi_fp_anim_get_paths_locked(const struct dijun_vdi *v,
	char *root_out, size_t root_cap, char *theme_out, size_t theme_cap)
{
	const char *root = DIJUN_AOD_FP_THEMES_DEFAULT_ROOT;
	const char *theme = "";

	if (v != NULL) {
		if (v->fp_anim_root_override[0] != '\0')
			root = v->fp_anim_root_override;
		if (v->fp_anim_theme_override[0] != '\0')
			theme = v->fp_anim_theme_override;
	}
	if (root_out != NULL && root_cap > 0u)
		(void)snprintf(root_out, root_cap, "%s", root);
	if (theme_out != NULL && theme_cap > 0u)
		(void)snprintf(theme_out, theme_cap, "%s", theme);
}

static int commit_fp_anim_frame_internal(struct dijun_vdi *v, uint32_t frame_idx)
{
	struct dijun_vdi_atomic_req req;
	uint32_t mode_id;
	uint32_t mode_blob = 0u;
	uint32_t aod_fb = 0u;
	uint32_t target_power_mode;
	uint32_t hz = 30u;
	int include_aod_base;
	int need_modeset;
	int rc;
	uint64_t step_start_ms = 0ull;

	if (v == NULL || v->is_external)
		return -EINVAL;
	if (is_urgent_wake_pending(v)) {
		v->post_off_preempt_yields++;
		v->fp_anim_urgent_abort_count++;
		vdi_log("fp-anim commit -> yield-urgent-wake entry");
		return -ECANCELED;
	}
	if (is_oled_blank_locked() || v->aod_force_off || v->aod_pocket_occluded)
		return -EACCES;
	{
		int raw_start = dijun_sys_now_ms();
		step_start_ms = raw_start > 0 ? (uint64_t)(uint32_t)raw_start : 0ull;
	}
	rc = dijun_vdi_init(v);
	if (rc != 0)
		return rc;
	if (!v->handoff_done) {
		rc = dijun_vdi_power_on_ex(v, 1);
		if (rc != 0)
			return rc;
	}
	if (!v->fp_anim_cache.loaded || v->fp_anim_cache.frame_count == 0u) {
		const char *root = v->fp_anim_root_override[0] != '\0' ?
			v->fp_anim_root_override : DIJUN_AOD_FP_THEMES_DEFAULT_ROOT;
		const char *theme = v->fp_anim_theme_override[0] != '\0' ?
			v->fp_anim_theme_override : NULL;

		rc = dijun_aod_fp_anim_load(&v->fp_anim_cache, root, theme);
		if (rc != 0 || v->fp_anim_cache.frame_count == 0u) {
			vdi_log("fp-anim load failed root=%s rc=%d", root, rc);
			return rc != 0 ? rc : -ENOENT;
		}
		if (is_urgent_wake_pending(v)) {
			v->post_off_preempt_yields++;
			v->fp_anim_urgent_abort_count++;
			vdi_log("fp-anim commit -> yield-urgent-wake post-load");
			return -ECANCELED;
		}
	}

	frame_idx = frame_idx % v->fp_anim_cache.frame_count;
	include_aod_base = (v->aod_active || v->fp_anim_restore_aod_on_stop) ? 1 : 0;
	{
		uint32_t prev_aod_front_idx = v->aod_front_idx;

		rc = ensure_aod_rendered_fb_ex(v, include_aod_base, 1, frame_idx, &aod_fb);
		if (rc == -ECANCELED || is_urgent_wake_pending(v)) {
			v->aod_front_idx = prev_aod_front_idx;
			v->post_off_preempt_yields++;
			v->fp_anim_urgent_abort_count++;
			vdi_log("fp-anim commit -> yield-urgent-wake post-render");
			return -ECANCELED;
		}
		if (rc != 0 || aod_fb == 0u) {
			v->aod_front_idx = prev_aod_front_idx;
			return rc != 0 ? rc : -EIO;
		}

		target_power_mode = (v->power_mode == DPU_POWER_MODE_ON && v->pre_on_active) ?
			DPU_POWER_MODE_ON : DPU_POWER_MODE_DOZE;
		mode_id = (target_power_mode == DPU_POWER_MODE_ON && v->hw_mode < v->mode_count) ?
			v->hw_mode : dijun_vdi_pick_doze_mode_id(v);
		if (mode_id < v->mode_count && v->modes[mode_id].refresh > 0u)
			hz = v->modes[mode_id].refresh;
		rc = ensure_mode_blob_for_id(v, mode_id, &mode_blob);
		if (rc != 0 || mode_blob == 0u) {
			v->aod_front_idx = prev_aod_front_idx;
			return rc != 0 ? rc : -EINVAL;
		}

		need_modeset = (!v->powered_on || v->power_mode == DPU_POWER_MODE_OFF ||
			v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND ||
			v->power_mode != target_power_mode ||
			v->hw_mode_blob != mode_blob) ? 1 : 0;
		if (is_urgent_wake_pending(v)) {
			v->aod_front_idx = prev_aod_front_idx;
			v->post_off_preempt_yields++;
			v->fp_anim_urgent_abort_count++;
			vdi_log("fp-anim commit -> yield-urgent-wake pre-reserve");
			return -ECANCELED;
		}
		vote_xring_bandwidth(v, v->fb_width, v->fb_height, hz, 1);

		{
			int32_t fp_aod_rch = -1;
			uint64_t fp_token = 0ull;

			rc = cross_crtc_pick_single_and_reserve(v, v->crtc_id, pick_aod_plane_rch(v),
				v->has_cmdlist_rch_pool ? 0 : 1, 0, 0,
				(int32_t)v->fb_width, (int32_t)v->fb_height,
				(int32_t)v->fb_width, (int32_t)v->fb_height, &fp_aod_rch, &fp_token);
			if (rc != 0) {
				v->aod_front_idx = prev_aod_front_idx;
				return rc;
			}

			memset(&req, 0, sizeof(req));
			rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, 1u);
			if (rc == 0)
				rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop, mode_blob);
			if (rc == 0)
				rc = add_xring_crtc_props_ex(v, &req, v->fb_width, v->fb_height, 1u,
					target_power_mode == DPU_POWER_MODE_DOZE ? 1 : 0, 0);
			if (rc == 0)
				rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
			if (rc == 0 && v->conn_power_mode_prop != 0u)
				rc = request_add(v, &req, v->connector_id, v->conn_power_mode_prop,
					target_power_mode);
			if (rc == 0)
				rc = attach_single_aod_plane_for_doze(v, &req, aod_fb, fp_aod_rch);
			if (rc != 0) {
				cross_crtc_abort_reserved(v, v->crtc_id, fp_token);
				v->aod_front_idx = prev_aod_front_idx;
				return rc;
			}
			if (is_urgent_wake_pending(v)) {
				cross_crtc_abort_reserved(v, v->crtc_id, fp_token);
				v->aod_front_idx = prev_aod_front_idx;
				v->post_off_preempt_yields++;
				v->fp_anim_urgent_abort_count++;
				vdi_log("fp-anim commit -> yield-urgent-wake pre-ioctl");
				return -ECANCELED;
			}

			if (need_modeset && v->vblank_gate_cb != NULL)
				v->vblank_gate_cb(v->vblank_gate_user, 1, 1);
			if (need_modeset) {
				rc = request_commit(v, &req, DRM_MODE_ATOMIC_ALLOW_MODESET, "fp-anim");
			} else {
				/* R10-FOD-Display: Non-blocking flip for in-DOZE fp-anim frames so state.lock
				 * is never held across a 33ms VSync wait while PRE_ON/ON may arrive. */
				rc = request_commit(v, &req, DRM_MODE_ATOMIC_NONBLOCK, "fp-anim");
				if (rc == -EINVAL) {
					if (is_urgent_wake_pending(v)) {
						cross_crtc_abort_reserved(v, v->crtc_id, fp_token);
						v->aod_front_idx = prev_aod_front_idx;
						v->post_off_preempt_yields++;
						v->fp_anim_urgent_abort_count++;
						vdi_log("fp-anim commit -> yield-urgent-wake post-nonblock-einval");
						return -ECANCELED;
					}
					rc = request_commit(v, &req, 0u, "fp-anim");
				} else if (rc == -EBUSY) {
					int raw_now = dijun_sys_now_ms();
					cross_crtc_abort_reserved(v, v->crtc_id, fp_token);
					/* Keep aod_front_idx on the live scanout buffer so the next
					 * frame never overwrites hardware scanout, and advance step
					 * timestamps so LTPO waits for the next frame slot cleanly. */
					v->aod_front_idx = prev_aod_front_idx;
					v->fp_anim_step_start_ms = step_start_ms;
					v->fp_anim_last_step_ms = raw_now > 0 ? (uint64_t)(uint32_t)raw_now : 0ull;
					return 0;
				}
			}
			if (need_modeset && v->vblank_gate_cb != NULL)
				v->vblank_gate_cb(v->vblank_gate_user, 0, rc == 0 ? 1 : v->powered_on);
			if (rc != 0) {
				cross_crtc_abort_reserved(v, v->crtc_id, fp_token);
				v->aod_front_idx = prev_aod_front_idx;
				return rc;
			}

			{
				uint32_t pi;

				if (v->active_client_fb != 0u) {
					rmfb_transient_safe(v, v->active_client_fb);
					v->active_client_fb = 0u;
				}
				for (pi = 0u; pi < v->hw_plane_count; pi++) {
					uint32_t oldp = v->hw_planes[pi].active_fb_id;
					if (oldp != 0u && oldp != aod_fb)
						rmfb_transient_safe(v, oldp);
					destroy_plane_prepq_blobs(v, &v->hw_planes[pi]);
					v->hw_planes[pi].active_fb_id = (pi == 0u) ? aod_fb : 0u;
					v->hw_planes[pi].active_rch_id = (pi == 0u) ? fp_aod_rch : -1;
				}
				v->last_commit_was_layers = 0;
				v->last_layer_count = 0u;
				v->last_client_rch_id = fp_aod_rch;
				v->active_rch_mask = (fp_aod_rch >= 0 && fp_aod_rch < (int32_t)DIJUN_RCH_COUNT) ?
					(uint16_t)(1u << (uint32_t)fp_aod_rch) : 0u;
				cross_crtc_commit_reserved(v, v->crtc_id, fp_token, v->active_rch_mask);
			}
		}
	}
	v->powered_on = 1;
	v->power_mode = target_power_mode;
	if (target_power_mode == DPU_POWER_MODE_DOZE)
		v->aod_hw_gram_mode = 0u;
	v->hw_mode = mode_id;
	v->hw_mode_blob = mode_blob;
	v->mode_blob = mode_blob;
	v->fp_anim_cur_frame = frame_idx;
	v->fp_anim_frames_committed++;
	v->fp_anim_step_start_ms = step_start_ms;
	{
		int raw_now = dijun_sys_now_ms();
		v->fp_anim_last_step_ms = raw_now > 0 ? (uint64_t)(uint32_t)raw_now : 0ull;
	}
	if (!is_oled_blank_locked() && !is_urgent_wake_pending(v)) {
		if (target_power_mode == DPU_POWER_MODE_DOZE) {
			if (!v->fp_anim_boosted_hbm && v->aod_doze_bl_mode != DIJUN_DOZE_BL_HBM) {
				/* R4P8-D1: Elevate both NORMAL(0) AND AOD LBM(2, dbv=35 ~1.5 nit)
				 * to DOZE HBM (300 <= 327) so fingerprint ripple is clearly visible
				 * while preserving oled_hbm_spot==0 and preventing >327 self-cancel. */
				uint32_t cur_hw = 0u;
				uint32_t hbm_floor = (v->aod_max_hw_bl > 0u &&
					v->aod_max_hw_bl < DIJUN_PRE_ON_ANIM_HW_BL) ?
					v->aod_max_hw_bl : DIJUN_PRE_ON_ANIM_HW_BL;
				int hbm_rc = write_mi_doze_brightness(v, DIJUN_DOZE_BL_HBM);

				if (hbm_rc != 0 ||
				    read_hw_backlight_raw(&cur_hw) != 0 ||
				    cur_hw < hbm_floor || cur_hw > DIJUN_AOD_MAX_HW_BL) {
					(void)write_hw_backlight(hbm_floor);
				}
				v->fp_anim_boosted_hbm = 1u;
				v->fp_anim_hbm_boost_count++;
			} else if (frame_idx == 0u && !v->fp_anim_active) {
				uint32_t cur_hw = 0u;
				uint32_t hbm_floor = (v->aod_max_hw_bl > 0u &&
					v->aod_max_hw_bl < DIJUN_PRE_ON_ANIM_HW_BL) ?
					v->aod_max_hw_bl : DIJUN_PRE_ON_ANIM_HW_BL;

				if (read_hw_backlight_raw(&cur_hw) != 0 ||
				    cur_hw < hbm_floor || cur_hw > DIJUN_AOD_MAX_HW_BL) {
					(void)write_hw_backlight(hbm_floor);
				}
			}
		} else {
			uint32_t cur_hw = 0u;

			if (read_hw_backlight_raw(&cur_hw) != 0 || cur_hw == 0u)
				(void)write_hw_backlight(DIJUN_PRE_ON_ANIM_HW_BL);
		}
	}
	return 0;
}

int dijun_vdi_fp_anim_start(struct dijun_vdi *v)
{
	int rc;
	int raw_now;

	if (v == NULL || v->is_external)
		return -EINVAL;
	if (is_urgent_wake_pending(v)) {
		v->post_off_preempt_yields++;
		v->fp_anim_urgent_abort_count++;
		vdi_log("fp-anim start -> yield-urgent-wake");
		return 0;
	}
	/* Normal ON and PRE_ON wake handoff are owned by framework; only run during OFF/AOD */
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && !v->aod_active)
		return 0;
	if (is_oled_blank_locked() || v->aod_force_off || v->aod_pocket_occluded)
		return 0;
	/* R10/R11-FOD-Display: Ultrasonic FOD (hbm_spot == 0) needs zero display illumination in
	 * pure black screen-off (OFF) and AOD GRAM suspend (DOZE_SUSPEND). Skip blocking
	 * Suspend->Doze fp-anim modeset by default unless explicitly opted in via aod.conf
	 * screen_off_fp_anim=1 (or override==2). */
	if (dijun_vdi_fp_anim_is_ultrasonic_skip_state(v) &&
	    !dijun_vdi_fp_anim_screen_off_enabled(v)) {
		v->fp_anim_screen_off_skip_count++;
		vdi_log("fp-anim start -> skip-ultrasonic-screen-off pm=%u hbm_spot=%u skips=%u",
			(unsigned)v->power_mode, (unsigned)DIJUN_AOD_FP_OLED_HBM_SPOT,
			v->fp_anim_screen_off_skip_count);
		return 0;
	}

	if (!v->fp_anim_active) {
		v->fp_anim_restore_aod_on_stop = (v->aod_active ||
			v->power_mode == DPU_POWER_MODE_DOZE ||
			v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) ? 1u : 0u;
		v->fp_anim_restore_off_on_stop = (!v->fp_anim_restore_aod_on_stop &&
			!v->powered_on && v->power_mode == DPU_POWER_MODE_OFF) ? 1u : 0u;
		if (v->fp_anim_restore_aod_on_stop) {
			uint32_t prev_bl = v->aod_doze_bl_mode;
			if (prev_bl != DIJUN_DOZE_BL_HBM && prev_bl != DIJUN_DOZE_BL_LBM)
				prev_bl = (v->aod_pref_doze_bl_mode == DIJUN_DOZE_BL_LBM) ?
					DIJUN_DOZE_BL_LBM : DIJUN_DOZE_BL_HBM;
			v->fp_anim_saved_doze_bl_valid = 1u;
			v->fp_anim_saved_doze_bl_mode = (uint8_t)prev_bl;
		} else {
			v->fp_anim_saved_doze_bl_valid = 0u;
			v->fp_anim_saved_doze_bl_mode = (uint8_t)DIJUN_DOZE_BL_NORMAL;
		}
		v->fp_anim_boosted_hbm = 0u;
		v->fp_anim_base_valid[0] = 0u;
		v->fp_anim_base_valid[1] = 0u;
		v->fp_anim_dirty_valid[0] = 0u;
		v->fp_anim_dirty_valid[1] = 0u;
		raw_now = dijun_sys_now_ms();
		v->fp_anim_start_ms = raw_now > 0 ? (uint64_t)(uint32_t)raw_now : 0ull;
	}
	rc = commit_fp_anim_frame_internal(v, 0u);
	if (rc != 0) {
		v->fp_anim_active = 0u;
		v->fp_anim_restore_aod_on_stop = 0u;
		v->fp_anim_restore_off_on_stop = 0u;
		v->fp_anim_saved_doze_bl_valid = 0u;
		v->fp_anim_boosted_hbm = 0u;
		dijun_aod_fp_anim_release(&v->fp_anim_cache);
		if (rc == -ECANCELED)
			return 0;
		return rc;
	}
	v->fp_anim_active = 1u;
	v->fp_anim_start_count++;
	vdi_log("fp-anim start theme=%s frames=%u center=(%d,%d) hbm_spot=%u doze_bl=%u saved_bl=%u restore_aod=%u restore_off=%u",
		v->fp_anim_cache.resolved_theme,
		v->fp_anim_cache.frame_count,
		v->fp_anim_last_stats.center_x,
		v->fp_anim_last_stats.center_y,
		v->fp_anim_last_stats.oled_hbm_spot,
		v->aod_doze_bl_mode,
		(unsigned)v->fp_anim_saved_doze_bl_mode,
		(unsigned)v->fp_anim_restore_aod_on_stop,
		(unsigned)v->fp_anim_restore_off_on_stop);
	return 0;
}

int dijun_vdi_fp_anim_step(struct dijun_vdi *v)
{
	int raw_now;
	uint64_t now_ms;
	uint32_t next_frame;
	int rc;

	if (v == NULL || v->is_external || !v->fp_anim_active)
		return 0;
	if (is_urgent_wake_pending(v)) {
		v->post_off_preempt_yields++;
		v->fp_anim_urgent_abort_count++;
		vdi_log("fp-anim step -> yield-urgent-wake preempt-stop");
		return dijun_vdi_fp_anim_stop(v, 0);
	}
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && !v->aod_active)
		return dijun_vdi_fp_anim_stop(v, 0);
	if (is_oled_blank_locked() || v->aod_force_off || v->aod_pocket_occluded)
		return dijun_vdi_fp_anim_stop(v, 1);
	if (v->fp_anim_cache.frame_count == 0u)
		return dijun_vdi_fp_anim_stop(v, 1);
	raw_now = dijun_sys_now_ms();
	now_ms = raw_now > 0 ? (uint64_t)(uint32_t)raw_now : 0ull;
	if (v->fp_anim_start_ms > 0ull && now_ms > v->fp_anim_start_ms &&
	    (now_ms - v->fp_anim_start_ms) >= (uint64_t)DIJUN_FP_ANIM_MAX_DURATION_MS) {
		vdi_log("fp-anim safety-timeout ms=%llu -> stop",
			(unsigned long long)(now_ms - v->fp_anim_start_ms));
		return dijun_vdi_fp_anim_stop(v, 1);
	}
	next_frame = (v->fp_anim_cur_frame + 1u) % v->fp_anim_cache.frame_count;
	rc = commit_fp_anim_frame_internal(v, next_frame);
	if (rc == -ECANCELED)
		return dijun_vdi_fp_anim_stop(v, 0);
	return rc;
}

int dijun_vdi_fp_anim_stop(struct dijun_vdi *v, int restore_prev_state)
{
	uint8_t was_active;
	uint8_t want_aod;
	uint8_t want_off;
	uint8_t saved_bl_valid;
	uint8_t saved_bl_mode;
	uint8_t was_boosted;

	if (v == NULL)
		return 0;
	was_active = v->fp_anim_active;
	want_aod = v->fp_anim_restore_aod_on_stop;
	want_off = v->fp_anim_restore_off_on_stop;
	saved_bl_valid = v->fp_anim_saved_doze_bl_valid;
	saved_bl_mode = v->fp_anim_saved_doze_bl_mode;
	was_boosted = v->fp_anim_boosted_hbm;
	v->fp_anim_active = 0u;
	v->fp_anim_restore_aod_on_stop = 0u;
	v->fp_anim_restore_off_on_stop = 0u;
	v->fp_anim_saved_doze_bl_valid = 0u;
	v->fp_anim_saved_doze_bl_mode = (uint8_t)DIJUN_DOZE_BL_NORMAL;
	v->fp_anim_boosted_hbm = 0u;
	v->fp_anim_cur_frame = 0u;
	v->fp_anim_start_ms = 0ull;
	v->fp_anim_step_start_ms = 0ull;
	v->fp_anim_last_step_ms = 0ull;
	v->fp_anim_base_valid[0] = 0u;
	v->fp_anim_base_valid[1] = 0u;
	v->fp_anim_dirty_valid[0] = 0u;
	v->fp_anim_dirty_valid[1] = 0u;
	dijun_aod_fp_anim_release(&v->fp_anim_cache);
	if (!is_urgent_wake_pending(v))
		unmap_aod_fp_slots(v);
	if (!was_active)
		return 0;
	v->fp_anim_stop_count++;
	if (!restore_prev_state || v->is_external)
		return 0;
	if (is_urgent_wake_pending(v) && !is_oled_blank_locked() &&
	    !v->aod_force_off && !is_unattended_mode_active()) {
		v->post_off_preempt_yields++;
		v->fp_anim_urgent_abort_count++;
		vdi_log("fp-anim stop -> yield-urgent-wake skip-restore want_off=%u want_aod=%u",
			(unsigned)want_off, (unsigned)want_aod);
		return 0;
	}
	if (want_off) {
		vdi_log("fp-anim stop -> restore-off");
		return dijun_vdi_power_off(v);
	}
	if (want_aod && !is_oled_blank_locked() && !v->aod_force_off &&
	    !v->aod_pocket_occluded && !v->aod_timed_out) {
		if (saved_bl_valid && was_boosted) {
			uint32_t target_bl = (saved_bl_mode == DIJUN_DOZE_BL_HBM) ?
				DIJUN_DOZE_BL_HBM : DIJUN_DOZE_BL_LBM;
			/* Restore saved AOD doze_bl tier (e.g. LBM(2)/dbv=35) unless live ALS moved it */
			if (v->aod_ambient_lux == 0u ||
			    (target_bl == DIJUN_DOZE_BL_LBM &&
			     v->aod_ambient_lux < DIJUN_AOD_ALS_HBM_ENTER_LUX)) {
				v->aod_pref_doze_bl_mode = target_bl;
			}
			v->fp_anim_hbm_restore_count++;
		}
		vdi_log("fp-anim stop -> restore-aod target_doze_bl=%u",
			v->aod_pref_doze_bl_mode);
		return enter_hw_aod_gram_internal(v, 1);
	}
	return 0;
}

static int aod_apply_force_off_blank(struct dijun_vdi *v)
{
	(void)dijun_vdi_fp_anim_stop(v, 0);
	v->aod_force_off = 1u;
	v->aod_enabled = 0u;
	v->aod_active = 0u;
	v->aod_hw_gram_mode = 0u;
	v->aod_tap_session = 0u;
	v->aod_shift_x = 0;
	v->aod_shift_y = 0;
	if (v->power_mode == DPU_POWER_MODE_DOZE ||
	    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
		(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
		return dijun_vdi_power_off(v);
	}
	if (!v->powered_on) {
		if (v->power_mode != DPU_POWER_MODE_OFF)
			return dijun_vdi_power_off(v);
		verify_post_off_backlight_zero(v, 0, 0);
	}
	return 0;
}

int dijun_vdi_aod_apply_ipc(struct dijun_vdi *v, const struct dijun_aod_ipc_msg *msg)
{
	uint8_t prev_occ;

	if (v == NULL || msg == NULL || v->is_external)
		return -EINVAL;
	if (msg->magic != DIJUN_AOD_IPC_MAGIC || msg->version != DIJUN_AOD_IPC_VERSION)
		return -EINVAL;

	if (msg->battery_pct <= 100u)
		v->aod_battery_pct = msg->battery_pct;
	if (msg->charging <= 1u)
		v->aod_charging = msg->charging;
	if (msg->cmd != DIJUN_AOD_CMD_AMBIENT_CCT &&
	    msg->dwell_ms >= DIJUN_AOD_MIN_DWELL_MS && msg->dwell_ms <= DIJUN_AOD_MAX_DWELL_MS) {
		uint32_t cur_eff_dwell = v->aod_max_dwell_ms > 0u ?
			v->aod_max_dwell_ms : DIJUN_AOD_SMART_DEFAULT_DWELL_MS;
		int is_non_tap_short = (msg->cmd != DIJUN_AOD_CMD_TAP_WAKE &&
			!v->aod_tap_session &&
			msg->dwell_ms <= 15000u &&
			cur_eff_dwell > msg->dwell_ms) ? 1 : 0;
		if (is_non_tap_short) {
			v->aod_short_dwell_ignored++;
			vdi_log("aod-ipc-ignore-short-dwell cmd=%u msg_dwell=%u keep=%u",
				(unsigned)msg->cmd, msg->dwell_ms, cur_eff_dwell);
		} else {
			v->aod_max_dwell_ms = msg->dwell_ms;
		}
	}

	switch (msg->cmd) {
	case DIJUN_AOD_CMD_NOP:
		return 0;

	case DIJUN_AOD_CMD_TOUCH_BOOST:
		dijun_vdi_ltpo_touch_boost(v, msg->timestamp_ns);
		if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && !v->pre_on_active) {
			uint32_t m;
			if (v->phase_b_active || v->phase_b_need_sync_restore)
				(void)dijun_vdi_phaseb_restore_normal(v, 1, "ipc-touch-boost");
			if (__atomic_load_n(&v->hgm_owns_vsync, __ATOMIC_ACQUIRE) == 0u) {
				for (m = 0u; m < v->mode_count; m++) {
					if (v->modes[m].refresh >= 120u) {
						if (v->hw_mode != m || v->selected_mode != m)
							(void)dijun_vdi_set_mode(v, v->modes[m].id);
						break;
					}
				}
			}
		}
		return 0;

	case DIJUN_AOD_CMD_FORCE_OFF:
		if (msg->force_off)
			return aod_apply_force_off_blank(v);
		v->aod_force_off = 0u;
		return 0;

	case DIJUN_AOD_CMD_DWELL_EXPIRE:
		if (v->power_mode == DPU_POWER_MODE_DOZE ||
		    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
			v->aod_timed_out = 1u;
			v->aod_active = 0u;
			v->aod_hw_gram_mode = 0u;
			v->aod_tap_session = 0u;
			v->aod_shift_x = 0;
			v->aod_shift_y = 0;
			v->aod_timeout_blanks++;
			(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
			return dijun_vdi_power_off(v);
		}
		return 0;

	case DIJUN_AOD_CMD_ALS_PROX:
	case DIJUN_AOD_CMD_POCKET:
		if (msg->force_off)
			return aod_apply_force_off_blank(v);
		if (msg->cmd == DIJUN_AOD_CMD_ALS_PROX)
			aod_update_als_hysteresis(v, msg->ambient_lux);
		prev_occ = v->aod_pocket_occluded;
		v->aod_pocket_occluded = msg->prox_near ? 1u : 0u;
		if (v->aod_pocket_occluded) {
			if (v->power_mode == DPU_POWER_MODE_DOZE ||
			    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
				v->aod_active = 0u;
				v->aod_hw_gram_mode = 0u;
				v->aod_tap_session = 0u;
				v->aod_shift_x = 0;
				v->aod_shift_y = 0;
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				return dijun_vdi_power_off(v);
			}
			return 0;
		}
		if (v->power_mode == DPU_POWER_MODE_DOZE ||
		    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
			/* Preserve live ALS hysteresis (HBM/LBM) & IPC dwell_ms across config re-check */
			int en_now = aod_is_enabled_internal(v, 0);
			if (!en_now || v->aod_force_off || v->aod_timed_out) {
				v->aod_active = 0u;
				v->aod_hw_gram_mode = 0u;
				v->aod_tap_session = 0u;
				v->aod_shift_x = 0;
				v->aod_shift_y = 0;
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				return dijun_vdi_power_off(v);
			}
		}
		if (prev_occ && !v->powered_on && v->power_mode == DPU_POWER_MODE_OFF &&
		    !v->aod_force_off && !v->aod_timed_out && aod_is_enabled_internal(v, 0)) {
			/* Preserve live ALS hysteresis & IPC dwell_ms when resuming after pocket occlusion */
			return enter_hw_aod_gram_internal(v, 1);
		}
		if (v->aod_active &&
		    (v->power_mode == DPU_POWER_MODE_DOZE ||
		     v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) &&
		    v->aod_doze_bl_mode != v->aod_pref_doze_bl_mode) {
			(void)write_mi_doze_brightness(v, v->aod_pref_doze_bl_mode);
		}
		return 0;

	case DIJUN_AOD_CMD_TAP_WAKE: {
		uint8_t was_enabled;

		if (msg->force_off)
			return aod_apply_force_off_blank(v);
		if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) {
			dijun_vdi_ltpo_touch_boost(v, msg->timestamp_ns);
			return 0;
		}
		if (v->aod_force_off || v->aod_pocket_occluded) {
			v->aod_tap_session = 0u;
			v->aod_active = 0u;
			v->aod_hw_gram_mode = 0u;
			v->aod_shift_x = 0;
			v->aod_shift_y = 0;
			if (v->power_mode == DPU_POWER_MODE_DOZE ||
			    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				return dijun_vdi_power_off(v);
			}
			return 0;
		}
		was_enabled = v->aod_enabled;
		v->aod_tap_session = 1u;
		if (!aod_is_enabled_internal(v, 0)) {
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 4, 100u,
				"aod-tap-wake denied en=0 force_off=%u pocket=%u pm=%u",
				(unsigned)v->aod_force_off, (unsigned)v->aod_pocket_occluded,
				(unsigned)v->power_mode);
			v->aod_tap_session = 0u;
			v->aod_active = 0u;
			v->aod_hw_gram_mode = 0u;
			v->aod_shift_x = 0;
			v->aod_shift_y = 0;
			if (v->power_mode == DPU_POWER_MODE_DOZE ||
			    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				return dijun_vdi_power_off(v);
			}
			return 0;
		}
		v->aod_timed_out = 0u;
		v->aod_enter_ms = 0ull;
		if (msg->dwell_ms == 0u && !was_enabled)
			v->aod_max_dwell_ms = DIJUN_AOD_SMART_DEFAULT_DWELL_MS;
		v->aod_shift_step = (msg->shift_step != 0u) ?
			(msg->shift_step & 15u) : ((v->aod_shift_step + 1u) & 15u);
		return enter_hw_aod_gram_internal(v, 1);
	}

	case DIJUN_AOD_CMD_MINUTE_TICK:
		if (msg->force_off)
			return aod_apply_force_off_blank(v);
		if (v->power_mode == DPU_POWER_MODE_DOZE ||
		    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
			int en_now = aod_is_enabled_internal(v, 0);
			if (!en_now || v->aod_force_off ||
			    v->aod_pocket_occluded || v->aod_timed_out) {
				v->aod_active = 0u;
				v->aod_hw_gram_mode = 0u;
				v->aod_tap_session = 0u;
				v->aod_shift_x = 0;
				v->aod_shift_y = 0;
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				return dijun_vdi_power_off(v);
			}
			if (v->aod_active) {
				v->aod_shift_step = (msg->shift_step != 0u) ?
					(msg->shift_step & 15u) : ((v->aod_shift_step + 1u) & 15u);
				return enter_hw_aod_gram_internal(v, 1);
			}
		}
		return 0;

	case DIJUN_AOD_CMD_FP_PRESS:
		if (msg->force_off)
			return aod_apply_force_off_blank(v);
		return dijun_vdi_fp_anim_start(v);

	case DIJUN_AOD_CMD_FP_RELEASE:
		return dijun_vdi_fp_anim_stop(v, 1);

	case DIJUN_AOD_CMD_NATIVE_FRAME: {
		int nrc = 0;

		if (msg->force_off != 0u) {
			/* DoIoctlAodPause: disarm native frame without blocking 93ms urgent wake */
			v->native_aod_frame_active = 0u;
			v->native_aod_last_used = 0u;
			if (!is_urgent_wake_pending(v) &&
			    (v->power_mode == DPU_POWER_MODE_DOZE ||
			     v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) &&
			    !aod_is_enabled_internal(v, 0)) {
				v->aod_active = 0u;
				v->aod_hw_gram_mode = 0u;
				v->aod_tap_session = 0u;
				v->aod_shift_x = 0;
				v->aod_shift_y = 0;
				(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
				nrc = dijun_vdi_power_off(v);
			}
			write_native_aod_status_snap(v);
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 200u,
				"aod-native-frame-pause rc=%d pm=%u", nrc, (unsigned)v->power_mode);
			return nrc;
		}
		v->native_aod_frame_seq = msg->shift_step;
		if (v->aod_force_off || v->aod_pocket_occluded) {
			write_native_aod_status_snap(v);
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 200u,
				"aod-native-frame-drop seq=%u foff=%u pock=%u",
				(unsigned)v->native_aod_frame_seq,
				(unsigned)v->aod_force_off, (unsigned)v->aod_pocket_occluded);
			return 0;
		}
		v->native_aod_frame_active = 1u;
		v->aod_timed_out = 0u;
		if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) {
			/* Latch metadata only; do not pull an active ON screen into DOZE */
			write_native_aod_status_snap(v);
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 200u,
				"aod-native-frame-latch seq=%u pm=on",
				(unsigned)v->native_aod_frame_seq);
			return 0;
		}
		{
			int is_live_native = (v->aod_active &&
				(v->power_mode == DPU_POWER_MODE_DOZE ||
				 v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND)) ? 1 : 0;
			nrc = enter_hw_aod_gram_ex(v, is_live_native, is_live_native);
		}
		write_native_aod_status_snap(v);
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_AOD, 5, 100u,
			"aod-native-frame seq=%u rc=%d pm=%u active=%u used=%u",
			(unsigned)v->native_aod_frame_seq, nrc,
			(unsigned)v->power_mode, (unsigned)v->aod_active,
			(unsigned)v->native_aod_last_used);
		return nrc;
	}

	case DIJUN_AOD_CMD_COLOR_UPDATE: {
		struct stat pst;
		const char *ppath;
		int crc;

		if (v->is_external)
			return 0;
		crc = dijun_vdi_reload_color_effect_state(v);
		ppath = (v->mi_disp_policy_path_override[0] == '/') ?
			v->mi_disp_policy_path_override :
			DIJUN_MI_DISP_POLICY_PATH_DEFAULT;
		/*
		 * b000028 T3 P1-8 + b000030 T2: Explicit COLOR_UPDATE IPC always reloads
		 * mi_disp_policy.conf whenever the primary or fallback regular file exists,
		 * eliminating 1-second st_mtime granularity skips on rapid toggles.
		 */
		if ((ppath != NULL && stat(ppath, &pst) == 0 && S_ISREG(pst.st_mode)) ||
		    (v->mi_disp_policy_path_override[0] == '\0' &&
		     stat(DIJUN_MI_DISP_POLICY_PATH_FALLBACK, &pst) == 0 && S_ISREG(pst.st_mode)))
			(void)dijun_vdi_reload_mi_disp_policy(v);
		if (v->truetone_enabled)
			(void)dijun_vdi_poll_ambient_cct(v, 1);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return crc;
	}

	case DIJUN_AOD_CMD_AMBIENT_CCT: {
		if (v->is_external)
			return 0;
		if (msg->dwell_ms == 0u) {
			(void)dijun_vdi_update_ambient_cct_sample(v, NULL);
			return 0;
		}
		return apply_smoothed_ambient_cct(v, msg->dwell_ms, msg->ambient_lux,
			msg->timestamp_ns != 0ull ? msg->timestamp_ns : dijun_sys_now_ns());
	}

	default:
		return -ENOTSUP;
	}
}

int dijun_vdi_power_pre_on(struct dijun_vdi *v)
{
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) {
		if (v->early_pre_on_active) {
			uint64_t now_ms = wake_gate_now_ms();
			v->early_pre_on_active = 0u;
			v->early_pre_on_speculative = 0u;
			v->early_pre_on_from_aod = 0u;
			v->early_pre_on_prev_power_mode = 0u;
			v->early_pre_on_deadline_ms = 0ULL;
			v->early_pre_on_promoted_count++;
			v->pre_on_active = 1u;
			v->pre_on_bl_fallback_applied = 0u;
			if (!v->is_external) {
				v->wake_bl_gate_armed = 1u;
				v->wake_bl_gate_commits_left = 1u;
				v->wake_bl_gate_deadline_ms = now_ms + (uint64_t)DIJUN_PRE_ON_WAKE_GATE_MS;
			}
			vdi_log("power-pre-on promote from early-pre-on ok commits=%u promoted=%u",
				v->commit_count, v->early_pre_on_promoted_count);
		} else if (!v->pre_on_active) {
			vdi_log("power-pre-on noop already-on commits=%u", v->commit_count);
		}
		return 0;
	}
	rc = dijun_vdi_power_on_ex(v, 1);
	if (rc != 0)
		return rc;
	vdi_log("power-pre-on ok commits=%u mode=%ux%u wake_gate=%u commits_left=%u",
		v->commit_count, v->fb_width, v->fb_height,
		(unsigned)v->wake_bl_gate_armed,
		(unsigned)v->wake_bl_gate_commits_left);
	return 0;
}

/* R11: Non-blocking auth_succeeded early PRE_ON. Powers OLED DDIC up in parallel with
 * useriam/Keyguard/PowerManager IPC while keeping STRICTLY ZERO backlight writes and
 * arming a hard anti-ghost-screen-on TTL deadline (default 1500 ms). */
static void early_pre_on_restore_prev_state(struct dijun_vdi *v)
{
	uint8_t was_aod = v->early_pre_on_from_aod;
	uint8_t prev_pm = v->early_pre_on_prev_power_mode;

	v->early_pre_on_active = 0u;
	v->early_pre_on_speculative = 0u;
	v->early_pre_on_from_aod = 0u;
	v->early_pre_on_prev_power_mode = 0u;
	v->early_pre_on_deadline_ms = 0ULL;
	v->pre_on_active = 0u;
	v->pre_on_bl_fallback_applied = 0u;
	if (was_aod &&
	    (prev_pm == DPU_POWER_MODE_DOZE || prev_pm == DPU_POWER_MODE_DOZE_SUSPEND) &&
	    aod_is_enabled_internal(v, 1) && !v->aod_force_off &&
	    !v->aod_pocket_occluded && !v->aod_timed_out && !is_oled_blank_locked() &&
	    dijun_vdi_enter_hw_aod_gram(v) == 0)
		return;
	(void)dijun_vdi_power_off(v);
}

int dijun_vdi_early_pre_on_zero_bl_ex(struct dijun_vdi *v, uint32_t ttl_ms, int is_speculative)
{
	uint32_t eff_ttl;
	uint64_t now_ms;
	int rc;

	if (v == NULL || v->is_external)
		return -EINVAL;
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && v->early_pre_on_active) {
		if (!is_speculative) {
			eff_ttl = (ttl_ms == 0u) ? 1500u : (ttl_ms < 100u ? 100u : (ttl_ms > 5000u ? 5000u : ttl_ms));
			v->early_pre_on_speculative = 0u;
			v->early_pre_on_deadline_ms = wake_gate_now_ms() + (uint64_t)eff_ttl;
			vdi_log("early-pre-on upgrade spec->auth_ok ttl_ms=%u", eff_ttl);
		}
		return 0;
	}
	if (!v->handoff_done ||
	    (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ||
	    (v->power_mode != DPU_POWER_MODE_OFF &&
	     v->power_mode != DPU_POWER_MODE_DOZE &&
	     v->power_mode != DPU_POWER_MODE_DOZE_SUSPEND) ||
	    is_oled_blank_locked() || v->aod_force_off || v->aod_pocket_occluded ||
	    is_urgent_wake_pending(v)) {
		v->early_pre_on_rejected_count++;
		return 0;
	}
	rc = dijun_vdi_power_on_ex_flags(v, 1, 1);
	if (rc != 0)
		return rc;
	eff_ttl = is_speculative
		? ((ttl_ms == 0u || ttl_ms > 450u) ? 450u : (ttl_ms < 100u ? 100u : ttl_ms))
		: ((ttl_ms == 0u) ? 1500u : (ttl_ms < 100u ? 100u : (ttl_ms > 5000u ? 5000u : ttl_ms)));
	now_ms = wake_gate_now_ms();
	v->early_pre_on_speculative = is_speculative ? 1u : 0u;
	v->early_pre_on_deadline_ms = now_ms + (uint64_t)eff_ttl;
	v->early_pre_on_count++;
	vdi_log("early-pre-on zero-bl ok commits=%u ttl_ms=%u spec=%d count=%u from_aod=%u",
		v->commit_count, eff_ttl, is_speculative ? 1 : 0, v->early_pre_on_count,
		(unsigned)v->early_pre_on_from_aod);
	return 0;
}

int dijun_vdi_early_pre_on_zero_bl(struct dijun_vdi *v, uint32_t ttl_ms)
{
	return dijun_vdi_early_pre_on_zero_bl_ex(v, ttl_ms, 0);
}

int dijun_vdi_early_pre_on_cancel(struct dijun_vdi *v)
{
	if (v == NULL || v->is_external || !v->early_pre_on_active || !v->early_pre_on_speculative)
		return 0;
	v->early_pre_on_cancel_count++;
	vdi_log("early-pre-on spec-cancel prev_pm=%u cancels=%u",
		(unsigned)v->early_pre_on_prev_power_mode, v->early_pre_on_cancel_count);
	early_pre_on_restore_prev_state(v);
	return 1;
}

/* Anti-ghost-screen-on TTL guardrail: if PowerManager fails to promote early PRE_ON
 * to PRE_ON/ON before deadline, cleanly power DDIC back to OFF with BRI=0. */
int dijun_vdi_early_pre_on_check_timeout(struct dijun_vdi *v)
{
	uint64_t now_ms;

	if (v == NULL || v->is_external || !v->early_pre_on_active)
		return 0;
	now_ms = wake_gate_now_ms();
	if (v->early_pre_on_deadline_ms != 0ULL && now_ms < v->early_pre_on_deadline_ms)
		return 0;
	v->early_pre_on_timeout_reclaim_count++;
	vdi_log("early-pre-on ttl-reclaim spec=%u -> restore prev_pm=%u reclaims=%u",
		(unsigned)v->early_pre_on_speculative,
		(unsigned)v->early_pre_on_prev_power_mode,
		v->early_pre_on_timeout_reclaim_count);
	early_pre_on_restore_prev_state(v);
	return 1;
}

int dijun_vdi_set_power_status(struct dijun_vdi *v, int32_t ohos_status)
{
	int in_active_doze;
	int aod_want_before;
	int aod_want;
	int aod_on;

	if (v == NULL)
		return -EINVAL;
	/* R12-P0: Fast-path wake statuses ON(0) and PRE_ON(5) ahead of aod_is_enabled_internal()
	 * so PRE_BRIGHT Stage 1 and Stage 2 skip 3 unused VFS config opens (smart_aod.conf,
	 * aod_gesture.conf, aod.conf) on the critical FOD unlock hot path. */
	if (ohos_status == 0)
		return dijun_vdi_power_on(v);
	if (ohos_status == 5)
		return dijun_vdi_power_pre_on(v);
	in_active_doze = (v->aod_active &&
		(v->power_mode == DPU_POWER_MODE_DOZE ||
		 v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND)) ? 1 : 0;
	/* Capture prior AOD demand before aod_is_enabled_internal(), which clears
	 * v->aod_enabled = 0 and returns 0 when v->aod_force_off is active (L7942). */
	aod_want_before = (v->aod_enable_override != 1 &&
		(v->aod_enabled != 0u || v->native_aod_frame_active != 0u ||
		 v->aod_tap_session != 0u || v->aod_enable_override == 2)) ? 1 : 0;
	aod_want = (!v->is_external &&
		aod_is_enabled_internal(v, in_active_doze ? 0 : 1)) ? 1 : 0;
	aod_on = (aod_want && !v->aod_force_off &&
		!v->aod_pocket_occluded && !v->aod_timed_out) ? 1 : 0;
	if (!v->is_external &&
	    (ohos_status == 1 || ohos_status == 2 || ohos_status == 3 ||
	     ohos_status == 7 || ohos_status == 8)) {
		const int aod_blocked = (aod_on == 0 &&
			(aod_want != 0 || (aod_want_before != 0 && v->aod_force_off != 0u))) ? 1 : 0;

		vdi_hilog_mirror(DIJUN_HILOG_SLOT_POWER, aod_blocked ? 5 : 4,
			aod_blocked ? 500u : 100u,
			"set-power status=%d aod_on=%d en=%u native=%u tap=%u force_off=%u pocket=%u timeout=%u pm=%u",
			(int)ohos_status, aod_on, (unsigned)v->aod_enabled,
			(unsigned)v->native_aod_frame_active, (unsigned)v->aod_tap_session,
			(unsigned)v->aod_force_off, (unsigned)v->aod_pocket_occluded,
			(unsigned)v->aod_timed_out, (unsigned)v->power_mode);
	}

	switch (ohos_status) {
	/* case 0 (POWER_STATUS_ON) & case 5 (POWER_STATUS_PRE_ON) fast-pathed above */
	case 1: /* POWER_STATUS_STANDBY */
	case 7: /* POWER_STATUS_DOZE */
		if (!v->is_external && v->fp_anim_active)
			(void)dijun_vdi_fp_anim_stop(v, 0);
		if (!aod_on)
			return dijun_vdi_power_off(v);
		return commit_power_mode_doze(v, DPU_POWER_MODE_DOZE, 1);
	case 2: /* POWER_STATUS_SUSPEND */
	case 8: /* POWER_STATUS_DOZE_SUSPEND */
		if (!v->is_external && v->fp_anim_active)
			(void)dijun_vdi_fp_anim_stop(v, 0);
		if (!aod_on)
			return dijun_vdi_power_off(v);
		if (v->power_mode == DPU_POWER_MODE_DOZE) {
			uint32_t settle_us;
			if (v->aod_last_doze_bl_rc != 0) {
				v->aod_hw_gram_mode = 0u;
				return 0;
			}
			settle_us = v->aod_settle_us > 0u ? v->aod_settle_us :
				(v->settle_ms == 0u ? 1000u : DIJUN_AOD_DEFAULT_SETTLE_US);
			if (aod_sleep_us_interruptible(v, settle_us)) {
				vdi_log("aod-doze-suspend yield-urgent-wake");
				return 0;
			}
			return commit_power_mode_doze(v, DPU_POWER_MODE_DOZE_SUSPEND, 0);
		}
		if (v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		    v->aod_active && v->aod_hw_gram_mode)
			return 0;
		return dijun_vdi_enter_hw_aod_gram(v);
	case 3: /* POWER_STATUS_OFF (.115/.130 PowerMgr lock-screen path: AOD-BUG-01) */
		if (!v->is_external && v->fp_anim_active)
			(void)dijun_vdi_fp_anim_stop(v, 0);
		if (aod_on) {
			/* Idempotent guard when aod_service fails /dev/aod ENOENT and re-sends OFF */
			if ((v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
			     v->aod_active && v->aod_hw_gram_mode) ||
			    (v->power_mode == DPU_POWER_MODE_DOZE &&
			     v->aod_active && v->aod_last_doze_bl_rc != 0)) {
				return 0;
			}
			return dijun_vdi_enter_hw_aod_gram(v);
		}
		return dijun_vdi_power_off(v);
	case 4: /* POWER_STATUS_OFF_FAKE (OHOS v1_1/v1_2 fake-off / INACTIVE blanking, strict BRI=0) */
		return dijun_vdi_power_off(v);
	default:
		return -ENOTSUP;
	}
}

int dijun_vdi_get_power(struct dijun_vdi *v, int32_t *status)
{
	if (v == NULL || status == NULL)
		return -EINVAL;
	switch (v->power_mode) {
	case DPU_POWER_MODE_ON:
		if (v->early_pre_on_active) {
			/* R11: Keep framework-visible logical power status synced to pre-wake
			 * state (OFF / DOZE / DOZE_SUSPEND) until PowerManager explicitly promotes
			 * via SetDisplayPowerStatus(PRE_ON/ON), preventing power state machine desync. */
			if (v->early_pre_on_prev_power_mode == DPU_POWER_MODE_DOZE)
				*status = 7; /* POWER_STATUS_DOZE */
			else if (v->early_pre_on_prev_power_mode == DPU_POWER_MODE_DOZE_SUSPEND ||
				 v->early_pre_on_from_aod)
				*status = 8; /* POWER_STATUS_DOZE_SUSPEND */
			else
				*status = 3; /* POWER_STATUS_OFF */
		} else {
			*status = v->pre_on_active ? 5 : 0; /* POWER_STATUS_PRE_ON or POWER_STATUS_ON */
		}
		break;
	case DPU_POWER_MODE_DOZE:
		*status = 7; /* POWER_STATUS_DOZE */
		break;
	case DPU_POWER_MODE_DOZE_SUSPEND:
		*status = 8; /* POWER_STATUS_DOZE_SUSPEND */
		break;
	case DPU_POWER_MODE_OFF:
	default:
		*status = v->powered_on ? 0 : 3;
		break;
	}
	return 0;
}

int dijun_vdi_retry_once(struct dijun_vdi *v, struct dijun_vdi_probe *probe)
{
	struct dijun_conn_probe current;
	int index;
	int force;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (probe != NULL) {
		memset(probe, 0, sizeof(*probe));
		probe->status = -1;
		probe->rc = -ENODEV;
		probe->open_ok = v->fd >= 0 ? 1 : 0;
	}
	if (v->powered_on) {
		if (probe != NULL) {
			probe->open_ok = 1;
			probe->ready = 1;
			probe->status = v->conn_status;
			probe->modes = v->conn_modes;
			probe->connector_id = v->connector_id;
			probe->rc = 0;
		}
		return 0;
	}

	rc = open_and_setup(v);
	if (probe != NULL)
		probe->open_ok = v->fd >= 0 ? 1 : 0;
	if (rc != 0) {
		v->init_state = -1;
		if (probe != NULL) {
			probe->status = -1;
			probe->rc = rc;
		}
		return rc;
	}

	memset(&current, 0, sizeof(current));
	current.ready_index = -1;
	current.force_index = -1;
	rc = probe_connectors(v, "retry", &current);
	if (rc != 0) {
		if (probe != NULL) {
			probe->open_ok = 1;
			probe->status = -1;
			probe->rc = rc;
		}
		return rc;
	}
	if (probe != NULL) {
		probe->open_ok = 1;
		probe->status = -1;
		probe->modes = 0;
	}
	if (current.count > 0) {
		uint32_t pick = 0;
		uint32_t i;

		for (i = 0; i < current.count; i++) {
			if (current.entries[i].type == DRM_MODE_CONNECTOR_DSI) {
				pick = i;
				break;
			}
		}
		if (probe != NULL) {
			probe->status = (int)current.entries[pick].status;
			probe->modes = current.entries[pick].modes;
			probe->connector_id = current.entries[pick].id;
		}
	}

	if (current.ready_index >= 0) {
		index = current.ready_index;
		force = 0;
	} else if (!v->force_disabled && current.force_index >= 0) {
		index = current.force_index;
		force = 1;
	} else {
		if (probe != NULL) {
			probe->ready = 0;
			probe->force = 0;
			probe->rc = -ENODEV;
		}
		v->fail_stage = DIJUN_STAGE_NO_CONNECTED_DSI;
		v->fail_errno = ENODEV;
		return -ENODEV;
	}

	if (probe != NULL) {
		probe->ready = force ? 0 : 1;
		probe->force = force;
	}

	if (v->init_state <= 0) {
		v->wait_polls = 0;
		v->force_modeset = force;
		v->conn_status = (int)current.entries[index].status;
		v->conn_modes = current.entries[index].modes;
		if (force) {
			vdi_log("force-modeset armed conn=%s modes=%u status=%u id=%u note=retry",
				connector_type_name(current.entries[index].type),
				current.entries[index].modes, current.entries[index].status,
				current.entries[index].id);
		}
		rc = attach_connector(v, current.entries[index].id);
		if (rc == 0)
			rc = discover_plane(v);
		if (rc == 0)
			rc = discover_properties(v);
		if (rc == 0)
			rc = ensure_mode_blob(v);
		if (rc != 0) {
			v->init_state = -1;
			if (probe != NULL)
				probe->rc = rc;
			return rc;
		}
		v->hw_mode = v->selected_mode;
		v->hw_mode_blob = v->mode_blob;
		v->has_pending_mode = 0;
		v->deferred_modeset_pending = 0u;
		v->deferred_mode_id = 0u;
		v->deferred_mode_blob = 0u;
		if (!v->mode_down_debounce_configured && v->mode_down_debounce_ms == 0u)
			v->mode_down_debounce_ms = DIJUN_VDI_MODE_DOWN_COALESCE_MS;
		v->hw_vsync_event_enabled = read_overlay_bool_flag("hw_vsync_event=", 1);
		v->init_state = 1;
		vdi_log("retry init ok connector=%u crtc=%u plane=%u modes=%u selected=%ux%u@%u",
			v->connector_id, v->crtc_id, v->plane_id, v->mode_count,
			v->modes[v->selected_mode].width, v->modes[v->selected_mode].height,
			v->modes[v->selected_mode].refresh);
	}

	if (force && v->force_attempted >= 1) {
		vdi_log("retry note=force-already-attempted force_attempted=%d result=skip",
			v->force_attempted);
		if (probe != NULL)
			probe->rc = -EAGAIN;
		return -EAGAIN;
	}

	rc = dijun_vdi_power_on(v);
	if (probe != NULL)
		probe->rc = rc;
	return rc;
}

/* ---------- 帧导入与零泄漏原子提交 ---------- */

struct dijun_dma_buf_sync_arg {
	uint64_t flags;
};
#define DIJUN_DMA_BUF_SYNC_WRITE (2ull << 0)
#define DIJUN_DMA_BUF_SYNC_END   (1ull << 2)
#define DIJUN_DMA_BUF_IOCTL_SYNC_CMD _IOW('b', 0, struct dijun_dma_buf_sync_arg)

static void sync_linear_rgb_dmabuf_for_device(int dma_fd, int32_t ohos_format, uint64_t modifier,
	int32_t acquire_fence, uint8_t sync_skip, uint8_t explicit_cpu_write)
{
	struct dijun_dma_buf_sync_arg sync_arg;
	int is_yuv = 0;
	int saved_errno;
	int retries = 4;

	if (dma_fd < 0 || modifier != 0ull)
		return;
	saved_errno = errno;
	if (ohos_format != 0)
		(void)dijun_vdi_pixel_format_to_drm(ohos_format, &is_yuv);
	if (is_yuv != 0) {
		if (sync_skip != 0u) {
			/* Linear YUV (e.g. camera NV21/P010 or system-heap fallback VPU buffers) may live on
			 * cached HEAP_SYSTEM even when the caller marks isVideoYuv sync_skip=1. Probe the
			 * trailing 4KB DMTA v4 page and sync only when META_FLAG_CACHED_HEAP (bit 0) is set,
			 * keeping uncached VPU buffers and headerless mock fds zero-cost. */
			struct stat yst;
			int yuv_cached = 0;

			if (fstat(dma_fd, &yst) == 0 && yst.st_size >= 8192 &&
			    ((uint64_t)yst.st_size & 4095ull) == 0ull) {
				void *tail = mmap(NULL, 4096u, PROT_READ, MAP_SHARED,
					dma_fd, (off_t)((uint64_t)yst.st_size - 4096ull));
				if (tail != MAP_FAILED) {
					const uint32_t *u32 = (const uint32_t *)tail;
					uint32_t magic = __atomic_load_n(&u32[0], __ATOMIC_ACQUIRE);
					uint32_t ver = __atomic_load_n(&u32[1], __ATOMIC_ACQUIRE);
					uint32_t res0 = __atomic_load_n(&u32[6], __ATOMIC_ACQUIRE);

					(void)munmap(tail, 4096u);
					if (magic == 0x444D5441u && ver == 4u && (res0 & 1u) != 0u)
						yuv_cached = 1;
				}
			}
			if (!yuv_cached) {
				errno = saved_errno;
				return;
			}
		}
	} else if (sync_skip != 0u) {
		errno = saved_errno;
		return;
	}
	if (acquire_fence >= 0) {
		struct pollfd pfd;
		int prc = 0;
		int pretries = 4;

		do {
			pfd.fd = acquire_fence;
			pfd.events = POLLIN;
			pfd.revents = 0;
			prc = dijun_sys_poll(&pfd, 1u, 0);
		} while (prc < 0 && errno == EINTR && pretries-- > 0);
		if (prc == 0 && explicit_cpu_write != 0u) {
			struct timespec ts_end;
			int rem_ms = 200;

			if (clock_gettime(CLOCK_MONOTONIC, &ts_end) == 0) {
				ts_end.tv_nsec += 200L * 1000000L;
				if (ts_end.tv_nsec >= 1000000000L) {
					ts_end.tv_sec += 1;
					ts_end.tv_nsec -= 1000000000L;
				}
				while (rem_ms > 0) {
					struct timespec ts_now;
					int64_t diff_ms;

					pfd.fd = acquire_fence;
					pfd.events = POLLIN;
					pfd.revents = 0;
					prc = dijun_sys_poll(&pfd, 1u, rem_ms);
					if (prc > 0 || (prc < 0 && errno != EINTR))
						break;
					if (prc < 0) {
						if (clock_gettime(CLOCK_MONOTONIC, &ts_now) != 0)
							break;
						diff_ms = ((int64_t)ts_end.tv_sec - (int64_t)ts_now.tv_sec) * 1000LL +
							((int64_t)ts_end.tv_nsec - (int64_t)ts_now.tv_nsec) / 1000000LL;
						rem_ms = (diff_ms > 0) ? (int)diff_ms : 0;
						continue;
					}
					break;
				}
			} else {
				pfd.fd = acquire_fence;
				pfd.events = POLLIN;
				pfd.revents = 0;
				prc = dijun_sys_poll(&pfd, 1u, 200);
			}
		}
		if (prc <= 0 || (pfd.revents & POLLIN) == 0) {
			/* Do not issue DMA_BUF_SYNC_END|WRITE while producer fence is unsignaled or errored;
			 * DPU waits via IN_FENCE_FD before scanout. */
			errno = saved_errno;
			return;
		}
	}
	sync_arg.flags = DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE;
	while (dijun_sys_ioctl(dma_fd, DIJUN_DMA_BUF_IOCTL_SYNC_CMD, &sync_arg) != 0) {
		if (errno == EINTR && retries > 0) {
			retries--;
			continue;
		}
		break;
	}
	errno = saved_errno;
}

static int import_fb(struct dijun_vdi *v, int dma_fd, int32_t width, int32_t height,
	int32_t stride, int32_t ohos_format, uint64_t modifier, uint32_t slice_h,
	uint32_t buffer_size, uint32_t has_dmta_tail, uint8_t is_protected,
	uint32_t *out_fb_id)
{
	struct drm_prime_handle prime;
	struct drm_mode_fb_cmd2 fb;
	struct drm_gem_close gem;
	uint32_t drm_fmt;
	int is_yuv = 0;
	int err = 0;
	int close_err = 0;
	int rc;

	*out_fb_id = 0;
	if (dma_fd < 0 || width <= 0 || height <= 0 || stride <= 0 ||
		width > 8192 || height > 8192)
		return -EINVAL;
	if (dijun_vdi_format_is_fp16(ohos_format))
		return -EINVAL;

	if (ohos_format == 0) {
		/* 兼容未设格式字段的遗留调用 */
		drm_fmt = DRM_FORMAT_XRGB8888;
	} else {
		drm_fmt = dijun_vdi_pixel_format_to_drm(ohos_format, &is_yuv);
		if (drm_fmt == 0)
			return -EINVAL;
	}
	if (!dijun_dpu_is_mod_supported_618(drm_fmt, modifier)) {
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_OTHER, 5, 1000u,
			"import-fb mod-reject ohos=%d drm=0x%08x mod=0x%llx %dx%d",
			(int)ohos_format, drm_fmt, (unsigned long long)modifier,
			(int)width, (int)height);
		return -EINVAL;
	}
	if (is_yuv && (((width & 1) != 0) || ((height & 1) != 0)))
		return -EINVAL;
	if (modifier == 0ull) {
		if ((drm_fmt == DRM_FORMAT_P010 || drm_fmt == DRM_FORMAT_P016) &&
			(uint64_t)(uint32_t)stride < (uint64_t)(uint32_t)width * 2ull)
			return -EINVAL;
		if ((drm_fmt == DRM_FORMAT_NV12 || drm_fmt == DRM_FORMAT_NV21 ||
			 drm_fmt == DRM_FORMAT_YUV420 || drm_fmt == DRM_FORMAT_YVU420) &&
			(uint64_t)(uint32_t)stride < (uint64_t)(uint32_t)width)
			return -EINVAL;
		if ((drm_fmt == DRM_FORMAT_YUV420 || drm_fmt == DRM_FORMAT_YVU420) &&
			((uint32_t)stride & 1u) != 0u)
			return -EINVAL;
		if ((drm_fmt == DRM_FORMAT_RGB565 || drm_fmt == DRM_FORMAT_BGR565 ||
			 drm_fmt == DRM_FORMAT_YUYV || drm_fmt == DRM_FORMAT_UYVY) &&
			(uint64_t)(uint32_t)stride < (uint64_t)(uint32_t)width * 2ull)
			return -EINVAL;
		if ((drm_fmt == DRM_FORMAT_RGB888 || drm_fmt == DRM_FORMAT_BGR888) &&
			(uint64_t)(uint32_t)stride < (uint64_t)(uint32_t)width * 3ull)
			return -EINVAL;
		if ((drm_fmt == DRM_FORMAT_ABGR8888 ||
			 drm_fmt == DRM_FORMAT_ARGB8888 ||
			 drm_fmt == DRM_FORMAT_XBGR8888 ||
			 drm_fmt == DRM_FORMAT_XRGB8888 ||
			 drm_fmt == DRM_FORMAT_ABGR2101010 ||
			 drm_fmt == DRM_FORMAT_ARGB2101010 ||
			 drm_fmt == DRM_FORMAT_XBGR2101010 ||
			 drm_fmt == DRM_FORMAT_XRGB2101010) &&
			(uint64_t)(uint32_t)stride < (uint64_t)(uint32_t)width * 4ull)
			return -EINVAL;
		if (is_yuv) {
			uint64_t y_bytes = (uint64_t)(uint32_t)stride * (uint64_t)(uint32_t)height;
			uint64_t uv_bytes = ((uint64_t)(uint32_t)stride / 2ull) *
				((uint64_t)(uint32_t)height / 2ull);

			if (y_bytes > 0xFFFFFFFFull || (y_bytes + uv_bytes) > 0xFFFFFFFFull)
				return -EINVAL;
		}
	}

	memset(&prime, 0, sizeof(prime));
	prime.fd = dma_fd;
	prime.flags = 0;
	rc = io(v->fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &prime, &err);
	if (rc != 0) {
		vdi_log("commit client: prime import failed errno=%d (%s)", err, strerror(err));
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_OTHER, 5, 1000u,
			"import-fb prime-fail err=%d ohos=%d drm=0x%08x %dx%d",
			err, (int)ohos_format, drm_fmt, (int)width, (int)height);
		return fail(v, DIJUN_STAGE_COMMIT, err);
	}

	memset(&fb, 0, sizeof(fb));
	fb.width = (uint32_t)width;
	fb.height = (uint32_t)height;
	fb.pixel_format = drm_fmt;
	fb.handles[0] = prime.handle;
	fb.pitches[0] = (uint32_t)stride;
	fb.offsets[0] = 0;
	if (modifier != 0ull) {
		/*
		 * SPEC §4.5: AFBC 单流缓冲（含 NV12/P010 AFBC）在 DRM 核心 num_planes == 1，
		 * 严禁填充 handles[1..3]/pitches[1..3]/offsets[1..3]/modifier[1..3]，否则 ADDFB2 返回 -EINVAL。
		 * RGB 剥离 SPARSE(0x40)|SC(0x200) 对齐内核 xring-drm.ko plane_format_modifiers 表。
		 */
		fb.flags = DRM_MODE_FB_MODIFIERS;
		fb.modifier[0] = dijun_dpu_normalize_afbc_mod_for_drm(drm_fmt, modifier);
	} else if (drm_fmt == DRM_FORMAT_NV12 || drm_fmt == DRM_FORMAT_NV21 ||
		drm_fmt == DRM_FORMAT_P010 || drm_fmt == DRM_FORMAT_P016) {
		uint32_t eff_slice_h = (uint32_t)height;
		uint32_t align64_h = (((uint32_t)height + 63u) & ~63u);

		if (slice_h > (uint32_t)height && slice_h <= align64_h) {
			struct stat st;
			uint64_t y_bytes = (uint64_t)(uint32_t)stride * (uint64_t)slice_h;
			uint64_t uv_plane_bytes = (uint64_t)(uint32_t)stride *
				(((uint64_t)(uint32_t)height + 1ull) / 2ull);

			if (y_bytes <= 0xFFFFFFFFull &&
			    uv_plane_bytes <= 0xFFFFFFFFull - y_bytes &&
			    fstat(dma_fd, &st) == 0 && st.st_size > 0) {
				uint64_t fd_bytes = (uint64_t)st.st_size;
				uint64_t cap_bytes = fd_bytes;
				uint64_t avail_pixel_bytes;
				int dmta_present = (has_dmta_tail != 0u) ? 1 : 0;

				if (buffer_size > 0u && (uint64_t)buffer_size < cap_bytes)
					cap_bytes = (uint64_t)buffer_size;

				if (!dmta_present && is_protected == 0u && cap_bytes >= 8192ull &&
				    (cap_bytes & 4095ull) == 0ull) {
					void *tail = mmap(NULL, 4096u, PROT_READ, MAP_SHARED,
						dma_fd, (off_t)(cap_bytes - 4096ull));
					if (tail != MAP_FAILED) {
						uint32_t tail_magic = 0u;

						memcpy(&tail_magic, tail, sizeof(tail_magic));
						(void)munmap(tail, 4096u);
						if (tail_magic == 0x444D5441u) /* 'DMTA' */
							dmta_present = 1;
					} else {
						/* Fail-closed: protect potential trailing 4KB DMTA page */
						dmta_present = 1;
					}
				}
				avail_pixel_bytes = (dmta_present && cap_bytes >= 4096ull) ?
					(cap_bytes - 4096ull) : cap_bytes;

				if (y_bytes + uv_plane_bytes <= avail_pixel_bytes)
					eff_slice_h = slice_h;
			}
		}
		fb.handles[1] = prime.handle;
		fb.pitches[1] = (uint32_t)stride;
		fb.offsets[1] = (uint32_t)stride * eff_slice_h;
	} else if (drm_fmt == DRM_FORMAT_YUV420 || drm_fmt == DRM_FORMAT_YVU420) {
		uint32_t uv_stride = (uint32_t)stride / 2u;
		uint32_t y_size = (uint32_t)stride * (uint32_t)height;

		fb.handles[1] = prime.handle;
		fb.handles[2] = prime.handle;
		fb.pitches[1] = uv_stride;
		fb.pitches[2] = uv_stride;
		fb.offsets[1] = y_size;
		fb.offsets[2] = y_size + uv_stride * ((uint32_t)height / 2u);
	}

	rc = io(v->fd, DRM_IOCTL_MODE_ADDFB2, &fb, &err);
	/* 无论 ADDFB2 成败，立即释放导入的 GEM handle（ADDFB2 内部已持有引用），消除句柄泄漏 */
	memset(&gem, 0, sizeof(gem));
	gem.handle = prime.handle;
	(void)io(v->fd, DRM_IOCTL_GEM_CLOSE, &gem, &close_err);
	if (rc != 0) {
		vdi_log("commit client: addfb2 failed errno=%d (%s)", err, strerror(err));
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_OTHER, 5, 1000u,
			"import-fb addfb2-fail err=%d ohos=%d drm=0x%08x mod=0x%llx %dx%d stride=%d",
			err, (int)ohos_format, drm_fmt, (unsigned long long)fb.modifier[0],
			(int)width, (int)height, (int)stride);
		return fail(v, DIJUN_STAGE_COMMIT, err);
	}
	*out_fb_id = fb.fb_id;
	return 0;
}

static int attach_wb0_clone_props(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t *out_wb0_fb, int32_t *wb0_fence_storage)
{
	int rc;

	*out_wb0_fb = 0;
	if (!v->wb0_clone_pending || v->wb0_conn_id == 0u ||
	    v->wb0_fb_id_prop == 0u || v->wb0_buf.fd < 0)
		return 0;
	rc = import_fb(v, v->wb0_buf.fd, v->wb0_buf.width, v->wb0_buf.height,
		v->wb0_buf.stride, v->wb0_buf.format, v->wb0_modifier, 0u, 0u, 0u, 0u, out_wb0_fb);
	if (rc != 0)
		return rc;
	if (v->wb0_crtc_id_prop != 0u)
		rc = request_add(v, req, v->wb0_conn_id, v->wb0_crtc_id_prop, v->crtc_id);
	if (rc == 0)
		rc = request_add(v, req, v->wb0_conn_id, v->wb0_fb_id_prop, *out_wb0_fb);
	if (rc == 0 && v->wb0_out_fence_prop != 0u && wb0_fence_storage != NULL)
		rc = request_add(v, req, v->wb0_conn_id, v->wb0_out_fence_prop,
			(uint64_t)(uintptr_t)wb0_fence_storage);
	return rc;
}

int dijun_vdi_commit_client_rch_fences(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t acquire_fence,
	uint64_t modifier, int32_t rch_id,
	int32_t *out_present_fence, int32_t *out_release_fence)
{
	struct dijun_vdi_atomic_req req;
	uint32_t new_fb_id = 0;
	uint32_t new_wb0_fb = 0;
	uint32_t client_scaler_blob = 0;
	uint32_t client_src_w = 0;
	uint32_t client_src_h = 0;
	uint32_t client_dst_w = 0;
	uint32_t client_dst_h = 0;
	uint32_t old_fb_id;
	uint32_t i;
	int32_t present_fd = -1;
	int32_t release_fd = -1;
	int32_t wb0_fence = -1;
	int32_t eff_rch;
	uint64_t client_token = 0ull;
	int merge_modeset = 0;
	uint32_t target_mode = 0u;
	uint32_t commit_mode_blob = 0u;
	uint32_t cur_bwhz = 60u;
	uint32_t tgt_bwhz = 60u;
	uint64_t saved_frame_no = 0ull;
	int is_10bit;
	int rc;

	if (v == NULL || buffer == NULL)
		return -EINVAL;
	if (out_present_fence != NULL)
		*out_present_fence = -1;
	if (out_release_fence != NULL)
		*out_release_fence = -1;
	(void)dijun_vdi_aod_tick_and_guard(v);
	if (!v->is_external && v->fp_anim_active)
		(void)dijun_vdi_fp_anim_stop(v, 0);
	if (v->powered_on == 0 && v->power_mode != DPU_POWER_MODE_DOZE)
		return -ENODEV;
	if (buffer->fd < 0 || buffer->width <= 0 || buffer->height <= 0 ||
		buffer->stride <= 0)
		return -EINVAL;

	if (!v->is_external) {
		if (v->truetone_enabled && v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
			(void)dijun_vdi_poll_ambient_cct(v, 0);
		if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
			(void)dijun_vdi_step_b6_dynamic_color(v, (uint64_t)(uint32_t)dijun_sys_now_ms());
		dijun_vdi_phaseb_note_activity(v);
		if (v->phase_b_active || v->phase_b_need_sync_restore) {
			int allow_sync_fb = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
				(!v->cur_backlight_known || v->cur_backlight_level > 0u)) ? 1 : 0;
			(void)dijun_vdi_phaseb_restore_normal(v, allow_sync_fb, "client-commit");
		}
	}

	rc = prepare_commit_mode_target(v, &merge_modeset, &target_mode, &commit_mode_blob);
	if (rc != 0)
		return rc;

	{
		uint8_t c_sync_skip = v->client_dmabuf_sync_skip;
		uint8_t c_cpu_write = v->client_dmabuf_cpu_write;

		v->client_dmabuf_sync_skip = 0u;
		v->client_dmabuf_cpu_write = 0u;
		rc = import_fb(v, buffer->fd, buffer->width, buffer->height, buffer->stride,
			buffer->format, modifier, 0u, 0u, 0u, 0u, &new_fb_id);
		if (rc != 0)
			return rc;
		sync_linear_rgb_dmabuf_for_device(buffer->fd, buffer->format, modifier,
			acquire_fence, c_sync_skip, c_cpu_write);
	}

	if (v->hw_mode < v->mode_count)
		cur_bwhz = v->modes[v->hw_mode].vblank_hz > 0u ?
			v->modes[v->hw_mode].vblank_hz : v->modes[v->hw_mode].refresh;
	tgt_bwhz = (merge_modeset && target_mode < v->mode_count) ?
		(v->modes[target_mode].vblank_hz > 0u ?
			v->modes[target_mode].vblank_hz : v->modes[target_mode].refresh) :
		cur_bwhz;
	vote_xring_bandwidth_layers(v, v->fb_width, v->fb_height,
		(merge_modeset && tgt_bwhz > cur_bwhz) ? tgt_bwhz : cur_bwhz,
		2u, modifier == 0ull ? 1 : 0, 1, 1);

	if (rch_id >= (int32_t)DIJUN_RCH_COUNT) {
		release_wb0_clone_pending(v);
		rmfb_safe(v, new_fb_id);
		return -EINVAL;
	}
	eff_rch = rch_id >= 0 ? rch_id :
		((v->hw_plane_count > 0u && !v->has_cmdlist_rch_pool && v->hw_planes[0].has_rch_id) ?
			(int32_t)v->hw_planes[0].rch_id :
			(v->is_external ? (int32_t)DIJUN_RCH_G_1 : (int32_t)DIJUN_RCH_G_0));
	is_10bit = dijun_vdi_format_is_10bit(buffer->format);
	{
		int32_t src_x = 0;
		int32_t src_y = 0;
		uint32_t src_w = (uint32_t)buffer->width;
		uint32_t src_h = (uint32_t)buffer->height;
		int32_t dst_x = 0;
		int32_t dst_y = 0;
		uint32_t dst_w = v->fb_width;
		uint32_t dst_h = v->fb_height;
		uint32_t rch_prop = v->hw_plane_count > 0 ?
			v->hw_planes[0].rch_id_prop : 0u;
		uint32_t cmdlist_prop = v->hw_plane_count > 0 ?
			v->hw_planes[0].cmdlist_node_id_prop : 0u;
		uint32_t sram_prop = v->hw_plane_count > 0 ? v->hw_planes[0].sram_prop : 0u;
		int client_is_yuv = 0;
		uint32_t client_drm_fmt = dijun_vdi_pixel_format_to_drm(buffer->format, &client_is_yuv);
		int client_lin_yuv = (modifier == 0ull) &&
			format_is_planar_yuv_multiplane(client_drm_fmt);
		int need_scale;
		int need_video_client;
		int strict_pin;
		int32_t req_rch;

		/* 外接 DP-1 尺寸不等时强制等比居中 Letterbox（含超 4x 缩小居中裁剪兜底）防非对称拉伸黑屏；
		 * 内屏横竖过渡帧（如 3200x1440 -> 1440x3200）保持左上角 1:1 安全钳位防欠载撕裂。 */
		if (v->is_external && (src_w != dst_w || src_h != dst_h)) {
			int32_t lb_x = 0;
			int32_t lb_y = 0;
			int32_t lb_w = 0;
			int32_t lb_h = 0;
			int lb_rc = dijun_vdi_compute_mirror_letterbox((int32_t)src_w, (int32_t)src_h,
				(int32_t)v->fb_width, (int32_t)v->fb_height,
				&lb_x, &lb_y, &lb_w, &lb_h);

			if (lb_rc == -ERANGE && v->fb_width >= 4u && v->fb_height >= 4u) {
				int32_t max_in_w = (int32_t)((v->fb_width & ~1u) * 4u);
				int32_t max_in_h = (int32_t)((v->fb_height & ~1u) * 4u);

				if (max_in_w > 4096)
					max_in_w = 4096;
				if (max_in_h > 4096)
					max_in_h = 4096;
				if ((int32_t)src_w > max_in_w && max_in_w >= 16) {
					int32_t cw = max_in_w & ~1;
					src_x = (((int32_t)src_w - cw) / 2) & ~1;
					src_w = (uint32_t)cw;
				}
				if ((int32_t)src_h > max_in_h && max_in_h >= 16) {
					int32_t ch = max_in_h & ~1;
					src_y = (((int32_t)src_h - ch) / 2) & ~1;
					src_h = (uint32_t)ch;
				}
				lb_rc = dijun_vdi_compute_mirror_letterbox((int32_t)src_w, (int32_t)src_h,
					(int32_t)v->fb_width, (int32_t)v->fb_height,
					&lb_x, &lb_y, &lb_w, &lb_h);
			}
			if (lb_rc != 0) {
				release_wb0_clone_pending(v);
				rmfb_safe(v, new_fb_id);
				return lb_rc;
			}
			dst_x = lb_x;
			dst_y = lb_y;
			dst_w = (uint32_t)lb_w;
			dst_h = (uint32_t)lb_h;
		} else if (!v->is_external &&
		    ((uint32_t)buffer->width == v->fb_height &&
		     (uint32_t)buffer->height == v->fb_width)) {
			uint32_t cw = src_w < dst_w ? src_w : dst_w;
			uint32_t ch = src_h < dst_h ? src_h : dst_h;
			src_w = cw;
			dst_w = cw;
			src_h = ch;
			dst_h = ch;
		}

		/* P0-3-A (R2): Coordinate Client single-plane RCH against chip-wide active CRTCs.
		 * Explicit caller pin (rch_id >= 0) rejects cross-CRTC SRAM pair conflict (-EBUSY);
		 * default fallback (rch_id < 0) or scaling Video upgrade auto-avoids busy pairs. */
		need_scale = (src_w != dst_w || src_h != dst_h) ? 1 : 0;
		need_video_client = (need_scale || client_is_yuv) ? 1 : 0;
		if (rch_id >= 0) {
			if (need_video_client &&
			    (!rch_id_is_video((uint32_t)rch_id) ||
			     ((uint32_t)rch_id == DIJUN_RCH_V_0 && src_w > 3000u))) {
				strict_pin = 0;
				req_rch = -1;
			} else {
				strict_pin = 1;
				req_rch = rch_id;
			}
		} else {
			strict_pin = v->has_cmdlist_rch_pool ? 0 : 1;
			req_rch = eff_rch;
		}
		rc = cross_crtc_pick_single_and_reserve(v, v->crtc_id, req_rch, strict_pin,
			need_video_client, client_is_yuv,
			(int32_t)src_w, (int32_t)src_h, (int32_t)dst_w, (int32_t)dst_h,
			&eff_rch, &client_token);
		if (rc != 0) {
			release_wb0_clone_pending(v);
			rmfb_safe(v, new_fb_id);
			return rc;
		}

		saved_frame_no = v->xring_frame_no;

		memset(&req, 0, sizeof(req));
		rc = request_add(v, &req, v->crtc_id, v->crtc_active_prop, 1);
		if (rc == 0)
			rc = request_add(v, &req, v->crtc_id, v->crtc_mode_id_prop,
				commit_mode_blob);
		if (rc == 0)
			rc = add_xring_crtc_props(v, &req, v->fb_width, v->fb_height, 1u);
		if (rc == 0 && v->crtc_present_fence_prop != 0)
			rc = request_add(v, &req, v->crtc_id, v->crtc_present_fence_prop,
				out_present_fence != NULL ? (uint64_t)(uintptr_t)&present_fd : 0ull);
		if (rc == 0 && v->crtc_release_fence_prop != 0)
			rc = request_add(v, &req, v->crtc_id, v->crtc_release_fence_prop,
				out_release_fence != NULL ? (uint64_t)(uintptr_t)&release_fd : 0ull);
		if (rc == 0)
			rc = request_add(v, &req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
		if (rc == 0)
			rc = add_hdr_connector_props(v, &req);
		if (rc == 0 && v->wb0_clone_pending)
			rc = attach_wb0_clone_props(v, &req, &new_wb0_fb, &wb0_fence);
		if (rc == 0) {
			apply_aod_shift_rect(v, &src_x, &src_y, &src_w, &src_h,
				&dst_x, &dst_y, &dst_w, &dst_h);
			client_src_w = src_w;
			client_src_h = src_h;
			client_dst_w = dst_w;
			client_dst_h = dst_h;

			rc = request_add(v, &req, v->plane_id, v->plane_fb_id_prop, new_fb_id);
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_crtc_id_prop, v->crtc_id);
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_src_x_prop,
					((uint64_t)(uint32_t)src_x << 16));
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_src_y_prop,
					((uint64_t)(uint32_t)src_y << 16));
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_src_w_prop,
					((uint64_t)src_w << 16));
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_src_h_prop,
					((uint64_t)src_h << 16));
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_crtc_x_prop,
					(uint64_t)(uint32_t)dst_x);
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_crtc_y_prop,
					(uint64_t)(uint32_t)dst_y);
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_crtc_w_prop, dst_w);
			if (rc == 0)
				rc = request_add(v, &req, v->plane_id, v->plane_crtc_h_prop, dst_h);
			if (rc == 0) {
				uint16_t client_mask = (eff_rch >= 0 && eff_rch < (int32_t)DIJUN_RCH_COUNT) ?
					(uint16_t)(1u << (uint32_t)eff_rch) : 0u;
				uint32_t prot_prop = v->hw_plane_count > 0u ? v->hw_planes[0].protected_prop : 0u;

				rc = add_xring_plane_props_full(v, &req, 0u, v->plane_id,
					v->plane_ext_state_prop, prot_prop, v->plane_sharefd_prop,
					sram_prop, rch_prop, cmdlist_prop, eff_rch, client_mask,
					client_lin_yuv, is_10bit, 0,
					(int32_t)buffer->width, buffer->fd);
			}
		}
	}
	if (rc == 0 && v->hw_plane_count > 0) {
		const struct dijun_vdi_plane *p0 = &v->hw_planes[0];

		if (p0->zpos_prop != 0)
			rc = request_add(v, &req, p0->id, p0->zpos_prop, 0);
		if (rc == 0 && p0->alpha_prop != 0)
			rc = request_add(v, &req, p0->id, p0->alpha_prop, 65535ull);
		if (rc == 0 && p0->blend_mode_prop != 0)
			rc = request_add(v, &req, p0->id, p0->blend_mode_prop,
				DRM_MODE_BLEND_PIXEL_NONE);
		if (rc == 0 && p0->rotation_prop != 0)
			rc = request_add(v, &req, p0->id, p0->rotation_prop, DRM_MODE_ROTATE_0);
		if (rc == 0 && p0->acquire_fence_fd_prop != 0)
			rc = request_add(v, &req, p0->id, p0->acquire_fence_fd_prop,
				acquire_fence >= 0 ? (uint64_t)(int64_t)acquire_fence :
				(uint64_t)(int64_t)-1);
		if (rc == 0 && p0->prepq_y2r_en_prop != 0)
			rc = request_add(v, &req, p0->id, p0->prepq_y2r_en_prop, 0);
		if (rc == 0 && p0->prepq_scaler_en_prop != 0) {
			int need_scaler = ((client_src_w != client_dst_w || client_src_h != client_dst_h) &&
				client_src_w > 0u && client_src_h > 0u &&
				client_dst_w > 0u && client_dst_h > 0u &&
				rch_id_is_video((uint32_t)eff_rch) &&
				p0->prepq_scaler_prop != 0u) ? 1 : 0;

			if (need_scaler) {
				struct dijun_dpu_2d_scaler_cfg sc;

				memset(&sc, 0, sizeof(sc));
				if (dijun_dpu_build_2d_scaler_cfg((int32_t)client_src_w,
						(int32_t)client_src_h,
						(int32_t)client_dst_w,
						(int32_t)client_dst_h, &sc) == 0) {
					if (p0->cached_scaler_valid && p0->active_scaler_blob != 0u &&
					    memcmp(&p0->cached_scaler_cfg, &sc, sizeof(sc)) == 0) {
						client_scaler_blob = p0->active_scaler_blob;
						v->prepq_scaler_blob_cache_hits++;
					} else {
						struct drm_mode_create_blob blob;
						int berr = 0;

						memset(&blob, 0, sizeof(blob));
						blob.data = (uint64_t)(uintptr_t)&sc;
						blob.length = sizeof(sc);
						if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &berr) == 0) {
							client_scaler_blob = blob.blob_id;
							v->prepq_scaler_blob_creates++;
						}
					}
				}
			}
			if (client_scaler_blob != 0u) {
				rc = request_add(v, &req, p0->id, p0->prepq_scaler_en_prop, 1);
				if (rc == 0)
					rc = request_add(v, &req, p0->id, p0->prepq_scaler_prop,
						client_scaler_blob);
			} else {
				rc = request_add(v, &req, p0->id, p0->prepq_scaler_en_prop, 0);
			}
		}
		if (rc == 0 && p0->prepq_tm_en_prop != 0)
			rc = request_add(v, &req, p0->id, p0->prepq_tm_en_prop, 0);
		if (rc == 0 && p0->prepq_lut3d_en_prop != 0)
			rc = request_add(v, &req, p0->id, p0->prepq_lut3d_en_prop, 0);
	}
	/* 关闭非主平面（从多平面回退到 client 路径时不能残留旧层与 PrePQ 使能态） */
	for (i = 1; i < v->hw_plane_count && rc == 0; i++) {
		if (v->hw_planes[i].active_fb_id != 0) {
			rc = request_add(v, &req, v->hw_planes[i].id, v->hw_planes[i].fb_id_prop, 0);
			if (rc == 0)
				rc = request_add(v, &req, v->hw_planes[i].id,
					v->hw_planes[i].crtc_id_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_y2r_en_prop != 0)
				rc = request_add(v, &req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_y2r_en_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_scaler_en_prop != 0)
				rc = request_add(v, &req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_scaler_en_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_tm_en_prop != 0)
				rc = request_add(v, &req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_tm_en_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_lut3d_en_prop != 0)
				rc = request_add(v, &req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_lut3d_en_prop, 0);
		}
	}
	if (rc != 0) {
		cross_crtc_abort_reserved(v, v->crtc_id, client_token);
		if (present_fd >= 0)
			dijun_vdi_close_owned_fence(present_fd);
		if (release_fd >= 0)
			dijun_vdi_close_owned_fence(release_fd);
		if (wb0_fence >= 0)
			dijun_vdi_close_owned_fence(wb0_fence);
		if (new_wb0_fb != 0)
			rmfb_safe(v, new_wb0_fb);
		if (client_scaler_blob != 0u &&
		    !(v->hw_plane_count > 0u && client_scaler_blob == v->hw_planes[0].active_scaler_blob))
			destroy_blob_safe(v->fd, client_scaler_blob);
		release_wb0_clone_pending(v);
		rmfb_safe(v, new_fb_id);
		return rc;
	}
	{
		uint32_t commit_flags = merge_modeset ? DRM_MODE_ATOMIC_ALLOW_MODESET : 0u;

		if (merge_modeset && v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 1, 1);
		rc = request_commit(v, &req, commit_flags,
			merge_modeset ? "client-modeset" : "client");
		if (rc == -EINVAL && merge_modeset && target_mode < DIJUN_VDI_MAX_MODES) {
			int idx;
			uint32_t rebuilt_blob = 0u;

			v->mode_blobs[target_mode] = 0u;
			if (v->hw_mode_blob == commit_mode_blob)
				v->hw_mode_blob = 0u;
			if (v->mode_blob == commit_mode_blob)
				v->mode_blob = 0u;
			v->xring_frame_no = saved_frame_no;
			if (ensure_mode_blob_for_id(v, target_mode, &rebuilt_blob) == 0 &&
			    rebuilt_blob != 0u) {
				commit_mode_blob = rebuilt_blob;
				for (idx = 0; idx < req.prop_count; idx++) {
					if (req.props[idx] == v->crtc_mode_id_prop) {
						req.values[idx] = commit_mode_blob;
					} else if (v->crtc_frame_no_prop != 0 &&
						   req.props[idx] == v->crtc_frame_no_prop) {
						v->xring_frame_no = saved_frame_no + 1ull;
						req.values[idx] = v->xring_frame_no;
					}
				}
				rc = request_commit(v, &req, commit_flags, "client-modeset");
			}
		}
		if (merge_modeset && v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 0, v->powered_on);
	}
	if (rc != 0) {
		cross_crtc_abort_reserved(v, v->crtc_id, client_token);
		if (merge_modeset)
			rollback_failed_deferred_modeset(v, rc);
		if (present_fd >= 0)
			dijun_vdi_close_owned_fence(present_fd);
		if (release_fd >= 0)
			dijun_vdi_close_owned_fence(release_fd);
		if (wb0_fence >= 0)
			dijun_vdi_close_owned_fence(wb0_fence);
		if (new_wb0_fb != 0)
			rmfb_safe(v, new_wb0_fb);
		if (client_scaler_blob != 0u &&
		    !(v->hw_plane_count > 0u && client_scaler_blob == v->hw_planes[0].active_scaler_blob))
			destroy_blob_safe(v->fd, client_scaler_blob);
		release_wb0_clone_pending(v);
		rmfb_safe(v, new_fb_id);
		return rc;
	}

	/* 成功提交后更新合流模式、驻留 FD 并释放上一帧 FB（per-frame RMFB，彻底消除 120Hz 内核对象泄漏） */
	if (merge_modeset) {
		finalize_merged_commit_modeset(v, target_mode, commit_mode_blob);
		if (tgt_bwhz < cur_bwhz)
			vote_xring_bandwidth_layers(v, v->fb_width, v->fb_height, tgt_bwhz,
				2u, modifier == 0ull ? 1 : 0, 1, 1);
	}
	{
		int commit_now_ms = dijun_sys_now_ms();

		if (commit_now_ms > 0)
			v->last_frame_commit_ms = commit_now_ms;
		v->frame_prepare_in_flight = 0u;
		if (!v->is_external && v->power_mode == DPU_POWER_MODE_ON &&
		    v->fb_width > 0u && v->fb_height > 0u) {
			v->color_transform_dirty = 0;
			v->post_3dlut_dirty = 0;
			v->post_gamma_dirty = 0;
			v->post_dither_dirty = 0;
			v->post_hist_dirty = 0;
			v->postpq_deferred_set_ms = 0;
			v->postpq_flush_retries = 0u;
		}
	}
	old_fb_id = v->active_client_fb;
	v->active_client_fb = new_fb_id;
	v->last_commit_was_layers = 0;
	v->last_layer_count = 0;
	v->last_client_modifier = modifier;
	v->last_client_format = buffer->format;
	vdi_set_active_client_fd(v, buffer->fd);
	v->last_client_rch_id = eff_rch;
	v->active_rch_mask = (eff_rch >= 0 && eff_rch < (int32_t)DIJUN_RCH_COUNT) ?
		(uint16_t)(1u << (uint32_t)eff_rch) : 0u;
	cross_crtc_commit_reserved(v, v->crtc_id, client_token, v->active_rch_mask);
	if (new_wb0_fb != 0) {
		if (v->active_wb0_fb_id != 0)
			rmfb_safe(v, v->active_wb0_fb_id);
		v->active_wb0_fb_id = new_wb0_fb;
		if (v->wb0_out_fence_ptr != NULL)
			*v->wb0_out_fence_ptr = wb0_fence;
		else if (wb0_fence >= 0)
			dijun_vdi_close_owned_fence(wb0_fence);
		release_wb0_clone_pending(v);
	}
	if (v->hw_plane_count > 0) {
		struct dijun_vdi_plane *p0 = &v->hw_planes[0];
		int reused_scaler = (client_scaler_blob != 0u &&
			client_scaler_blob == p0->active_scaler_blob) ? 1 : 0;

		if (p0->active_fb_id != 0 && p0->active_fb_id != old_fb_id)
			rmfb_transient_safe(v, p0->active_fb_id);
		p0->active_fb_id = new_fb_id;
		p0->active_rch_id = eff_rch;
		if (p0->active_y2r_blob != 0u) {
			destroy_blob_safe(v->fd, p0->active_y2r_blob);
			p0->active_y2r_blob = 0u;
		}
		p0->cached_y2r_valid = 0u;
		if (p0->active_tm_blob != 0u) {
			destroy_blob_safe(v->fd, p0->active_tm_blob);
			p0->active_tm_blob = 0u;
		}
		p0->cached_tm_valid = 0u;
		if (p0->active_lut3d_blob != 0u) {
			destroy_blob_safe(v->fd, p0->active_lut3d_blob);
			p0->active_lut3d_blob = 0u;
		}
		p0->cached_lut3d_valid = 0u;
		p0->cached_lut3d_hash = 0ULL;
		dijun_vdi_clear_plane_lut3d(v, 0u);
		if (!reused_scaler) {
			if (p0->active_scaler_blob != 0u)
				destroy_blob_safe(v->fd, p0->active_scaler_blob);
			p0->active_scaler_blob = client_scaler_blob;
			if (client_scaler_blob != 0u &&
			    dijun_dpu_build_2d_scaler_cfg((int32_t)client_src_w,
				(int32_t)client_src_h, (int32_t)client_dst_w,
				(int32_t)client_dst_h, &p0->cached_scaler_cfg) == 0) {
				p0->cached_scaler_valid = 1u;
			} else {
				p0->cached_scaler_valid = 0u;
			}
		}
	} else if (client_scaler_blob != 0u) {
		destroy_blob_safe(v->fd, client_scaler_blob);
	}
	if (old_fb_id != 0)
		rmfb_transient_safe(v, old_fb_id);
	for (i = 0; i < v->hw_plane_count; i++) {
		if (i > 0u) {
			if (v->hw_planes[i].active_fb_id != 0) {
				rmfb_transient_safe(v, v->hw_planes[i].active_fb_id);
				v->hw_planes[i].active_fb_id = 0;
			}
			v->hw_planes[i].active_rch_id = -1;
			destroy_plane_prepq_blobs(v, &v->hw_planes[i]);
		}
		plane_clear_resident_fd(&v->hw_planes[i]);
	}
	if (v->splash_gem_handle != 0u && v->frame_commit_count >= 2u)
		destroy_splash_fb(v);
	if (out_present_fence != NULL)
		*out_present_fence = present_fd;
	else if (present_fd >= 0)
		dijun_vdi_close_owned_fence(present_fd);
	if (out_release_fence != NULL)
		*out_release_fence = release_fd;
	else if (release_fd >= 0)
		dijun_vdi_close_owned_fence(release_fd);
	if (!v->is_external && !v->bootanim_window_closed)
		dijun_vdi_bootanim_backlight_tick(v, 1);
	if (!v->is_external)
		als_roi_on_client_commit_ok(v, buffer, modifier);
	return 0;
}

int dijun_vdi_commit_client_rch(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t acquire_fence,
	uint64_t modifier, int32_t rch_id, int32_t *out_fence)
{
	return dijun_vdi_commit_client_rch_fences(v, buffer, acquire_fence, modifier,
		rch_id, out_fence, NULL);
}

int dijun_vdi_commit_client_ex(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t acquire_fence,
	uint64_t modifier, int32_t *out_fence)
{
	return dijun_vdi_commit_client_rch(v, buffer, acquire_fence, modifier, -1, out_fence);
}

int dijun_vdi_commit_client(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, int32_t *out_fence)
{
	return dijun_vdi_commit_client_ex(v, buffer, -1, 0, out_fence);
}

static int format_is_planar_yuv_multiplane(uint32_t drm_fmt)
{
	/* Matches kernel dpu_format.c rch_format_map plane_count != PLANE_ONE
	 * (2-plane semi-planar + 3-plane planar YUV) checked by dpu_plane.c:139-143. */
	return drm_fmt == DRM_FORMAT_NV12 ||
		drm_fmt == DRM_FORMAT_NV21 ||
		drm_fmt == DRM_FORMAT_P010 ||
		drm_fmt == DRM_FORMAT_P016 ||
		drm_fmt == DRM_FORMAT_YUV420 ||
		drm_fmt == DRM_FORMAT_YVU420;
}

/*
 * W38R4：统一在 PrepareDisplayLayers (TEST_ONLY) 与 Commit 两侧执行的平面几何净化：
 *   1. 将 srcRect 严格收敛至 [0, 0, width, height]，并对超出屏幕 [0, 0, fb_width, fb_height]
 *      的 dstRect 执行等比例同步裁剪（彻底杜绝负 dst_x/y 强转超大无符号数或越界报错）。
 *   2. 近全屏 1px 舍入缝隙自动贴合至屏幕边界，防止横屏视频边缘漏出 1px 背景底色。
 *   3. 4:2:0 YUV 平面强制偶像素（2x2 色度宏块）对齐；当发生 90/270 度旋转或缩放且尺寸 >= 64px 时，
 *      对紧贴缓冲区边界的采样框内缩 2px（匹配 dpu_hw_pre_scaler_ops.c 5-tap 滤波半径 [-2..+2]），
 *      根除采样到解码器 16 像素对齐填充行（如 1080->1088）导致的横屏边缘 1-2px 蓝/白细线。
 */
int dijun_vdi_sanitize_layer_rects(const struct dijun_vdi *v,
	struct dijun_vdi_layer_commit *lc)
{
	int32_t buf_w;
	int32_t buf_h;
	int32_t crtc_w;
	int32_t crtc_h;
	int is_yuv = 0;
	int rot90;
	int32_t eff_dw;
	int32_t eff_dh;
	int32_t scale_in_w;
	int32_t scale_in_h;

	if (v == NULL || lc == NULL)
		return -EINVAL;
	buf_w = lc->width;
	buf_h = lc->height;
	if (buf_w <= 0 || buf_h <= 0 || buf_w > 8192 || buf_h > 8192)
		return -EINVAL;
	if (lc->src_w > 16384 || lc->src_h > 16384 || lc->dst_w > 16384 || lc->dst_h > 16384)
		return -EINVAL;
	if (lc->stride < 0 || lc->stride > 65536)
		return -EINVAL;
	if (lc->prebuilt_fb_id == 0u && lc->modifier == DRM_FORMAT_MOD_LINEAR && lc->stride > 0) {
		uint32_t chk_fmt = dijun_vdi_pixel_format_to_drm(lc->format, NULL);
		int64_t min_bpp = 1ll;

		switch (chk_fmt) {
		case DRM_FORMAT_NV12:
		case DRM_FORMAT_NV21:
		case DRM_FORMAT_YUV420:
		case DRM_FORMAT_YVU420:
		case DRM_FORMAT_NV16:
		case DRM_FORMAT_NV61:
			min_bpp = 1ll;
			break;
		case DRM_FORMAT_P010:
		case DRM_FORMAT_P016:
		case DRM_FORMAT_YUYV:
		case DRM_FORMAT_UYVY:
		case DRM_FORMAT_RGB565:
		case DRM_FORMAT_BGR565:
		case DRM_FORMAT_ARGB4444:
		case DRM_FORMAT_XRGB4444:
		case DRM_FORMAT_ABGR4444:
		case DRM_FORMAT_XBGR4444:
		case DRM_FORMAT_RGBA4444:
		case DRM_FORMAT_RGBX4444:
		case DRM_FORMAT_BGRA4444:
		case DRM_FORMAT_BGRX4444:
		case DRM_FORMAT_ARGB1555:
		case DRM_FORMAT_XRGB1555:
		case DRM_FORMAT_ABGR1555:
		case DRM_FORMAT_XBGR1555:
		case DRM_FORMAT_RGBA5551:
		case DRM_FORMAT_RGBX5551:
		case DRM_FORMAT_BGRA5551:
		case DRM_FORMAT_BGRX5551:
			min_bpp = 2ll;
			break;
		case DRM_FORMAT_RGB888:
		case DRM_FORMAT_BGR888:
			min_bpp = 3ll;
			break;
		case DRM_FORMAT_ABGR16161616F:
			min_bpp = 8ll;
			break;
		default:
			min_bpp = (chk_fmt != 0u) ? 4ll : 1ll;
			break;
		}
		if ((int64_t)lc->stride < (int64_t)buf_w * min_bpp)
			return -EINVAL;
	}

	if (lc->src_w <= 0)
		lc->src_w = buf_w;
	if (lc->src_h <= 0)
		lc->src_h = buf_h;
	if (lc->dst_w <= 0)
		lc->dst_w = buf_w;
	if (lc->dst_h <= 0)
		lc->dst_h = buf_h;

	if (lc->src_x < 0) {
		int64_t adj_w = (int64_t)lc->src_w + (int64_t)lc->src_x;
		lc->src_w = (adj_w > 0) ? (adj_w > buf_w ? buf_w : (int32_t)adj_w) : 0;
		lc->src_x = 0;
	}
	if (lc->src_y < 0) {
		int64_t adj_h = (int64_t)lc->src_h + (int64_t)lc->src_y;
		lc->src_h = (adj_h > 0) ? (adj_h > buf_h ? buf_h : (int32_t)adj_h) : 0;
		lc->src_y = 0;
	}
	if (lc->src_x >= buf_w || lc->src_y >= buf_h)
		return -EINVAL;
	if ((int64_t)lc->src_x + (int64_t)lc->src_w > (int64_t)buf_w)
		lc->src_w = buf_w - lc->src_x;
	if ((int64_t)lc->src_y + (int64_t)lc->src_h > (int64_t)buf_h)
		lc->src_h = buf_h - lc->src_y;
	if (lc->src_w <= 0 || lc->src_h <= 0)
		return -EINVAL;

	(void)dijun_vdi_pixel_format_to_drm(lc->format, &is_yuv);
	rot90 = ((lc->rotation & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;

	crtc_w = (int32_t)v->fb_width;
	crtc_h = (int32_t)v->fb_height;
	if (crtc_w > 0 && crtc_h > 0) {
		int64_t orig_dx = lc->dst_x;
		int64_t orig_dy = lc->dst_y;
		int64_t orig_dw = lc->dst_w;
		int64_t orig_dh = lc->dst_h;

		/* 近全屏 1px 舍入误差贴边，消除横屏全屏边缘 1px 漏光缝 */
		if ((orig_dx == 1 || orig_dx == -1) &&
		    orig_dw >= (int64_t)crtc_w - 2 && orig_dw <= (int64_t)crtc_w + 2) {
			orig_dx = 0;
			orig_dw = crtc_w;
		} else if (orig_dx == 0 && (orig_dw == (int64_t)crtc_w - 1 || orig_dw == (int64_t)crtc_w + 1)) {
			orig_dw = crtc_w;
		}
		if ((orig_dy == 1 || orig_dy == -1) &&
		    orig_dh >= (int64_t)crtc_h - 2 && orig_dh <= (int64_t)crtc_h + 2) {
			orig_dy = 0;
			orig_dh = crtc_h;
		} else if (orig_dy == 0 && (orig_dh == (int64_t)crtc_h - 1 || orig_dh == (int64_t)crtc_h + 1)) {
			orig_dh = crtc_h;
		}

		if (orig_dx < 0 || orig_dy < 0 ||
		    orig_dx + orig_dw > (int64_t)crtc_w || orig_dy + orig_dh > (int64_t)crtc_h) {
			int64_t nx1 = orig_dx < 0 ? 0 : orig_dx;
			int64_t ny1 = orig_dy < 0 ? 0 : orig_dy;
			int64_t nx2 = (orig_dx + orig_dw > (int64_t)crtc_w) ? crtc_w : (orig_dx + orig_dw);
			int64_t ny2 = (orig_dy + orig_dh > (int64_t)crtc_h) ? crtc_h : (orig_dy + orig_dh);
			int64_t ndw = nx2 - nx1;
			int64_t ndh = ny2 - ny1;

			if (ndw <= 0 || ndh <= 0 || orig_dw <= 0 || orig_dh <= 0)
				return -EINVAL;

			{
				/*
				 * Exact D4 dihedral inverse matching TransformToDrm() (b000041-T3)
				 * and XRING O1 DPU silicon (dpu_plane.c:461-497 + veu_wdma.c:110-143):
				 * XRING DPU executes CW ROT_* first (ROT_90 = CW 90, ROT_270 = CW 270
				 * == CCW 90), then H_FLIP/V_FLIP second in y-down screen coords.
				 * Undo REFLECT_X/Y on output clip margins before mapping back to source.
				 */
				int64_t clip_l = nx1 - orig_dx;
				int64_t clip_r = (orig_dx + orig_dw) - nx2;
				int64_t clip_t = ny1 - orig_dy;
				int64_t clip_b = (orig_dy + orig_dh) - ny2;
				int64_t dsx;
				int64_t dsy;
				int64_t nsw;
				int64_t nsh;

				if ((lc->rotation & DRM_MODE_REFLECT_X) != 0u) {
					int64_t tmp = clip_l;
					clip_l = clip_r;
					clip_r = tmp;
				}
				if ((lc->rotation & DRM_MODE_REFLECT_Y) != 0u) {
					int64_t tmp = clip_t;
					clip_t = clip_b;
					clip_b = tmp;
				}
				if (!rot90) {
					int rot180 = ((lc->rotation & DRM_MODE_ROTATE_180) != 0u) ? 1 : 0;
					dsx = ((rot180 ? clip_r : clip_l) * (int64_t)lc->src_w) / orig_dw;
					dsy = ((rot180 ? clip_b : clip_t) * (int64_t)lc->src_h) / orig_dh;
					nsw = (ndw * (int64_t)lc->src_w) / orig_dw;
					nsh = (ndh * (int64_t)lc->src_h) / orig_dh;
				} else if ((lc->rotation & DRM_MODE_ROTATE_90) != 0u) {
					/* XRING DPU ROT_90 (CW 90): rx = 1 - sy, ry = sx */
					dsx = (clip_t * (int64_t)lc->src_w) / orig_dh;
					dsy = (clip_r * (int64_t)lc->src_h) / orig_dw;
					nsw = (ndh * (int64_t)lc->src_w) / orig_dh;
					nsh = (ndw * (int64_t)lc->src_h) / orig_dw;
				} else {
					/* XRING DPU ROT_270 (CW 270 == CCW 90): rx = sy, ry = 1 - sx */
					dsx = (clip_b * (int64_t)lc->src_w) / orig_dh;
					dsy = (clip_l * (int64_t)lc->src_h) / orig_dw;
					nsw = (ndh * (int64_t)lc->src_w) / orig_dh;
					nsh = (ndw * (int64_t)lc->src_h) / orig_dw;
				}

				lc->src_x = (dsx > (int64_t)(buf_w - lc->src_x)) ? buf_w : (lc->src_x + (int32_t)dsx);
				lc->src_y = (dsy > (int64_t)(buf_h - lc->src_y)) ? buf_h : (lc->src_y + (int32_t)dsy);
				lc->src_w = nsw > 0 ? (nsw > buf_w ? buf_w : (int32_t)nsw) : 1;
				lc->src_h = nsh > 0 ? (nsh > buf_h ? buf_h : (int32_t)nsh) : 1;
			}
			lc->dst_x = (int32_t)nx1;
			lc->dst_y = (int32_t)ny1;
			lc->dst_w = (int32_t)ndw;
			lc->dst_h = (int32_t)ndh;
		} else {
			lc->dst_x = (int32_t)orig_dx;
			lc->dst_y = (int32_t)orig_dy;
			lc->dst_w = (int32_t)orig_dw;
			lc->dst_h = (int32_t)orig_dh;
		}
	} else {
		if (lc->dst_w > 4096 || lc->dst_h > 8192)
			return -EINVAL;
	}

	if (lc->src_x < 0)
		lc->src_x = 0;
	if (lc->src_y < 0)
		lc->src_y = 0;
	if (lc->src_x >= buf_w || lc->src_y >= buf_h)
		return -EINVAL;
	if ((int64_t)lc->src_x + (int64_t)lc->src_w > (int64_t)buf_w)
		lc->src_w = buf_w - lc->src_x;
	if ((int64_t)lc->src_y + (int64_t)lc->src_h > (int64_t)buf_h)
		lc->src_h = buf_h - lc->src_y;
	if (lc->src_w <= 0 || lc->src_h <= 0 || lc->dst_w <= 0 || lc->dst_h <= 0)
		return -EINVAL;

	/* XRING DPU dpu_cap.h 硬上限：RCH 输入 <= 4096x4096，缩放输出 <= 4096x8192 */
	if (lc->src_w > 4096 || lc->src_h > 4096 || lc->dst_w > 4096 || lc->dst_h > 8192)
		return -EINVAL;

	/* 分屏/悬浮小窗 AFBC 边界守卫: 16x16 压缩超块拒绝 <16px 或奇数源裁剪，平滑回落 GPU 合成 */
	{
		int is_afbc = ((lc->modifier >> 52) ==
			((DRM_FORMAT_MOD_VENDOR_ARM << 4) | DRM_FORMAT_MOD_ARM_TYPE_AFBC)) ? 1 : 0;

		if (is_afbc) {
			if (lc->src_w < 16 || lc->src_h < 16 || lc->dst_w < 16 || lc->dst_h < 16)
				return -EINVAL;
			if ((lc->src_x & 1) != 0 || (lc->src_y & 1) != 0 ||
			    (lc->src_w & 1) != 0 || (lc->src_h & 1) != 0)
				return -EINVAL;
		}

		if (is_yuv) {
		/* 强制 4:2:0 2x2 偶像素边界对齐，消除奇偶色度错位亮边 */
		if ((lc->src_x & 1) != 0 && lc->src_w > 2) {
			lc->src_x += 1;
			lc->src_w -= 1;
		}
		if ((lc->src_y & 1) != 0 && lc->src_h > 2) {
			lc->src_y += 1;
			lc->src_h -= 1;
		}
		lc->src_w &= ~1;
		lc->src_h &= ~1;
		if (lc->src_w < 16 || lc->src_h < 16 || lc->dst_w < 16 || lc->dst_h < 16)
			return -EINVAL;

		eff_dw = rot90 ? lc->dst_h : lc->dst_w;
		eff_dh = rot90 ? lc->dst_w : lc->dst_h;

		{
			int scale_x = (lc->src_w != eff_dw) ? 1 : 0;
			int scale_y = (lc->src_h != eff_dh) ? 1 : 0;
			int any_downscale = (lc->src_w > eff_dw || lc->src_h > eff_dh) ? 1 : 0;
			int inset_x = (scale_x || any_downscale) ? 1 : 0;
			int inset_y = (scale_y || any_downscale) ? 1 : 0;

			/*
			 * 缩放 YUV 图层：XRING RCH pre-scaler 对 X/Y 共用同一张 6-tap Lanczos3
			 * LUT (d[0]=-2..d[5]=+3, Q10, stripe_init_phase=0u)。
			 * - 真 1:1 未缩放（含 1:1 rot90）：SCL_EN=0，双轴均不内缩，避免无故微放大；
			 * - 单轴纯放大（ratio==1.0, cutoff==1.0）：未缩放轴相位 0 为 [0,0,1024,0,0,0]
			 *   单位脉冲，仅对放大轴内缩 2px；
			 * - 任一轴缩小（ratio>1.0, cutoff<1.0）：共用带限低通核相位 0 仍有 5 个非零
			 *   抽头（如 4:3 缩小时 [-68,192,776,192,-68,0]），双轴均须内缩 2px（偶数对齐
			 *   4:2:0）以避开解码器 16px 对齐填充行（如 1080->1088）与边界旁瓣采样。
			 */
			if ((scale_x || scale_y) && lc->src_w >= 64 && lc->src_h >= 64) {
				int64_t right_margin = (int64_t)buf_w - ((int64_t)lc->src_x + (int64_t)lc->src_w);
				int64_t bottom_margin = (int64_t)buf_h - ((int64_t)lc->src_y + (int64_t)lc->src_h);

				if (inset_x) {
					if (lc->src_x == 0 && right_margin < 2) {
						lc->src_x += 2;
						lc->src_w -= 4;
					} else if (lc->src_x == 0) {
						lc->src_x += 2;
						lc->src_w -= 2;
					} else if (right_margin < 2) {
						lc->src_w -= 2;
					}
				}
				if (inset_y) {
					if (lc->src_y == 0 && bottom_margin <= 16) {
						lc->src_y += 2;
						lc->src_h -= 4;
					} else if (lc->src_y == 0) {
						lc->src_y += 2;
						lc->src_h -= 2;
					} else if (bottom_margin <= 16) {
						lc->src_h -= 2;
					}
				}
			}
		}

		if (rot90) {
			/* 旋转 90/270 下 XRING DPU 要求偶像素输出；禁止 &= ~1 静默裁小 1px 留下漏边缝，
			 * 奇数 dst 统一返回 -EINVAL 回退 GPU COMPOSITION_CLIENT 保持精确像素覆盖。 */
			if ((lc->dst_w & 1) != 0 || (lc->dst_h & 1) != 0)
				return -EINVAL;
			if (lc->src_w < 16 || lc->src_h < 16 || lc->dst_w < 16 || lc->dst_h < 16)
				return -EINVAL;
		}
		/* 终态硬不变量：4:2:0 YUV 源矩形严格偶像素对齐且不越出 [0, buf_w] x [0, buf_h] */
		if ((lc->src_x & 1) != 0 || (lc->src_y & 1) != 0 ||
		    (lc->src_w & 1) != 0 || (lc->src_h & 1) != 0)
			return -EINVAL;
		if (lc->src_w < 4 || lc->src_h < 4 ||
		    (int64_t)lc->src_x + (int64_t)lc->src_w > (int64_t)buf_w ||
		    (int64_t)lc->src_y + (int64_t)lc->src_h > (int64_t)buf_h)
			return -EINVAL;
		} else if (is_afbc) {
			/*
			 * 非超块对齐 RGB/RGBA AFBC 填充行采样防泄漏守卫（Issue 9）：
			 * 对非 16px（或 32x8）超块对齐的 RGB/RGBA AFBC 图层（如 RosenWeb 1440x2740 -> 2752
			 * 末尾 12 行填充行、SCBStatusBar 1440x232 -> 240、1920x1080 -> 1088），当启用硬件
			 * 缩放（scale_x || scale_y）时，6-tap Lanczos3 滤波右/下抽头（+1, +2）会越过 buf_w/buf_h
			 * 采样到 AFBC+YTR+scramble 未初始化填充超块，在画面边缘合成纯色蓝色/青色细线。
			 * - 16 对齐全屏层（1440x3200、1440x112）与真 1:1 未缩放层（SCL_EN=0）完全不裁剪；
			 * - 缩放且贴近尾部非对齐填充边时，大尺寸（>=64px）按偶像素内缩 2px 隔离滤波半径，
			 *   小尺寸（<64px）返回 -EINVAL 回退 GPU 合成，避免过度裁剪与零/负宽高。
			 */
			uint64_t sb_mode = lc->modifier & AFBC_FORMAT_MOD_BLOCK_SIZE_MASK;
			int32_t sb_w = (sb_mode == AFBC_FORMAT_MOD_BLOCK_SIZE_32x8) ? 32 : 16;
			int32_t sb_h = (sb_mode == AFBC_FORMAT_MOD_BLOCK_SIZE_32x8) ? 8 : 16;
			int64_t src_x2 = (int64_t)lc->src_x + (int64_t)lc->src_w;
			int64_t src_y2 = (int64_t)lc->src_y + (int64_t)lc->src_h;
			int64_t right_margin = (int64_t)buf_w - src_x2;
			int64_t bottom_margin = (int64_t)buf_h - src_y2;
			int near_pad_x = (((buf_w % sb_w) != 0) && right_margin < 2) ||
				(((buf_w % sb_w) == 0) && ((src_x2 % sb_w) != 0) &&
				 right_margin > 0 && right_margin < (int64_t)sb_w);
			int near_pad_y = (((buf_h % sb_h) != 0) && bottom_margin < 2) ||
				(((buf_h % sb_h) == 0) && ((src_y2 % sb_h) != 0) &&
				 bottom_margin > 0 && bottom_margin < (int64_t)sb_h);

			eff_dw = rot90 ? lc->dst_h : lc->dst_w;
			eff_dh = rot90 ? lc->dst_w : lc->dst_h;
			{
				int scale_x = (lc->src_w != eff_dw) ? 1 : 0;
				int scale_y = (lc->src_h != eff_dh) ? 1 : 0;
				int any_downscale = (lc->src_w > eff_dw || lc->src_h > eff_dh) ? 1 : 0;
				int inset_x = (scale_x || any_downscale) ? 1 : 0;
				int inset_y = (scale_y || any_downscale) ? 1 : 0;
				int need_x = (scale_x || scale_y) && inset_x && near_pad_x;
				int need_y = (scale_x || scale_y) && inset_y && near_pad_y;

				if (need_x || need_y) {
					if (lc->src_w < 64 || lc->src_h < 64)
						return -EINVAL;
					if (need_x)
						lc->src_w -= 2;
					if (need_y)
						lc->src_h -= 2;
				}
			}

			if (lc->src_w < 16 || lc->src_h < 16 ||
			    (lc->src_x & 1) != 0 || (lc->src_y & 1) != 0 ||
			    (lc->src_w & 1) != 0 || (lc->src_h & 1) != 0 ||
			    (int64_t)lc->src_x + (int64_t)lc->src_w > (int64_t)buf_w ||
			    (int64_t)lc->src_y + (int64_t)lc->src_h > (int64_t)buf_h)
				return -EINVAL;
		}
	}

	/* 对齐内核 dpu_plane_scale_size_check (dpu_plane.c:182-238):
	 * 当产生旋转后宽高缩放时，硬件要求 scale_in >= 10, dst >= 4, 缩小 <= 4x, 放大 <= 8x；
	 * 超出边界（如画中画小窗超 4 倍缩小）返回 -EINVAL 让 PrepareDisplayLayers 平稳回退 GPU Client 合成。
	 */
	scale_in_w = rot90 ? lc->src_h : lc->src_w;
	scale_in_h = rot90 ? lc->src_w : lc->src_h;
	if (scale_in_w != lc->dst_w || scale_in_h != lc->dst_h) {
		if (scale_in_w < 10 || scale_in_h < 10 || lc->dst_w < 4 || lc->dst_h < 4)
			return -EINVAL;
		/* 使用精确 64 位乘法避免 >> 2 截断漏放 4.01x..4.03x 奇数宽缩小 */
		if ((int64_t)scale_in_w > (int64_t)lc->dst_w * 4ll ||
		    (int64_t)scale_in_h > (int64_t)lc->dst_h * 4ll)
			return -EINVAL;
		if ((int64_t)lc->dst_w > (int64_t)scale_in_w * 8ll ||
		    (int64_t)lc->dst_h > (int64_t)scale_in_h * 8ll)
			return -EINVAL;
	}
	return 0;
}

/* Self-contained libm-free sin(pi * x) for deterministic Q10 Lanczos3 kernel synthesis.
 * Keeps DT_NEEDED strictly [libc++.so, libc.so] with < 1e-11 precision across all phases. */
static double dijun_sin_pi_nom(double x)
{
	static const double kPi = 3.14159265358979323846;
	double sign = 1.0;
	double n;
	double u;
	double t;
	double t2;

	if (x < 0.0) {
		x = -x;
		sign = -1.0;
	}
	n = (double)(int64_t)(x / 2.0);
	u = x - n * 2.0;
	if (u >= 1.0) {
		u -= 1.0;
		sign = -sign;
	}
	if (u > 0.5)
		u = 1.0 - u;
	if (u < 1e-12)
		return 0.0;
	t = u * kPi;
	t2 = t * t;
	return sign * t * (1.0 - t2 * (1.0 / 6.0 - t2 * (1.0 / 120.0 -
		t2 * (1.0 / 5040.0 - t2 * (1.0 / 362880.0 -
		t2 * (1.0 / 39916800.0 - t2 * (1.0 / 6227020800.0 -
		t2 / 1307674368000.0)))))));
}

static double dijun_sinc_nom(double x)
{
	static const double kPi = 3.14159265358979323846;

	if (x < 0.0)
		x = -x;
	if (x < 1e-9)
		return 1.0;
	return dijun_sin_pi_nom(x) / (kPi * x);
}

static int32_t dijun_round_f64_i32(double v)
{
	return (v >= 0.0) ? (int32_t)(v + 0.5) : (int32_t)(v - 0.5);
}

static int32_t dijun_clamp_i32_local(int32_t v, int32_t lo, int32_t hi)
{
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static void dijun_adjust_tap_err(int32_t *v, int32_t lo, int32_t hi, int32_t *io_err)
{
	int32_t next;

	if (*io_err == 0)
		return;
	next = dijun_clamp_i32_local(*v + *io_err, lo, hi);
	*io_err -= (next - *v);
	*v = next;
}

/* MOD11-W2: Hardware-exact XRING O1 DPU 2D Scaler parameter builder.
 * - U3.15 step encoding (<< 15, * 32768) clamped strictly to 18-bit [1, 0x3FFFF]
 *   matching OS4 libcoloralgorithm.so::getScaler2DParam & dpu_hw_scaler_reg.h.
 * - Fixed zero stripe/crop phases.
 * - Strict Q10 (1.0 == 1024) 129-phase symmetric 6-tap Lanczos3 LUT matching
 *   dpu_hw_pre_scaler_ops.c bit widths (0_5: 10b signed [-512,511], 1_4: 11b signed
 *   [-1024,1023], 2_3: 11b unsigned [0,2047]), with band-limited low-pass kernel
 *   for downscaling (ratio > 1.0) and invariant 6-tap sum == 1024 for all i=0..128. */
int dijun_dpu_build_2d_scaler_cfg(int32_t scale_in_w, int32_t scale_in_h,
	int32_t dst_w, int32_t dst_h, struct dijun_dpu_2d_scaler_cfg *out)
{
	uint64_t xs;
	uint64_t ys;
	double rx;
	double ry;
	double ratio;
	double cutoff;
	uint32_t i;

	if (out == NULL || scale_in_w <= 0 || scale_in_h <= 0 || dst_w <= 0 || dst_h <= 0)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	out->interp_method = DIJUN_SCALER_2D_LANCZOS3;
	out->stripe_width_in = (uint16_t)scale_in_w;
	out->stripe_height_in = (uint16_t)scale_in_h;
	out->stripe_width_out = (uint16_t)dst_w;
	out->stripe_height_out = (uint16_t)dst_h;

	/* U3.15 fixed-point step (3 integer bits + 15 fractional bits = 18-bit unsigned) */
	xs = (((uint64_t)(uint32_t)scale_in_w << 15) + ((uint64_t)(uint32_t)dst_w >> 1)) /
		(uint64_t)(uint32_t)dst_w;
	ys = (((uint64_t)(uint32_t)scale_in_h << 15) + ((uint64_t)(uint32_t)dst_h >> 1)) /
		(uint64_t)(uint32_t)dst_h;
	if (xs == 0ull)
		xs = 1ull;
	if (xs > 0x3FFFFull)
		xs = 0x3FFFFull;
	if (ys == 0ull)
		ys = 1ull;
	if (ys > 0x3FFFFull)
		ys = 0x3FFFFull;
	out->x_step = (uint32_t)xs;
	out->y_step = (uint32_t)ys;

	out->stripe_init_phase = 0u;
	out->crop_width_out_phase = 0u;
	out->crop_height_out_phase = 0u;

	rx = (double)scale_in_w / (double)dst_w;
	ry = (double)scale_in_h / (double)dst_h;
	ratio = (rx > ry) ? rx : ry;
	if (ratio > 1.0) {
		double clamped_r = (ratio > 3.0) ? 3.0 : ratio;
		cutoff = 1.0 / clamped_r;
	} else {
		cutoff = 1.0;
	}

	for (i = 0u; i <= 64u; i++) {
		double f = (double)i / 128.0;
		double d[6];
		double w[6];
		double sum_w = 0.0;
		int32_t q[6];
		int k;

		d[0] = -2.0 - f;
		d[1] = -1.0 - f;
		d[2] = -f;
		d[3] =  1.0 - f;
		d[4] =  2.0 - f;
		d[5] =  3.0 - f;

		for (k = 0; k < 6; k++) {
			double ax = d[k] < 0.0 ? -d[k] : d[k];

			if (ax >= 3.0) {
				w[k] = 0.0;
			} else {
				w[k] = dijun_sinc_nom(d[k] * cutoff) * dijun_sinc_nom(d[k] / 3.0);
			}
			sum_w += w[k];
		}
		if (sum_w <= 1e-9) {
			w[0] = 0.0; w[1] = 0.0; w[2] = 0.5;
			w[3] = 0.5; w[4] = 0.0; w[5] = 0.0;
			sum_w = 1.0;
		}

		if (i == 64u) {
			int32_t q0 = dijun_clamp_i32_local(dijun_round_f64_i32(w[0] * 1024.0 / sum_w), -512, 511);
			int32_t q1 = dijun_clamp_i32_local(dijun_round_f64_i32(w[1] * 1024.0 / sum_w), -1024, 1023);
			int32_t q2 = dijun_clamp_i32_local(dijun_round_f64_i32(w[2] * 1024.0 / sum_w), 0, 2047);
			int32_t half_err = 512 - (q0 + q1 + q2);

			dijun_adjust_tap_err(&q2, 0, 2047, &half_err);
			dijun_adjust_tap_err(&q1, -1024, 1023, &half_err);
			dijun_adjust_tap_err(&q0, -512, 511, &half_err);
			out->lanczos3_kernel.lanczos3_kernel_0_5[64] = (int16_t)q0;
			out->lanczos3_kernel.lanczos3_kernel_1_4[64] = (int16_t)q1;
			out->lanczos3_kernel.lanczos3_kernel_2_3[64] = (uint16_t)q2;
		} else {
			int32_t err;

			q[0] = dijun_clamp_i32_local(dijun_round_f64_i32(w[0] * 1024.0 / sum_w), -512, 511);
			q[1] = dijun_clamp_i32_local(dijun_round_f64_i32(w[1] * 1024.0 / sum_w), -1024, 1023);
			q[2] = dijun_clamp_i32_local(dijun_round_f64_i32(w[2] * 1024.0 / sum_w), 0, 2047);
			q[3] = dijun_clamp_i32_local(dijun_round_f64_i32(w[3] * 1024.0 / sum_w), 0, 2047);
			q[4] = dijun_clamp_i32_local(dijun_round_f64_i32(w[4] * 1024.0 / sum_w), -1024, 1023);
			q[5] = dijun_clamp_i32_local(dijun_round_f64_i32(w[5] * 1024.0 / sum_w), -512, 511);

			err = 1024 - (q[0] + q[1] + q[2] + q[3] + q[4] + q[5]);
			dijun_adjust_tap_err(&q[2], 0, 2047, &err);
			dijun_adjust_tap_err(&q[3], 0, 2047, &err);
			dijun_adjust_tap_err(&q[1], -1024, 1023, &err);
			dijun_adjust_tap_err(&q[4], -1024, 1023, &err);
			dijun_adjust_tap_err(&q[0], -512, 511, &err);
			dijun_adjust_tap_err(&q[5], -512, 511, &err);

			out->lanczos3_kernel.lanczos3_kernel_0_5[i] = (int16_t)q[0];
			out->lanczos3_kernel.lanczos3_kernel_1_4[i] = (int16_t)q[1];
			out->lanczos3_kernel.lanczos3_kernel_2_3[i] = (uint16_t)q[2];
			out->lanczos3_kernel.lanczos3_kernel_2_3[128u - i] = (uint16_t)q[3];
			out->lanczos3_kernel.lanczos3_kernel_1_4[128u - i] = (int16_t)q[4];
			out->lanczos3_kernel.lanczos3_kernel_0_5[128u - i] = (int16_t)q[5];
		}
	}
	return 0;
}

/*
 * 通用外接显示等比居中 Letterbox 几何计算（符合 XRING O1 DPU pre-scaler 硬件边界）：
 *   - 任意 CRTC 分辨率与任意主屏方向（竖屏/横屏）均保持宽高比一致，杜绝 X 放大 + Y 缩小非对称拉伸；
 *   - 输出 dst_x / dst_y / dst_w / dst_h 严格偶像素对齐并落在 [0, crtc_w] x [0, crtc_h] 内；
 *   - 若缩放超过 8x 放大上限，保持等比钳位至 8x 并居中；
 *   - 若源尺寸需超过 4x 缩小上限或缩放输入 < 10px，返回 -ERANGE 由调用方居中裁剪后重试。
 */
int dijun_vdi_compute_mirror_letterbox(int32_t src_w, int32_t src_h,
	int32_t crtc_w, int32_t crtc_h,
	int32_t *out_dst_x, int32_t *out_dst_y,
	int32_t *out_dst_w, int32_t *out_dst_h)
{
	int32_t max_w;
	int32_t max_h;
	int64_t dw;
	int64_t dh;
	int32_t dst_w;
	int32_t dst_h;
	int32_t dst_x;
	int32_t dst_y;
	int need_scale;

	if (out_dst_x == NULL || out_dst_y == NULL ||
	    out_dst_w == NULL || out_dst_h == NULL)
		return -EINVAL;
	if (src_w <= 0 || src_h <= 0 || src_w > 4096 || src_h > 4096)
		return -EINVAL;
	if (crtc_w < 4 || crtc_h < 4 || crtc_w > 4096 || crtc_h > 8192)
		return -EINVAL;

	if (src_w == crtc_w && src_h == crtc_h) {
		*out_dst_x = 0;
		*out_dst_y = 0;
		*out_dst_w = crtc_w;
		*out_dst_h = crtc_h;
		return 0;
	}

	max_w = crtc_w & ~1;
	max_h = crtc_h & ~1;
	if (max_w < 4 || max_h < 4)
		return -EINVAL;

	/* 若超出 8x 放大上限，按等比收紧最大可用目标框至 <= 8 * src */
	{
		int64_t cap_w = (int64_t)src_w * 8ll;
		int64_t cap_h = (int64_t)src_h * 8ll;

		if (cap_w < (int64_t)max_w)
			max_w = (int32_t)(cap_w & ~1ll);
		if (cap_h < (int64_t)max_h)
			max_h = (int32_t)(cap_h & ~1ll);
		if (max_w < 4 || max_h < 4)
			return -ERANGE;
	}

	if ((int64_t)src_w * (int64_t)max_h <= (int64_t)max_w * (int64_t)src_h) {
		dh = (int64_t)max_h;
		dw = ((int64_t)src_w * dh + ((int64_t)src_h / 2ll)) / (int64_t)src_h;
	} else {
		dw = (int64_t)max_w;
		dh = ((int64_t)src_h * dw + ((int64_t)src_w / 2ll)) / (int64_t)src_w;
	}

	dst_w = (int32_t)(dw & ~1ll);
	dst_h = (int32_t)(dh & ~1ll);
	if (dst_w < 4)
		dst_w = 4;
	if (dst_h < 4)
		dst_h = 4;
	if (dst_w > max_w)
		dst_w = max_w;
	if (dst_h > max_h)
		dst_h = max_h;

	/* 修正偶像素向下取整在 4.0x / 8.0x 边界处导致的 1-2px 越限 */
	if ((int64_t)src_w > (int64_t)dst_w * 4ll && dst_w + 2 <= max_w)
		dst_w += 2;
	if ((int64_t)src_h > (int64_t)dst_h * 4ll && dst_h + 2 <= max_h)
		dst_h += 2;
	if ((int64_t)dst_w > (int64_t)src_w * 8ll && dst_w >= 6)
		dst_w -= 2;
	if ((int64_t)dst_h > (int64_t)src_h * 8ll && dst_h >= 6)
		dst_h -= 2;

	need_scale = (src_w != dst_w || src_h != dst_h) ? 1 : 0;
	if (need_scale) {
		if (src_w < 10 || src_h < 10 || dst_w < 4 || dst_h < 4)
			return -ERANGE;
		if ((int64_t)src_w > (int64_t)dst_w * 4ll ||
		    (int64_t)src_h > (int64_t)dst_h * 4ll)
			return -ERANGE;
		if ((int64_t)dst_w > (int64_t)src_w * 8ll ||
		    (int64_t)dst_h > (int64_t)src_h * 8ll)
			return -ERANGE;
	}

	dst_x = ((crtc_w - dst_w) / 2) & ~1;
	dst_y = ((crtc_h - dst_h) / 2) & ~1;
	if (dst_x < 0 || dst_y < 0 ||
	    dst_x + dst_w > crtc_w || dst_y + dst_h > crtc_h)
		return -ERANGE;

	*out_dst_x = dst_x;
	*out_dst_y = dst_y;
	*out_dst_w = dst_w;
	*out_dst_h = dst_h;
	return 0;
}

struct dijun_prepq_blob_plan {
	uint32_t y2r_blob;
	uint32_t scaler_blob;
	uint32_t tm_blob;
	uint32_t lut3d_blob;
	uint8_t y2r_reused;
	uint8_t scaler_reused;
	uint8_t tm_reused;
	uint8_t lut3d_reused;
	uint8_t y2r_valid;
	uint8_t scaler_valid;
	uint8_t tm_valid;
	uint8_t lut3d_valid;
	uint64_t lut3d_hash;
	struct dijun_dpu_csc_matrix_cfg y2r_cfg;
	struct dijun_dpu_2d_scaler_cfg scaler_cfg;
	struct dijun_dpu_tm_cfg tm_cfg;
};

/*
 * Exact OS4 libcolormanager.so::getY2RMatrix Q12 (4096 = 1.0) 3x4 YUV->RGB CSC tables.
 * Hardware DPU PrePipe Y2R consumes signed Q12 coefficients (NOT Q10: Q10 divided every
 * hardware YUV video overlay by 4x and compounded with PrePQ TM into literal pure black).
 */
void dijun_dpu_select_y2r_q12_matrix(int32_t color_space, int is_10bit,
	int is_full_range, int16_t out_matrix[12])
{
	static const int16_t kBt601Full[12] = {
		4096,     0,  5743,  -718,
		4096, -1416, -2926,   543,
		4096,  7254,     0,  -907
	};
	static const int16_t kBt601Limited[12] = {
		4783,     0,  6557,  -894,
		4783, -1616, -3341,   545,
		4783,  8282,     0, -1110
	};
	static const int16_t kBt709Full[12] = {
		4096,     0,  6450,  -806,
		4096,  -767, -1918,   336,
		4096,  7601,     0,  -950
	};
	static const int16_t kBt709Limited[12] = {
		4783,     0,  7364,  -995,
		4783,  -876, -2190,   308,
		4783,  8678,     0, -1159
	};
	static const int16_t kP3Full[12] = {
		4096,     0,  6316,  -790,
		4096,  -864, -2091,   369,
		4096,  7543,     0,  -943
	};
	static const int16_t kP3Limited[12] = {
		4783,     0,  7212,  -976,
		4783,  -987, -2387,   347,
		4783,  8612,     0, -1151
	};
	static const int16_t kBt2020Full[12] = {
		4096,     0,  6040,  -755,
		4096,  -674, -2340,   377,
		4096,  7706,     0,  -963
	};
	static const int16_t kBt2020Limited[12] = {
		4783,     0,  6896,  -937,
		4783,  -769, -2672,   355,
		4783,  8799,     0, -1175
	};
	const int16_t *src;

	if (out_matrix == NULL)
		return;
	if (color_space == 4) {
		src = is_full_range ? kP3Full : kP3Limited;
	} else if (color_space == 1) {
		src = is_full_range ? kBt601Full : kBt601Limited;
	} else if (color_space >= 2 || (is_10bit && color_space != 0)) {
		src = is_full_range ? kBt2020Full : kBt2020Limited;
	} else {
		src = is_full_range ? kBt709Full : kBt709Limited;
	}
	memcpy(out_matrix, src, sizeof(kBt709Limited));
}

/*
 * OS4 libcoloralgorithm.so::getGainToFull:
 * PQ EOTF normalizes 10000 nits -> 1.0, so converting to display full-scale
 * target_nits requires gain_to_full = round((10000.0 / target_nits) * 256.0).
 */
uint16_t dijun_dpu_compute_pq_gain_to_full(float target_nits)
{
	float nits = target_nits;
	uint32_t gain;

	if (!(nits > 0.0f) || !(nits < 100000.0f))
		nits = 1000.0f;
	if (nits < 400.0f)
		nits = 400.0f;
	if (nits > 4000.0f)
		nits = 4000.0f;
	gain = (uint32_t)((10000.0f / nits) * 256.0f + 0.5f);
	if (gain < 640u)
		gain = 640u;
	if (gain > 6400u)
		gain = 6400u;
	return (uint16_t)gain;
}

static int create_prepq_blobs_for_layer(struct dijun_vdi *v_ctx, int drm_fd,
	const struct dijun_vdi_plane *p, const struct dijun_vdi_layer_commit *lc,
	int is_yuv, int is_10bit, int32_t rch_id, int allow_cache,
	struct dijun_prepq_blob_plan *plan)
{
	int is_vid_rch;
	int rot90;
	int32_t scale_in_w;
	int32_t scale_in_h;
	int is_hdr_content;
	int need_sdr_ui_guard;
	int err = 0;

	if (plan == NULL)
		return -EINVAL;
	memset(plan, 0, sizeof(*plan));
	is_vid_rch = (rch_id >= 0) ? rch_id_is_video((uint32_t)rch_id) : p->is_video;
	if (!is_vid_rch)
		return 0;

	rot90 = ((lc->rotation & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
	scale_in_w = rot90 ? lc->src_h : lc->src_w;
	scale_in_h = rot90 ? lc->src_w : lc->src_h;

	if (is_yuv && p->prepq_y2r_en_prop != 0u && p->prepq_y2r_prop != 0u) {
		memset(&plan->y2r_cfg, 0, sizeof(plan->y2r_cfg));
		dijun_dpu_select_y2r_q12_matrix(lc->color_space, is_10bit, 0,
			plan->y2r_cfg.matrix);
		plan->y2r_valid = 1u;
		if (allow_cache && p->cached_y2r_valid && p->active_y2r_blob != 0u &&
		    memcmp(&p->cached_y2r_cfg, &plan->y2r_cfg, sizeof(plan->y2r_cfg)) == 0) {
			plan->y2r_blob = p->active_y2r_blob;
			plan->y2r_reused = 1u;
			if (v_ctx != NULL)
				v_ctx->prepq_y2r_blob_cache_hits++;
		} else {
			struct drm_mode_create_blob blob;

			memset(&blob, 0, sizeof(blob));
			blob.data = (uint64_t)(uintptr_t)&plan->y2r_cfg;
			blob.length = sizeof(plan->y2r_cfg);
			if (io(drm_fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0) {
				plan->y2r_blob = blob.blob_id;
				if (v_ctx != NULL)
					v_ctx->prepq_y2r_blob_creates++;
			}
		}
	}

	if ((scale_in_w != lc->dst_w || scale_in_h != lc->dst_h) &&
	    lc->dst_w > 0 && lc->dst_h > 0 &&
	    p->prepq_scaler_en_prop != 0u && p->prepq_scaler_prop != 0u) {
		if (dijun_dpu_build_2d_scaler_cfg(scale_in_w, scale_in_h,
				lc->dst_w, lc->dst_h, &plan->scaler_cfg) == 0) {
			plan->scaler_valid = 1u;
			if (allow_cache && p->cached_scaler_valid && p->active_scaler_blob != 0u &&
			    memcmp(&p->cached_scaler_cfg, &plan->scaler_cfg,
				sizeof(plan->scaler_cfg)) == 0) {
				plan->scaler_blob = p->active_scaler_blob;
				plan->scaler_reused = 1u;
				if (v_ctx != NULL)
					v_ctx->prepq_scaler_blob_cache_hits++;
			} else {
				struct drm_mode_create_blob blob;

				memset(&blob, 0, sizeof(blob));
				blob.data = (uint64_t)(uintptr_t)&plan->scaler_cfg;
				blob.length = sizeof(plan->scaler_cfg);
				if (io(drm_fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0) {
					plan->scaler_blob = blob.blob_id;
					if (v_ctx != NULL)
						v_ctx->prepq_scaler_blob_creates++;
				}
			}
		}
	}

	is_hdr_content = (lc->is_hdr_layer || (is_yuv && is_10bit) ||
		lc->hdr_headroom > 1.01f) ? 1 : 0;
	need_sdr_ui_guard = (!is_hdr_content && v_ctx != NULL &&
		v_ctx->peak_hdr_mode != 0u && v_ctx->sdr_ui_oetf_max > 0u &&
		v_ctx->sdr_ui_oetf_max < DIJUN_TM_OETF_MAX_12BIT) ? 1 : 0;

	if ((is_hdr_content || need_sdr_ui_guard) &&
	    p->prepq_tm_en_prop != 0u && p->prepq_tm_prop != 0u) {
		int is_sdr_cs = (lc->color_space == 0 || lc->color_space == 1 ||
			lc->color_space == 4) ? 1 : 0;

		memset(&plan->tm_cfg, 0, sizeof(plan->tm_cfg));
		plan->tm_cfg.transfer_en = true;
		if (is_hdr_content) {
			if (lc->hdr_headroom > 1.01f && is_sdr_cs) {
				uint32_t gain = (uint32_t)(lc->hdr_headroom * 256.0f + 0.5f);
				if (gain < 256u)
					gain = 256u;
				if (gain > 2048u)
					gain = 2048u;
				plan->tm_cfg.transfer.eotf_mode = DIJUN_TM_SRGB;
				plan->tm_cfg.gain_to_full_en = true;
				plan->tm_cfg.gain_to_full = (uint16_t)gain;
			} else if (!lc->is_hdr_layer) {
				/* Non-HDR 10-bit P010 (BT.709/BT.601/Display-P3/BT.2020_SRGB):
				 * identity SRGB transfer, NEVER force PQ EOTF! */
				plan->tm_cfg.transfer.eotf_mode = DIJUN_TM_SRGB;
				plan->tm_cfg.gain_to_full_en = false;
			} else if (lc->color_space == 2) {
				plan->tm_cfg.transfer.eotf_mode = DIJUN_TM_HLG;
				plan->tm_cfg.gain_to_full_en = false;
			} else if (lc->color_space == 3) {
				float target_nits = 1000.0f;
				if (v_ctx != NULL &&
				    v_ctx->std_hdr_meta.hdmi_metadata_type1.max_display_mastering_luminance >= 400u &&
				    v_ctx->std_hdr_meta.hdmi_metadata_type1.max_display_mastering_luminance <= 4000u) {
					target_nits = (float)v_ctx->std_hdr_meta.hdmi_metadata_type1.max_display_mastering_luminance;
				}
				plan->tm_cfg.transfer.eotf_mode = DIJUN_TM_PQ;
				plan->tm_cfg.gain_to_full_en = true;
				plan->tm_cfg.gain_to_full = dijun_dpu_compute_pq_gain_to_full(target_nits);
			} else {
				/* Fail-safe: SDR color_space (0/1/4) without headroom > 1.01
				 * MUST NEVER silently fall through into PQ EOTF! */
				plan->tm_cfg.transfer.eotf_mode = DIJUN_TM_SRGB;
				plan->tm_cfg.gain_to_full_en = false;
			}
			plan->tm_cfg.transfer.oetf_mode = DIJUN_TM_SRGB;
			plan->tm_cfg.transfer.oetf_max = DIJUN_TM_OETF_MAX_12BIT;
		} else {
			/* Explicit SDR UI headroom cap on 12-bit scale (floor >= 2048/4095) */
			plan->tm_cfg.transfer.eotf_mode = DIJUN_TM_SRGB;
			plan->tm_cfg.transfer.oetf_mode = DIJUN_TM_SRGB;
			plan->tm_cfg.transfer.oetf_max = v_ctx->sdr_ui_oetf_max;
		}
		plan->tm_valid = 1u;
		if (allow_cache && p->cached_tm_valid && p->active_tm_blob != 0u &&
		    memcmp(&p->cached_tm_cfg, &plan->tm_cfg, sizeof(plan->tm_cfg)) == 0) {
			plan->tm_blob = p->active_tm_blob;
			plan->tm_reused = 1u;
			if (v_ctx != NULL)
				v_ctx->prepq_tm_blob_cache_hits++;
		} else {
			struct drm_mode_create_blob blob;

			memset(&blob, 0, sizeof(blob));
			blob.data = (uint64_t)(uintptr_t)&plan->tm_cfg;
			blob.length = sizeof(plan->tm_cfg);
			if (io(drm_fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0) {
				plan->tm_blob = blob.blob_id;
				if (v_ctx != NULL)
					v_ctx->prepq_tm_blob_creates++;
			}
		}
	}

	if (lc->is_protected == 0u && p->staged_lut3d_active && p->staged_lut3d_cfg != NULL &&
	    p->prepq_lut3d_en_prop != 0u && p->prepq_lut3d_prop != 0u) {
		plan->lut3d_valid = 1u;
		plan->lut3d_hash = p->staged_lut3d_hash;
		if (allow_cache && p->cached_lut3d_valid && p->active_lut3d_blob != 0u &&
		    p->cached_lut3d_hash == p->staged_lut3d_hash) {
			plan->lut3d_blob = p->active_lut3d_blob;
			plan->lut3d_reused = 1u;
			if (v_ctx != NULL)
				v_ctx->prepq_lut3d_blob_cache_hits++;
		} else {
			struct drm_mode_create_blob blob;

			memset(&blob, 0, sizeof(blob));
			blob.data = (uint64_t)(uintptr_t)p->staged_lut3d_cfg;
			blob.length = sizeof(*p->staged_lut3d_cfg);
			if (io(drm_fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0) {
				plan->lut3d_blob = blob.blob_id;
				if (v_ctx != NULL)
					v_ctx->prepq_lut3d_blob_creates++;
			}
		}
	}
	return 0;
}

static int populate_layers_atomic_req(struct dijun_vdi *v, struct dijun_vdi_atomic_req *req,
	uint32_t crtc_mode_blob,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	const uint32_t *new_fbs, const int *plane_used,
	struct dijun_prepq_blob_plan *out_plans,
	uint32_t *out_wb0_fb, int32_t *wb0_fence_ptr,
	int32_t *present_fd_ptr, int32_t *release_fd_ptr)
{
	uint32_t i;
	int any_protected = 0;
	int in_doze = (v->power_mode == DPU_POWER_MODE_DOZE ||
		v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) ? 1 : 0;
	int rc;

	for (i = 0; i < count; i++) {
		if (layers[i].is_protected != 0u) {
			any_protected = 1;
			break;
		}
	}

	memset(req, 0, sizeof(*req));
	rc = request_add(v, req, v->crtc_id, v->crtc_active_prop, 1);
	if (rc == 0)
		rc = request_add(v, req, v->crtc_id, v->crtc_mode_id_prop, crtc_mode_blob);
	if (rc == 0)
		rc = add_xring_crtc_props_ex(v, req, v->fb_width, v->fb_height, 1u,
			in_doze, any_protected);
	if (rc == 0 && present_fd_ptr != NULL && v->crtc_present_fence_prop != 0)
		rc = request_add(v, req, v->crtc_id, v->crtc_present_fence_prop,
			(uint64_t)(uintptr_t)present_fd_ptr);
	if (rc == 0 && release_fd_ptr != NULL && v->crtc_release_fence_prop != 0)
		rc = request_add(v, req, v->crtc_id, v->crtc_release_fence_prop,
			(uint64_t)(uintptr_t)release_fd_ptr);
	if (rc == 0)
		rc = request_add(v, req, v->connector_id, v->conn_crtc_id_prop, v->crtc_id);
	if (rc == 0)
		rc = add_hdr_connector_props(v, req);
	if (rc == 0 && present_fd_ptr != NULL && out_wb0_fb != NULL && v->wb0_clone_pending) {
		if (any_protected)
			return -EACCES;
		rc = attach_wb0_clone_props(v, req, out_wb0_fb, wb0_fence_ptr);
	}

	/* P0-3-A: Pre-aggregate complete active_rch_mask across ALL layers in this atomic
	 * frame BEFORE programming plane_sram on any plane. */
	uint16_t frame_rch_mask = 0u;
	for (i = 0; i < count; i++) {
		uint32_t pidx = layers[i].plane_index;
		int32_t rch;

		if (pidx >= v->hw_plane_count)
			continue;
		rch = v->has_cmdlist_rch_pool ? layers[i].assigned_rch_id :
			(layers[i].assigned_rch_id >= 0 ? layers[i].assigned_rch_id :
			 (v->hw_planes[pidx].has_rch_id ? (int32_t)v->hw_planes[pidx].rch_id : -1));
		if (rch >= 0 && rch < (int32_t)DIJUN_RCH_COUNT)
			frame_rch_mask |= (uint16_t)(1u << (uint32_t)rch);
	}

	for (i = 0; i < count && rc == 0; i++) {
		struct dijun_vdi_layer_commit sanitized = layers[i];
		const struct dijun_vdi_layer_commit *lc = &sanitized;
		const struct dijun_vdi_plane *p = &v->hw_planes[lc->plane_index];
		uint32_t drm_fmt;
		int is_yuv = 0;
		int is_10bit;
		int is_linear_planar_yuv;
		int32_t dst_x;
		int32_t dst_y;
		int32_t rch_id;
		struct dijun_prepq_blob_plan local_plan;
		struct dijun_prepq_blob_plan *plan = out_plans != NULL ?
			&out_plans[lc->plane_index] : &local_plan;
		uint32_t y2r_blob = 0u;
		uint32_t sc_blob = 0u;
		uint32_t tm_blob = 0u;
		uint32_t lut3d_blob = 0u;

		if (dijun_vdi_sanitize_layer_rects(v, &sanitized) != 0) {
			rc = -EINVAL;
			break;
		}
		if (sanitized.src_x != layers[i].src_x || sanitized.src_y != layers[i].src_y ||
		    sanitized.src_w != layers[i].src_w || sanitized.src_h != layers[i].src_h ||
		    sanitized.dst_x != layers[i].dst_x || sanitized.dst_y != layers[i].dst_y ||
		    sanitized.dst_w != layers[i].dst_w || sanitized.dst_h != layers[i].dst_h) {
			v->crop_sanitized_count++;
		}
		drm_fmt = dijun_vdi_pixel_format_to_drm(lc->format, &is_yuv);
		is_10bit = dijun_vdi_format_is_10bit(lc->format);
		is_linear_planar_yuv = (lc->modifier == 0ull) &&
			format_is_planar_yuv_multiplane(drm_fmt);
		rch_id = v->has_cmdlist_rch_pool ? lc->assigned_rch_id :
			(lc->assigned_rch_id >= 0 ? lc->assigned_rch_id :
			 (p->has_rch_id ? (int32_t)p->rch_id : -1));
		{
			int32_t sx = lc->src_x;
			int32_t sy = lc->src_y;
			uint32_t sw = (uint32_t)lc->src_w;
			uint32_t sh = (uint32_t)lc->src_h;
			uint32_t dw = (uint32_t)lc->dst_w;
			uint32_t dh = (uint32_t)lc->dst_h;

			dst_x = lc->dst_x;
			dst_y = lc->dst_y;
			apply_aod_shift_rect(v, &sx, &sy, &sw, &sh, &dst_x, &dst_y, &dw, &dh);
			sanitized.src_x = sx;
			sanitized.src_y = sy;
			sanitized.src_w = (int32_t)sw;
			sanitized.src_h = (int32_t)sh;
			sanitized.dst_x = dst_x;
			sanitized.dst_y = dst_y;
			sanitized.dst_w = (int32_t)dw;
			sanitized.dst_h = (int32_t)dh;
		}

		if (lc->is_protected != 0u) {
			int rot90_p = ((lc->rotation & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
			int32_t sin_w_p = rot90_p ? lc->src_h : lc->src_w;
			int32_t sin_h_p = rot90_p ? lc->src_w : lc->src_h;
			int scaled_p = (sin_w_p != lc->dst_w) || (sin_h_p != lc->dst_h);

			if (!dijun_protected_modifier_allowed(lc->modifier, is_yuv)) {
				rc = -EINVAL;
				break;
			}
			if (rch_id >= 0 && (is_yuv || rot90_p || scaled_p) &&
			    !rch_id_is_video((uint32_t)rch_id)) {
				rc = -EINVAL;
				break;
			}
			if (v->wb0_clone_pending) {
				rc = -EACCES;
				break;
			}
		}

		(void)create_prepq_blobs_for_layer(v, v->fd, p, lc, is_yuv, is_10bit, rch_id,
			1, plan);
		y2r_blob = plan->y2r_blob;
		sc_blob = plan->scaler_blob;
		tm_blob = plan->tm_blob;
		lut3d_blob = plan->lut3d_blob;

		rc = request_add(v, req, p->id, p->fb_id_prop, new_fbs[lc->plane_index]);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->crtc_id_prop, v->crtc_id);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->src_x_prop, (uint64_t)lc->src_x << 16);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->src_y_prop, (uint64_t)lc->src_y << 16);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->src_w_prop, (uint64_t)lc->src_w << 16);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->src_h_prop, (uint64_t)lc->src_h << 16);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->crtc_x_prop, (uint64_t)(uint32_t)dst_x);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->crtc_y_prop, (uint64_t)(uint32_t)dst_y);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->crtc_w_prop, (uint64_t)(uint32_t)lc->dst_w);
		if (rc == 0)
			rc = request_add(v, req, p->id, p->crtc_h_prop, (uint64_t)(uint32_t)lc->dst_h);
		if (rc == 0 && p->zpos_prop != 0)
			rc = request_add(v, req, p->id, p->zpos_prop, lc->zpos);
		if (rc == 0 && p->alpha_prop != 0)
			rc = request_add(v, req, p->id, p->alpha_prop, lc->alpha);
		if (rc == 0 && p->blend_mode_prop != 0)
			rc = request_add(v, req, p->id, p->blend_mode_prop, lc->blend_mode);
		if (rc == 0 && p->rotation_prop != 0)
			rc = request_add(v, req, p->id, p->rotation_prop, lc->rotation);
		if (rc == 0 && p->acquire_fence_fd_prop != 0)
			rc = request_add(v, req, p->id, p->acquire_fence_fd_prop,
				(present_fd_ptr != NULL && lc->acquire_fence_fd >= 0) ?
				(uint64_t)(int64_t)lc->acquire_fence_fd : (uint64_t)(int64_t)-1);
		if (rc == 0 && p->prepq_y2r_en_prop != 0 && p->prepq_y2r_prop != 0) {
			rc = request_add(v, req, p->id, p->prepq_y2r_en_prop, y2r_blob ? 1ull : 0ull);
			if (rc == 0 && y2r_blob != 0u)
				rc = request_add(v, req, p->id, p->prepq_y2r_prop, y2r_blob);
		}
		if (rc == 0 && p->prepq_scaler_en_prop != 0 && p->prepq_scaler_prop != 0) {
			rc = request_add(v, req, p->id, p->prepq_scaler_en_prop, sc_blob ? 1ull : 0ull);
			if (rc == 0 && sc_blob != 0u)
				rc = request_add(v, req, p->id, p->prepq_scaler_prop, sc_blob);
		}
		if (rc == 0 && p->prepq_tm_en_prop != 0 && p->prepq_tm_prop != 0) {
			rc = request_add(v, req, p->id, p->prepq_tm_en_prop, tm_blob ? 1ull : 0ull);
			if (rc == 0 && tm_blob != 0u)
				rc = request_add(v, req, p->id, p->prepq_tm_prop, tm_blob);
		}
		if (rc == 0 && p->prepq_lut3d_en_prop != 0 && p->prepq_lut3d_prop != 0) {
			uint64_t lut3d_en = (lc->is_protected == 0u && lut3d_blob != 0u) ? 1ull : 0ull;
			rc = request_add(v, req, p->id, p->prepq_lut3d_en_prop, lut3d_en);
			if (rc == 0 && lut3d_en != 0ull)
				rc = request_add(v, req, p->id, p->prepq_lut3d_prop, lut3d_blob);
		}
		if (rc == 0)
			rc = add_xring_plane_props_full(v, req, lc->plane_index, p->id,
				p->ext_state_prop, p->protected_prop, p->sharefd_prop, p->sram_prop,
				p->rch_id_prop, p->cmdlist_node_id_prop, rch_id,
				frame_rch_mask, is_linear_planar_yuv, is_10bit,
				lc->is_protected != 0u, lc->width, lc->fd);
	}
	for (i = 0; i < v->hw_plane_count && rc == 0; i++) {
		if (!plane_used[i] && v->hw_planes[i].active_fb_id != 0) {
			rc = request_add(v, req, v->hw_planes[i].id, v->hw_planes[i].fb_id_prop, 0);
			if (rc == 0)
				rc = request_add(v, req, v->hw_planes[i].id,
					v->hw_planes[i].crtc_id_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_y2r_en_prop != 0)
				rc = request_add(v, req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_y2r_en_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_scaler_en_prop != 0)
				rc = request_add(v, req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_scaler_en_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_tm_en_prop != 0)
				rc = request_add(v, req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_tm_en_prop, 0);
			if (rc == 0 && v->hw_planes[i].prepq_lut3d_en_prop != 0)
				rc = request_add(v, req, v->hw_planes[i].id,
					v->hw_planes[i].prepq_lut3d_en_prop, 0);
		}
	}
	return rc;
}

int dijun_vdi_test_layers(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count)
{
	struct dijun_vdi_atomic_req req;
	uint32_t temp_fbs[DIJUN_VDI_MAX_PLANES];
	struct dijun_prepq_blob_plan temp_plans[DIJUN_VDI_MAX_PLANES];
	int plane_used[DIJUN_VDI_MAX_PLANES];
	uint32_t zpos_used_mask = 0;
	uint32_t test_mode_blob = 0;
	uint64_t saved_frame_no;
	int saved_stage;
	int saved_errno;
	int is_live_crtc;
	uint32_t flags;
	uint32_t i;
	int rc = 0;

	if (v == NULL || layers == NULL || count == 0 || count > v->hw_plane_count)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;

	saved_stage = v->fail_stage;
	saved_errno = v->fail_errno;
	is_live_crtc = (v->powered_on != 0 || v->power_mode == DPU_POWER_MODE_DOZE);
	if (is_live_crtc) {
		if (!v->is_external && v->phase_b_active && v->phase_b_active_blob != 0u) {
			test_mode_blob = v->phase_b_active_blob;
			rc = 0;
		} else {
			rc = ensure_hw_mode_blob(v, &test_mode_blob);
		}
	} else {
		rc = ensure_mode_blob_for_id(v, v->selected_mode, &test_mode_blob);
	}
	if (rc != 0) {
		v->fail_stage = saved_stage;
		v->fail_errno = saved_errno;
		return rc;
	}

	memset(temp_fbs, 0, sizeof(temp_fbs));
	memset(temp_plans, 0, sizeof(temp_plans));
	memset(plane_used, 0, sizeof(plane_used));

	{
		uint16_t seen_rch_mask = 0u;
		uint16_t other_pairs = cross_crtc_other_pair_busy(v, v->crtc_id, 0u);

		for (i = 0; i < count; i++) {
			uint32_t pidx = layers[i].plane_index;
			int32_t rch;

			if (pidx >= v->hw_plane_count || plane_used[pidx]) {
				rc = -EINVAL;
				goto cleanup;
			}
			if (layers[i].zpos >= 16u || (zpos_used_mask & (1u << layers[i].zpos)) != 0) {
				rc = -EINVAL;
				goto cleanup;
			}
			if (v->has_cmdlist_rch_pool) {
				rch = layers[i].assigned_rch_id;
				if (rch < 0 || rch >= (int32_t)DIJUN_RCH_COUNT) {
					rc = -EINVAL;
					goto cleanup;
				}
				if ((seen_rch_mask & (uint16_t)(1u << (uint32_t)rch)) != 0u) {
					rc = -EINVAL;
					goto cleanup;
				}
				seen_rch_mask |= (uint16_t)(1u << (uint32_t)rch);
			} else {
				rch = layers[i].assigned_rch_id >= 0 ? layers[i].assigned_rch_id :
					(v->hw_planes[pidx].has_rch_id ? (int32_t)v->hw_planes[pidx].rch_id : -1);
				if (rch >= (int32_t)DIJUN_RCH_COUNT) {
					rc = -EINVAL;
					goto cleanup;
				}
				if (rch >= 0)
					seen_rch_mask |= (uint16_t)(1u << (uint32_t)rch);
			}
			if (rch >= 0 && (((other_pairs >> (uint32_t)rch) & 1u) != 0u)) {
				rc = -EBUSY;
				goto cleanup;
			}
			zpos_used_mask |= (1u << layers[i].zpos);
			plane_used[pidx] = 1;
			if (layers[i].prebuilt_fb_id != 0u) {
				temp_fbs[pidx] = layers[i].prebuilt_fb_id;
			} else {
				rc = import_fb(v, layers[i].fd, layers[i].width, layers[i].height,
					layers[i].stride, layers[i].format, layers[i].modifier,
					layers[i].slice_h, layers[i].buffer_size, layers[i].has_dmta_tail,
					layers[i].is_protected, &temp_fbs[pidx]);
				if (rc != 0) {
					v->fail_stage = saved_stage;
					v->fail_errno = saved_errno;
					goto cleanup;
				}
			}
		}
	}

	saved_frame_no = v->xring_frame_no;
	rc = populate_layers_atomic_req(v, &req, test_mode_blob, layers, count, temp_fbs,
		plane_used, temp_plans, NULL, NULL, NULL, NULL);
	if (rc == 0) {
		flags = DRM_MODE_ATOMIC_TEST_ONLY |
			(is_live_crtc ? 0u : DRM_MODE_ATOMIC_ALLOW_MODESET);
		rc = request_commit(v, &req, flags, "overlay-test");
	}
	v->xring_frame_no = saved_frame_no;
	v->fail_stage = saved_stage;
	v->fail_errno = saved_errno;

cleanup:
	for (i = 0; i < v->hw_plane_count; i++) {
		if (temp_plans[i].y2r_blob != 0u && !temp_plans[i].y2r_reused)
			destroy_blob_safe(v->fd, temp_plans[i].y2r_blob);
		if (temp_plans[i].scaler_blob != 0u && !temp_plans[i].scaler_reused)
			destroy_blob_safe(v->fd, temp_plans[i].scaler_blob);
		if (temp_plans[i].tm_blob != 0u && !temp_plans[i].tm_reused)
			destroy_blob_safe(v->fd, temp_plans[i].tm_blob);
		if (temp_plans[i].lut3d_blob != 0u && !temp_plans[i].lut3d_reused)
			destroy_blob_safe(v->fd, temp_plans[i].lut3d_blob);
		if (temp_fbs[i] != 0)
			rmfb_transient_safe(v, temp_fbs[i]);
	}
	return rc;
}

int dijun_vdi_commit_layers_fences(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	int32_t *out_present_fence, int32_t *out_release_fence)
{
	struct dijun_vdi_atomic_req req;
	uint32_t new_fbs[DIJUN_VDI_MAX_PLANES];
	struct dijun_prepq_blob_plan new_plans[DIJUN_VDI_MAX_PLANES];
	uint32_t new_wb0_fb = 0u;
	int plane_used[DIJUN_VDI_MAX_PLANES];
	uint32_t zpos_used_mask = 0;
	uint16_t new_rch_mask = 0u;
	uint16_t desired_rch_mask = 0u;
	uint64_t layers_token = 0ull;
	uint32_t i;
	int32_t present_fd = -1;
	int32_t release_fd = -1;
	int32_t wb0_fence = -1;
	int merge_modeset = 0;
	uint32_t target_mode = 0u;
	uint32_t commit_mode_blob = 0u;
	uint32_t cur_bwhz = 60u;
	uint32_t tgt_bwhz = 60u;
	uint32_t linear_layers = 0u;
	int32_t plane_src_fds[DIJUN_VDI_MAX_PLANES];
	uint64_t saved_frame_no;
	int rc = 0;

	if (v == NULL || layers == NULL || count == 0 || count > v->hw_plane_count)
		return -EINVAL;
	if (out_present_fence != NULL)
		*out_present_fence = -1;
	if (out_release_fence != NULL)
		*out_release_fence = -1;
	if (!v->is_external) {
		(void)dijun_vdi_aod_tick_and_guard(v);
		if (v->fp_anim_active)
			(void)dijun_vdi_fp_anim_stop(v, 0);
	}
	if (v->powered_on == 0 && v->power_mode != DPU_POWER_MODE_DOZE)
		return -ENODEV;

	if (!v->is_external) {
		if (v->truetone_enabled && v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
			(void)dijun_vdi_poll_ambient_cct(v, 0);
		if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
			(void)dijun_vdi_step_b6_dynamic_color(v, (uint64_t)(uint32_t)dijun_sys_now_ms());
		dijun_vdi_phaseb_note_activity(v);
		if (v->phase_b_active || v->phase_b_need_sync_restore) {
			int allow_sync_fb = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
				(!v->cur_backlight_known || v->cur_backlight_level > 0u)) ? 1 : 0;
			(void)dijun_vdi_phaseb_restore_normal(v, allow_sync_fb, "layers-commit");
		}
	}

	rc = prepare_commit_mode_target(v, &merge_modeset, &target_mode, &commit_mode_blob);
	if (rc != 0)
		return rc;

	memset(new_fbs, 0, sizeof(new_fbs));
	memset(new_plans, 0, sizeof(new_plans));
	memset(plane_used, 0, sizeof(plane_used));
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++)
		plane_src_fds[i] = -1;

	for (i = 0; i < count; i++) {
		uint32_t pidx = layers[i].plane_index;
		int32_t rch;

		if (pidx >= v->hw_plane_count || plane_used[pidx]) {
			rc = -EINVAL;
			goto fail_import;
		}
		if (layers[i].zpos >= 16u || (zpos_used_mask & (1u << layers[i].zpos)) != 0) {
			rc = -EINVAL;
			goto fail_import;
		}
		if (v->has_cmdlist_rch_pool) {
			rch = layers[i].assigned_rch_id;
			if (rch < 0 || rch >= (int32_t)DIJUN_RCH_COUNT) {
				rc = -EINVAL;
				goto fail_import;
			}
			if ((desired_rch_mask & (uint16_t)(1u << (uint32_t)rch)) != 0u) {
				rc = -EINVAL;
				goto fail_import;
			}
			desired_rch_mask |= (uint16_t)(1u << (uint32_t)rch);
		} else {
			rch = layers[i].assigned_rch_id >= 0 ? layers[i].assigned_rch_id :
				(v->hw_planes[pidx].has_rch_id ? (int32_t)v->hw_planes[pidx].rch_id : -1);
			if (rch >= (int32_t)DIJUN_RCH_COUNT) {
				rc = -EINVAL;
				goto fail_import;
			}
			if (rch >= 0)
				desired_rch_mask |= (uint16_t)(1u << (uint32_t)rch);
		}
		zpos_used_mask |= (1u << layers[i].zpos);
		plane_used[pidx] = 1;
	}
	if (v->has_cmdlist_rch_pool && desired_rch_mask == 0u) {
		rc = -EINVAL;
		goto fail_import;
	}
	if (desired_rch_mask != 0u) {
		rc = cross_crtc_try_reserve_mask(v, v->crtc_id, desired_rch_mask, 0u, &layers_token);
		if (rc != 0)
			goto fail_import;
	}

	for (i = 0; i < count; i++) {
		uint32_t pidx = layers[i].plane_index;

		if (layers[i].is_protected != 0u && v->wb0_clone_pending) {
			rc = -EACCES;
			goto fail_import;
		}
		plane_src_fds[pidx] = layers[i].fd;
		if (layers[i].prebuilt_fb_id != 0u) {
			new_fbs[pidx] = layers[i].prebuilt_fb_id;
		} else {
			rc = import_fb(v, layers[i].fd, layers[i].width, layers[i].height,
				layers[i].stride, layers[i].format, layers[i].modifier,
				layers[i].slice_h, layers[i].buffer_size, layers[i].has_dmta_tail,
				layers[i].is_protected, &new_fbs[pidx]);
			if (rc != 0)
				goto fail_import;
		}
		if (layers[i].fd >= 0 && layers[i].is_protected == 0u) {
			sync_linear_rgb_dmabuf_for_device(layers[i].fd, layers[i].format,
				layers[i].modifier, layers[i].acquire_fence_fd,
				layers[i].dmabuf_sync_skip, layers[i].dmabuf_cpu_write);
		}
	}

	for (i = 0; i < count; i++) {
		if (layers[i].modifier == 0ull)
			linear_layers++;
	}
	if (v->hw_mode < v->mode_count)
		cur_bwhz = v->modes[v->hw_mode].vblank_hz > 0u ?
			v->modes[v->hw_mode].vblank_hz : v->modes[v->hw_mode].refresh;
	tgt_bwhz = (merge_modeset && target_mode < v->mode_count) ?
		(v->modes[target_mode].vblank_hz > 0u ?
			v->modes[target_mode].vblank_hz : v->modes[target_mode].refresh) :
		cur_bwhz;
	vote_xring_bandwidth_layers(v, v->fb_width, v->fb_height,
		(merge_modeset && tgt_bwhz > cur_bwhz) ? tgt_bwhz : cur_bwhz,
		count, linear_layers > 0u ? 1 : 0, 1, 1);

	/* Wave H2 B-6 (P0-2): Bind PrePQ AdaptiveHDR 3DLUT on non-protected HDR planes
	 * (strictly honoring Wave A-W2 Widevine L1 protection & DynHdr RPU precedence). */
	if (!v->is_external) {
		int ahdr_en = dijun_hist_sdr2hdr_is_adaptive_hdr_enabled(&v->hist_sdr2hdr);
		for (i = 0u; i < count; i++) {
			uint32_t pidx = layers[i].plane_index;
			uint32_t pbit;
			if (pidx >= v->hw_plane_count || pidx >= DIJUN_VDI_MAX_PLANES)
				continue;
			pbit = 1u << pidx;
			if (layers[i].is_protected != 0u) {
				if (v->hw_planes[pidx].staged_lut3d_active != 0u ||
				    (v->b6_prepq_staged_plane_mask & pbit) != 0u)
					dijun_vdi_clear_plane_lut3d(v, pidx);
				continue;
			}
			if (ahdr_en && layers[i].is_hdr_layer != 0) {
				if (v->hw_planes[pidx].staged_lut3d_active == 0u ||
				    (v->b6_prepq_staged_plane_mask & pbit) != 0u) {
					uint8_t htype = v->spatial_dap_vision_active ?
						DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR :
						DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG;
					(void)dijun_vdi_stage_prepq_adaptive_hdr_for_layer(
						v, &layers[i], NULL, htype);
				}
			} else if ((v->b6_prepq_staged_plane_mask & pbit) != 0u) {
				dijun_vdi_clear_plane_lut3d(v, pidx);
			}
		}
	}

	saved_frame_no = v->xring_frame_no;
	rc = populate_layers_atomic_req(v, &req, commit_mode_blob, layers, count, new_fbs,
		plane_used, new_plans, &new_wb0_fb, &wb0_fence,
		out_present_fence != NULL ? &present_fd : NULL,
		out_release_fence != NULL ? &release_fd : NULL);
	if (rc != 0)
		goto fail_import;

	{
		uint32_t commit_flags = merge_modeset ? DRM_MODE_ATOMIC_ALLOW_MODESET : 0u;

		if (merge_modeset && v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 1, 1);
		rc = request_commit(v, &req, commit_flags,
			merge_modeset ? "overlay-modeset" : "overlay");
		if (rc == -EINVAL && merge_modeset && target_mode < DIJUN_VDI_MAX_MODES) {
			int idx;
			uint32_t rebuilt_blob = 0u;

			v->mode_blobs[target_mode] = 0u;
			if (v->hw_mode_blob == commit_mode_blob)
				v->hw_mode_blob = 0u;
			if (v->mode_blob == commit_mode_blob)
				v->mode_blob = 0u;
			v->xring_frame_no = saved_frame_no;
			if (ensure_mode_blob_for_id(v, target_mode, &rebuilt_blob) == 0 &&
			    rebuilt_blob != 0u) {
				commit_mode_blob = rebuilt_blob;
				for (idx = 0; idx < req.prop_count; idx++) {
					if (req.props[idx] == v->crtc_mode_id_prop) {
						req.values[idx] = commit_mode_blob;
					} else if (v->crtc_frame_no_prop != 0 &&
						   req.props[idx] == v->crtc_frame_no_prop) {
						v->xring_frame_no = saved_frame_no + 1ull;
						req.values[idx] = v->xring_frame_no;
					}
				}
				rc = request_commit(v, &req, commit_flags, "overlay-modeset");
			}
		}
		if (merge_modeset && v->vblank_gate_cb != NULL)
			v->vblank_gate_cb(v->vblank_gate_user, 0, v->powered_on);
	}
	if (rc != 0) {
		if (merge_modeset)
			rollback_failed_deferred_modeset(v, rc);
		goto fail_import;
	}

	if (merge_modeset) {
		finalize_merged_commit_modeset(v, target_mode, commit_mode_blob);
		if (tgt_bwhz < cur_bwhz)
			vote_xring_bandwidth_layers(v, v->fb_width, v->fb_height, tgt_bwhz,
				count, linear_layers > 0u ? 1 : 0, 1, 1);
	}
	{
		int commit_now_ms = dijun_sys_now_ms();

		if (commit_now_ms > 0)
			v->last_frame_commit_ms = commit_now_ms;
		v->frame_prepare_in_flight = 0u;
		if (!v->is_external && v->power_mode == DPU_POWER_MODE_ON &&
		    v->fb_width > 0u && v->fb_height > 0u) {
			int committed_protected = 0;
			for (i = 0; i < count; i++) {
				if (layers[i].is_protected != 0u) {
					committed_protected = 1;
					break;
				}
			}
			v->color_transform_dirty = 0;
			v->post_3dlut_dirty = 0;
			v->post_dither_dirty = 0;
			if (!committed_protected) {
				v->post_gamma_dirty = 0;
				v->post_hist_dirty = 0;
			} else {
				/* Keep dirty so the next unprotected frame re-arms HIST & USR_GAMMA. */
				if (v->post_gamma_en)
					v->post_gamma_dirty = 1;
				if (v->post_hist_read_mode != DIJUN_HIST_READ_DISABLE)
					v->post_hist_dirty = 1;
			}
			v->postpq_deferred_set_ms = 0;
			v->postpq_flush_retries = 0u;
		}
	}
	vdi_clear_active_client_fd(v);

	/* 记录当前驻留平面几何快照（含 assigned_rch_id），供静止态 timing_switch 重附带平面 */
	v->last_commit_was_layers = 1;
	v->last_layer_count = count <= DIJUN_VDI_MAX_PLANES ? count : DIJUN_VDI_MAX_PLANES;
	for (i = 0; i < v->hw_plane_count; i++)
		v->hw_planes[i].active_rch_id = -1;
	for (i = 0; i < v->last_layer_count; i++) {
		int32_t rch = layers[i].assigned_rch_id;

		v->last_layers[i] = layers[i];
		(void)dijun_vdi_sanitize_layer_rects(v, &v->last_layers[i]);
		v->last_layers[i].fd = -1;
		v->last_layers[i].acquire_fence_fd = -1;
		if (layers[i].plane_index < v->hw_plane_count) {
			if (rch < 0 && v->hw_planes[layers[i].plane_index].has_rch_id)
				rch = (int32_t)v->hw_planes[layers[i].plane_index].rch_id;
			v->hw_planes[layers[i].plane_index].active_rch_id = rch;
		}
		if (rch >= 0 && rch < (int32_t)DIJUN_RCH_COUNT)
			new_rch_mask |= (uint16_t)(1u << (uint32_t)rch);
	}
	v->active_rch_mask = new_rch_mask;
	if (layers_token != 0ull)
		cross_crtc_commit_reserved(v, v->crtc_id, layers_token, new_rch_mask);
	if (new_wb0_fb != 0u) {
		if (v->active_wb0_fb_id != 0u)
			rmfb_safe(v, v->active_wb0_fb_id);
		v->active_wb0_fb_id = new_wb0_fb;
		if (v->wb0_out_fence_ptr != NULL)
			*v->wb0_out_fence_ptr = wb0_fence;
		else if (wb0_fence >= 0)
			dijun_vdi_close_owned_fence(wb0_fence);
		release_wb0_clone_pending(v);
	}

	/* 提交成功：RMFB 释放每一路上帧旧 FB，并按内容去重缓存更新/释放 PrePQ Blob */
	if (v->active_client_fb != 0) {
		uint32_t cfb = v->active_client_fb;
		int still_active = 0;

		for (i = 0; i < v->hw_plane_count; i++) {
			if (v->hw_planes[i].active_fb_id == cfb) {
				still_active = 1;
				break;
			}
		}
		if (!still_active)
			rmfb_transient_safe(v, cfb);
		v->active_client_fb = 0;
	}
	for (i = 0; i < v->hw_plane_count; i++) {
		struct dijun_vdi_plane *p = &v->hw_planes[i];
		uint32_t prev = p->active_fb_id;

		if (!plane_used[i]) {
			destroy_plane_prepq_blobs(v, p);
		} else {
			if (!new_plans[i].y2r_reused) {
				if (p->active_y2r_blob != 0u)
					destroy_blob_safe(v->fd, p->active_y2r_blob);
				p->active_y2r_blob = new_plans[i].y2r_blob;
				p->cached_y2r_valid = (new_plans[i].y2r_blob != 0u &&
					new_plans[i].y2r_valid) ? 1u : 0u;
				if (p->cached_y2r_valid)
					memcpy(&p->cached_y2r_cfg, &new_plans[i].y2r_cfg,
						sizeof(p->cached_y2r_cfg));
			}
			if (!new_plans[i].scaler_reused) {
				if (p->active_scaler_blob != 0u)
					destroy_blob_safe(v->fd, p->active_scaler_blob);
				p->active_scaler_blob = new_plans[i].scaler_blob;
				p->cached_scaler_valid = (new_plans[i].scaler_blob != 0u &&
					new_plans[i].scaler_valid) ? 1u : 0u;
				if (p->cached_scaler_valid)
					memcpy(&p->cached_scaler_cfg, &new_plans[i].scaler_cfg,
						sizeof(p->cached_scaler_cfg));
			}
			if (!new_plans[i].tm_reused) {
				if (p->active_tm_blob != 0u)
					destroy_blob_safe(v->fd, p->active_tm_blob);
				p->active_tm_blob = new_plans[i].tm_blob;
				p->cached_tm_valid = (new_plans[i].tm_blob != 0u &&
					new_plans[i].tm_valid) ? 1u : 0u;
				if (p->cached_tm_valid)
					memcpy(&p->cached_tm_cfg, &new_plans[i].tm_cfg,
						sizeof(p->cached_tm_cfg));
			}
			if (!new_plans[i].lut3d_reused) {
				if (p->active_lut3d_blob != 0u)
					destroy_blob_safe(v->fd, p->active_lut3d_blob);
				p->active_lut3d_blob = new_plans[i].lut3d_blob;
				p->cached_lut3d_valid = (new_plans[i].lut3d_blob != 0u &&
					new_plans[i].lut3d_valid) ? 1u : 0u;
				p->cached_lut3d_hash = p->cached_lut3d_valid ?
					new_plans[i].lut3d_hash : 0ULL;
			}
			/* R4P10 P1-08: Increment dyn_hdr_hw_3dlut_applied_count ONLY after real atomic commit succeeds */
			if (new_plans[i].lut3d_blob != 0u && new_plans[i].lut3d_valid)
				v->dyn_hdr_hw_3dlut_applied_count++;
		}
		p->active_fb_id = plane_used[i] ? new_fbs[i] : 0;
		if (plane_used[i])
			plane_set_resident_fd(v, p, plane_src_fds[i]);
		else
			plane_clear_resident_fd(p);
		if (prev != 0 && prev != p->active_fb_id)
			rmfb_transient_safe(v, prev);
	}
	sync_solid_committed_slots(v);
	if (v->splash_gem_handle != 0u && v->frame_commit_count >= 2u)
		destroy_splash_fb(v);
	if (out_present_fence != NULL)
		*out_present_fence = present_fd;
	else if (present_fd >= 0)
		dijun_vdi_close_owned_fence(present_fd);
	if (out_release_fence != NULL)
		*out_release_fence = release_fd;
	else if (release_fd >= 0)
		dijun_vdi_close_owned_fence(release_fd);
	if (!v->is_external && !v->bootanim_window_closed)
		dijun_vdi_bootanim_backlight_tick(v, 1);
	if (!v->is_external)
		als_roi_on_layers_commit_ok(v, layers, count);
	return 0;

fail_import:
	if (layers_token != 0ull)
		cross_crtc_abort_reserved(v, v->crtc_id, layers_token);
	if (present_fd >= 0)
		dijun_vdi_close_owned_fence(present_fd);
	if (release_fd >= 0)
		dijun_vdi_close_owned_fence(release_fd);
	if (wb0_fence >= 0)
		dijun_vdi_close_owned_fence(wb0_fence);
	if (new_wb0_fb != 0u)
		rmfb_transient_safe(v, new_wb0_fb);
	release_wb0_clone_pending(v);
	for (i = 0; i < v->hw_plane_count; i++) {
		if (new_plans[i].y2r_blob != 0u && !new_plans[i].y2r_reused)
			destroy_blob_safe(v->fd, new_plans[i].y2r_blob);
		if (new_plans[i].scaler_blob != 0u && !new_plans[i].scaler_reused)
			destroy_blob_safe(v->fd, new_plans[i].scaler_blob);
		if (new_plans[i].tm_blob != 0u && !new_plans[i].tm_reused)
			destroy_blob_safe(v->fd, new_plans[i].tm_blob);
		if (new_plans[i].lut3d_blob != 0u && !new_plans[i].lut3d_reused)
			destroy_blob_safe(v->fd, new_plans[i].lut3d_blob);
		if (new_plans[i].lut3d_valid) {
			v->dyn_hdr_hw_3dlut_commit_fail_count++;
			if (!new_plans[i].lut3d_reused)
				dijun_vdi_clear_plane_lut3d(v, i);
		}
		if (new_fbs[i] != 0)
			rmfb_transient_safe(v, new_fbs[i]);
	}
	return rc;
}

int dijun_vdi_commit_layers(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	int32_t *out_present_fence)
{
	return dijun_vdi_commit_layers_fences(v, layers, count, out_present_fence, NULL);
}

void dijun_vdi_fini(struct dijun_vdi *v)
{
	uint32_t i;

	if (v == NULL)
		return;
	cross_crtc_destroy_slot(v, v->crtc_id);
	(void)dijun_vdi_fp_anim_stop(v, 0);
	unmap_aod_fp_slots(v);
	dijun_aod_fp_anim_release(&v->fp_anim_cache);
	frame_telemetry_unmap(v);
	dijun_als_roi_producer_fini(&v->als_roi, dijun_sys_now_ns());
	v->pre_on_active = 0u;
	v->pre_on_bl_fallback_applied = 0u;
	if (!v->is_external) {
		if (v->truetone_cct_subscribed) {
			dijun_sys_ambient_cct_unsubscribe();
			v->truetone_cct_subscribed = 0u;
		}
		sync_mi_disp_peak_hdr(v, 1);
		sync_mi_disp_ctrl_all(v, 0u, 1);
	}
	if (v->fd >= 0) {
		int err = 0;

		release_active_plane_fbs(v);
		destroy_aod_and_solid_fbs(v);
		for (i = 0; i < DIJUN_VDI_MAX_FB; i++) {
			if (v->fb_id[i] != 0) {
				rmfb_safe(v, v->fb_id[i]);
				v->fb_id[i] = 0;
			}
			if (v->gem_handle[i] != 0) {
				struct drm_mode_destroy_dumb destroy;

				memset(&destroy, 0, sizeof(destroy));
				destroy.handle = v->gem_handle[i];
				(void)io(v->fd, DRM_IOCTL_MODE_DESTROYDUMB, &destroy, &err);
				v->gem_handle[i] = 0;
			}
		}
		for (i = 0; i < DIJUN_VDI_MAX_MODES; i++) {
			if (v->mode_blobs[i] != 0) {
				if (v->mode_blobs[i] == v->hw_mode_blob)
					v->hw_mode_blob = 0;
				if (v->mode_blobs[i] == v->mode_blob)
					v->mode_blob = 0;
				destroy_blob_safe(v->fd, v->mode_blobs[i]);
				v->mode_blobs[i] = 0;
			}
		}
		for (i = 0; i < v->ddic_mode_count && i < DIJUN_VDI_MAX_DDIC_MODES; i++) {
			if (v->ddic_modes[i].blob_id != 0u) {
				destroy_blob_safe(v->fd, v->ddic_modes[i].blob_id);
				v->ddic_modes[i].blob_id = 0u;
			}
		}
		if (v->hw_mode_blob != 0 && v->hw_mode_blob != v->mode_blob) {
			destroy_blob_safe(v->fd, v->hw_mode_blob);
			v->hw_mode_blob = 0;
		}
		if (v->mode_blob != 0) {
			destroy_blob_safe(v->fd, v->mode_blob);
			v->mode_blob = 0;
		}
		v->hw_mode_blob = 0;
		if (v->matrix_blob != 0) {
			destroy_blob_safe(v->fd, v->matrix_blob);
			v->matrix_blob = 0;
		}
		if (v->color_matrix_blob != 0) {
			destroy_blob_safe(v->fd, v->color_matrix_blob);
			v->color_matrix_blob = 0;
		}
		if (v->post_3dlut_blob != 0) {
			destroy_blob_safe(v->fd, v->post_3dlut_blob);
			v->post_3dlut_blob = 0;
		}
		if (v->post_gamma_blob != 0u) {
			destroy_blob_safe(v->fd, v->post_gamma_blob);
			v->post_gamma_blob = 0u;
		}
		if (v->post_hist_cfg_blob != 0u) {
			destroy_blob_safe(v->fd, v->post_hist_cfg_blob);
			v->post_hist_cfg_blob = 0u;
		}
		if (__atomic_load_n(&v->hist_event_registered, __ATOMIC_ACQUIRE) != 0u &&
		    v->crtc_id != 0u) {
			struct dpu_drm_event_req hreq;
			int herr = 0;

			memset(&hreq, 0, sizeof(hreq));
			hreq.object_id = v->crtc_id;
			hreq.object_type = DRM_MODE_OBJECT_CRTC;
			hreq.event_type = DRM_PRIVATE_EVENT_HISTOGRAM;
			(void)io(v->fd, DRM_IOCTL_DPU_UNREGISTER_EVENT, &hreq, &herr);
			__atomic_store_n(&v->hist_event_registered, 0u, __ATOMIC_RELEASE);
		}
		if (v->hdr_output_blob != 0) {
			destroy_blob_safe(v->fd, v->hdr_output_blob);
			v->hdr_output_blob = 0;
		}
		if (!v->shared_fd) {
			(void)io(v->fd, DRM_IOCTL_DROP_MASTER, NULL, &err);
			dijun_sys_close(v->fd);
		}
		v->fd = -1;
	}
	for (i = 0; i < DIJUN_VDI_MAX_PLANES; i++) {
		if (v->hw_planes[i].staged_lut3d_cfg != NULL) {
			free(v->hw_planes[i].staged_lut3d_cfg);
			v->hw_planes[i].staged_lut3d_cfg = NULL;
		}
		v->hw_planes[i].staged_lut3d_active = 0u;
		v->hw_planes[i].staged_lut3d_hash = 0ULL;
		v->hw_planes[i].cached_lut3d_valid = 0u;
		v->hw_planes[i].cached_lut3d_hash = 0ULL;
		v->hw_planes[i].active_lut3d_blob = 0u;
	}
	v->mi_disp_feat_unsupported_mask = 0u;
	v->dyn_hdr_lut_provider = NULL;
	v->dyn_hdr_lut_provider_user = NULL;
	v->dyn_hdr_lut_source_last = DIJUN_DYN_HDR_LUT_SRC_NONE;
	v->hdr_meta_active = 0;
	v->peak_hdr_mode = 0;
	v->peak_hdr_hw_enabled = 0;
	v->spatial_dap_status_hw_enabled = 0;
	v->color_transform_en = 0;
	v->color_transform_dirty = 0;
	v->post_3dlut_en = 0;
	v->post_3dlut_dirty = 0;
	v->post_3dlut_hash = 0ULL;
	v->post_3dlut_hdr_bypassed = 0;
	v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
	v->cie2015_last_status = DIJUN_CIE2015_STATUS_UNINIT;
	memset(&v->mi_disp_ctrl, 0, sizeof(v->mi_disp_ctrl));
	v->last_hw_bl_dbv = 0u;
	v->postpq_deferred_set_ms = 0;
	v->postpq_flush_retries = 0u;
	memset(&v->color_transform_cfg, 0, sizeof(v->color_transform_cfg));
	v->gamut_matrix_active = 0;
	memset(&v->gamut_matrix_cfg, 0, sizeof(v->gamut_matrix_cfg));
	v->transform_matrix_active = 0;
	memset(&v->transform_matrix_cfg, 0, sizeof(v->transform_matrix_cfg));
	v->effect_matrix_active = 0;
	memset(&v->effect_matrix_cfg, 0, sizeof(v->effect_matrix_cfg));
	v->effect_state_seq = 0u;
	v->effect_color_mode = 0;
	v->effect_xcc_mode = 0;
	v->effect_flags = 0u;
	v->effect_hdr_bypassed = 0;
	v->gamut_hdr_bypassed = 0;
	v->mi_disp_hbm_enabled = 0;
	v->mi_disp_flat_mode = 0;
	v->mi_disp_flat_mode_known = 0;
	v->mi_disp_last_lux = 0u;
	v->mi_disp_lux_known = 0;
	v->active_rch_mask = 0u;
	cross_crtc_destroy_slot(v, v->crtc_id);
	release_wb0_clone_pending(v);
	dijun_veu_fini(&v->veu_ctx);
	dijun_hist_sdr2hdr_fini(&v->hist_sdr2hdr);
	dijun_cb1_bridge_fini(&v->cb1_bridge);
	v->post_gamma_en = 0;
	v->post_gamma_dirty = 0;
	v->post_dither_en = 0;
	v->post_dither_dirty = 0;
	if (v->cie2015_cached_raw_14739 != NULL) {
		free(v->cie2015_cached_raw_14739);
		v->cie2015_cached_raw_14739 = NULL;
	}
	v->cie2015_cached_raw_file[0] = '\0';
	v->cie2015_cached_raw_valid = 0u;
	v->b6_asset_dir_override[0] = '\0';
	v->b6_prepq_staged_plane_mask = 0u;
	v->b6_prepq_last_used_seeded = 0u;
	v->b6_tt2_last_mode_wp_valid = 0u;
	for (i = 0u; i < DIJUN_VDI_MAX_PLANES; i++) {
		v->b6_prepq_cached_lut_id[i] = -1;
		v->b6_prepq_cached_mode[i] = -2;
	}
	v->cie2015_cached_ref_wp_valid = 0u;
	v->sre_lch_en = 0u;
	v->qingshan_eyecare_en = 0u;
	v->qingshan_level = 0u;
	v->rhythm_eyecare_en = 0u;
	v->rhythm_hdr_bypassed = 0u;
	v->b6_paper_mode = 0u;
	v->b6_classic_eyecare_en = 0u;
	v->b6_truetone_v2_en = 0u;
	dijun_rhythm_state_init(&v->rhythm_state);
	v->post_hist_dirty = 0;
	v->post_hist_read_mode = 0u;
	v->adaptive_hdr_last_lut_id = -1;
	v->hist_event_registered = 0u;
	v->dp_hdr_meta_pkt.buffer = NULL;
	v->dp_hdr_meta_pkt.size = 0;
	v->init_state = 0;
	v->powered_on = 0;
	v->power_mode = DPU_POWER_MODE_OFF;
	v->handoff_done = 0;
	v->hw_mode = 0;
	v->hw_mode_blob = 0;
	v->has_pending_mode = 0;
	v->pending_mode_id = 0;
	v->pending_mode_due_ms = 0;
	v->frame_commit_count = 0;
	v->modeset_exec_count = 0;
	v->modeset_coalesced_count = 0;
	v->errno_22_count = 0;
	v->last_commit_was_layers = 0;
	v->last_layer_count = 0;
	v->bw_log_count = 0;
	v->xring_frame_no = 0;
	v->last_voted_bw_mbs = 0;
	v->bw_voted = 0;
	v->bw_unsupported = 0;
	v->aod_active = 0u;
	v->aod_timed_out = 0u;
	v->aod_doze_bl_mode = DIJUN_DOZE_BL_NORMAL;
	v->aod_doze_bl_latched = 0u;
	v->aod_has_pre_doze_mode = 0;
	v->aod_pre_doze_mode_id = 0u;
	phaseb_clear_active_fields(v);
	v->ddic_mode_count = 0u;
	v->phase_b_fused = 0;
	v->phase_b_fuse_reason = DIJUN_PHASEB_FUSE_NONE;
	v->phase_b_consec_errors = 0u;
	v->phase_b_enter_count = 0u;
	v->phase_b_leave_count = 0u;
	v->phase_b_nonblock_commits = 0u;
	v->phase_b_low_bl_blocks = 0u;
	v->phase_b_last_activity_ms = 0ull;
	v->phase_b_last_ioctl_us = 0ull;
	v->phase_b_max_ioctl_us = 0ull;
	v->phase_b_fuse_latency_us = 0ull;
	v->dp_diag_last_log_ms = 0ull;
	v->dp_diag_last_mode = 0;
	v->dp_diag_snapshot_count = 0u;
	v->dp_mirror_afbc_scaler_skips = 0u;
	v->prepq_y2r_blob_creates = 0u;
	v->prepq_y2r_blob_cache_hits = 0u;
	v->prepq_scaler_blob_creates = 0u;
	v->prepq_scaler_blob_cache_hits = 0u;
	v->prepq_tm_blob_creates = 0u;
	v->prepq_tm_blob_cache_hits = 0u;
}

int dijun_vdi_client_fence_owned(struct dijun_vdi *v, int32_t fd)
{
	(void)v;
	if (fd >= 0)
		(void)dijun_sys_close(fd);
	return 0;
}

void dijun_vdi_close_owned_fence(int32_t fd)
{
	if (fd >= 0)
		(void)dijun_sys_close(fd);
}

/* ---------- 硬件 VBlank 助手 ---------- */

int dijun_vdi_vblank_supported(struct dijun_vdi *v)
{
	struct drm_get_cap cap;
	int err = 0;

	if (v == NULL || v->fd < 0)
		return 0;
	if (!v->vblank_cap_checked) {
		memset(&cap, 0, sizeof(cap));
		cap.capability = DRM_CAP_CRTC_IN_VBLANK_EVENT;
		if (io(v->fd, DRM_IOCTL_GET_CAP, &cap, &err) == 0 && cap.value != 0)
			v->vblank_in_event_supported = 1;
		else
			v->vblank_in_event_supported = 0;
		v->vblank_cap_checked = 1;
	}
	return v->vblank_in_event_supported;
}

int dijun_vdi_queue_vblank_fd(int fd, uint32_t crtc_id, uint64_t user_data, uint64_t *out_seq)
{
	struct drm_crtc_queue_sequence qs;
	int err = 0;

	if (fd < 0 || crtc_id == 0)
		return -ENODEV;
	memset(&qs, 0, sizeof(qs));
	qs.crtc_id = crtc_id;
	qs.flags = DRM_CRTC_SEQUENCE_RELATIVE | DRM_CRTC_SEQUENCE_NEXT_ON_MISS;
	qs.sequence = 1;
	qs.user_data = user_data;
	if (io(fd, DRM_IOCTL_CRTC_QUEUE_SEQUENCE, &qs, &err) != 0)
		return -err;
	if (out_seq != NULL)
		*out_seq = qs.sequence;
	return 0;
}

int dijun_vdi_queue_vblank(struct dijun_vdi *v, uint64_t user_data, uint64_t *out_seq)
{
	if (v == NULL)
		return -ENODEV;
	return dijun_vdi_queue_vblank_fd(v->fd, v->crtc_id, user_data, out_seq);
}

typedef char dijun_chk_dpu_event_req_sz[(sizeof(struct dpu_drm_event_req) == 12u) ? 1 : -1];
typedef char dijun_chk_dpu_event_res_sz[(sizeof(struct dpu_drm_event_res) == 16u) ? 1 : -1];

static int g_hw_vsync_use_legacy = 0;

#ifdef DIJUN_HOST_TEST
void dijun_vdi_reset_hw_vsync_cache_for_test(void)
{
	__atomic_store_n(&g_hw_vsync_use_legacy, 0, __ATOMIC_RELEASE);
}
#endif

int dijun_vdi_register_hw_vsync_fd(int fd, uint32_t crtc_id, uint32_t *out_event_type)
{
	static uint32_t g_reg_log_cnt = 0;
	struct dpu_drm_event_req req;
	int err = 0;

	if (fd < 0 || crtc_id == 0u)
		return -EINVAL;
	if (__atomic_load_n(&g_hw_vsync_use_legacy, __ATOMIC_ACQUIRE) != 0) {
		memset(&req, 0, sizeof(req));
		req.object_id = crtc_id;
		req.object_type = DRM_MODE_OBJECT_CRTC;
		req.event_type = DRM_PRIVATE_EVENT_VSYNC_LEGACY;
		if (io(fd, DRM_IOCTL_DPU_REGISTER_EVENT, &req, &err) == 0) {
			if (out_event_type != NULL)
				*out_event_type = req.event_type;
			return 0;
		}
		return -err;
	}
	memset(&req, 0, sizeof(req));
	req.object_id = crtc_id;
	req.object_type = DRM_MODE_OBJECT_CRTC;
	req.event_type = DRM_PRIVATE_EVENT_VSYNC_OS4;
	if (io(fd, DRM_IOCTL_DPU_REGISTER_EVENT, &req, &err) == 0) {
		if (out_event_type != NULL)
			*out_event_type = req.event_type;
		if (g_reg_log_cnt < 4u) {
			g_reg_log_cnt++;
			vdi_log("hw-vsync register ok crtc=%u event=0x%x", crtc_id, req.event_type);
		}
		return 0;
	}
	if (err == EINVAL) {
		int err2 = 0;
		memset(&req, 0, sizeof(req));
		req.object_id = crtc_id;
		req.object_type = DRM_MODE_OBJECT_CRTC;
		req.event_type = DRM_PRIVATE_EVENT_VSYNC_LEGACY;
		if (io(fd, DRM_IOCTL_DPU_REGISTER_EVENT, &req, &err2) == 0) {
			__atomic_store_n(&g_hw_vsync_use_legacy, 1, __ATOMIC_RELEASE);
			if (out_event_type != NULL)
				*out_event_type = req.event_type;
			if (g_reg_log_cnt < 4u) {
				g_reg_log_cnt++;
				vdi_log("hw-vsync register fallback ok crtc=%u event=0x%x cached=1",
					crtc_id, req.event_type);
			}
			return 0;
		}
		return -err2;
	}
	return -err;
}

int dijun_vdi_unregister_hw_vsync_fd(int fd, uint32_t crtc_id, uint32_t event_type)
{
	struct dpu_drm_event_req req;
	int err = 0;

	if (fd < 0 || crtc_id == 0u)
		return -EINVAL;
	memset(&req, 0, sizeof(req));
	req.object_id = crtc_id;
	req.object_type = DRM_MODE_OBJECT_CRTC;
	req.event_type = event_type ? event_type : DRM_PRIVATE_EVENT_VSYNC_OS4;
	if (io(fd, DRM_IOCTL_DPU_UNREGISTER_EVENT, &req, &err) != 0)
		return -err;
	return 0;
}

int dijun_vdi_read_vblank_events_fd(int fd,
	struct dijun_vdi_vblank_event *out, int max_events)
{
	static uint64_t g_hw_vsync_seq = 0;
	char buf[1024];
	long n;
	long off = 0;
	int count = 0;

	if (fd < 0 || out == NULL || max_events <= 0)
		return -EINVAL;
	do {
		n = dijun_sys_read(fd, buf, sizeof(buf));
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		return -errno;
	while (off + (long)sizeof(struct drm_event) <= n && count < max_events) {
		const struct drm_event *ev = (const struct drm_event *)(buf + off);

		if (ev->length < sizeof(struct drm_event) || off + (long)ev->length > n)
			break;
		if (ev->type == DRM_EVENT_CRTC_SEQUENCE &&
			ev->length >= sizeof(struct drm_event_crtc_sequence)) {
			const struct drm_event_crtc_sequence *seq =
				(const struct drm_event_crtc_sequence *)ev;
			out[count].sequence = seq->sequence;
			out[count].time_ns = seq->time_ns > 0 ? (uint64_t)seq->time_ns :
				dijun_sys_now_ns();
			out[count].user_data = seq->user_data;
			out[count].event_type = DRM_EVENT_CRTC_SEQUENCE;
			out[count].hist_blob_id = 0u;
			count++;
		} else if (ev->type == DRM_EVENT_VBLANK &&
			ev->length >= sizeof(struct drm_event) + 24u) {
			const uint32_t *u32 = (const uint32_t *)(buf + off + sizeof(struct drm_event));
			uint64_t user_data = ((uint64_t)u32[1] << 32) | u32[0];
			uint32_t tv_sec = u32[2];
			uint32_t tv_usec = u32[3];
			uint32_t seq32 = u32[4];

			out[count].sequence = seq32;
			out[count].time_ns = (uint64_t)tv_sec * 1000000000ull +
				(uint64_t)tv_usec * 1000ull;
			out[count].user_data = user_data;
			out[count].event_type = DRM_EVENT_VBLANK;
			out[count].hist_blob_id = 0u;
			count++;
		} else if ((ev->type == DRM_PRIVATE_EVENT_VSYNC_OS4 ||
			    ev->type == DRM_PRIVATE_EVENT_VSYNC_LEGACY) &&
			   ev->length >= sizeof(struct drm_event) + sizeof(int64_t)) {
			int64_t ts_ns = 0;

			memcpy(&ts_ns, buf + off + sizeof(struct drm_event), sizeof(ts_ns));
			out[count].sequence = __atomic_add_fetch(&g_hw_vsync_seq, 1ull, __ATOMIC_RELAXED);
			out[count].time_ns = ts_ns > 0 ? (uint64_t)ts_ns : dijun_sys_now_ns();
			out[count].user_data = 0;
			out[count].event_type = ev->type;
			out[count].hist_blob_id = 0u;
			count++;
		} else if (ev->type == DRM_PRIVATE_EVENT_HISTOGRAM &&
			   ev->length >= sizeof(struct drm_event) + sizeof(uint32_t)) {
			uint32_t blob_id = 0u;

			memcpy(&blob_id, buf + off + sizeof(struct drm_event), sizeof(blob_id));
			out[count].sequence = 0ull;
			out[count].time_ns = dijun_sys_now_ns();
			out[count].user_data = 0ull;
			out[count].event_type = DRM_PRIVATE_EVENT_HISTOGRAM;
			out[count].hist_blob_id = blob_id;
			count++;
		}
		off += (long)ev->length;
	}
	return count;
}

int dijun_vdi_read_vblank_events(struct dijun_vdi *v,
	struct dijun_vdi_vblank_event *out, int max_events)
{
	if (v == NULL)
		return -EINVAL;
	return dijun_vdi_read_vblank_events_fd(v->fd, out, max_events);
}

uint32_t dijun_vdi_sanitize_refresh_hz(const struct dijun_vdi *v, uint32_t req_hz)
{
	static uint32_t s_zero_fps_warn_count = 0u;
	uint32_t fallback_hz = (v != NULL && v->is_external) ? 60u : 120u;

	if (req_hz >= 1u && req_hz <= 240u)
		return req_hz;
	if (v != NULL && v->init_state > 0) {
		uint32_t idx = v->hw_mode < v->mode_count ? v->hw_mode : v->selected_mode;
		if (idx < v->mode_count) {
			uint32_t active_hz = v->modes[idx].refresh > 0u ?
				v->modes[idx].refresh : v->modes[idx].vblank_hz;
			if (active_hz >= 1u && active_hz <= 240u)
				fallback_hz = active_hz;
		}
	}
	if (__atomic_load_n(&s_zero_fps_warn_count, __ATOMIC_RELAXED) < 16u &&
	    __atomic_fetch_add(&s_zero_fps_warn_count, 1u, __ATOMIC_RELAXED) < 16u) {
		vdi_log("invalid-refresh-guard req_hz=%u fallback_hz=%u external=%d",
			req_hz, fallback_hz, (v != NULL && v->is_external) ? 1 : 0);
	}
	return fallback_hz;
}

uint64_t dijun_vdi_get_active_vblank_period_ns(const struct dijun_vdi *v)
{
	uint32_t hz = (v != NULL && v->is_external) ? 60u : 120u;

	if (v != NULL && v->init_state > 0) {
		uint32_t idx = v->hw_mode < v->mode_count ? v->hw_mode : v->selected_mode;

		if (idx < v->mode_count) {
			uint32_t ref = v->modes[idx].refresh > 0u ?
				v->modes[idx].refresh : v->modes[idx].vblank_hz;
			hz = dijun_vdi_sanitize_refresh_hz(v, ref);
		}
		if (!v->is_external && v->real_base_vblank_ns > 0u)
			return ((uint64_t)v->real_base_vblank_ns * 120ull) / hz;
	}
	return 1000000000ull / hz;
}

uint64_t dijun_vdi_get_vblank_period_ns(const struct dijun_vdi *v)
{
	uint32_t hz = (v != NULL && v->is_external) ? 60u : 120u;

	if (v != NULL && v->init_state > 0) {
		uint32_t idx = v->hw_mode < v->mode_count ? v->hw_mode : v->selected_mode;

		/* b000042 P0-4b: Keep VSync pacer aligned with RenderService logical refresh rate
		 * across BOTH frame-merged deferred modesets and oscillation-debounced pending
		 * downshifts (DIJUN_MODE_OSC_DEBOUNCE_MS=400ms), preventing 11x 8.26ms VSync bursts
		 * that previously tripped VSyncGenerator::PeriodCheckLocked on 120<->30/60 flips. */
		if (!v->is_external) {
			if (v->deferred_modeset_pending != 0u &&
			    v->deferred_mode_id < v->mode_count) {
				idx = v->deferred_mode_id;
			} else if (v->has_pending_mode != 0 &&
				   v->pending_mode_id < v->mode_count) {
				idx = v->pending_mode_id;
			}
		}

		if (idx < v->mode_count) {
			uint32_t ref = v->modes[idx].refresh > 0u ?
				v->modes[idx].refresh : v->modes[idx].vblank_hz;
			hz = dijun_vdi_sanitize_refresh_hz(v, ref);
		}
		if (!v->is_external && v->real_base_vblank_ns > 0u)
			return ((uint64_t)v->real_base_vblank_ns * 120ull) / hz;
	}
	return 1000000000ull / hz;
}

uint64_t dijun_vdi_get_mode_period_ns(const struct dijun_vdi *v, uint32_t mode_id)
{
	if (v != NULL && v->init_state > 0 && mode_id < v->mode_count) {
		uint32_t ref = v->modes[mode_id].refresh > 0u ?
			v->modes[mode_id].refresh : v->modes[mode_id].vblank_hz;
		ref = dijun_vdi_sanitize_refresh_hz(v, ref);
		if (!v->is_external && v->real_base_vblank_ns > 0u)
			return ((uint64_t)v->real_base_vblank_ns * 120ull) / ref;
		return 1000000000ull / ref;
	}
	return dijun_vdi_get_vblank_period_ns(v);
}

int dijun_vdi_transform_supported(const struct dijun_vdi *v, int plane_index,
	uint32_t drm_rotation, uint64_t modifier, int is_yuv,
	int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h)
{
	return dijun_vdi_rch_transform_supported(v, plane_index, -1,
		drm_rotation, modifier, is_yuv, src_w, src_h, dst_w, dst_h);
}

int dijun_vdi_rch_transform_supported(const struct dijun_vdi *v, int plane_index,
	int32_t rch_id, uint32_t drm_rotation, uint64_t modifier, int is_yuv,
	int32_t src_w, int32_t src_h, int32_t dst_w, int32_t dst_h)
{
	const struct dijun_vdi_plane *p;

	if (v == NULL || drm_rotation == 0u)
		return 0;
	if (drm_rotation == DRM_MODE_ROTATE_0)
		return 1;
	if (plane_index < 0 || (uint32_t)plane_index >= v->hw_plane_count)
		return 0;
	p = &v->hw_planes[plane_index];
	if (p->rotation_prop == 0 || (p->rotation_supported_mask & drm_rotation) != drm_rotation)
		return 0;
	if ((drm_rotation & (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) {
		if (modifier == 0ull)
			return 0;
		if (v->has_cmdlist_rch_pool && rch_id >= 0) {
			int32_t rot_cap = ((uint32_t)rch_id == DIJUN_RCH_V_0) ? 3000 : 1500;
			int32_t max_dim = src_w > src_h ? src_w : src_h;

			if (!rch_id_is_video((uint32_t)rch_id) || max_dim > rot_cap)
				return 0;
		} else if (!p->is_video) {
			return 0;
		}
		if (src_w < 16 || src_h < 16 || dst_w < 16 || dst_h < 16)
			return 0;
		if (is_yuv && ((src_w & 1) != 0 || (src_h & 1) != 0))
			return 0;
	}
	return 1;
}

/* ---------- Type-C DP-1 外接屏热插拔、EDID 与 10-bit Peak HDR ---------- */

static int connector_is_external_dp_or_hdmi(uint32_t type)
{
	return type == DRM_MODE_CONNECTOR_DisplayPort ||
		type == DRM_MODE_CONNECTOR_HDMIA;
}

int dijun_vdi_probe_external_connector(int card_fd, uint32_t *out_conn_id,
	uint32_t *out_conn_type, int *out_connected, uint32_t *out_modes)
{
	static uint64_t s_last_probe_sig = ~0ull;
	static uint32_t s_probe_same_cnt = 0u;
	struct dijun_vdi tmp;
	struct dijun_res r;
	uint32_t i;
	uint32_t res_id = 0u;
	uint32_t res_type = 0u;
	int res_conn = 0;
	uint32_t res_modes = 0u;
	int found = 0;
	int rc;

	if (out_conn_id != NULL)
		*out_conn_id = 0;
	if (out_conn_type != NULL)
		*out_conn_type = 0;
	if (out_connected != NULL)
		*out_connected = 0;
	if (out_modes != NULL)
		*out_modes = 0;
	if (card_fd < 0)
		return -EBADF;

	memset(&tmp, 0, sizeof(tmp));
	tmp.fd = card_fd;
	tmp.shared_fd = 1;
	rc = fetch_resources(&tmp, &r);
	if (rc != 0)
		return rc;

	for (i = 0; i < r.res.count_connectors; i++) {
		struct dijun_conn_data data;

		rc = fetch_connector_ex(&tmp, r.connectors[i], "dp-probe", 0, &data);
		if (rc != 0)
			continue;
		if (connector_is_external_dp_or_hdmi(data.conn.connector_type)) {
			int is_conn = (data.conn.connection == DRM_MODE_CONNECTED &&
				data.conn.count_modes >= 1) ? 1 : 0;

			if (!found || is_conn) {
				found = 1;
				res_id = data.conn.connector_id;
				res_type = data.conn.connector_type;
				res_conn = is_conn;
				res_modes = data.conn.count_modes;
				if (out_conn_id != NULL)
					*out_conn_id = res_id;
				if (out_conn_type != NULL)
					*out_conn_type = res_type;
				if (out_connected != NULL)
					*out_connected = res_conn;
				if (out_modes != NULL)
					*out_modes = res_modes;
			}
			conn_data_free(&data);
			if (is_conn)
				break;
			continue;
		}
		conn_data_free(&data);
	}
	{
		uint64_t sig = ((uint64_t)(uint32_t)(found ? 1u : 0u) << 63) |
			((uint64_t)(res_id & 0xFFFFu) << 32) |
			((uint64_t)(uint32_t)(res_conn ? 1u : 0u) << 24) |
			(uint64_t)(res_modes & 0xFFFFFFu);
		uint64_t prev = __atomic_exchange_n(&s_last_probe_sig, sig, __ATOMIC_RELAXED);

		if (sig != prev) {
			__atomic_store_n(&s_probe_same_cnt, 0u, __ATOMIC_RELAXED);
			vdi_log("dp-probe state found=%d conn=%u type=%u connected=%d modes=%u",
				found, res_id, res_type, res_conn, res_modes);
		} else {
			uint32_t sc = __atomic_fetch_add(&s_probe_same_cnt, 1u, __ATOMIC_RELAXED) + 1u;

			if (sc <= 2u || (sc % 100u) == 0u) {
				vdi_log("dp-probe unchanged conn=%u connected=%d modes=%u count=%u",
					res_id, res_conn, res_modes, sc);
			}
		}
	}
	return found ? 0 : -ENOENT;
}

int dijun_vdi_init_external(struct dijun_vdi *dp, const struct dijun_vdi *primary,
	uint32_t ext_conn_id)
{
	uint32_t i;

	if (dp == NULL || primary == NULL || primary->fd < 0 || ext_conn_id == 0)
		return -EINVAL;
	if (dp->init_state > 0 && dp->connector_id == ext_conn_id)
		return 0;
	if (dp->init_state > 0)
		dijun_vdi_detach_external(dp);

	memset(dp, 0, sizeof(*dp));
	dp->fd = primary->fd;
	dp->active_client_fd = -1;
	dp->wb0_buf.fd = -1;
	dp->wb0_buf_fd_owned = 0u;
	dp->vblank_gate_cb = primary->vblank_gate_cb;
	dp->vblank_gate_user = (void *)(uintptr_t)1u;
	dp->shared_fd = 1;
	dp->is_external = 1;
	dp->caps_set = 1;
	dp->master_set = 1;
	dp->power_mode = DPU_POWER_MODE_OFF;
	dp->handoff_done = 1;
	dp->video_plane_idx = -1;
	dp->last_client_rch_id = -1;
	dp->reserved_crtc_mask = (1u << primary->crtc_index);
	dp->reserved_plane_count = primary->hw_plane_count <= DIJUN_VDI_MAX_PLANES ?
		primary->hw_plane_count : DIJUN_VDI_MAX_PLANES;
	for (i = 0; i < dp->reserved_plane_count; i++)
		dp->reserved_plane_ids[i] = primary->hw_planes[i].id;

	if (attach_connector(dp, ext_conn_id) != 0) {
		vdi_log("dp-init fail step=attach_connector connector=%u errno=%d", ext_conn_id, dp->fail_errno);
		dijun_vdi_detach_external(dp);
		dp->init_state = -1;
		return -ENODEV;
	}
	if (discover_plane(dp) != 0) {
		vdi_log("dp-init fail step=discover_plane connector=%u crtc=%u errno=%d", ext_conn_id, dp->crtc_id, dp->fail_errno);
		dijun_vdi_detach_external(dp);
		dp->init_state = -1;
		return -ENODEV;
	}
	if (discover_properties(dp) != 0) {
		vdi_log("dp-init fail step=discover_properties connector=%u crtc=%u errno=%d", ext_conn_id, dp->crtc_id, dp->fail_errno);
		dijun_vdi_detach_external(dp);
		dp->init_state = -1;
		return -ENODEV;
	}
	if (ensure_mode_blob(dp) != 0) {
		vdi_log("dp-init fail step=ensure_mode_blob connector=%u crtc=%u errno=%d", ext_conn_id, dp->crtc_id, dp->fail_errno);
		dijun_vdi_detach_external(dp);
		dp->init_state = -1;
		return -ENODEV;
	}
	dp->hw_mode = dp->selected_mode;
	dp->hw_mode_blob = dp->mode_blob;
	dp->has_pending_mode = 0;
	dp->mode_down_debounce_ms = 0u;
	dp->hw_vsync_event_enabled = 0;
	cross_crtc_destroy_slot(dp, dp->crtc_id);
	dp->init_state = 1;
	{
		uint8_t edid_raw[1024];
		uint32_t edid_len = 0u;

		memset(&dp->dp_edid_caps, 0, sizeof(dp->dp_edid_caps));
		if (dijun_vdi_get_edid(dp, edid_raw, sizeof(edid_raw), &edid_len) == 0 &&
		    edid_len >= 128u) {
			dijun_vdi_parse_dp_edid_caps(edid_raw, edid_len, &dp->dp_edid_caps);
		}
	}
	vdi_log("dp-init ok connector=%u (%s) crtc=%u (idx=%u) primary_plane=%u planes=%u "
		"modes=%u selected=%ux%u@%u mixer_type=%u",
		dp->connector_id, connector_type_name(dp->connector_type),
		dp->crtc_id, dp->crtc_index, dp->plane_id, dp->hw_plane_count,
		dp->mode_count, dp->modes[dp->selected_mode].width,
		dp->modes[dp->selected_mode].height, dp->modes[dp->selected_mode].refresh,
		DPU_CRTC_SECONDARY);
	return 0;
}

void dijun_vdi_detach_external(struct dijun_vdi *dp)
{
	if (dp == NULL)
		return;
	dp->shared_fd = 1;
	dp->is_external = 1;
	if (dp->fd >= 0 && dp->powered_on)
		(void)dijun_vdi_power_off(dp);
	dp->active_rch_mask = 0u;
	cross_crtc_destroy_slot(dp, dp->crtc_id);
	dijun_vdi_fini(dp);
	dp->shared_fd = 1;
	dp->is_external = 1;
}

int dijun_vdi_get_edid(struct dijun_vdi *v, uint8_t *buf, uint32_t cap, uint32_t *out_len)
{
	uint64_t blob_id = 0;
	uint32_t prop_id = 0;

	if (v == NULL || buf == NULL || cap == 0 || out_len == NULL)
		return -EINVAL;
	*out_len = 0;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;
	if (object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
			"EDID", &prop_id, &blob_id) == 0 && blob_id != 0) {
		v->conn_edid_prop = prop_id;
		v->conn_edid_blob_id = blob_id;
	} else {
		blob_id = v->conn_edid_blob_id;
	}
	if (blob_id == 0)
		return -ENOENT;
	return fetch_prop_blob(v->fd, (uint32_t)blob_id, buf, cap, out_len);
}

/* CTA-861-G Table 86 max_cll/max_fall 解码：50 * 2^(cv / 32)，无 libm 依赖 */
static float decode_cta861_lum_code(uint8_t code)
{
	static const float k_frac_pow2[32] = {
		1.000000f, 1.021897f, 1.044274f, 1.067140f,
		1.090508f, 1.114387f, 1.138789f, 1.163725f,
		1.189207f, 1.215247f, 1.241858f, 1.269051f,
		1.296840f, 1.325237f, 1.354256f, 1.383910f,
		1.414214f, 1.445181f, 1.476826f, 1.509164f,
		1.542211f, 1.575981f, 1.610490f, 1.645755f,
		1.681793f, 1.718619f, 1.756252f, 1.794709f,
		1.834008f, 1.874168f, 1.915207f, 1.957144f
	};
	uint32_t shift;
	float scale;

	if (code == 0u)
		return 0.0f;
	shift = (uint32_t)(code >> 5u);
	scale = (float)(1u << (shift <= 10u ? shift : 10u));
	return 50.0f * scale * k_frac_pow2[code & 31u];
}

int dijun_vdi_get_hdr_caps(struct dijun_vdi *v, struct dijun_vdi_hdr_caps *out)
{
	uint8_t raw[1024];
	uint32_t len = 0;
	const struct dijun_dsi_panel_hdr_caps *hdr;
	int rc;

	if (v == NULL || out == NULL)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (v->init_state <= 0)
		return -ENODEV;

	/* 外接 DP-1 优先解析 xring dp_hdr_caps_sink (dp_drm.c:236, xring_dpu_color.h:569) */
	if (v->conn_dp_hdr_caps_prop != 0) {
		uint64_t dp_blob = v->conn_dp_hdr_caps_blob_id;

		if (object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
				"dp_hdr_caps", &v->conn_dp_hdr_caps_prop, &dp_blob) != 0) {
			(void)object_prop_lookup(v->fd, v->connector_id, DRM_MODE_OBJECT_CONNECTOR,
				"hdr_caps", &v->conn_dp_hdr_caps_prop, &dp_blob);
		}
		v->conn_dp_hdr_caps_blob_id = dp_blob;
		if (dp_blob != 0) {
			memset(raw, 0, sizeof(raw));
			rc = fetch_prop_blob(v->fd, (uint32_t)dp_blob, raw,
				(uint32_t)sizeof(raw), &len);
			if (rc == 0 && len >= sizeof(struct dijun_dp_hdr_caps_sink)) {
				const struct dijun_dp_hdr_caps_sink *dc =
					(const struct dijun_dp_hdr_caps_sink *)raw;
				out->eotf_mask = dc->eotf_supported;
				out->hdr_supported = (dc->caps_valid &&
					(dc->eotf_supported & (DIJUN_DP_EOTF_PQ | DIJUN_DP_EOTF_HLG)) != 0u) ? 1 : 0;
				out->hdr10_plus_supported = dc->hdr10_plus_supported ? 1 : 0;
				out->spatial_dap_vision_supported = dc->hdr_spatial_dap_supported ? 1 : 0;
				out->hdr_vivid_supported = out->hdr_supported;
				out->max_lum = dc->max_cll > 0 ?
					decode_cta861_lum_code(dc->max_cll) :
					(out->hdr_supported ? 1000.0f : 400.0f);
				out->max_avg_lum = dc->max_fall > 0 ?
					decode_cta861_lum_code(dc->max_fall) : (out->max_lum * 0.5f);
				if (dc->min_cll > 0 && out->max_lum > 0.0f) {
					float ratio = (float)dc->min_cll / 255.0f;
					out->min_lum = out->max_lum * ratio * ratio / 100.0f;
				} else {
					out->min_lum = 0.005f;
				}
				return 0;
			}
		}
	}

	if (v->conn_panel_caps_blob_id == 0) {
		/* 无 PANEL_CAPS / dp_hdr_caps blob 时返回明确 SDR 默认值 */
		out->hdr_supported = 0;
		out->max_lum = 500.0f;
		out->max_avg_lum = 200.0f;
		out->min_lum = 0.005f;
		return 0;
	}
	memset(raw, 0, sizeof(raw));
	rc = fetch_prop_blob(v->fd, (uint32_t)v->conn_panel_caps_blob_id, raw,
		(uint32_t)sizeof(raw), &len);
	if (rc != 0 || len < sizeof(struct dijun_dsi_panel_hdr_caps))
		return rc != 0 ? rc : -EINVAL;
	hdr = (const struct dijun_dsi_panel_hdr_caps *)raw;
	out->hdr_supported = hdr->hdr_enabled ? 1 : 0;
	out->hdr_vivid_supported = out->hdr_supported;
	out->hdr10_plus_supported = out->hdr_supported;
	out->eotf_mask = out->hdr_supported ?
		(DIJUN_DP_EOTF_SDR | DIJUN_DP_EOTF_PQ | DIJUN_DP_EOTF_HLG) : DIJUN_DP_EOTF_SDR;
	if (hdr->peak_brightness > 0) {
		out->max_lum = hdr->peak_brightness >= 10000u ?
			((float)hdr->peak_brightness / 10000.0f) : (float)hdr->peak_brightness;
	} else {
		out->max_lum = out->hdr_supported ? 1250.0f : 500.0f;
	}
	out->max_avg_lum = out->max_lum * 0.5f;
	out->min_lum = hdr->blackness_level > 0 ?
		((float)hdr->blackness_level / 10000.0f) : 0.0005f;
	if (len >= sizeof(struct dijun_dsi_panel_hdr_caps) + 128u + 12u) {
		uint32_t aod_mode = 0;

		memcpy(&aod_mode, raw + sizeof(struct dijun_dsi_panel_hdr_caps) + 128u + 8u,
			sizeof(aod_mode));
		out->aod_mode = aod_mode;
	}
	return 0;
}

static int32_t clamp_q12_i64(int64_t val, int32_t lo, int32_t hi)
{
	if (val < (int64_t)lo)
		return lo;
	if (val > (int64_t)hi)
		return hi;
	return (int32_t)val;
}

static int64_t round_div_q12(int64_t num)
{
	if (num >= 0ll)
		return (num + (int64_t)(DIJUN_POSTPQ_Q12_ONE / 2)) / (int64_t)DIJUN_POSTPQ_Q12_ONE;
	return -(((-num) + (int64_t)(DIJUN_POSTPQ_Q12_ONE / 2)) / (int64_t)DIJUN_POSTPQ_Q12_ONE);
}

static int32_t clamp_q12_coeff_range_d(double v, int32_t lo, int32_t hi)
{
	double scaled;
	double rounded;

	if (!__builtin_isfinite(v))
		return 0;
	scaled = v * (double)DIJUN_POSTPQ_Q12_ONE;
	if (scaled >= (double)hi)
		return hi;
	if (scaled <= (double)lo)
		return lo;
	rounded = scaled >= 0.0 ? (scaled + 0.5) : (scaled - 0.5);
	if (rounded >= (double)hi)
		return hi;
	if (rounded <= (double)lo)
		return lo;
	return (int32_t)rounded;
}

static int32_t clamp_q12_coeff(float v)
{
	return clamp_q12_coeff_range_d((double)v, DIJUN_POSTPQ_MAT_MIN, DIJUN_POSTPQ_MAT_MAX);
}

static int32_t clamp_q12_offset_d(double v)
{
	return clamp_q12_coeff_range_d(v, DIJUN_POSTPQ_OFF_MIN, DIJUN_POSTPQ_OFF_MAX);
}

static int32_t clamp_q12_offset(float v)
{
	return clamp_q12_offset_d((double)v);
}

static void postpq_set_identity(struct dijun_dpu_post_matrix_3x4_cfg *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->matrix[0] = DIJUN_POSTPQ_Q12_ONE;
	cfg->matrix[4] = DIJUN_POSTPQ_Q12_ONE;
	cfg->matrix[8] = DIJUN_POSTPQ_Q12_ONE;
}

static void postpq_clamp_cfg(const struct dijun_dpu_post_matrix_3x4_cfg *in,
	struct dijun_dpu_post_matrix_3x4_cfg *out)
{
	uint32_t k;

	for (k = 0u; k < 9u; k++)
		out->matrix[k] = clamp_q12_i64(in->matrix[k],
			DIJUN_POSTPQ_MAT_MIN, DIJUN_POSTPQ_MAT_MAX);
	for (k = 0u; k < 3u; k++)
		out->offset_tbl[k] = clamp_q12_i64(in->offset_tbl[k],
			DIJUN_POSTPQ_OFF_MIN, DIJUN_POSTPQ_OFF_MAX);
}

static int postpq_is_identity(const struct dijun_dpu_post_matrix_3x4_cfg *cfg)
{
	if (cfg == NULL)
		return 1;
	return (cfg->matrix[0] == DIJUN_POSTPQ_Q12_ONE && cfg->matrix[1] == 0 && cfg->matrix[2] == 0 &&
		cfg->matrix[3] == 0 && cfg->matrix[4] == DIJUN_POSTPQ_Q12_ONE && cfg->matrix[5] == 0 &&
		cfg->matrix[6] == 0 && cfg->matrix[7] == 0 && cfg->matrix[8] == DIJUN_POSTPQ_Q12_ONE &&
		cfg->offset_tbl[0] == 0 && cfg->offset_tbl[1] == 0 && cfg->offset_tbl[2] == 0) ? 1 : 0;
}

/*
 * XRING O1 DPU PostPQ 3x4 矩阵采用行主序列向量约定 (out_rgb = M * in_rgb + offset)，
 * Q12 有符号二补码 (4096 = 1.0，OS4 display_pq_config.json MulMatrix 行和均为 ~4096 实证)。
 * 先色域映射再色温/护眼变换: v_out = M_transform * (M_gamut * v_in + off_g) + off_t
 *   => M_total = M_transform * M_gamut, off_total = M_transform * off_g + off_t。
 */
int dijun_vdi_compose_postpq_matrix(
	const struct dijun_dpu_post_matrix_3x4_cfg *transform,
	const struct dijun_dpu_post_matrix_3x4_cfg *gamut,
	struct dijun_dpu_post_matrix_3x4_cfg *out)
{
	struct dijun_dpu_post_matrix_3x4_cfg t;
	struct dijun_dpu_post_matrix_3x4_cfg g;
	struct dijun_dpu_post_matrix_3x4_cfg res;
	uint32_t r;
	uint32_t c;

	if (out == NULL)
		return -EINVAL;
	if (transform == NULL)
		postpq_set_identity(&t);
	else
		postpq_clamp_cfg(transform, &t);
	if (gamut == NULL)
		postpq_set_identity(&g);
	else
		postpq_clamp_cfg(gamut, &g);

	if (postpq_is_identity(&t)) {
		*out = g;
		return 0;
	}
	if (postpq_is_identity(&g)) {
		*out = t;
		return 0;
	}

	memset(&res, 0, sizeof(res));
	for (r = 0u; r < 3u; r++) {
		int64_t oacc;

		for (c = 0u; c < 3u; c++) {
			int64_t acc =
				(int64_t)t.matrix[r * 3u + 0u] * (int64_t)g.matrix[0u * 3u + c] +
				(int64_t)t.matrix[r * 3u + 1u] * (int64_t)g.matrix[1u * 3u + c] +
				(int64_t)t.matrix[r * 3u + 2u] * (int64_t)g.matrix[2u * 3u + c];
			res.matrix[r * 3u + c] = clamp_q12_i64(round_div_q12(acc),
				DIJUN_POSTPQ_MAT_MIN, DIJUN_POSTPQ_MAT_MAX);
		}
		oacc =
			(int64_t)t.matrix[r * 3u + 0u] * (int64_t)g.offset_tbl[0] +
			(int64_t)t.matrix[r * 3u + 1u] * (int64_t)g.offset_tbl[1] +
			(int64_t)t.matrix[r * 3u + 2u] * (int64_t)g.offset_tbl[2];
		res.offset_tbl[r] = clamp_q12_i64(round_div_q12(oacc) + (int64_t)t.offset_tbl[r],
			DIJUN_POSTPQ_OFF_MIN, DIJUN_POSTPQ_OFF_MAX);
	}
	*out = res;
	return 0;
}

/*
 * b000030 Track-2 (D5): Paper Matte E-Book PostPQ 3x4 matrix (Q12 = 4096).
 * Grounded in OS4 libpaperMode.so: ~4800K warm blue-light reduction (1.000, 0.905, 0.720)
 * composed with gentle ~0.82x Rec.709 desaturation for immediately visible paper-like tone.
 */
static void ensure_cct_pcc_loaded(struct dijun_vdi *v);

static int b6_mat3_is_identity(const double m[9])
{
	return (fabs(m[0] - 1.0) < 1e-12 && fabs(m[1]) < 1e-12 && fabs(m[2]) < 1e-12 &&
		fabs(m[3]) < 1e-12 && fabs(m[4] - 1.0) < 1e-12 && fabs(m[5]) < 1e-12 &&
		fabs(m[6]) < 1e-12 && fabs(m[7]) < 1e-12 && fabs(m[8] - 1.0) < 1e-12) ? 1 : 0;
}

static void b6_q12_to_mat3(const int32_t q[9], double out[9])
{
	int k;
	for (k = 0; k < 9; k++)
		out[k] = (double)q[k] / 4096.0;
}

static void b6_apply_paper_matte_4800_fallback(double out_m[9])
{
	/* Independent paperCoeff1 rows scaled to warm ~4800K (1.000, 0.905, 0.720) -> r_sum==4096 Q12. */
	static const double k_warm[3] = { 1.000, 0.905, 0.720 };
	double base_p[9];
	int r;
	int c;

	if (dijun_papermode_build_matrix(1u, 0u, 6500.0, NULL, NULL, base_p, NULL) != 0) {
		dijun_b6_mat3_identity(out_m);
		return;
	}
	for (r = 0; r < 3; r++) {
		for (c = 0; c < 3; c++)
			out_m[r * 3 + c] = base_p[r * 3 + c] * k_warm[r];
	}
}

static int apply_composed_postpq_matrix_at(struct dijun_vdi *v, uint64_t now_ms)
{
	struct dijun_dpu_post_matrix_3x4_cfg total;
	const struct dijun_dpu_post_matrix_3x4_cfg *t_ptr;
	const struct dijun_dpu_post_matrix_3x4_cfg *e_ptr;
	const struct dijun_dpu_post_matrix_3x4_cfg *g_ptr;
	const struct dijun_dpu_post_matrix_3x4_cfg *tt_ptr;
	double m_gamut[9];
	double m_effect[9];
	double m_paper[9];
	double m_tt[9];
	double m_rhy[9];
	double m_ct[9];
	double m_tot[9];
	int have_paper = 0;
	int have_rhy = 0;
	int hdr_active;
	int k;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	hdr_active = ((v->color_gamut >= 8 && v->color_gamut <= 10) ||
		v->hdr_meta_active || v->spatial_dap_vision_active ||
		v->hdr_vivid_active || v->peak_hdr_hw_enabled) ? 1 : 0;

	dijun_b6_mat3_identity(m_gamut);
	dijun_b6_mat3_identity(m_effect);
	dijun_b6_mat3_identity(m_paper);
	dijun_b6_mat3_identity(m_tt);
	dijun_b6_mat3_identity(m_rhy);
	dijun_b6_mat3_identity(m_ct);

	t_ptr = v->transform_matrix_active ? &v->transform_matrix_cfg : NULL;
	e_ptr = (v->effect_matrix_active && !hdr_active) ? &v->effect_matrix_cfg : NULL;
	tt_ptr = (v->truetone_enabled && v->truetone_active && !hdr_active) ?
		&v->truetone_matrix_cfg : NULL;
	v->truetone_hdr_bypassed = (v->truetone_enabled && v->truetone_active && hdr_active) ? 1u : 0u;

	if (!hdr_active &&
	    (v->b6_paper_mode != 0u || v->b6_classic_eyecare_en != 0u ||
	     v->wave_h2_paper_matte_enabled != 0u)) {
		if (v->b6_paper_mode != 0u || v->b6_classic_eyecare_en != 0u) {
			uint16_t pcc_q12[DIJUN_CCT_PCC_LEVELS][3];
			const uint16_t (*pcc_ptr)[3] = NULL;
			const uint16_t *wp_ptr = v->cie2015_cached_ref_wp_valid ?
				v->cie2015_cached_ref_wp_12b : NULL;
			double cct_k = (v->b6_paper_classic_cct_k >= 3000u &&
				v->b6_paper_classic_cct_k <= 8000u) ?
				(double)v->b6_paper_classic_cct_k : 6500.0;

			if (v->b6_classic_eyecare_en != 0u) {
				ensure_cct_pcc_loaded(v);
				if (v->cct_pcc_tbl.loaded != 0u) {
					dijun_cct_pcc_to_matrix_q12(&v->cct_pcc_tbl, pcc_q12);
					pcc_ptr = pcc_q12;
				}
			}
			if (dijun_papermode_build_matrix(v->b6_paper_mode,
			    v->b6_classic_eyecare_en, cct_k, wp_ptr, pcc_ptr, m_paper, NULL) == 0 &&
			    !b6_mat3_is_identity(m_paper))
				have_paper = 1;
		} else {
			b6_apply_paper_matte_4800_fallback(m_paper);
			have_paper = !b6_mat3_is_identity(m_paper);
		}
	}
	v->paper_matte_hdr_bypassed = ((v->wave_h2_paper_matte_enabled ||
		v->b6_paper_mode != 0u || v->b6_classic_eyecare_en != 0u) && hdr_active) ? 1u : 0u;

	/* Rhythm EyeCare: preserve fade/smooth state across temporary HDR bypass (including fade-out). */
	v->rhythm_hdr_bypassed = ((v->rhythm_eyecare_en || v->rhythm_state.fade_step > 0u) && hdr_active) ? 1u : 0u;
	if (!hdr_active && (v->rhythm_eyecare_en || v->rhythm_state.fade_step > 0u)) {
		if (!v->rhythm_state.initialized)
			dijun_rhythm_state_init(&v->rhythm_state);
		if (v->rhythm_eyecare_en)
			(void)dijun_rhythm_state_update(&v->rhythm_state, 1u,
				v->rhythm_app_type, v->rhythm_dark_mode,
				(double)v->rhythm_local_hour_24, now_ms);
		if (dijun_rhythm_state_step(&v->rhythm_state, v->rhythm_eyecare_en,
		    now_ms, m_rhy) == 0 && !b6_mat3_is_identity(m_rhy))
			have_rhy = 1;
	}

	/* When panel-verified CIE 2015 PostPQ 17x17x17 3DLUT is active, suppress the fallback
	 * 3x4 gamut matrix so gamut mapping is not double-applied. Also bypass SDR sRGB/BT709
	 * shrink gamut matrices whenever HDR is active so HDR bypass never turns on SDR gamut
	 * compression, while preserving transform (color temp) and BT2020/BT2100 wide gamut. */
	{
		int sdr_gamut_hdr_bypass = (v->gamut_matrix_active && !v->post_3dlut_en && hdr_active &&
			(v->color_gamut == 1 || v->color_gamut == 2 || v->color_gamut == 4)) ? 1 : 0;

		g_ptr = (v->gamut_matrix_active && !v->post_3dlut_en && !sdr_gamut_hdr_bypass) ?
			&v->gamut_matrix_cfg : NULL;
		v->gamut_hdr_bypassed = sdr_gamut_hdr_bypass;
	}
	v->effect_hdr_bypassed = (v->effect_matrix_active && hdr_active) ? 1 : 0;
	v->post_3dlut_hdr_bypassed = (v->post_3dlut_en && hdr_active) ? 1 : 0;
	if (t_ptr == NULL && e_ptr == NULL && g_ptr == NULL && tt_ptr == NULL &&
	    !have_paper && !have_rhy)
		return dijun_vdi_set_postpq_matrix(v, NULL, 0);

	if (g_ptr != NULL)
		b6_q12_to_mat3(g_ptr->matrix, m_gamut);
	if (e_ptr != NULL)
		b6_q12_to_mat3(e_ptr->matrix, m_effect);
	if (tt_ptr != NULL)
		b6_q12_to_mat3(tt_ptr->matrix, m_tt);
	if (t_ptr != NULL)
		b6_q12_to_mat3(t_ptr->matrix, m_ct);

	/* Strict SPEC-B6-REF.md cascade order:
	 *   M_total = M_gamut (* M_effect) * M_paper * M_truetone * M_rhythm * M_colortemp */
	memcpy(m_tot, m_gamut, sizeof(m_tot));
	if (e_ptr != NULL)
		dijun_b6_mat3_mul(m_tot, m_effect, m_tot);
	if (have_paper)
		dijun_b6_mat3_mul(m_tot, m_paper, m_tot);
	if (tt_ptr != NULL)
		dijun_b6_mat3_mul(m_tot, m_tt, m_tot);
	if (have_rhy)
		dijun_b6_mat3_mul(m_tot, m_rhy, m_tot);
	if (t_ptr != NULL)
		dijun_b6_mat3_mul(m_tot, m_ct, m_tot);

	postpq_set_identity(&total);
	for (k = 0; k < 9; k++) {
		double scaled;
		if (!dijun_b6_isfinite_d(m_tot[k]))
			return -ERANGE;
		scaled = m_tot[k] * (double)DIJUN_POSTPQ_Q12_ONE;
		total.matrix[k] = clamp_q12_i64((int64_t)round(scaled),
			DIJUN_POSTPQ_MAT_MIN, DIJUN_POSTPQ_MAT_MAX);
	}
	/* Preserve any additive offsets from gamut/effect/colortemp when present. */
	if ((g_ptr != NULL && (g_ptr->offset_tbl[0] || g_ptr->offset_tbl[1] || g_ptr->offset_tbl[2])) ||
	    (e_ptr != NULL && (e_ptr->offset_tbl[0] || e_ptr->offset_tbl[1] || e_ptr->offset_tbl[2])) ||
	    (t_ptr != NULL && (t_ptr->offset_tbl[0] || t_ptr->offset_tbl[1] || t_ptr->offset_tbl[2]))) {
		struct dijun_dpu_post_matrix_3x4_cfg pm_cfg, rhy_cfg, acc, tmp;
		int c;
		postpq_set_identity(&pm_cfg);
		postpq_set_identity(&rhy_cfg);
		for (c = 0; c < 9; c++) {
			pm_cfg.matrix[c] = (int32_t)round(m_paper[c] * 4096.0);
			rhy_cfg.matrix[c] = (int32_t)round(m_rhy[c] * 4096.0);
		}
		acc = g_ptr != NULL ? *g_ptr : pm_cfg;
		if (g_ptr == NULL)
			postpq_set_identity(&acc);
		if (e_ptr != NULL) { (void)dijun_vdi_compose_postpq_matrix(&acc, e_ptr, &tmp); acc = tmp; }
		if (have_paper) { (void)dijun_vdi_compose_postpq_matrix(&acc, &pm_cfg, &tmp); acc = tmp; }
		if (tt_ptr != NULL) { (void)dijun_vdi_compose_postpq_matrix(&acc, tt_ptr, &tmp); acc = tmp; }
		if (have_rhy) { (void)dijun_vdi_compose_postpq_matrix(&acc, &rhy_cfg, &tmp); acc = tmp; }
		if (t_ptr != NULL) { (void)dijun_vdi_compose_postpq_matrix(&acc, t_ptr, &tmp); acc = tmp; }
		for (c = 0; c < 3; c++)
			total.offset_tbl[c] = acc.offset_tbl[c];
	}
	if (!dijun_color_matrix_is_safe(total.matrix, total.offset_tbl))
		return -ERANGE;
	if (postpq_is_identity(&total))
		return dijun_vdi_set_postpq_matrix(v, NULL, 0);
	return dijun_vdi_set_postpq_matrix(v, &total, 1);
}

static int apply_composed_postpq_matrix(struct dijun_vdi *v)
{
	return apply_composed_postpq_matrix_at(v, (uint64_t)(uint32_t)dijun_sys_now_ms());
}

int dijun_vdi_refresh_color_postpq(struct dijun_vdi *v)
{
	int hdr_active;
	int need_matrix;
	int need_lut3d;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external || v->init_state <= 0 || v->fd < 0)
		return 0;
	hdr_active = ((v->color_gamut >= 8 && v->color_gamut <= 10) ||
		v->hdr_meta_active || v->spatial_dap_vision_active ||
		v->hdr_vivid_active || v->peak_hdr_hw_enabled) ? 1 : 0;
	{
		int sdr_gamut_want_bypass = (v->gamut_matrix_active && !v->post_3dlut_en && hdr_active &&
			(v->color_gamut == 1 || v->color_gamut == 2 || v->color_gamut == 4)) ? 1 : 0;
		int truetone_want_bypass = (v->truetone_enabled && v->truetone_active && hdr_active) ? 1 : 0;
		int paper_matte_want_bypass = ((v->wave_h2_paper_matte_enabled ||
			v->b6_paper_mode != 0u || v->b6_classic_eyecare_en != 0u) && hdr_active) ? 1 : 0;
		int rhythm_want_bypass = ((v->rhythm_eyecare_en || v->rhythm_state.fade_step > 0u) && hdr_active) ? 1 : 0;

		need_matrix = ((v->effect_matrix_active && v->effect_hdr_bypassed != hdr_active) ||
			((int)v->truetone_hdr_bypassed != truetone_want_bypass) ||
			((int)v->paper_matte_hdr_bypassed != paper_matte_want_bypass) ||
			((int)v->rhythm_hdr_bypassed != rhythm_want_bypass) ||
			(v->gamut_hdr_bypassed != sdr_gamut_want_bypass)) ? 1 : 0;
	}
	need_lut3d = (v->post_3dlut_en && v->post_3dlut_hdr_bypassed != hdr_active) ? 1 : 0;
	if (!need_matrix && !need_lut3d)
		return 0;
	if (need_lut3d) {
		v->post_3dlut_hdr_bypassed = hdr_active;
		v->post_3dlut_dirty = 1;
	}
	return apply_composed_postpq_matrix(v);
}

static const char *color_state_path_for(const struct dijun_vdi *v)
{
	const char *env;

	if (v != NULL && v->color_state_path_override[0] == '/')
		return v->color_state_path_override;
	env = getenv(DIJUN_COLOR_STATE_ENV_KEY);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_COLOR_STATE_PATH;
}

void dijun_vdi_set_color_state_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(v->color_state_path_override,
			sizeof(v->color_state_path_override), "%s", path);
	} else {
		v->color_state_path_override[0] = '\0';
	}
}

static int set_postpq_3dlut_ex(struct dijun_vdi *v,
	const struct dijun_dpu_lut_3d_cfg *cfg, int enable, int commit_now);
static int apply_cie2015_for_gamut_ex(struct dijun_vdi *v, int32_t gamut,
	int prefer_d75, int commit_now);
static void ensure_cct_pcc_loaded(struct dijun_vdi *v);
static void compute_truetone_matrix_for_cct_vdi(struct dijun_vdi *v, uint32_t cct_kelvin,
	struct dijun_dpu_post_matrix_3x4_cfg *out_cfg);

int dijun_vdi_set_color_effect_matrix(struct dijun_vdi *v,
	const struct dijun_dpu_post_matrix_3x4_cfg *cfg, int enable,
	uint32_t seq, int32_t color_mode, int32_t xcc_mode, uint32_t flags)
{
	struct dijun_dpu_post_matrix_3x4_cfg prev_emat;
	struct dijun_dpu_post_matrix_3x4_cfg prev_tt_cfg;
	int prev_active;
	uint8_t prev_tt_en;
	uint8_t prev_tt_act;
	uint32_t prev_seq;
	int32_t prev_cmode;
	int32_t prev_xmode;
	uint32_t prev_flags;
	int natural_on;
	int prev_natural;
	int rc = 0;

	if (v == NULL)
		return -EINVAL;
	if (enable && (cfg == NULL || !dijun_color_matrix_is_safe(cfg->matrix, cfg->offset_tbl)))
		return -EINVAL;
	if (v->is_external)
		return 0;

	prev_emat = v->effect_matrix_cfg;
	prev_tt_cfg = v->truetone_matrix_cfg;
	prev_active = v->effect_matrix_active;
	prev_tt_en = v->truetone_enabled;
	prev_tt_act = v->truetone_active;
	prev_seq = v->effect_state_seq;
	prev_cmode = v->effect_color_mode;
	prev_xmode = v->effect_xcc_mode;
	prev_flags = v->effect_flags;

	if (!enable || postpq_is_identity(cfg)) {
		v->effect_matrix_active = 0;
		postpq_set_identity(&v->effect_matrix_cfg);
	} else {
		v->effect_matrix_cfg = *cfg;
		v->effect_matrix_active = 1;
	}
	v->effect_state_seq = seq;
	v->effect_color_mode = color_mode;
	v->effect_xcc_mode = xcc_mode;
	v->effect_flags = flags;

	/*
	 * b000028 Track-3: Wire Natural Color Temperature (0x400001 / DIJUN_COLOR_FLAG_NATURAL_TONE)
	 * directly to real-time ambient CCT adaptation (Fail-Closed: strict identity when no valid
	 * ambient sensor sample is cached; zero static yellowing).
	 */
	natural_on = ((v->effect_flags & DIJUN_COLOR_FLAG_NATURAL_TONE) != 0u) ? 1 : 0;
	prev_natural = ((prev_flags & DIJUN_COLOR_FLAG_NATURAL_TONE) != 0u) ? 1 : 0;
	if (natural_on != prev_natural) {
		if (natural_on) {
			v->truetone_enabled = 1u;
			if (v->truetone_sample_valid &&
			    v->truetone_last_cct_k >= 2000u &&
			    v->truetone_last_cct_k <= 12000u) {
				compute_truetone_matrix_for_cct_vdi(v, v->truetone_last_cct_k,
					&v->truetone_matrix_cfg);
				v->truetone_active = postpq_is_identity(&v->truetone_matrix_cfg) ? 0u : 1u;
			} else {
				v->truetone_active = 0u;
				postpq_set_identity(&v->truetone_matrix_cfg);
			}
		} else {
			v->truetone_enabled = 0u;
			v->truetone_active = 0u;
			postpq_set_identity(&v->truetone_matrix_cfg);
		}
	}

	if (v->init_state > 0 && v->fd >= 0) {
		/* Coordinate Xiaomi Multi-Panel Same-Color (flat_mode + CIE 2015 3DLUT)
		 * when Settings switches between Standard (calibrated) and Vivid (wide enhance).
		 * b000028 Track-3: decouple 0x00800000 (GMP_PLUS) so only 0x00100000 / mode=2 is Vivid. */
		int vivid_on = ((v->effect_flags & DIJUN_COLOR_FLAG_HAS_GMP) != 0u &&
			((((uint32_t)v->effect_color_mode & 0x00100000u) != 0u) ||
			 (((uint32_t)v->effect_color_mode & 0xffu) == 2u))) ? 1 : 0;
		int prev_vivid = ((prev_flags & DIJUN_COLOR_FLAG_HAS_GMP) != 0u &&
			((((uint32_t)prev_cmode & 0x00100000u) != 0u) ||
			 (((uint32_t)prev_cmode & 0xffu) == 2u))) ? 1 : 0;

		if (vivid_on != prev_vivid && v->color_gamut == 0) {
			if (vivid_on) {
				if (v->post_3dlut_en)
					(void)set_postpq_3dlut_ex(v, NULL, 0, 0);
			} else if (v->crtc_post_3dlut_prop != 0u && v->crtc_post_3dlut_en_prop != 0u) {
				(void)apply_cie2015_for_gamut_ex(v, 6 /* DISPLAY_P3 */,
					v->cie2015_prefer_d75, 0);
			}
		}

		rc = apply_composed_postpq_matrix(v);
		if (rc != 0) {
			v->effect_matrix_cfg = prev_emat;
			v->truetone_matrix_cfg = prev_tt_cfg;
			v->effect_matrix_active = prev_active;
			v->truetone_enabled = prev_tt_en;
			v->truetone_active = prev_tt_act;
			v->effect_state_seq = prev_seq;
			v->effect_color_mode = prev_cmode;
			v->effect_xcc_mode = prev_xmode;
			v->effect_flags = prev_flags;
			return rc;
		}
		if (vivid_on != prev_vivid && v->color_gamut == 0)
			sync_mi_disp_flat_mode(v, vivid_on ? 0 : (v->post_3dlut_en ? 1 : 0));
		sync_ambient_cct_subscription(v);
		if (v->truetone_enabled && v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
			(void)dijun_vdi_poll_ambient_cct(v, 1);
	}
	if (v->effect_state_seq != prev_seq ||
	    v->effect_matrix_active != prev_active ||
	    v->effect_color_mode != prev_cmode ||
	    v->effect_xcc_mode != prev_xmode ||
	    v->effect_flags != prev_flags) {
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 100u,
			"color-effect seq=%u active=%d bypass=%d cmode=0x%x xmode=0x%x flags=0x%x diag=[%d,%d,%d] cie2015=%s flat=%d",
			(unsigned)v->effect_state_seq, v->effect_matrix_active,
			v->effect_hdr_bypassed, (unsigned)v->effect_color_mode,
			(unsigned)v->effect_xcc_mode, (unsigned)v->effect_flags,
			(int)v->effect_matrix_cfg.matrix[0],
			(int)v->effect_matrix_cfg.matrix[4],
			(int)v->effect_matrix_cfg.matrix[8],
			dijun_cie2015_status_name(v->cie2015_last_status),
			v->mi_disp_flat_mode_known ? v->mi_disp_flat_mode : -1);
	}
	return 0;
}

int dijun_vdi_reload_color_effect_state(struct dijun_vdi *v)
{
	struct dijun_color_effect_state st_bin;
	struct dijun_dpu_post_matrix_3x4_cfg cfg;
	struct stat fst;
	const char *path;
	size_t got = 0u;
	int fd;
	int i;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	path = color_state_path_for(v);
	if (path == NULL || path[0] != '/')
		return -EINVAL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return (errno == ENOENT) ? 0 : -errno;
	if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
	    fst.st_size != (off_t)sizeof(st_bin)) {
		(void)close(fd);
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 200u,
			"color-effect-reload bad-stat path=%s", path);
		return -EBADMSG;
	}
	memset(&st_bin, 0, sizeof(st_bin));
	while (got < sizeof(st_bin)) {
		ssize_t n = read(fd, (uint8_t *)&st_bin + got, sizeof(st_bin) - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			(void)close(fd);
			return -EIO;
		}
		if (n == 0)
			break;
		got += (size_t)n;
	}
	(void)close(fd);
	if (got != sizeof(st_bin) || !dijun_color_state_is_valid(&st_bin)) {
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 200u,
			"color-effect-reload invalid-or-unsafe");
		return -EBADMSG;
	}
	memset(&cfg, 0, sizeof(cfg));
	for (i = 0; i < 9; i++)
		cfg.matrix[i] = st_bin.matrix[i];
	for (i = 0; i < 3; i++)
		cfg.offset_tbl[i] = st_bin.offset[i];
	return dijun_vdi_set_color_effect_matrix(v, &cfg,
		(st_bin.flags & DIJUN_COLOR_FLAG_ACTIVE) != 0u ? 1 : 0,
		st_bin.seq, st_bin.color_mode, st_bin.xcc_mode, st_bin.flags);
}

static void sync_mi_disp_flat_mode(struct dijun_vdi *v, int want_flat)
{
	int rc;

	if (v == NULL || v->is_external)
		return;
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON)
		return;
	want_flat = want_flat ? 1 : 0;
	if (v->mi_disp_flat_mode_known && v->mi_disp_flat_mode == want_flat)
		return;
	rc = write_mi_disp_param_u32(v, DIJUN_MI_DISP_PARAM_FLAT_MODE, want_flat ? 1u : 0u);
	if (rc == 0) {
		v->mi_disp_flat_mode = want_flat;
		v->mi_disp_flat_mode_known = 1;
	}
}

static int apply_cie2015_for_gamut_ex(struct dijun_vdi *v, int32_t gamut,
	int prefer_d75, int commit_now);

int dijun_vdi_set_color_gamut(struct dijun_vdi *v, int32_t gamut)
{
	struct dijun_dpu_post_matrix_3x4_cfg gmat;
	struct dijun_dpu_post_matrix_3x4_cfg prev_gmat;
	int32_t prev_gamut;
	int prev_active;
	int rc = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;
	switch (gamut) {
	case 0:  /* NATIVE */
	case 1:  /* BT601 */
	case 2:  /* BT709 */
	case 3:  /* DCI_P3 */
	case 4:  /* SRGB */
	case 5:  /* ADOBE_RGB */
	case 6:  /* DISPLAY_P3 */
	case 7:  /* BT2020 */
	case 8:  /* BT2100_PQ */
	case 9:  /* BT2100_HLG */
	case 10: /* DISPLAY_BT2020 */
		break;
	default:
		return -ENOTSUP;
	}
	/* 外接 DP-1 严格隔离，不下发内屏 mi_display flat_mode 或内屏色域 PostPQ 矩阵 */
	if (v->is_external) {
		v->color_gamut = gamut;
		vdi_log("set-color-gamut external gamut=%d isolated", gamut);
		return 0;
	}

	postpq_set_identity(&gmat);
	if (gamut == 1 || gamut == 2 || gamut == 4) {
		/* sRGB / BT.709 -> Display-P3 Q12 (4096 = 1.0) 色域缩限矩阵 (行和=4096) */
		gmat.matrix[0] = 3378; gmat.matrix[1] = 718;  gmat.matrix[2] = 0;
		gmat.matrix[3] = 136;  gmat.matrix[4] = 3960; gmat.matrix[5] = 0;
		gmat.matrix[6] = 70;   gmat.matrix[7] = 296;  gmat.matrix[8] = 3730;
	} else if (gamut >= 7 && gamut <= 10) {
		/* BT.2020 / BT.2100 PQ/HLG -> Display-P3 Q12 广色域映射矩阵 (行和=4096) */
		gmat.matrix[0] = 5018; gmat.matrix[1] = -922; gmat.matrix[2] = 0;
		gmat.matrix[3] = -288; gmat.matrix[4] = 4384; gmat.matrix[5] = 0;
		gmat.matrix[6] = -75;  gmat.matrix[7] = -393; gmat.matrix[8] = 4564;
	}
	prev_gamut = v->color_gamut;
	prev_gmat = v->gamut_matrix_cfg;
	prev_active = v->gamut_matrix_active;
	v->color_gamut = gamut;
	v->gamut_matrix_cfg = gmat;
	v->gamut_matrix_active = postpq_is_identity(&gmat) ? 0 : 1;

	/* R8-r10 Stage 1D: Attempt panel-verified persist CIE 2015 17x17x17 3DLUT first.
	 * Stage PostPQ 3DLUT blob without an intermediate commit (commit_now=0) so
	 * apply_composed_postpq_matrix pushes MUL_MATRIX + POSTPQ_3DLUT in ONE atomic commit. */
	(void)apply_cie2015_for_gamut_ex(v, gamut, v->cie2015_prefer_d75, 0);

	/* F-06: 经由 apply_composed_postpq_matrix 持久使能 M_total = M_transform * M_gamut；
	 * 若 CREATEPROPBLOB 失败则完整回滚缓存，保持与硬件活跃 blob 一致。 */
	rc = apply_composed_postpq_matrix(v);
	if (rc != 0) {
		v->color_gamut = prev_gamut;
		v->gamut_matrix_cfg = prev_gmat;
		v->gamut_matrix_active = prev_active;
		(void)apply_cie2015_for_gamut_ex(v, prev_gamut, v->cie2015_prefer_d75, 1);
		return rc;
	}
	/* NATIVE(0) 关闭 flat_mode ("6 0")，标准校准色域开启 flat_mode ("6 1") */
	sync_mi_disp_flat_mode(v, gamut != 0 ? 1 : 0);
	vdi_log("set-color-gamut gamut=%d active=%d transform=%d post_3dlut=%d status=%d ok",
		gamut, v->gamut_matrix_active, v->transform_matrix_active,
		v->post_3dlut_en, v->cie2015_last_status);
	return 0;
}

#define DIJUN_DEFERRED_POSTPQ_FLUSH_MS 55u

static int last_layers_have_protected(const struct dijun_vdi *v)
{
	uint32_t i;
	uint32_t cnt;

	if (v == NULL || !v->last_commit_was_layers)
		return 0;
	cnt = v->last_layer_count <= DIJUN_VDI_MAX_PLANES ?
		v->last_layer_count : DIJUN_VDI_MAX_PLANES;
	for (i = 0u; i < cnt; i++) {
		if (v->last_layers[i].is_protected != 0u)
			return 1;
	}
	return 0;
}

static int commit_postpq_standalone(struct dijun_vdi *v, int is_off)
{
	struct dijun_vdi_atomic_req req;
	const char *tag = is_off ? "postpq-off" : "postpq-matrix";
	int in_doze = (v->power_mode == DPU_POWER_MODE_DOZE ||
		v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) ? 1 : 0;
	int rc;

	if (v->fb_width == 0u || v->fb_height == 0u)
		return -EAGAIN;
	memset(&req, 0, sizeof(req));
	rc = add_xring_crtc_props_ex(v, &req, v->fb_width, v->fb_height, 1u,
		in_doze, last_layers_have_protected(v));
	if (rc != 0)
		return rc;
	if (req.prop_count <= 0)
		return -EAGAIN;
	rc = request_commit(v, &req, DRM_MODE_ATOMIC_NONBLOCK, tag);
	if (rc == -EINVAL)
		rc = request_commit(v, &req, 0, tag);
	return rc;
}

int dijun_vdi_set_postpq_matrix(struct dijun_vdi *v,
	const struct dijun_dpu_post_matrix_3x4_cfg *cfg, int enable)
{
	struct dijun_dpu_post_matrix_3x4_cfg clamped;
	struct drm_mode_create_blob blob;
	uint32_t old_mul;
	uint32_t old_cm;
	uint32_t new_mul = 0u;
	int use_mul;
	int err = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;
	if (v->is_external) {
		if (v->matrix_blob != 0u) {
			destroy_blob_safe(v->fd, v->matrix_blob);
			v->matrix_blob = 0u;
		}
		if (v->color_matrix_blob != 0u) {
			destroy_blob_safe(v->fd, v->color_matrix_blob);
			v->color_matrix_blob = 0u;
		}
		v->color_transform_en = 0;
		v->color_transform_dirty = 0;
		v->postpq_deferred_set_ms = 0;
		v->postpq_flush_retries = 0u;
		return 0;
	}

	if (!enable || cfg == NULL) {
		int matrix_need = (v->color_transform_en != 0 || v->color_transform_dirty != 0 ||
			v->matrix_blob != 0u || v->color_matrix_blob != 0u);
		int need_commit = (matrix_need || v->post_3dlut_dirty != 0);
		int committed_off = 0;

		old_mul = v->matrix_blob;
		old_cm = v->color_matrix_blob;
		v->color_transform_en = 0;
		v->color_transform_dirty = matrix_need ? 1 : 0;
		v->postpq_flush_retries = 0u;
		memset(&v->color_transform_cfg, 0, sizeof(v->color_transform_cfg));
		if (need_commit && v->powered_on &&
		    (v->crtc_mul_matrix_en_prop != 0u || v->crtc_color_matrix_en_prop != 0u ||
		     v->crtc_post_3dlut_en_prop != 0u)) {
			int now_ms = dijun_sys_now_ms();
			int is_off = (v->post_3dlut_en == 0) ? 1 : 0;

			if (is_active_frame_stream(v, now_ms)) {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			} else if (commit_postpq_standalone(v, is_off) == 0) {
				committed_off = 1;
			} else {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			}
		} else {
			v->postpq_deferred_set_ms = 0;
		}
		/* F-06: 先置 0 再销毁旧 blob，杜绝泄漏与重复 postpq-off double-destroy */
		v->matrix_blob = 0u;
		v->color_matrix_blob = 0u;
		if (old_mul != 0u)
			destroy_blob_safe(v->fd, old_mul);
		if (old_cm != 0u)
			destroy_blob_safe(v->fd, old_cm);
		if (committed_off) {
			v->color_transform_dirty = 0;
			if (v->post_3dlut_en == 0 || v->power_mode == DPU_POWER_MODE_ON)
				v->post_3dlut_dirty = 0;
			v->postpq_deferred_set_ms = 0;
			v->postpq_flush_retries = 0u;
		}
		return 0;
	}

	use_mul = (v->crtc_mul_matrix_prop != 0u && v->crtc_mul_matrix_en_prop != 0u);
	postpq_clamp_cfg(cfg, &clamped);
	if (!use_mul) {
		/* Fail-Closed: OS4 xring-drm.ko::postpq_color_matrix_create_property (0x5098)
		 * 要求 0x7c8 (1992B) blob 且 dpu_hw_color_matrix_set/enable (0x11f410/0x11f404)
		 * 为 bti c; ret 空桩；MUL_MATRIX 缺失时绝不下发不兼容的 48B COLOR_MATRIX blob。 */
		if (v->color_transform_en != 0 || v->matrix_blob != 0u ||
		    v->color_matrix_blob != 0u || v->color_transform_dirty != 0 ||
		    v->post_3dlut_dirty != 0)
			(void)dijun_vdi_set_postpq_matrix(v, NULL, 0);
		v->color_transform_cfg = clamped;
		v->color_transform_en = 0;
		return 0;
	}

	/* F-06: 仅创建单级 DPU_CRTC_POSTPQ_MUL_MATRIX 48B property blob */
	memset(&blob, 0, sizeof(blob));
	blob.data = (uint64_t)(uintptr_t)&clamped;
	blob.length = sizeof(clamped);
	if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0)
		return -(err != 0 ? err : EIO);
	new_mul = blob.blob_id;

	old_mul = v->matrix_blob;
	old_cm = v->color_matrix_blob;
	v->color_transform_cfg = clamped;
	v->matrix_blob = new_mul;
	v->color_matrix_blob = 0u;
	v->color_transform_en = 1;
	v->color_transform_dirty = 1;
	v->postpq_flush_retries = 0u;

	if (v->powered_on) {
		int now_ms = dijun_sys_now_ms();

		if (is_active_frame_stream(v, now_ms)) {
			v->postpq_deferred_set_ms = now_ms;
			v->postpq_deferred_count++;
		} else {
			int crc = commit_postpq_standalone(v, 0);

			if (crc == 0 && v->power_mode == DPU_POWER_MODE_ON) {
				v->color_transform_dirty = 0;
				v->post_3dlut_dirty = 0;
				v->postpq_deferred_set_ms = 0;
			} else if (crc == 0) {
				if (v->post_3dlut_en == 0)
					v->post_3dlut_dirty = 0;
				v->postpq_deferred_set_ms = 0;
			} else {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			}
		}
	} else {
		v->postpq_deferred_set_ms = 0;
	}
	if (old_mul != 0u && old_mul != new_mul)
		destroy_blob_safe(v->fd, old_mul);
	if (old_cm != 0u)
		destroy_blob_safe(v->fd, old_cm);
	return 0;
}

int dijun_vdi_flush_deferred_postpq(struct dijun_vdi *v, int force_now)
{
	int now_ms;
	int is_off;
	int crc;

	if (v == NULL || v->is_external || !v->powered_on ||
	    v->init_state <= 0 || v->fd < 0 ||
	    (!v->color_transform_dirty && !v->post_3dlut_dirty && !v->post_dither_dirty))
		return 0;
	if (v->power_mode != DPU_POWER_MODE_ON || v->aod_active || v->fp_anim_active)
		return 0;
	now_ms = dijun_sys_now_ms();
	if (!force_now) {
		if (is_active_frame_stream(v, now_ms))
			return 0;
		if (v->postpq_deferred_set_ms > 0 && now_ms > 0 &&
		    now_ms >= v->postpq_deferred_set_ms &&
		    ((uint32_t)now_ms - (uint32_t)v->postpq_deferred_set_ms) < DIJUN_DEFERRED_POSTPQ_FLUSH_MS)
			return 0;
	}
	if (v->crtc_mul_matrix_en_prop == 0u && v->crtc_color_matrix_en_prop == 0u &&
	    v->crtc_post_3dlut_en_prop == 0u && v->crtc_post_dither_en_prop == 0u) {
		v->color_transform_dirty = 0;
		v->post_3dlut_dirty = 0;
		v->post_dither_dirty = 0;
		v->postpq_deferred_set_ms = 0;
		v->postpq_flush_retries = 0u;
		return 0;
	}
	is_off = (v->color_transform_en == 0 && v->post_3dlut_en == 0 && v->post_dither_en == 0) ? 1 : 0;
	crc = commit_postpq_standalone(v, is_off);
	if (crc == 0) {
		v->color_transform_dirty = 0;
		v->post_3dlut_dirty = 0;
		v->post_dither_dirty = 0;
		v->postpq_deferred_set_ms = 0;
		v->postpq_flush_retries = 0u;
		v->postpq_flush_count++;
		return 0;
	}
	if (now_ms > 0)
		v->postpq_deferred_set_ms = now_ms;
	if (v->postpq_flush_retries < 255u)
		v->postpq_flush_retries++;
	return crc;
}

int dijun_vdi_set_color_transform(struct dijun_vdi *v, const float *matrix, uint32_t count)
{
	struct dijun_dpu_post_matrix_3x4_cfg cfg;
	uint32_t k;

	if (v == NULL || (matrix == NULL && count > 0u))
		return -EINVAL;
	if (count != 0u && count != 9u && count != 12u && count != 16u)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;

	/* 严格拒绝 NaN / +-Inf 矩阵注入，不污染既有状态与活跃 blob */
	for (k = 0u; k < count; k++) {
		if (!__builtin_isfinite(matrix[k]))
			return -EINVAL;
	}
	if (v->is_external)
		return 0;

	struct dijun_dpu_post_matrix_3x4_cfg prev_tmat;
	int prev_active;
	int rc;

	if (count == 0u) {
		prev_tmat = v->transform_matrix_cfg;
		prev_active = v->transform_matrix_active;
		v->transform_matrix_active = 0;
		postpq_set_identity(&v->transform_matrix_cfg);
		rc = apply_composed_postpq_matrix(v);
		if (rc != 0) {
			v->transform_matrix_cfg = prev_tmat;
			v->transform_matrix_active = prev_active;
		}
		return rc;
	}

	memset(&cfg, 0, sizeof(cfg));
	if (count == 16u) {
		/* OHOS 4x4 色彩矩阵 (row-major 4x4): 取前 3x3 线性项 + 第 4 行/列偏移 */
		cfg.matrix[0] = clamp_q12_coeff(matrix[0]);
		cfg.matrix[1] = clamp_q12_coeff(matrix[1]);
		cfg.matrix[2] = clamp_q12_coeff(matrix[2]);
		cfg.matrix[3] = clamp_q12_coeff(matrix[4]);
		cfg.matrix[4] = clamp_q12_coeff(matrix[5]);
		cfg.matrix[5] = clamp_q12_coeff(matrix[6]);
		cfg.matrix[6] = clamp_q12_coeff(matrix[8]);
		cfg.matrix[7] = clamp_q12_coeff(matrix[9]);
		cfg.matrix[8] = clamp_q12_coeff(matrix[10]);
		/* 以 double 求和避免 FLT_MAX + FLT_MAX 溢出为 +Inf 被误归零 */
		cfg.offset_tbl[0] = clamp_q12_offset_d((double)matrix[12] + (double)matrix[3]);
		cfg.offset_tbl[1] = clamp_q12_offset_d((double)matrix[13] + (double)matrix[7]);
		cfg.offset_tbl[2] = clamp_q12_offset_d((double)matrix[14] + (double)matrix[11]);
	} else {
		for (k = 0u; k < 9u; k++)
			cfg.matrix[k] = clamp_q12_coeff(matrix[k]);
		if (count == 12u) {
			cfg.offset_tbl[0] = clamp_q12_offset(matrix[9]);
			cfg.offset_tbl[1] = clamp_q12_offset(matrix[10]);
			cfg.offset_tbl[2] = clamp_q12_offset(matrix[11]);
		}
	}

	prev_tmat = v->transform_matrix_cfg;
	prev_active = v->transform_matrix_active;
	if (postpq_is_identity(&cfg)) {
		v->transform_matrix_active = 0;
		postpq_set_identity(&v->transform_matrix_cfg);
	} else {
		v->transform_matrix_cfg = cfg;
		v->transform_matrix_active = 1;
	}
	rc = apply_composed_postpq_matrix(v);
	if (rc != 0) {
		v->transform_matrix_cfg = prev_tmat;
		v->transform_matrix_active = prev_active;
	}
	return rc;
}

/*
 * R4P10-W2: Restore /dev/mi_display/disp_feature DISP_FEATURE_PEAK_HDR_MODE (27) and
 * DISP_FEATURE_SPATIAL_DAP_STATUS (34) strictly gated on powered_on && DPU_POWER_MODE_ON && BRI > 0.
 * Zero emission on BRI == 0 / DOZE / power_off; clean 0 reset on exit/clear/fini;
 * -EINVAL / -EOPNOTSUPP / -ENOTTY latches unsupported bit once without log spam.
 */
static int emit_mi_disp_feature_one(struct dijun_vdi *v, uint32_t feat_id,
	int32_t val, uint32_t latch_bit)
{
	struct dijun_mi_disp_feature_req req;
	int mfd;
	int err = 0;
	int rc;

	if ((v->mi_disp_feat_unsupported_mask & latch_bit) != 0u)
		return -EOPNOTSUPP;
	mfd = dijun_sys_open(DIJUN_MI_DISP_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (mfd < 0)
		return -ENOENT;
	memset(&req, 0, sizeof(req));
	req.base.flag = DIJUN_MI_DISP_FLAG_BLOCK;
	req.base.disp_id = DIJUN_MI_DISP_PRIMARY;
	req.feature_id = feat_id;
	req.feature_val = val;
	rc = io(mfd, DIJUN_MI_DISP_IOCTL_SET_FEATURE, &req, &err);
	(void)dijun_sys_close(mfd);
	if (rc != 0) {
		if (err == EINVAL || err == EOPNOTSUPP || err == ENOTTY) {
			v->mi_disp_feat_unsupported_mask |= latch_bit;
			vdi_log("mi-disp-feat-latch feat=%u errno=%d", feat_id, err);
		}
		return -(err ? err : EIO);
	}
	return 0;
}

static void sync_mi_disp_peak_hdr(struct dijun_vdi *v, int force_off)
{
	int bri_nonzero = 0;
	int want_peak = 0;
	int want_spatial_dap = 0;
	int prev_peak_hw;

	if (v == NULL || v->is_external)
		return;
	prev_peak_hw = v->peak_hdr_hw_enabled;
	/* R4P10 P1-09: Restore baseline default-disabled state for unverified mi_disp
	 * commands 27 (PEAK_HDR_MODE) & 34 (SPATIAL_DAP_STATUS). Never emit any ioctl unless
	 * explicitly opted-in (or tearing down previously enabled state). */
	if (!v->mi_disp_unverified_hdr_feat_enabled) {
		if (v->peak_hdr_hw_enabled == 0 && v->spatial_dap_status_hw_enabled == 0)
			return;
		force_off = 1;
	}
	/* R4P10 P1-09: Fail-closed whenever backlight is unknown or zero. */
	if (!force_off && v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
	    v->cur_backlight_known && v->cur_backlight_level > 0u) {
		uint32_t hw_bl = 0u;
		if (read_hw_backlight_raw(&hw_bl) == 0 && hw_bl > 0u)
			bri_nonzero = 1;
	}
	want_peak = (bri_nonzero && v->peak_hdr_mode != 0u) ? 1 : 0;
	want_spatial_dap = (bri_nonzero && v->spatial_dap_vision_active != 0) ? 1 : 0;

	if (want_peak != v->peak_hdr_hw_enabled) {
		if (emit_mi_disp_feature_one(v, DIJUN_DISP_FEATURE_PEAK_HDR_MODE,
				want_peak, 1u << 0) == 0)
			v->peak_hdr_hw_enabled = want_peak;
		else if (want_peak == 0)
			v->peak_hdr_hw_enabled = 0;
	}
	if (want_spatial_dap != v->spatial_dap_status_hw_enabled) {
		if (emit_mi_disp_feature_one(v, DIJUN_DISP_FEATURE_SPATIAL_DAP_STATUS,
				want_spatial_dap, 1u << 1) == 0)
			v->spatial_dap_status_hw_enabled = want_spatial_dap;
		else if (want_spatial_dap == 0)
			v->spatial_dap_status_hw_enabled = 0;
	}
	if (v->peak_hdr_hw_enabled != prev_peak_hw)
		(void)dijun_vdi_refresh_color_postpq(v);
}

void dijun_vdi_set_mi_disp_hdr_feat_optin(struct dijun_vdi *v, int enable)
{
	if (v == NULL)
		return;
	v->mi_disp_unverified_hdr_feat_enabled = enable ? 1u : 0u;
	if (!v->is_external && !v->mi_disp_unverified_hdr_feat_enabled)
		sync_mi_disp_peak_hdr(v, 1);
}

/* ---------- R8-r10 Stage 1D: CIE 2015 PostPQ 3DLUT, mi_disp GIR/DC/DBI, ALS ROI ---------- */

void dijun_vdi_set_cie2015_paths(struct dijun_vdi *v, const char *persist_dir,
	const char *wp_info_path)
{
	if (v == NULL)
		return;
	if (persist_dir != NULL && persist_dir[0] == '/' && strstr(persist_dir, "..") == NULL) {
		(void)snprintf(v->cie2015_persist_dir_override,
			sizeof(v->cie2015_persist_dir_override), "%s", persist_dir);
	} else {
		v->cie2015_persist_dir_override[0] = '\0';
	}
	if (wp_info_path != NULL && wp_info_path[0] == '/' && strstr(wp_info_path, "..") == NULL) {
		(void)snprintf(v->cie2015_wp_info_path_override,
			sizeof(v->cie2015_wp_info_path_override), "%s", wp_info_path);
	} else {
		v->cie2015_wp_info_path_override[0] = '\0';
	}
}

void dijun_vdi_set_cie2015_vendor_dir(struct dijun_vdi *v, const char *vendor_dir)
{
	if (v == NULL)
		return;
	if (vendor_dir != NULL && vendor_dir[0] == '/' && strstr(vendor_dir, "..") == NULL) {
		(void)snprintf(v->cie2015_vendor_dir_override,
			sizeof(v->cie2015_vendor_dir_override), "%s", vendor_dir);
	} else {
		v->cie2015_vendor_dir_override[0] = '\0';
	}
	v->cct_pcc_probe_attempted = 0u;
	v->cct_pcc_tbl.loaded = 0u;
}

void dijun_vdi_set_color_runtime_state_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(v->color_runtime_state_path_override,
			sizeof(v->color_runtime_state_path_override), "%s", path);
	} else {
		v->color_runtime_state_path_override[0] = '\0';
	}
	v->runtime_state_last_buf[0] = '\0';
}

void dijun_vdi_set_panel_info_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(v->panel_info_path_override,
			sizeof(v->panel_info_path_override), "%s", path);
	} else {
		v->panel_info_path_override[0] = '\0';
	}
	v->panel_caps_probed = 0u;
	v->runtime_state_last_buf[0] = '\0';
}

static void probe_panel_color_hw_caps(struct dijun_vdi *v)
{
	const char *path;
	char buf[256];
	int fd;
	ssize_t n;

	if (v == NULL || v->is_external)
		return;
	if (v->panel_caps_probed)
		return;
	v->panel_caps_probed = 1u;
	v->dc_hw_supported = 0u;
	v->flatmode_hw_supported = 0u;

	if (v->panel_info_path_override[0] == '/') {
		path = v->panel_info_path_override;
	} else {
		const char *env = getenv(DIJUN_MI_DISP_PANEL_INFO_ENV_KEY);
		path = (env != NULL && env[0] == '/' && strstr(env, "..") == NULL) ?
			env : DIJUN_MI_DISP_PANEL_INFO_PATH;
	}
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return;
	memset(buf, 0, sizeof(buf));
	n = read(fd, buf, sizeof(buf) - 1u);
	(void)close(fd);
	if (n <= 0)
		return;
	buf[(size_t)n] = '\0';
	/*
	 * o2s_42_02_0a / "xiaomi o2s 42 02 0a cmd mode dsc dsi panel" (Xiaomi 15S Pro LTPO):
	 * verified in OS4 DTS and live panel_info that neither mi,dc-feature-enabled nor
	 * mi,dsi-panel-flat-mode-on/off-command exists.
	 */
	if (strstr(buf, "o2s_42_02_0a") != NULL ||
	    strstr(buf, "o2s 42 02 0a") != NULL) {
		v->dc_hw_supported = 0u;
		v->flatmode_hw_supported = 0u;
		return;
	}
	if (strstr(buf, "dc_supported=1") != NULL)
		v->dc_hw_supported = 1u;
	if (strstr(buf, "flatmode_supported=1") != NULL)
		v->flatmode_hw_supported = 1u;
}

static const char *color_runtime_state_path_for(const struct dijun_vdi *v)
{
	const char *env;

	if (v != NULL && v->color_runtime_state_path_override[0] == '/')
		return v->color_runtime_state_path_override;
	env = getenv(DIJUN_COLOR_RUNTIME_STATE_ENV_KEY);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_COLOR_RUNTIME_STATE_PATH_DEFAULT;
}

static const char *path_basename_ro(const char *path)
{
	const char *slash;

	if (path == NULL || path[0] == '\0')
		return "none";
	slash = strrchr(path, '/');
	if (slash != NULL && slash[1] != '\0')
		return slash + 1;
	return path;
}

/*
 * Atomically publish /data/vendor/display/display_color_runtime.state (0644 via umask,
 * O_CREAT|O_EXCL|O_NOFOLLOW + renameat, zero chmod/fchmod, deduplicated).
 */
int dijun_vdi_publish_color_runtime_state(struct dijun_vdi *v)
{
	static uint32_t g_rt_state_seq = 0u;
	const char *path;
	const char *slash;
	const char *fname;
	const char *lut_base;
	const char *src_name;
	char dir_path[256];
	char tmp_name[128];
	char payload[384];
	struct stat dst_st;
	int cie_active;
	int dc_hw;
	int flat_hw;
	unsigned cct_k;
	int n;
	int dfd;
	int tfd;
	size_t dir_len;
	size_t off = 0u;
	uint32_t seq;

	if (v == NULL || v->is_external)
		return 0;

	probe_panel_color_hw_caps(v);
	path = color_runtime_state_path_for(v);
	if (path == NULL || path[0] != '/' || strstr(path, "..") != NULL)
		return -EINVAL;
	slash = strrchr(path, '/');
	if (slash == NULL || slash == path || slash[1] == '\0')
		return -EINVAL;
	dir_len = (size_t)(slash - path);
	if (dir_len >= sizeof(dir_path))
		return -ENAMETOOLONG;
	memcpy(dir_path, path, dir_len);
	dir_path[dir_len] = '\0';
	fname = slash + 1;

	cie_active = (v->post_3dlut_en != 0 && v->post_3dlut_hdr_bypassed == 0) ? 1 : 0;
	src_name = (v->post_3dlut_en != 0) ?
		dijun_cie2015_source_name(v->cie2015_source) : "fallback_none";
	lut_base = (v->post_3dlut_en != 0 && v->cie2015_matched_file[0] != '\0') ?
		path_basename_ro(v->cie2015_matched_file) : "none";
	dc_hw = (v->dc_hw_supported != 0u &&
		(v->mi_disp_feat_unsupported_mask & DIJUN_MI_DISP_LATCH_DC) == 0u) ? 1 : 0;
	flat_hw = v->flatmode_hw_supported ? 1 : 0;
	cct_k = (v->truetone_sample_valid != 0u &&
		v->truetone_last_cct_k >= 2500u &&
		v->truetone_last_cct_k <= 8500u) ?
		(unsigned)v->truetone_last_cct_k : 0u;

	n = snprintf(payload, sizeof(payload),
		"cie2015_active=%d\n"
		"cie2015_source=%s\n"
		"cie2015_lut_file=%s\n"
		"dc_hw_supported=%d\n"
		"flatmode_hw_supported=%d\n"
		"dbi_hw_val=%u\n"
		"ambient_cct_k=%u\n"
		"policy_synced=%u\n",
		cie_active,
		src_name,
		lut_base,
		dc_hw,
		flat_hw,
		(unsigned)v->mi_disp_ctrl.dbi_hw_val,
		cct_k,
		v->mi_disp_policy_synced ? 1u : 0u);
	if (n <= 0 || (size_t)n >= sizeof(payload))
		return -ENOSPC;

	if (strcmp(v->runtime_state_last_buf, payload) == 0)
		return 0;

	dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0)
		return -(errno != 0 ? errno : ENOENT);

	if (fstatat(dfd, fname, &dst_st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(dst_st.st_mode)) {
		(void)close(dfd);
		return -ELOOP;
	}

	seq = __atomic_fetch_add(&g_rt_state_seq, 1u, __ATOMIC_RELAXED);
	(void)snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%u",
		fname, dijun_sys_getpid(), (unsigned)seq);
	tfd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (tfd < 0) {
		int e = -(errno != 0 ? errno : EIO);
		(void)close(dfd);
		return e;
	}
	while (off < (size_t)n) {
		ssize_t w = write(tfd, payload + off, (size_t)n - off);
		if (w > 0) {
			off += (size_t)w;
		} else if (w < 0 && errno == EINTR) {
			continue;
		} else {
			int e = (w < 0 && errno != 0) ? -errno : -EIO;
			(void)close(tfd);
			(void)unlinkat(dfd, tmp_name, 0);
			(void)close(dfd);
			return e;
		}
	}
	(void)close(tfd);
	if (renameat(dfd, tmp_name, dfd, fname) != 0) {
		int e = -(errno != 0 ? errno : EIO);
		(void)unlinkat(dfd, tmp_name, 0);
		(void)close(dfd);
		return e;
	}
	(void)close(dfd);
	memcpy(v->runtime_state_last_buf, payload, (size_t)n + 1u);
	return 0;
}

static int set_postpq_3dlut_ex(struct dijun_vdi *v,
	const struct dijun_dpu_lut_3d_cfg *cfg, int enable, int commit_now)
{
	struct drm_mode_create_blob blob;
	uint64_t new_hash;
	uint32_t old_blob;
	uint32_t new_blob = 0u;
	int err = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;
	if (v->is_external) {
		if (v->post_3dlut_blob != 0u) {
			destroy_blob_safe(v->fd, v->post_3dlut_blob);
			v->post_3dlut_blob = 0u;
		}
		v->post_3dlut_en = 0;
		v->post_3dlut_dirty = 0;
		v->post_3dlut_hash = 0ULL;
		return 0;
	}

	if (!enable || cfg == NULL) {
		int need_commit = (v->post_3dlut_en != 0 || v->post_3dlut_dirty != 0 ||
			v->post_3dlut_blob != 0u);
		int committed_off = 0;

		if (!need_commit)
			return 0;
		old_blob = v->post_3dlut_blob;
		v->post_3dlut_en = 0;
		v->post_3dlut_hash = 0ULL;
		v->post_3dlut_hdr_bypassed = 0;
		v->post_3dlut_dirty = 1;
		if (commit_now && v->powered_on && v->crtc_post_3dlut_en_prop != 0u) {
			int now_ms = dijun_sys_now_ms();

			if (is_active_frame_stream(v, now_ms)) {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			} else if (commit_postpq_standalone(v, 1) == 0) {
				committed_off = 1;
			} else {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			}
		}
		v->post_3dlut_blob = 0u;
		if (old_blob != 0u)
			destroy_blob_safe(v->fd, old_blob);
		if (committed_off)
			v->post_3dlut_dirty = 0;
		return 0;
	}

	if (v->crtc_post_3dlut_prop == 0u || v->crtc_post_3dlut_en_prop == 0u) {
		v->cie2015_last_status = DIJUN_CIE2015_STATUS_NO_DRM_PROP;
		if (v->post_3dlut_en || v->post_3dlut_blob != 0u)
			(void)set_postpq_3dlut_ex(v, NULL, 0, commit_now);
		return -ENOTSUP;
	}

	new_hash = dijun_dyn_hdr_hash_lut3d(cfg);
	if (v->post_3dlut_en && v->post_3dlut_blob != 0u && v->post_3dlut_hash == new_hash) {
		v->post_3dlut_blob_cache_hits++;
		return 0;
	}

	memset(&blob, 0, sizeof(blob));
	blob.data = (uint64_t)(uintptr_t)cfg;
	blob.length = sizeof(*cfg);
	if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0)
		return -(err != 0 ? err : EIO);
	new_blob = blob.blob_id;
	v->post_3dlut_blob_creates++;

	old_blob = v->post_3dlut_blob;
	v->post_3dlut_blob = new_blob;
	v->post_3dlut_hash = new_hash;
	v->post_3dlut_en = 1;
	v->post_3dlut_dirty = 1;

	if (commit_now && v->powered_on) {
		int now_ms = dijun_sys_now_ms();

		if (is_active_frame_stream(v, now_ms)) {
			v->postpq_deferred_set_ms = now_ms;
			v->postpq_deferred_count++;
		} else if (commit_postpq_standalone(v, 0) == 0 &&
			   v->power_mode == DPU_POWER_MODE_ON) {
			v->post_3dlut_dirty = 0;
		} else {
			v->postpq_deferred_set_ms = now_ms;
			v->postpq_deferred_count++;
		}
	}
	if (old_blob != 0u && old_blob != new_blob)
		destroy_blob_safe(v->fd, old_blob);
	return 0;
}

int dijun_vdi_set_postpq_3dlut(struct dijun_vdi *v,
	const struct dijun_dpu_lut_3d_cfg *cfg, int enable)
{
	return set_postpq_3dlut_ex(v, cfg, enable, 1);
}

static int build_b6_3dlut_from_cached_raw(struct dijun_vdi *v,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash)
{
	uint16_t *scratch;
	int rc;

	if (v == NULL || out_hw == NULL ||
	    !v->cie2015_cached_raw_valid || v->cie2015_cached_raw_14739 == NULL)
		return -ENOENT;
	scratch = (uint16_t *)malloc(DIJUN_CIE2015_LUT_VALUES * sizeof(uint16_t));
	if (scratch == NULL)
		return -ENOMEM;
	memcpy(scratch, v->cie2015_cached_raw_14739,
		DIJUN_CIE2015_LUT_VALUES * sizeof(uint16_t));
	if (v->sre_lch_en != 0u ||
	    (v->qingshan_eyecare_en != 0u && v->qingshan_level != 0u)) {
		uint16_t pcc_q12[DIJUN_CCT_PCC_LEVELS][3];
		const uint16_t (*pcc_ptr)[3] = NULL;

		if (v->qingshan_eyecare_en != 0u)
			ensure_cct_pcc_loaded(v);
		if (v->cct_pcc_tbl.loaded != 0u) {
			dijun_cct_pcc_to_matrix_q12(&v->cct_pcc_tbl, pcc_q12);
			pcc_ptr = pcc_q12;
		}
		rc = dijun_b6_transform_3dlut_inplace(scratch,
			v->sre_lch_en, v->sre_delta_c,
			v->qingshan_eyecare_en, v->qingshan_level,
			v->qingshan_google_gray_exempt, pcc_ptr);
		if (rc != 0) {
			free(scratch);
			return rc;
		}
		{
			const uint32_t widx = (DIJUN_CIE2015_LUT_POINTS - 1u) * 3u;
			if (scratch[widx + 0u] < DIJUN_CIE2015_WHITE_MIN_12B ||
			    scratch[widx + 1u] < DIJUN_CIE2015_WHITE_MIN_12B ||
			    scratch[widx + 2u] < DIJUN_CIE2015_WHITE_MIN_12B) {
				free(scratch);
				return -EBADMSG;
			}
		}
	}
	rc = dijun_dyn_hdr_pack_lut3d_17_to_hw(scratch, out_hw);
	free(scratch);
	if (rc == 0 && out_hash != NULL)
		*out_hash = dijun_dyn_hdr_hash_lut3d(out_hw);
	return rc;
}

static int reapply_b6_3dlut_from_cache(struct dijun_vdi *v, int commit_now)
{
	struct dijun_dpu_lut_3d_cfg *hw_cfg;
	uint64_t new_hash = 0ULL;
	int rc;

	if (v == NULL || !v->cie2015_cached_raw_valid || v->cie2015_cached_raw_14739 == NULL)
		return -ENOENT;
	hw_cfg = (struct dijun_dpu_lut_3d_cfg *)malloc(sizeof(*hw_cfg));
	if (hw_cfg == NULL)
		return -ENOMEM;
	rc = build_b6_3dlut_from_cached_raw(v, hw_cfg, &new_hash);
	if (rc == 0)
		rc = set_postpq_3dlut_ex(v, hw_cfg, 1, commit_now);
	free(hw_cfg);
	return rc;
}

static int apply_cie2015_for_gamut_ex(struct dijun_vdi *v, int32_t gamut,
	int prefer_d75, int commit_now)
{
	struct dijun_dpu_lut_3d_cfg *hw_cfg;
	uint64_t lut_hash = 0ULL;
	int profile = DIJUN_CIE2015_PROFILE_NONE;
	int status = DIJUN_CIE2015_STATUS_UNINIT;
	int source = DIJUN_CIE2015_SOURCE_NONE;
	int hdr_active;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;
	if (v->is_external)
		return 0;

	v->cie2015_prefer_d75 = prefer_d75 ? 1 : 0;
	hdr_active = ((gamut >= 8 && gamut <= 10) ||
		v->hdr_meta_active || v->spatial_dap_vision_active ||
		v->hdr_vivid_active || v->peak_hdr_hw_enabled) ? 1 : 0;
	if (hdr_active) {
		v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
		v->cie2015_last_status = DIJUN_CIE2015_STATUS_BYPASSED_HDR;
		v->cie2015_source = DIJUN_CIE2015_SOURCE_NONE;
		(void)set_postpq_3dlut_ex(v, NULL, 0, commit_now);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return 0;
	}
	if (v->crtc_post_3dlut_prop == 0u || v->crtc_post_3dlut_en_prop == 0u) {
		v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
		v->cie2015_last_status = DIJUN_CIE2015_STATUS_NO_DRM_PROP;
		v->cie2015_source = DIJUN_CIE2015_SOURCE_NONE;
		(void)set_postpq_3dlut_ex(v, NULL, 0, commit_now);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return -ENOTSUP;
	}
	if (v->color_mode_preset == DIJUN_COLOR_MODE_PRO_CIE2015 && v->cie2015_policy_disabled) {
		v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
		v->cie2015_last_status = DIJUN_CIE2015_STATUS_BYPASSED_GAMUT;
		v->cie2015_source = DIJUN_CIE2015_SOURCE_NONE;
		v->cie2015_matched_file[0] = '\0';
		(void)set_postpq_3dlut_ex(v, NULL, 0, commit_now);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return 0;
	}
	if (v->color_mode_preset == DIJUN_COLOR_MODE_PRO_CIE2015 &&
	    dijun_cie2015_profile_for_gamut(gamut, v->cie2015_prefer_d75) ==
	    DIJUN_CIE2015_PROFILE_NONE) {
		v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
		v->cie2015_last_status = DIJUN_CIE2015_STATUS_BYPASSED_GAMUT;
		v->cie2015_source = DIJUN_CIE2015_SOURCE_NONE;
		v->cie2015_matched_file[0] = '\0';
		(void)set_postpq_3dlut_ex(v, NULL, 0, commit_now);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return 0;
	}

	hw_cfg = (struct dijun_dpu_lut_3d_cfg *)malloc(sizeof(*hw_cfg));
	if (hw_cfg == NULL)
		return -ENOMEM;

	{
		char matched_file[384];
		char scan_diag[256];

		matched_file[0] = '\0';
		scan_diag[0] = '\0';
		rc = dijun_cie2015_load_for_mode_ex(
			v->cie2015_persist_dir_override[0] ? v->cie2015_persist_dir_override : NULL,
			v->cie2015_wp_info_path_override[0] ? v->cie2015_wp_info_path_override : NULL,
			v->cie2015_vendor_dir_override[0] ? v->cie2015_vendor_dir_override : NULL,
			(int)v->color_mode_preset,
			v->cie2015_policy_disabled ? 0 : 1,
			gamut, v->cie2015_prefer_d75, hw_cfg, &lut_hash, &profile, &status,
			&source, matched_file, sizeof(matched_file), scan_diag, sizeof(scan_diag));
		if (rc != 0) {
			free(hw_cfg);
			v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
			v->cie2015_last_status = status;
			v->cie2015_last_errno = rc;
			v->cie2015_source = DIJUN_CIE2015_SOURCE_NONE;
			v->cie2015_matched_file[0] = '\0';
			v->cie2015_fallback_count++;
			(void)set_postpq_3dlut_ex(v, NULL, 0, commit_now);
			(void)dijun_vdi_publish_color_runtime_state(v);
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 500u,
				"cie2015-3dlut fallback gamut=%d preset=%u status=%s(%d) rc=%d src=fallback_none scan=%s",
				gamut, (unsigned)v->color_mode_preset,
				dijun_cie2015_status_name(status), status, rc,
				scan_diag[0] ? scan_diag : "none");
			return rc;
		}

		/* Cache verified white-point last vertex AND original 4913 raw vertices (P2-1: zero repeat disk IO) */
		if (dijun_cie2015_extract_ref_wp_12b(hw_cfg, v->cie2015_cached_ref_wp_12b) == 0)
			v->cie2015_cached_ref_wp_valid = 1u;
		if (v->cie2015_cached_raw_14739 == NULL)
			v->cie2015_cached_raw_14739 = (uint16_t *)malloc(
				DIJUN_CIE2015_LUT_VALUES * sizeof(uint16_t));
		if (v->cie2015_cached_raw_14739 != NULL &&
		    dijun_cie2015_unpack_hw_to_raw(hw_cfg, v->cie2015_cached_raw_14739) == 0) {
			v->cie2015_cached_raw_valid = 1u;
			(void)snprintf(v->cie2015_cached_raw_file,
				sizeof(v->cie2015_cached_raw_file), "%s", matched_file);
		}

		/* Apply B-6 SRE LCH / Qingshan 3DLUT transforms strictly from cached raw buffer;
		 * when both are disabled, hw_cfg stays 0-LSB bit-identical to original LUT. */
		if (v->sre_lch_en != 0u ||
		    (v->qingshan_eyecare_en != 0u && v->qingshan_level != 0u)) {
			uint64_t b6_hash = lut_hash;
			if (build_b6_3dlut_from_cached_raw(v, hw_cfg, &b6_hash) == 0)
				lut_hash = b6_hash;
		}

		rc = set_postpq_3dlut_ex(v, hw_cfg, 1, commit_now);
		free(hw_cfg);
		if (rc != 0) {
			v->cie2015_profile_active = DIJUN_CIE2015_PROFILE_NONE;
			v->cie2015_last_status = DIJUN_CIE2015_STATUS_NO_DRM_PROP;
			v->cie2015_last_errno = rc;
			v->cie2015_source = DIJUN_CIE2015_SOURCE_NONE;
			v->cie2015_matched_file[0] = '\0';
			v->cie2015_fallback_count++;
			(void)dijun_vdi_publish_color_runtime_state(v);
			vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 500u,
				"cie2015-3dlut drm-fail gamut=%d profile=%d file=%s rc=%d",
				gamut, profile, matched_file[0] ? matched_file : "none", rc);
			return rc;
		}
		v->cie2015_profile_active = profile;
		v->cie2015_last_status = DIJUN_CIE2015_STATUS_ACTIVE;
		v->cie2015_last_errno = 0;
		v->cie2015_source = source;
		(void)snprintf(v->cie2015_matched_file, sizeof(v->cie2015_matched_file),
			"%s", matched_file);
		v->cie2015_active_count++;
		(void)dijun_vdi_publish_color_runtime_state(v);
		vdi_log("cie2015-3dlut applied src=%s tier=%s preset=%u gamut=%d profile=%d blob=%u hash=%016llx",
			v->cie2015_matched_file, dijun_cie2015_source_name(source),
			(unsigned)v->color_mode_preset, gamut, profile, v->post_3dlut_blob,
			(unsigned long long)lut_hash);
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 100u,
			"cie2015-3dlut applied src=%s tier=%s preset=%u gamut=%d profile=%d blob=%u hash=%016llx",
			v->cie2015_matched_file, dijun_cie2015_source_name(source),
			(unsigned)v->color_mode_preset, gamut, profile, v->post_3dlut_blob,
			(unsigned long long)lut_hash);
	}
	return 0;
}

int dijun_vdi_apply_cie2015_for_gamut(struct dijun_vdi *v, int32_t gamut, int prefer_d75)
{
	return apply_cie2015_for_gamut_ex(v, gamut, prefer_d75, 1);
}

static void resolve_tt2_mode_wp_12b(const struct dijun_vdi *v, uint16_t out_wp[3]);
static int apply_tt2_matrix_now(struct dijun_vdi *v, uint64_t now_ms);
static uint32_t als_roi_cached_dbv_for(const struct dijun_vdi *v);

int dijun_vdi_set_color_mode_preset(struct dijun_vdi *v, uint32_t preset)
{
	int32_t g;
	int rc = 0;

	if (v == NULL || preset > DIJUN_COLOR_MODE_SRGB)
		return -EINVAL;
	if (v->is_external)
		return 0;
	v->color_mode_preset = (uint8_t)preset;
	if (v->b6_truetone_v2_en && v->truetone_enabled) {
		uint16_t mode_wp[3];
		resolve_tt2_mode_wp_12b(v, mode_wp);
		dijun_tt2_begin_mode_wp_lerp(&v->tt2_state, mode_wp);
	}
	if (v->init_state > 0 && v->fd >= 0 && v->powered_on &&
	    v->power_mode == DPU_POWER_MODE_ON) {
		g = (v->color_gamut != 0) ? v->color_gamut : 6;
		rc = apply_cie2015_for_gamut_ex(v, g, v->cie2015_prefer_d75, 0);
		if (v->b6_truetone_v2_en && v->truetone_enabled && v->truetone_sample_valid)
			(void)apply_tt2_matrix_now(v, (uint64_t)(uint32_t)dijun_sys_now_ms());
		else
			(void)apply_composed_postpq_matrix(v);
	}
	(void)dijun_vdi_publish_color_runtime_state(v);
	return rc;
}

static int emit_mi_disp_ctrl_feat(struct dijun_vdi *v, uint32_t feat_id,
	uint32_t val, uint32_t latch_bit)
{
	int rc;

	if (v == NULL || v->is_external)
		return 0;
	if (dijun_mi_disp_is_unhandled_kernel_feat(feat_id)) {
		if ((v->mi_disp_feat_unsupported_mask & latch_bit) == 0u)
			v->mi_disp_feat_unsupported_mask |= latch_bit;
		v->mi_disp_ctrl.silent_unhandled_skips++;
		return 0;
	}
	if ((v->mi_disp_feat_unsupported_mask & latch_bit) != 0u)
		return -EOPNOTSUPP;
	if (dijun_mi_disp_ctrl_validate_param(feat_id, val) != 0)
		return -EINVAL;
	rc = write_mi_disp_param_u32(v, feat_id, val);
	if (rc == 0)
		return 0;
	if (rc == -ENOENT || rc == -EACCES)
		return emit_mi_disp_feature_one(v, feat_id, (int32_t)val, latch_bit);
	if (rc == -EINVAL || rc == -EOPNOTSUPP || rc == -ENOTTY) {
		v->mi_disp_feat_unsupported_mask |= latch_bit;
		vdi_log("mi-disp-ctrl-latch feat=%u rc=%d", feat_id, rc);
	}
	return rc;
}

static int mi_disp_ctrl_emit_cb(void *user, uint32_t feat_id,
	uint32_t val, uint32_t latch_bit)
{
	return emit_mi_disp_ctrl_feat((struct dijun_vdi *)user, feat_id, val, latch_bit);
}

static void mi_disp_ctrl_changed_cb(void *user, const struct dijun_mi_disp_ctrl_state *st,
	uint32_t hw_bl)
{
	struct dijun_vdi *v = (struct dijun_vdi *)user;

	if (v == NULL || st == NULL)
		return;
	vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 250u,
		"mi-disp-ctrl dc=%u dc_bl=%u gir=%u(pol=%u) dbi=%u(en=%u,t=%dC) hw_bl=%u",
		(unsigned)st->dc_hw_active, (unsigned)st->dc_bl_hw_last,
		(unsigned)st->gir_hw_active, (unsigned)st->gir_policy,
		(unsigned)st->dbi_hw_val, (unsigned)st->dbi_enabled,
		(int)st->dbi_last_temp_c, (unsigned)hw_bl);
	(void)dijun_vdi_publish_color_runtime_state(v);
}

static const struct dijun_mi_disp_ctrl_ops g_mi_disp_ctrl_ops = {
	.emit_feat = mi_disp_ctrl_emit_cb,
	.on_hw_changed = mi_disp_ctrl_changed_cb,
};

static void sync_mi_disp_ctrl_all(struct dijun_vdi *v, uint32_t hw_bl, int force_off)
{
	int panel_on_active;

	if (v == NULL || v->is_external)
		return;
	panel_on_active = (!force_off && v->powered_on &&
		v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	if (hw_bl == 0u && panel_on_active && v->cur_backlight_known && v->cur_backlight_level > 0u)
		hw_bl = v->last_hw_bl_dbv;
	(void)dijun_mi_disp_ctrl_sync_all(&v->mi_disp_ctrl, panel_on_active, hw_bl,
		DIJUN_BL_AUTO_MAX, &g_mi_disp_ctrl_ops, v);
}

void dijun_vdi_set_mi_disp_policy_paths(struct dijun_vdi *v, const char *policy_path,
	const char *thermal_path)
{
	if (v == NULL)
		return;
	if (policy_path != NULL && policy_path[0] == '/' && strstr(policy_path, "..") == NULL) {
		(void)snprintf(v->mi_disp_policy_path_override,
			sizeof(v->mi_disp_policy_path_override), "%s", policy_path);
	} else {
		v->mi_disp_policy_path_override[0] = '\0';
	}
	if (thermal_path != NULL && thermal_path[0] == '/' && strstr(thermal_path, "..") == NULL) {
		(void)snprintf(v->mi_disp_thermal_path_override,
			sizeof(v->mi_disp_thermal_path_override), "%s", thermal_path);
	} else {
		v->mi_disp_thermal_path_override[0] = '\0';
	}
	v->mi_disp_ctrl.dbi_last_poll_ms = 0ULL;
	v->mi_disp_ctrl.dbi_thermal_zone_cached = 0u;
}

void dijun_vdi_set_mi_disp_board_temp_path(struct dijun_vdi *v, const char *board_temp_path)
{
	if (v == NULL)
		return;
	if (board_temp_path != NULL && board_temp_path[0] == '/' &&
	    strstr(board_temp_path, "..") == NULL) {
		(void)snprintf(v->mi_disp_board_temp_path_override,
			sizeof(v->mi_disp_board_temp_path_override), "%s", board_temp_path);
	} else {
		v->mi_disp_board_temp_path_override[0] = '\0';
	}
	v->mi_disp_ctrl.dbi_last_poll_ms = 0ULL;
}

static const char *mi_disp_policy_path_for(const struct dijun_vdi *v)
{
	const char *env;

	if (v != NULL && v->mi_disp_policy_path_override[0] == '/')
		return v->mi_disp_policy_path_override;
	env = getenv(DIJUN_MI_DISP_POLICY_ENV_KEY);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_MI_DISP_POLICY_PATH_DEFAULT;
}

static const char *mi_disp_thermal_override_for(const struct dijun_vdi *v)
{
	const char *env;

	if (v != NULL && v->mi_disp_thermal_path_override[0] == '/')
		return v->mi_disp_thermal_path_override;
	env = getenv(DIJUN_MI_DISP_THERMAL_ENV_KEY);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return NULL;
}

static int mi_disp_read_zone_type_matches(const char *class_dir, uint32_t zone_idx, int use_posix)
{
	char type_path[192];
	char buf[64];
	ssize_t n;
	size_t len;
	int fd;

	(void)snprintf(type_path, sizeof(type_path), "%s/thermal_zone%u/type",
		class_dir, (unsigned)zone_idx);
	fd = use_posix ? open(type_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) :
		dijun_sys_open(type_path, O_RDONLY);
	if (fd < 0)
		return 0;
	memset(buf, 0, sizeof(buf));
	n = use_posix ? read(fd, buf, sizeof(buf) - 1u) :
		dijun_sys_read(fd, buf, sizeof(buf) - 1u);
	if (use_posix)
		(void)close(fd);
	else
		(void)dijun_sys_close(fd);
	if (n <= 0)
		return 0;
	len = (size_t)n;
	while (len > 0u && (buf[len - 1u] == '\n' || buf[len - 1u] == '\r' ||
	    buf[len - 1u] == ' ' || buf[len - 1u] == '\t')) {
		buf[--len] = '\0';
	}
	return strcmp(buf, DIJUN_MI_DISP_THERMAL_TARGET_TYPE) == 0 ? 1 : 0;
}

static int mi_disp_open_shell_thermal_temp(struct dijun_vdi *v, int *out_use_posix)
{
	const char *ov = mi_disp_thermal_override_for(v);
	const char *class_dir = DIJUN_MI_DISP_THERMAL_CLASS_DIR;
	int use_posix = 0;
	char temp_path[192];
	uint32_t z;

	*out_use_posix = 0;
	if (ov != NULL) {
		struct stat st;

		use_posix = 1;
		*out_use_posix = 1;
		if (stat(ov, &st) != 0)
			return -ENOENT;
		if (S_ISREG(st.st_mode)) {
			int fd = open(ov, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
			return fd >= 0 ? fd : -ENOENT;
		}
		if (!S_ISDIR(st.st_mode))
			return -ENOENT;
		class_dir = ov;
	}

	if (v->mi_disp_ctrl.dbi_thermal_zone_cached > 0u) {
		uint32_t cached = (uint32_t)(v->mi_disp_ctrl.dbi_thermal_zone_cached - 1u);
		if (mi_disp_read_zone_type_matches(class_dir, cached, use_posix)) {
			int fd;
			(void)snprintf(temp_path, sizeof(temp_path), "%s/thermal_zone%u/temp",
				class_dir, (unsigned)cached);
			fd = use_posix ? open(temp_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) :
				dijun_sys_open(temp_path, O_RDONLY);
			if (fd >= 0)
				return fd;
		}
		v->mi_disp_ctrl.dbi_thermal_zone_cached = 0u;
	}

	for (z = 0u; z < DIJUN_MI_DISP_THERMAL_MAX_ZONES; z++) {
		if (!mi_disp_read_zone_type_matches(class_dir, z, use_posix))
			continue;
		(void)snprintf(temp_path, sizeof(temp_path), "%s/thermal_zone%u/temp",
			class_dir, (unsigned)z);
		{
			int fd = use_posix ? open(temp_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) :
				dijun_sys_open(temp_path, O_RDONLY);
			if (fd >= 0) {
				v->mi_disp_ctrl.dbi_thermal_zone_cached = (uint8_t)(z + 1u);
				return fd;
			}
		}
	}
	return -ENOENT;
}

static int parse_mi_disp_u32_line(const char *val, uint32_t *out)
{
	char *endp = NULL;
	unsigned long parsed;

	if (val == NULL || out == NULL)
		return -EINVAL;
	while (*val == ' ' || *val == '\t')
		val++;
	if (*val < '0' || *val > '9')
		return -EINVAL;
	errno = 0;
	parsed = strtoul(val, &endp, 10);
	if (errno != 0 || endp == val || parsed > 0xFFFFFFFFul)
		return -EINVAL;
	while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n')
		endp++;
	if (*endp != '\0')
		return -EINVAL;
	*out = (uint32_t)parsed;
	return 0;
}

int dijun_vdi_reload_mi_disp_policy(struct dijun_vdi *v)
{
	const char *path;
	char buf[2048];
	int fd;
	ssize_t n;
	int loaded = 0;
	int from_primary = 0;
	int has_dc = 0;
	int has_dc_bl = 0;
	int has_gir = 0;
	int has_dbi = 0;
	int has_dbi_raw = 0;
	int has_cie2015_d75 = 0;
	int has_multi_same_color = 0;
	int has_color_mode_preset = 0;
	int has_truetone_en = 0;
	int has_paper_matte = 0;
	uint8_t prev_paper_matte = 0u;
	uint32_t dc_val = 0u;
	uint32_t dc_bl_val = 0u;
	uint32_t gir_val = DIJUN_MI_DISP_GIR_POLICY_AUTO_BL;
	uint32_t dbi_en_val = 1u;
	uint32_t dbi_raw_val = 0u;
	uint32_t cie2015_d75_val = 0u;
	uint32_t multi_same_color_val = 1u;
	uint32_t color_mode_preset_val = DIJUN_COLOR_MODE_PRO_CIE2015;
	uint32_t truetone_en_val = 0u;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;

	prev_paper_matte = v->wave_h2_paper_matte_enabled;
	path = mi_disp_policy_path_for(v);
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd >= 0) {
		from_primary = 1;
	} else if (v->mi_disp_policy_path_override[0] == '\0' &&
	           strcmp(path, DIJUN_MI_DISP_POLICY_PATH_FALLBACK) != 0) {
		fd = open(DIJUN_MI_DISP_POLICY_PATH_FALLBACK, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	}
	if (fd >= 0) {
		struct stat st;

		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
		    st.st_size > 0 && st.st_size < (off_t)sizeof(buf)) {
			v->mi_disp_policy_mtime_sec = (int64_t)st.st_mtim.tv_sec;
			v->mi_disp_policy_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
			v->mi_disp_policy_ino = (uint64_t)st.st_ino;
			v->mi_disp_policy_size = (int64_t)st.st_size;
			n = read(fd, buf, (size_t)st.st_size);
			if (n > 0) {
				char *line = buf;

				buf[(size_t)n] = '\0';
				loaded = 1;
				while (line != NULL && *line != '\0') {
					char *nl = strchr(line, '\n');
					char *eq;
					uint32_t parsed = 0u;

					if (nl != NULL)
						*nl = '\0';
					while (*line == ' ' || *line == '\t')
						line++;
					if (*line != '\0' && *line != '#') {
						eq = strchr(line, '=');
						if (eq != NULL) {
							*eq = '\0';
							if ((strcmp(line, "dc") == 0 || strcmp(line, "dc_enable") == 0) &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= 1u) {
								dc_val = parsed;
								has_dc = 1;
							} else if (strcmp(line, "dc_backlight") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= DIJUN_BL_AUTO_MAX) {
								dc_bl_val = parsed;
								has_dc_bl = 1;
							} else if (strcmp(line, "gir_policy") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= DIJUN_MI_DISP_GIR_POLICY_AUTO_BL) {
								gir_val = parsed;
								has_gir = 1;
							} else if (strcmp(line, "dbi_enable") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= 1u) {
								dbi_en_val = parsed;
								has_dbi = 1;
							} else if (strcmp(line, "dbi_raw") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    dijun_mi_disp_ctrl_validate_param(
							        DIJUN_DISP_FEATURE_DBI, parsed) == 0) {
								dbi_raw_val = parsed;
								has_dbi_raw = 1;
							} else if (strcmp(line, "cie2015_d75") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= 1u) {
								cie2015_d75_val = parsed;
								has_cie2015_d75 = 1;
							} else if ((strcmp(line, "multi_screen_same_color") == 0 ||
							    strcmp(line, "cie2015_enable") == 0) &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= 1u) {
								multi_same_color_val = parsed;
								has_multi_same_color = 1;
							} else if (strcmp(line, "color_mode_preset") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= DIJUN_COLOR_MODE_SRGB) {
								color_mode_preset_val = parsed;
								has_color_mode_preset = 1;
							} else if (strcmp(line, "truetone_enable") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= 1u) {
								truetone_en_val = parsed;
								has_truetone_en = 1;
							} else if (strcmp(line, "paper_matte_ebook") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    parsed <= 1u) {
								v->wave_h2_paper_matte_enabled = (uint8_t)parsed;
								has_paper_matte = 1;
							} else if (strcmp(line, "nonblank_bl_floor_hw") == 0 &&
							    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 &&
							    (parsed == 0u || (parsed >= DIJUN_BL_NORMAL_MIN &&
							     parsed <= DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV))) {
								v->nonblank_bl_floor_hw = parsed;
							}
						}
					}
					line = (nl != NULL) ? (nl + 1) : NULL;
				}
			}
		}
		(void)close(fd);
	}
	v->mi_disp_policy_synced = (loaded && from_primary) ? 1u : 0u;

	/* Wire all 5 mi_disp setters into production policy activation without overwriting
	 * explicit caller overrides when no policy file overrides them. */
	if (has_dc || (v->mi_disp_ctrl.override_mask & DIJUN_MI_DISP_OVERRIDE_DC) == 0u) {
		uint8_t prev_ov = v->mi_disp_ctrl.override_mask;
		(void)dijun_vdi_set_mi_disp_dc(v, (int)dc_val);
		if (!has_dc) {
			v->mi_disp_ctrl.override_mask = prev_ov;
			v->mi_disp_ctrl.dc_auto_low_bl = 1u;
		}
	}
	if (has_dc_bl || (v->mi_disp_ctrl.override_mask & DIJUN_MI_DISP_OVERRIDE_DC_BL) == 0u) {
		uint8_t prev_ov = v->mi_disp_ctrl.override_mask;
		(void)dijun_vdi_set_mi_disp_dc_backlight(v, dc_bl_val);
		if (!has_dc_bl)
			v->mi_disp_ctrl.override_mask = prev_ov;
	}
	if (has_gir || (v->mi_disp_ctrl.override_mask & DIJUN_MI_DISP_OVERRIDE_GIR) == 0u) {
		uint8_t prev_ov = v->mi_disp_ctrl.override_mask;
		(void)dijun_vdi_set_mi_disp_gir_policy(v, gir_val);
		if (!has_gir)
			v->mi_disp_ctrl.override_mask = prev_ov;
	}
	/* b000030 Track-2 (D5 P0-1): Clear manual dbi_raw override whenever a loaded policy
	 * omits dbi_raw= (ctrl-agent canonical auto format) or sets dbi_raw=0. NEVER invoke
	 * set_mi_disp_dbi_raw(0) so auto thermal DBI=32 is never clobbered on policy reload.
	 * When explicit manual dbi_raw>=20 is requested, update dbi_enable state without an
	 * intermediate hardware write and apply set_mi_disp_dbi_raw directly. */
	{
		uint16_t prev_dbi_raw_ov = v->mi_disp_ctrl.dbi_raw_override_val;
		int want_manual_dbi_raw = (has_dbi_raw && dbi_raw_val >= DIJUN_MI_DISP_DBI_TEMP_MIN) ? 1 : 0;

		if (want_manual_dbi_raw) {
			if (has_dbi || (v->mi_disp_ctrl.override_mask & DIJUN_MI_DISP_OVERRIDE_DBI) == 0u) {
				v->mi_disp_ctrl.dbi_en_setter_calls++;
				v->mi_disp_ctrl.dbi_enabled = (uint8_t)dbi_en_val;
				if (!dbi_en_val)
					v->mi_disp_ctrl.dbi_band = DIJUN_MI_DISP_DBI_BAND_OFF;
				if (has_dbi)
					v->mi_disp_ctrl.override_mask |= DIJUN_MI_DISP_OVERRIDE_DBI;
			}
			(void)dijun_vdi_set_mi_disp_dbi_raw(v, dbi_raw_val);
		} else {
			if ((loaded && !has_dbi_raw) ||
			    (has_dbi_raw && dbi_raw_val == DIJUN_MI_DISP_DBI_OFF))
				v->mi_disp_ctrl.dbi_raw_override_val = 0u;
			if (has_dbi || (v->mi_disp_ctrl.override_mask & DIJUN_MI_DISP_OVERRIDE_DBI) == 0u) {
				uint8_t prev_ov = v->mi_disp_ctrl.override_mask;
				(void)dijun_vdi_set_mi_disp_dbi_enable(v, (int)dbi_en_val);
				if (!has_dbi)
					v->mi_disp_ctrl.override_mask = prev_ov;
			} else if (prev_dbi_raw_ov != 0u && v->mi_disp_ctrl.dbi_raw_override_val == 0u) {
				uint32_t hw_now = 0u;
				if (read_hw_backlight_raw(&hw_now) != 0)
					hw_now = v->last_hw_bl_dbv;
				sync_mi_disp_ctrl_all(v, hw_now, 0);
			}
		}
	}

	if (has_cie2015_d75 || has_multi_same_color || has_color_mode_preset) {
		if (has_cie2015_d75)
			v->cie2015_prefer_d75 = (int)cie2015_d75_val;
		if (has_multi_same_color)
			v->cie2015_policy_disabled = (multi_same_color_val == 0u) ? 1u : 0u;
		if (has_color_mode_preset)
			v->color_mode_preset = (uint8_t)color_mode_preset_val;
		if (v->init_state > 0 && v->fd >= 0 && v->powered_on &&
		    v->power_mode == DPU_POWER_MODE_ON) {
			int32_t g = (v->color_gamut != 0) ? v->color_gamut : 6;
			(void)apply_cie2015_for_gamut_ex(v, g, v->cie2015_prefer_d75, 0);
			(void)apply_composed_postpq_matrix(v);
			sync_mi_disp_flat_mode(v, v->cie2015_policy_disabled ? 0 : 1);
		}
	}
	if (has_paper_matte && v->wave_h2_paper_matte_enabled != prev_paper_matte &&
	    v->init_state > 0 && v->fd >= 0 && v->powered_on &&
	    v->power_mode == DPU_POWER_MODE_ON) {
		(void)apply_composed_postpq_matrix(v);
	}
	if (has_truetone_en) {
		if (truetone_en_val == 0u) {
			(void)dijun_vdi_apply_truetone_ambient_cct(v, 0, NULL);
		} else {
			v->truetone_enabled = 1u;
			if (v->truetone_sample_valid &&
			    v->truetone_last_cct_k >= 2000u &&
			    v->truetone_last_cct_k <= 12000u) {
				struct dijun_truetone_ambient_sample s;
				memset(&s, 0, sizeof(s));
				s.valid = 1u;
				s.cct_kelvin = v->truetone_last_cct_k;
				s.lux = v->truetone_last_lux;
				s.timestamp_ns = v->truetone_last_ts_ns;
				(void)dijun_vdi_apply_truetone_ambient_cct(v, 1, &s);
			} else {
				sync_ambient_cct_subscription(v);
				if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
					(void)dijun_vdi_poll_ambient_cct(v, 1);
			}
		}
	}

	v->mi_disp_ctrl.prod_policy_applied = 1u;
	(void)dijun_vdi_publish_color_runtime_state(v);
	return loaded;
}

static int mi_disp_read_board_temp_mc(const struct dijun_vdi *v, int32_t *out_mc)
{
	char cand[320];
	char buf[48];
	char *endp = NULL;
	const char *ov_board = NULL;
	const char *ov_therm = NULL;
	int use_posix = 0;
	int fd = -1;
	long raw_val;
	ssize_t n;

	if (v == NULL || out_mc == NULL)
		return -EINVAL;
	if (v->mi_disp_board_temp_path_override[0] == '/') {
		ov_board = v->mi_disp_board_temp_path_override;
	} else {
		const char *env = getenv(DIJUN_MI_DISP_BOARD_TEMP_ENV_KEY);
		if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
			ov_board = env;
	}
	if (ov_board != NULL) {
		use_posix = 1;
		fd = open(ov_board, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	} else if ((ov_therm = mi_disp_thermal_override_for(v)) != NULL) {
		struct stat st;
		if (stat(ov_therm, &st) == 0 && S_ISDIR(st.st_mode)) {
			use_posix = 1;
			(void)snprintf(cand, sizeof(cand), "%s/board_sensor_temp", ov_therm);
			fd = open(cand, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
			if (fd < 0) {
				(void)snprintf(cand, sizeof(cand), "%s/thermal_message/board_sensor_temp",
					ov_therm);
				fd = open(cand, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
			}
		}
	} else {
		fd = dijun_sys_open(DIJUN_MI_DISP_BOARD_TEMP_PATH_DEF, O_RDONLY);
	}
	if (fd < 0)
		return -ENOENT;
	memset(buf, 0, sizeof(buf));
	if (use_posix) {
		n = read(fd, buf, sizeof(buf) - 1u);
		(void)close(fd);
	} else {
		n = dijun_sys_read(fd, buf, sizeof(buf) - 1u);
		(void)dijun_sys_close(fd);
	}
	if (n <= 0)
		return -EIO;
	buf[(size_t)n] = '\0';
	errno = 0;
	raw_val = strtol(buf, &endp, 10);
	if (errno != 0 || endp == buf)
		return -EBADMSG;
	if (raw_val >= -40000L && raw_val <= 120000L && (raw_val > 120L || raw_val < -40L))
		*out_mc = (int32_t)raw_val;
	else if (raw_val >= -40L && raw_val <= 120L)
		*out_mc = (int32_t)(raw_val * 1000L);
	else
		return -ERANGE;
	return 0;
}

int dijun_vdi_poll_mi_disp_dbi_thermal(struct dijun_vdi *v, int force_now)
{
	uint64_t now_ms;
	char buf[48];
	char *endp = NULL;
	long raw_val;
	int32_t temp_c;
	int32_t board_mc = 0;
	int use_posix = 0;
	int shell_rc = -ENOENT;
	int board_ok = 0;
	int fd;
	ssize_t n;

	if (v == NULL || v->is_external || !v->mi_disp_ctrl.dbi_enabled)
		return 0;
	now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
	if (!force_now && v->mi_disp_ctrl.dbi_last_poll_ms != 0ULL &&
	    now_ms >= v->mi_disp_ctrl.dbi_last_poll_ms &&
	    (now_ms - v->mi_disp_ctrl.dbi_last_poll_ms) < DIJUN_MI_DISP_THERMAL_POLL_MS) {
		if (v->mi_disp_ctrl.apl_initialized &&
		    v->mi_disp_ctrl.apl_cur_val != v->mi_disp_ctrl.apl_target_val)
			(void)dijun_vdi_poll_board_thermal_and_apl(v, 0, 0, now_ms);
		return 0;
	}
	v->mi_disp_ctrl.dbi_last_poll_ms = now_ms;

	/* Fail-Closed: dynamically resolve thermal_zone<N>/type == "shell-thermal" (never thermal_zone0 cpu-crg). */
	fd = mi_disp_open_shell_thermal_temp(v, &use_posix);
	if (fd < 0) {
		v->mi_disp_ctrl.dbi_temp_valid = 0u;
		shell_rc = -ENOENT;
	} else {
		memset(buf, 0, sizeof(buf));
		if (use_posix) {
			n = read(fd, buf, sizeof(buf) - 1u);
			(void)close(fd);
		} else {
			n = dijun_sys_read(fd, buf, sizeof(buf) - 1u);
			(void)dijun_sys_close(fd);
		}
		if (n <= 0) {
			v->mi_disp_ctrl.dbi_temp_valid = 0u;
			shell_rc = -EIO;
		} else {
			buf[(size_t)n] = '\0';
			errno = 0;
			raw_val = strtol(buf, &endp, 10);
			if (errno != 0 || endp == buf) {
				v->mi_disp_ctrl.dbi_temp_valid = 0u;
				shell_rc = -EBADMSG;
			} else if (raw_val >= -40000L && raw_val <= 120000L &&
			           (raw_val > 120L || raw_val < -40L)) {
				temp_c = (int32_t)(raw_val / 1000L);
				v->mi_disp_ctrl.dbi_temp_valid = 1u;
				shell_rc = dijun_vdi_update_mi_disp_dbi_temp(v, temp_c);
			} else if (raw_val >= -40L && raw_val <= 120L) {
				temp_c = (int32_t)raw_val;
				v->mi_disp_ctrl.dbi_temp_valid = 1u;
				shell_rc = dijun_vdi_update_mi_disp_dbi_temp(v, temp_c);
			} else {
				v->mi_disp_ctrl.dbi_temp_valid = 0u;
				shell_rc = -ERANGE;
			}
		}
	}

	/* Wave H2 B-6 (P0-2): Poll board_sensor_temp (25000mC/251mC hysteresis) & step APL_DIMMING(36). */
	if (mi_disp_read_board_temp_mc(v, &board_mc) == 0) {
		(void)dijun_vdi_poll_board_thermal_and_apl(v, board_mc, 1, now_ms);
		board_ok = 1;
	} else if (v->mi_disp_ctrl.apl_initialized &&
	           v->mi_disp_ctrl.apl_cur_val != v->mi_disp_ctrl.apl_target_val) {
		(void)dijun_vdi_poll_board_thermal_and_apl(v, 0, 0, now_ms);
	}
	return (shell_rc == 0 || board_ok) ? 0 : shell_rc;
}

static void sync_multipanel_color_and_mi_disp_on_power_on(struct dijun_vdi *v)
{
	uint32_t cur_hw = 0u;

	if (v == NULL || v->is_external)
		return;

	if (!v->mi_disp_ctrl.prod_policy_applied)
		(void)dijun_vdi_reload_mi_disp_policy(v);
	(void)dijun_vdi_poll_mi_disp_dbi_thermal(v, 0);

	if (read_hw_backlight_raw(&cur_hw) != 0)
		cur_hw = 0u;
	sync_mi_disp_ctrl_all(v, cur_hw, 0);

	if (!v->cie2015_boot_attempted) {
		int vivid_on;

		v->cie2015_boot_attempted = 1u;
		(void)dijun_vdi_reload_color_effect_state(v);
		vivid_on = ((v->effect_flags & DIJUN_COLOR_FLAG_HAS_GMP) != 0u &&
			((((uint32_t)v->effect_color_mode & 0x00100000u) != 0u) ||
			 (((uint32_t)v->effect_color_mode & 0xffu) == 2u))) ? 1 : 0;
		if (!v->post_3dlut_en && !vivid_on &&
		    v->crtc_post_3dlut_prop != 0u && v->crtc_post_3dlut_en_prop != 0u) {
			int32_t boot_gamut = (v->color_gamut != 0) ? v->color_gamut : 6;
			(void)apply_cie2015_for_gamut_ex(v, boot_gamut,
				v->cie2015_prefer_d75, 1);
		}
	}

	/* Keep flat_mode write last on power_on so calibrated multi-panel mode & test_mod09 align. */
	if (v->color_gamut != 0 || v->post_3dlut_en != 0)
		sync_mi_disp_flat_mode(v, 1);
	sync_ambient_cct_subscription(v);
	if (v->truetone_enabled)
		(void)dijun_vdi_poll_ambient_cct(v, 1);
	(void)dijun_vdi_publish_color_runtime_state(v);
}

void dijun_vdi_sync_mi_disp_after_backlight(struct dijun_vdi *v, uint32_t hw_bl)
{
	if (v == NULL || v->is_external || hw_bl == 0u)
		return;
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON)
		return;
	v->last_hw_bl_dbv = hw_bl;
	if (!v->mi_disp_ctrl.prod_policy_applied)
		(void)dijun_vdi_reload_mi_disp_policy(v);
	sync_mi_disp_ctrl_all(v, hw_bl, 0);
	if (v->mi_disp_ctrl.dc_hw_active != 0u &&
	    (v->mi_disp_ctrl.override_mask & DIJUN_MI_DISP_OVERRIDE_DC_BL) == 0u &&
	    v->mi_disp_ctrl.dc_bl_hw_last != hw_bl) {
		uint8_t prev_ov = v->mi_disp_ctrl.override_mask;
		uint32_t prev_des = v->mi_disp_ctrl.dc_bl_desired;
		(void)dijun_vdi_set_mi_disp_dc_backlight(v, hw_bl);
		v->mi_disp_ctrl.override_mask = prev_ov;
		v->mi_disp_ctrl.dc_bl_desired = prev_des;
	}
	(void)dijun_vdi_poll_mi_disp_dbi_thermal(v, 0);
	if (v->mi_disp_ctrl.apl_initialized &&
	    v->mi_disp_ctrl.apl_cur_val != v->mi_disp_ctrl.apl_target_val) {
		(void)dijun_vdi_poll_board_thermal_and_apl(v, 0, 0,
			(uint64_t)(uint32_t)dijun_sys_now_ms());
	}
}

static uint32_t resolve_mi_disp_hw_bl(const struct dijun_vdi *v, int panel_on)
{
	uint32_t hw_now = 0u;

	if (read_hw_backlight_raw(&hw_now) != 0)
		hw_now = v->last_hw_bl_dbv;
	if (hw_now == 0u && panel_on && v->cur_backlight_known && v->cur_backlight_level > 0u)
		hw_now = v->last_hw_bl_dbv;
	return hw_now;
}

int dijun_vdi_set_mi_disp_dc(struct dijun_vdi *v, int enable)
{
	uint32_t hw_now;
	int panel_on;

	if (v == NULL || (enable != 0 && enable != 1))
		return -EINVAL;
	if (v->is_external)
		return 0;
	panel_on = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	hw_now = resolve_mi_disp_hw_bl(v, panel_on);
	return dijun_mi_disp_ctrl_dispatch_setter(&v->mi_disp_ctrl,
		DIJUN_MI_DISP_SETTER_DC, (uint32_t)enable,
		panel_on, hw_now, DIJUN_BL_AUTO_MAX, &g_mi_disp_ctrl_ops, v);
}

int dijun_vdi_set_mi_disp_dc_backlight(struct dijun_vdi *v, uint32_t hw_bl)
{
	uint32_t hw_now;
	int panel_on;

	if (v == NULL || hw_bl > DIJUN_BL_AUTO_MAX)
		return -EINVAL;
	if (v->is_external)
		return 0;
	panel_on = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	hw_now = resolve_mi_disp_hw_bl(v, panel_on);
	return dijun_mi_disp_ctrl_dispatch_setter(&v->mi_disp_ctrl,
		DIJUN_MI_DISP_SETTER_DC_BACKLIGHT, hw_bl,
		panel_on, hw_now, DIJUN_BL_AUTO_MAX, &g_mi_disp_ctrl_ops, v);
}

int dijun_vdi_set_mi_disp_gir_policy(struct dijun_vdi *v, uint32_t policy)
{
	uint32_t hw_now;
	int panel_on;

	if (v == NULL || policy > DIJUN_MI_DISP_GIR_POLICY_AUTO_BL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	panel_on = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	hw_now = resolve_mi_disp_hw_bl(v, panel_on);
	return dijun_mi_disp_ctrl_dispatch_setter(&v->mi_disp_ctrl,
		DIJUN_MI_DISP_SETTER_GIR_POLICY, policy,
		panel_on, hw_now, DIJUN_BL_AUTO_MAX, &g_mi_disp_ctrl_ops, v);
}

int dijun_vdi_set_mi_disp_dbi_enable(struct dijun_vdi *v, int enable)
{
	uint32_t hw_now;
	int panel_on;

	if (v == NULL || (enable != 0 && enable != 1))
		return -EINVAL;
	if (v->is_external)
		return 0;
	panel_on = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	hw_now = resolve_mi_disp_hw_bl(v, panel_on);
	return dijun_mi_disp_ctrl_dispatch_setter(&v->mi_disp_ctrl,
		DIJUN_MI_DISP_SETTER_DBI_ENABLE, (uint32_t)enable,
		panel_on, hw_now, DIJUN_BL_AUTO_MAX, &g_mi_disp_ctrl_ops, v);
}

int dijun_vdi_update_mi_disp_dbi_temp(struct dijun_vdi *v, int32_t temp_c)
{
	uint32_t hw_now = 0u;

	if (v == NULL || temp_c < -40 || temp_c > 120)
		return -EINVAL;
	if (v->is_external)
		return 0;
	v->mi_disp_ctrl.dbi_last_temp_c = temp_c;
	v->mi_disp_ctrl.dbi_temp_valid = 1u;
	v->mi_disp_ctrl.dbi_band = dijun_mi_disp_ctrl_dbi_band_for_temp(
		temp_c, v->mi_disp_ctrl.dbi_band);
	if (read_hw_backlight_raw(&hw_now) != 0)
		hw_now = v->last_hw_bl_dbv;
	sync_mi_disp_ctrl_all(v, hw_now, 0);
	return 0;
}

int dijun_vdi_set_mi_disp_dbi_raw(struct dijun_vdi *v, uint32_t raw_val)
{
	uint32_t hw_now;
	int panel_on;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	panel_on = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	hw_now = resolve_mi_disp_hw_bl(v, panel_on);
	return dijun_mi_disp_ctrl_dispatch_setter(&v->mi_disp_ctrl,
		DIJUN_MI_DISP_SETTER_DBI_RAW, raw_val,
		panel_on, hw_now, DIJUN_BL_AUTO_MAX, &g_mi_disp_ctrl_ops, v);
}

static void ensure_cct_pcc_loaded(struct dijun_vdi *v)
{
	const char *vdir;
	char path[384];
	int n;

	if (v == NULL || v->cct_pcc_probe_attempted)
		return;
	v->cct_pcc_probe_attempted = 1u;
	if (v->cie2015_vendor_dir_override[0] == '/') {
		vdir = v->cie2015_vendor_dir_override;
	} else {
		const char *env = getenv(DIJUN_CIE2015_ENV_VENDOR_DIR);
		vdir = (env != NULL && env[0] == '/' && strstr(env, "..") == NULL) ?
			env : DIJUN_CIE2015_VENDOR_DIR_FALLBACK;
	}
	n = snprintf(path, sizeof(path), "%s/%s", vdir, DIJUN_CCT_PCC_FILENAME);
	if (n > 0 && (size_t)n < sizeof(path)) {
		if (dijun_cct_pcc_load_file(path, &v->cct_pcc_tbl) == 0) {
			vdi_log("truetone-cct-pcc loaded path=%s levels=%u",
				path, (unsigned)DIJUN_CCT_PCC_LEVELS);
		}
	}
}

static void compute_truetone_matrix_for_cct_vdi(struct dijun_vdi *v, uint32_t cct_kelvin,
	struct dijun_dpu_post_matrix_3x4_cfg *out_cfg)
{
	int32_t r_gain = DIJUN_POSTPQ_Q12_ONE;
	int32_t g_gain = DIJUN_POSTPQ_Q12_ONE;
	int32_t b_gain = DIJUN_POSTPQ_Q12_ONE;

	postpq_set_identity(out_cfg);
	if (v != NULL) {
		ensure_cct_pcc_loaded(v);
		if (v->cct_pcc_tbl.loaded &&
		    dijun_cct_pcc_compute_q12_gains(&v->cct_pcc_tbl, cct_kelvin,
		        &r_gain, &g_gain, &b_gain) == 0) {
			out_cfg->matrix[0] = r_gain;
			out_cfg->matrix[4] = g_gain;
			out_cfg->matrix[8] = b_gain;
			return;
		}
	}
	if (cct_kelvin < 6500u) {
		/* Warm ambient -> attenuate B (down to 0.84) & G slightly (down to 0.94) */
		uint32_t delta = 6500u - cct_kelvin; /* 1..4500 */
		g_gain = DIJUN_POSTPQ_Q12_ONE - (int32_t)((delta * 246u) / 4500u);
		b_gain = DIJUN_POSTPQ_Q12_ONE - (int32_t)((delta * 655u) / 4500u);
	} else if (cct_kelvin > 6500u) {
		/* Cool ambient -> gently attenuate R (down to 0.90) & G (down to 0.96) */
		uint32_t delta = cct_kelvin - 6500u; /* 1..5500 */
		r_gain = DIJUN_POSTPQ_Q12_ONE - (int32_t)((delta * 410u) / 5500u);
		g_gain = DIJUN_POSTPQ_Q12_ONE - (int32_t)((delta * 164u) / 5500u);
	}
	out_cfg->matrix[0] = r_gain;
	out_cfg->matrix[4] = g_gain;
	out_cfg->matrix[8] = b_gain;
}

/*
 * Fail-Closed ambient CCT True Tone adaptation interface (WAVE-DISPLAY-TRUETONE).
 * Strictly rejects missing/invalid sensor samples (NEVER fabricates CCT values).
 * Maps real ambient CCT [2000K..12000K] to bounded Q12 white-point gains around D65 (6500K),
 * preferring OS4 101-level 50K cct_pcc.txt linear interpolation when present.
 */
/* Shared fail-closed ambient CCT + physical CIE 1931 chromaticity guard (zero libm).
 * Must run BEFORE mutating any dijun_vdi truetone state field (P1-1). */
static int truetone_validate_ambient_sample(const struct dijun_truetone_ambient_sample *sample)
{
	if (sample == NULL || sample->valid == 0u)
		return -ENODATA;
	if (sample->cct_kelvin < 2000u || sample->cct_kelvin > 12000u)
		return -EINVAL;
	if (sample->lux > 200000u)
		return -EINVAL;
	/* Pure IEEE754 finiteness + physical CIE 1931 chromaticity guard */
	if (!(sample->cie_x == sample->cie_x) || (sample->cie_x - sample->cie_x != 0.0f) ||
	    !(sample->cie_y == sample->cie_y) || (sample->cie_y - sample->cie_y != 0.0f))
		return -EINVAL;
	if ((sample->cie_x != 0.0f || sample->cie_y != 0.0f) &&
	    (sample->cie_x < 0.0f || sample->cie_x > 1.0f ||
	     sample->cie_y < 0.0f || sample->cie_y > 1.0f ||
	     (sample->cie_x + sample->cie_y) > 1.05f))
		return -EINVAL;
	return 0;
}

int dijun_vdi_apply_truetone_ambient_cct(struct dijun_vdi *v, int enable,
	const struct dijun_truetone_ambient_sample *sample)
{
	struct dijun_dpu_post_matrix_3x4_cfg prev_cfg;
	uint8_t prev_en;
	uint8_t prev_act;
	struct dijun_dpu_post_matrix_3x4_cfg cfg;
	int rc = 0;

	if (v == NULL || (enable != 0 && enable != 1))
		return -EINVAL;
	if (v->is_external)
		return 0;

	prev_cfg = v->truetone_matrix_cfg;
	prev_en = v->truetone_enabled;
	prev_act = v->truetone_active;

	if (!enable) {
		v->truetone_enabled = 0u;
		v->truetone_active = 0u;
		v->tt2_state.transitioning = 0u;
		postpq_set_identity(&v->truetone_matrix_cfg);
		sync_ambient_cct_subscription(v);
		if (v->init_state > 0 && v->fd >= 0 && prev_act != 0u)
			rc = apply_composed_postpq_matrix(v);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return rc;
	}

	/* Fail-Closed: require valid real hardware RGB/CCT sensor reading */
	rc = truetone_validate_ambient_sample(sample);
	if (rc != 0)
		return rc;

	/* Wave H2 B-6 (P0-1): When TrueTone v2 is active, route directly into dual-ALS/Mired/
	 * touch-freeze/mode-WP engine and NEVER overwrite truetone_matrix_cfg with legacy 1D. */
	if (v->b6_truetone_v2_en != 0u) {
		uint64_t now_ms = (sample->timestamp_ns != 0ull) ?
			(sample->timestamp_ns / 1000000ull) :
			(uint64_t)(uint32_t)dijun_sys_now_ms();
		uint32_t dbv = als_roi_cached_dbv_for(v);
		double peak_nits = (v->dyn_hdr_disp_cfg.tmax_nits > 0.0f) ?
			(double)v->dyn_hdr_disp_cfg.tmax_nits : 1700.0;
		double panel_nits = (dbv > 0u) ?
			(((double)dbv / (double)DIJUN_BL_AUTO_MAX) * peak_nits) : 200.0;

		v->truetone_enabled = 1u;
		v->truetone_last_ts_ns = sample->timestamp_ns;
		rc = dijun_vdi_submit_tt2_dual_als(v,
			(double)sample->lux, (double)sample->cct_kelvin,
			0.0, 0.0, panel_nits, now_ms);
		sync_ambient_cct_subscription(v);
		(void)dijun_vdi_publish_color_runtime_state(v);
		return rc;
	}

	{
		uint32_t eff_cct = sample->cct_kelvin;

		/* Dark-room low-lux attenuation (1..9 lux): smoothly damp CCT shift toward D65
		 * so ultra-dim ALS sensor noise cannot swing white point wildly.
		 * (lux == 0 means unspecified in legacy structs and preserves full curve.) */
		if (sample->lux >= 1u && sample->lux < 10u) {
			int32_t delta = (int32_t)eff_cct - 6500;
			int32_t damped = (delta * (int32_t)sample->lux) / 10;
			eff_cct = (uint32_t)(6500 + damped);
		}
		compute_truetone_matrix_for_cct_vdi(v, eff_cct, &cfg);
	}

	v->truetone_enabled = 1u;
	v->truetone_active = postpq_is_identity(&cfg) ? 0u : 1u;
	v->truetone_sample_valid = 1u;
	v->truetone_matrix_cfg = cfg;
	v->truetone_last_cct_k = sample->cct_kelvin;
	v->truetone_last_lux = sample->lux;
	v->truetone_last_ts_ns = sample->timestamp_ns;

	if (v->init_state > 0 && v->fd >= 0) {
		rc = apply_composed_postpq_matrix(v);
		if (rc != 0) {
			v->truetone_matrix_cfg = prev_cfg;
			v->truetone_enabled = prev_en;
			v->truetone_active = prev_act;
			return rc;
		}
	}
	vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 500u,
		"truetone-cct active=%u cct=%uK lux=%u pcc=%u gain=[%d,%d,%d]",
		(unsigned)v->truetone_active, (unsigned)sample->cct_kelvin,
		(unsigned)sample->lux, (unsigned)v->cct_pcc_tbl.loaded,
		(int)cfg.matrix[0], (int)cfg.matrix[4], (int)cfg.matrix[8]);
	sync_ambient_cct_subscription(v);
	(void)dijun_vdi_publish_color_runtime_state(v);
	return 0;
}

static pthread_mutex_t g_truetone_mbox_lock = PTHREAD_MUTEX_INITIALIZER;

static void vdi_ambient_cct_sensor_cb(void *user, uint32_t cct_kelvin,
	uint32_t lux, uint64_t timestamp_ns)
{
	struct dijun_vdi *v = (struct dijun_vdi *)user;

	if (v == NULL || cct_kelvin < 2000u || cct_kelvin > 12000u || lux > 200000u)
		return;
	pthread_mutex_lock(&g_truetone_mbox_lock);
	v->truetone_pending_cct_k = cct_kelvin;
	v->truetone_pending_lux = lux;
	v->truetone_pending_ts_ns = timestamp_ns;
	v->truetone_pending_seq++;
	pthread_mutex_unlock(&g_truetone_mbox_lock);
}

static void sync_ambient_cct_subscription(struct dijun_vdi *v)
{
	int want;

	if (v == NULL || v->is_external)
		return;
	want = (v->truetone_enabled != 0u && v->powered_on != 0 &&
		v->power_mode == DPU_POWER_MODE_ON &&
		v->init_state > 0 && v->fd >= 0) ? 1 : 0;
	if (want && !v->truetone_cct_subscribed) {
		uint64_t now_ms;
		int rc;

		if (v->truetone_sub_latched_unsupported)
			return;
		now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
		if (v->truetone_sub_next_retry_ms != 0ull &&
		    now_ms < v->truetone_sub_next_retry_ms)
			return;
		v->truetone_sub_attempts++;
		rc = dijun_sys_ambient_cct_subscribe(vdi_ambient_cct_sensor_cb, v);
		if (rc == 0) {
			v->truetone_cct_subscribed = 1u;
			v->truetone_sub_fail_count = 0u;
			v->truetone_sub_next_retry_ms = 0ull;
		} else if (rc == -EOPNOTSUPP || rc == -ENOSYS) {
			v->truetone_sub_latched_unsupported = 1u;
			vdi_log("truetone-cct-native-sub disabled rc=%d fallback=sidecar_state", rc);
		} else {
			uint32_t shift = (v->truetone_sub_fail_count < 4u) ?
				(uint32_t)v->truetone_sub_fail_count : 4u;
			v->truetone_sub_fail_count++;
			v->truetone_sub_next_retry_ms = now_ms + (2000ull << shift);
			if (v->truetone_sub_fail_count >= 3u) {
				v->truetone_sub_latched_unsupported = 1u;
				vdi_log("truetone-cct-native-sub latched fails=%u rc=%d fallback=sidecar_state",
					(unsigned)v->truetone_sub_fail_count, rc);
			}
		}
	} else if (!want && v->truetone_cct_subscribed) {
		dijun_sys_ambient_cct_unsubscribe();
		v->truetone_cct_subscribed = 0u;
	}
}

void dijun_vdi_set_ambient_cct_state_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(v->ambient_cct_state_path_override,
			sizeof(v->ambient_cct_state_path_override), "%s", path);
	} else {
		v->ambient_cct_state_path_override[0] = '\0';
	}
	v->ambient_cct_state_mtime_sec = 0;
	v->ambient_cct_state_mtime_nsec = 0;
	v->ambient_cct_state_ino = 0ull;
	v->ambient_cct_last_poll_ms = 0ull;
}

void dijun_vdi_set_oobe_status_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(v->oobe_status_path_override,
			sizeof(v->oobe_status_path_override), "%s", path);
	} else {
		v->oobe_status_path_override[0] = '\0';
	}
	v->oobe_window_closed = 0u;
	v->oobe_guard_start_ms = 0ULL;
	v->oobe_guard_timeout_ms = 0ULL;
}

static int apply_smoothed_ambient_cct(struct dijun_vdi *v, uint32_t raw_cct_k,
	uint32_t lux, uint64_t ts_ns)
{
	struct dijun_truetone_ambient_sample s;
	uint32_t next_cct = raw_cct_k;

	if (v == NULL || raw_cct_k < 2000u || raw_cct_k > 12000u || lux > 200000u)
		return -EINVAL;
	if (v->b6_truetone_v2_en != 0u) {
		/* TrueTone v2 owns its own 12-zone hysteresis + 4s/12s quadratic smoothing. */
		next_cct = raw_cct_k;
	} else if (!v->truetone_cct_smooth_init) {
		next_cct = raw_cct_k;
	} else {
		int32_t cur = (int32_t)v->truetone_smooth_cct_k;
		int32_t diff = (int32_t)raw_cct_k - cur;
		int32_t abs_diff = diff >= 0 ? diff : -diff;

		if (raw_cct_k == 6500u && abs_diff <= 150) {
			next_cct = 6500u;
		} else if (abs_diff < 50) {
			next_cct = v->truetone_smooth_cct_k;
		} else {
			int32_t step = diff / 4;
			if (step == 0)
				step = diff > 0 ? 50 : -50;
			else if (step > 0 && step < 50)
				step = abs_diff < 50 ? abs_diff : 50;
			else if (step < 0 && step > -50)
				step = abs_diff < 50 ? -abs_diff : -50;
			if (step > 300)
				step = 300;
			else if (step < -300)
				step = -300;
			next_cct = (uint32_t)(cur + step);
			if (next_cct < 2000u)
				next_cct = 2000u;
			else if (next_cct > 12000u)
				next_cct = 12000u;
		}
	}
	memset(&s, 0, sizeof(s));
	s.valid = 1u;
	s.cct_kelvin = next_cct;
	s.lux = lux;
	s.timestamp_ns = ts_ns;
	return dijun_vdi_update_ambient_cct_sample(v, &s);
}

static const char *resolve_ambient_cct_state_path(const struct dijun_vdi *v)
{
	struct stat st_disp;
	struct stat st_dijun;
	int have_disp;
	int have_dijun;

	if (v->ambient_cct_state_path_override[0] == '/')
		return v->ambient_cct_state_path_override;
	have_disp = (lstat(DIJUN_AMBIENT_CCT_STATE_PATH_DEFAULT, &st_disp) == 0 &&
		S_ISREG(st_disp.st_mode)) ? 1 : 0;
	have_dijun = (lstat(DIJUN_AMBIENT_CCT_STATE_PATH_FALLBACK, &st_dijun) == 0 &&
		S_ISREG(st_dijun.st_mode)) ? 1 : 0;
	if (have_disp && have_dijun) {
		if (st_dijun.st_mtim.tv_sec > st_disp.st_mtim.tv_sec ||
		    (st_dijun.st_mtim.tv_sec == st_disp.st_mtim.tv_sec &&
		     st_dijun.st_mtim.tv_nsec > st_disp.st_mtim.tv_nsec))
			return DIJUN_AMBIENT_CCT_STATE_PATH_FALLBACK;
		return DIJUN_AMBIENT_CCT_STATE_PATH_DEFAULT;
	}
	if (have_disp)
		return DIJUN_AMBIENT_CCT_STATE_PATH_DEFAULT;
	if (have_dijun)
		return DIJUN_AMBIENT_CCT_STATE_PATH_FALLBACK;
	return DIJUN_AMBIENT_CCT_STATE_PATH_DEFAULT;
}

static int poll_ambient_cct_state_file(struct dijun_vdi *v, int force_now)
{
	const char *path;
	struct stat st;
	char buf[512];
	int fd;
	ssize_t n;
	int has_valid = 0;
	int has_cct = 0;
	int has_back_lux = 0;
	int has_back_cct = 0;
	uint32_t valid_v = 0u;
	uint32_t cct_v = 0u;
	uint32_t lux_v = 0u;
	uint32_t back_lux_v = 0u;
	uint32_t back_cct_v = 0u;
	uint64_t ts_v = 0ull;
	char *line;

	path = resolve_ambient_cct_state_path(v);
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return 0;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0 || st.st_size >= (off_t)sizeof(buf)) {
		(void)close(fd);
		return 0;
	}
	if (!force_now &&
	    (uint64_t)st.st_ino == v->ambient_cct_state_ino &&
	    (int64_t)st.st_mtim.tv_sec == v->ambient_cct_state_mtime_sec &&
	    (int64_t)st.st_mtim.tv_nsec == v->ambient_cct_state_mtime_nsec) {
		(void)close(fd);
		return 0;
	}
	n = read(fd, buf, (size_t)st.st_size);
	(void)close(fd);
	if (n <= 0)
		return 0;
	buf[(size_t)n] = '\0';
	v->ambient_cct_state_ino = (uint64_t)st.st_ino;
	v->ambient_cct_state_mtime_sec = (int64_t)st.st_mtim.tv_sec;
	v->ambient_cct_state_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;

	line = buf;
	while (line != NULL && *line != '\0') {
		char *nl = strchr(line, '\n');
		char *eq;
		uint32_t parsed = 0u;

		if (nl != NULL)
			*nl = '\0';
		while (*line == ' ' || *line == '\t')
			line++;
		eq = strchr(line, '=');
		if (*line != '\0' && *line != '#' && eq != NULL) {
			*eq = '\0';
			if (strcmp(line, "valid") == 0 &&
			    parse_mi_disp_u32_line(eq + 1, &parsed) == 0 && parsed <= 1u) {
				valid_v = parsed;
				has_valid = 1;
			} else if ((strcmp(line, "cct_kelvin") == 0 || strcmp(line, "cct") == 0) &&
			    parse_mi_disp_u32_line(eq + 1, &parsed) == 0) {
				cct_v = parsed;
				has_cct = 1;
			} else if (strcmp(line, "lux") == 0 &&
			    parse_mi_disp_u32_line(eq + 1, &parsed) == 0) {
				lux_v = parsed;
			} else if (strcmp(line, "back_lux") == 0 &&
			    parse_mi_disp_u32_line(eq + 1, &parsed) == 0) {
				back_lux_v = parsed;
				has_back_lux = 1;
			} else if ((strcmp(line, "back_cct") == 0 || strcmp(line, "back_cct_kelvin") == 0) &&
			    parse_mi_disp_u32_line(eq + 1, &parsed) == 0) {
				back_cct_v = parsed;
				has_back_cct = 1;
			} else if (strcmp(line, "timestamp_ns") == 0) {
				char *ep = NULL;
				unsigned long long uv = strtoull(eq + 1, &ep, 10);
				if (ep != eq + 1)
					ts_v = (uint64_t)uv;
			}
		}
		line = (nl != NULL) ? (nl + 1) : NULL;
	}
	if (has_valid && valid_v == 0u) {
		(void)dijun_vdi_update_ambient_cct_sample(v, NULL);
		return 1;
	}
	if (has_cct && (!has_valid || valid_v == 1u) && cct_v >= 2000u && cct_v <= 12000u) {
		if (v->b6_truetone_v2_en != 0u && has_back_lux && has_back_cct &&
		    back_cct_v >= 2000u && back_cct_v <= 12000u) {
			uint64_t now_ms = (ts_v != 0ull) ? (ts_v / 1000000ull) :
				(uint64_t)(uint32_t)dijun_sys_now_ms();
			uint32_t dbv = als_roi_cached_dbv_for(v);
			double peak_nits = (v->dyn_hdr_disp_cfg.tmax_nits > 0.0f) ?
				(double)v->dyn_hdr_disp_cfg.tmax_nits : 1700.0;
			double panel_nits = (dbv > 0u) ?
				(((double)dbv / (double)DIJUN_BL_AUTO_MAX) * peak_nits) : 200.0;
			(void)dijun_vdi_submit_tt2_dual_als(v,
				(double)lux_v, (double)cct_v,
				(double)back_lux_v, (double)back_cct_v, panel_nits, now_ms);
			return 1;
		}
		(void)apply_smoothed_ambient_cct(v, cct_v, lux_v,
			ts_v != 0ull ? ts_v :
			((v->b6_truetone_v2_en != 0u) ? 0ull : dijun_sys_now_ns()));
		return 1;
	}
	return 0;
}

int dijun_vdi_poll_ambient_cct(struct dijun_vdi *v, int force_now)
{
	uint32_t seq = 0u;
	uint32_t cct_k = 0u;
	uint32_t lux = 0u;
	uint64_t ts_ns = 0ull;
	int updated = 0;

	if (v == NULL || v->is_external)
		return 0;
	if (v->truetone_enabled && v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
	    !v->truetone_cct_subscribed && v->init_state > 0 && v->fd >= 0) {
		sync_ambient_cct_subscription(v);
	}

	pthread_mutex_lock(&g_truetone_mbox_lock);
	seq = v->truetone_pending_seq;
	if (seq != v->truetone_consumed_seq) {
		cct_k = v->truetone_pending_cct_k;
		lux = v->truetone_pending_lux;
		ts_ns = v->truetone_pending_ts_ns;
	}
	pthread_mutex_unlock(&g_truetone_mbox_lock);

	if (seq != v->truetone_consumed_seq) {
		v->truetone_consumed_seq = seq;
		if (cct_k >= 2000u && cct_k <= 12000u) {
			if (apply_smoothed_ambient_cct(v, cct_k, lux, ts_ns) == 0)
				updated = 1;
		}
	}

	{
		uint64_t now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
		if (force_now || v->ambient_cct_last_poll_ms == 0ull ||
		    now_ms < v->ambient_cct_last_poll_ms ||
		    (now_ms - v->ambient_cct_last_poll_ms) >= 250ull) {
			v->ambient_cct_last_poll_ms = now_ms;
			if (poll_ambient_cct_state_file(v, force_now) > 0)
				updated = 1;
		}
	}
	return updated;
}

int dijun_vdi_update_ambient_cct_sample(struct dijun_vdi *v,
	const struct dijun_truetone_ambient_sample *sample)
{
	int vrc;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	if (sample == NULL || sample->valid == 0u) {
		v->truetone_sample_valid = 0u;
		v->truetone_cct_smooth_init = 0u;
		if (v->truetone_enabled && v->truetone_active) {
			v->truetone_active = 0u;
			postpq_set_identity(&v->truetone_matrix_cfg);
			if (v->init_state > 0 && v->fd >= 0)
				(void)apply_composed_postpq_matrix(v);
		}
		(void)dijun_vdi_publish_color_runtime_state(v);
		return -ENODATA;
	}
	/* P1-1: Validate full CCT/lux/CIE physics BEFORE mutating any state field */
	vrc = truetone_validate_ambient_sample(sample);
	if (vrc != 0)
		return vrc;
	v->truetone_sample_valid = 1u;
	v->truetone_last_cct_k = sample->cct_kelvin;
	v->truetone_smooth_cct_k = sample->cct_kelvin;
	v->truetone_cct_smooth_init = 1u;
	v->truetone_last_lux = sample->lux;
	v->truetone_last_ts_ns = sample->timestamp_ns;
	v->truetone_cct_samples_applied++;
	(void)dijun_vdi_update_adaptive_hdr_state(v);
	if (v->truetone_enabled)
		return dijun_vdi_apply_truetone_ambient_cct(v, 1, sample);
	(void)dijun_vdi_publish_color_runtime_state(v);
	return 0;
}

/* Production dispatcher for Wave H2 display suite (features 1..9) */
int dijun_vdi_set_wave_h2_display_feature(struct dijun_vdi *v, uint32_t feature, int32_t value)
{
	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;

	switch (feature) {
	case DIJUN_WAVE_H2_FEAT_DC_DIMMING:
		return dijun_vdi_set_mi_disp_dc(v, value != 0 ? 1 : 0);
	case DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY:
		if (value < 0 || value > (int32_t)DIJUN_MI_DISP_GIR_POLICY_AUTO_BL)
			return -EINVAL;
		return dijun_vdi_set_mi_disp_gir_policy(v, (uint32_t)value);
	case DIJUN_WAVE_H2_FEAT_DBI_THERMAL_COMP:
		if (value == 0 || value == 1)
			return dijun_vdi_set_mi_disp_dbi_enable(v, value);
		if (value >= (int32_t)DIJUN_MI_DISP_DBI_TEMP_MIN &&
		    value <= (int32_t)DIJUN_MI_DISP_DBI_TEMP_MAX)
			return dijun_vdi_set_mi_disp_dbi_raw(v, (uint32_t)value);
		return -EINVAL;
	case DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT:
		if (value != 0 && value != 1)
			return -EINVAL;
		{
			int prev_d75 = v->cie2015_prefer_d75;
			int rc = 0;

			v->cie2015_prefer_d75 = value;
			if (v->init_state > 0 && v->fd >= 0) {
				int32_t g = (v->color_gamut != 0) ? v->color_gamut : 6;
				rc = apply_cie2015_for_gamut_ex(v, g, value, 1);
				if (rc != 0 && prev_d75 != value) {
					v->cie2015_prefer_d75 = prev_d75;
					(void)apply_cie2015_for_gamut_ex(v, g, prev_d75, 1);
				}
			}
			return rc;
		}
	case DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE:
		if (value == 0)
			return dijun_vdi_apply_truetone_ambient_cct(v, 0, NULL);
		if (value == 1) {
			/* Fail-Closed: arm enable flag and poll Sidecar CCT state; zero fake matrix */
			v->truetone_enabled = 1u;
			sync_ambient_cct_subscription(v);
			if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON)
				(void)dijun_vdi_poll_ambient_cct(v, 1);
			(void)dijun_vdi_publish_color_runtime_state(v);
			return 0;
		}
		return -EINVAL;
	case DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR:
		if (value == 0) {
			v->nonblank_bl_floor_hw = 0u;
			return 0;
		}
		if (value < (int32_t)DIJUN_BL_NORMAL_MIN ||
		    value > (int32_t)DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV)
			return -EINVAL;
		v->nonblank_bl_floor_hw = (uint32_t)value;
		return 0;
	case DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK:
		if (value != 0 && value != 1)
			return -EINVAL;
		{
			uint8_t prev = v->wave_h2_paper_matte_enabled;
			int rc = 0;

			v->wave_h2_paper_matte_enabled = (uint8_t)value;
			if (v->init_state > 0 && v->fd >= 0) {
				rc = apply_composed_postpq_matrix(v);
				if (rc != 0) {
					v->wave_h2_paper_matte_enabled = prev;
					return rc;
				}
			}
			(void)dijun_vdi_publish_color_runtime_state(v);
			return 0;
		}
	case DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR:
		if (value != 0 && value != 1)
			return -EINVAL;
		v->cie2015_policy_disabled = (value == 0) ? 1u : 0u;
		if (v->init_state > 0 && v->fd >= 0 && v->powered_on &&
		    v->power_mode == DPU_POWER_MODE_ON) {
			int32_t g = (v->color_gamut != 0) ? v->color_gamut : 6;
			(void)apply_cie2015_for_gamut_ex(v, g, v->cie2015_prefer_d75, 0);
			(void)apply_composed_postpq_matrix(v);
			sync_mi_disp_flat_mode(v, v->cie2015_policy_disabled ? 0 : 1);
		}
		(void)dijun_vdi_publish_color_runtime_state(v);
		return 0;
	case DIJUN_WAVE_H2_FEAT_COLOR_MODE_PRESET:
		if (value < 0 || value > (int32_t)DIJUN_COLOR_MODE_SRGB)
			return -EINVAL;
		return dijun_vdi_set_color_mode_preset(v, (uint32_t)value);
	default:
		return -ENOTSUP;
	}
}

uint32_t dijun_vdi_clamp_nonblank_hw_bl(const struct dijun_vdi *v, uint32_t hw_bl,
	uint32_t hw_max, int is_blanking)
{
	uint32_t min_floor = DIJUN_BL_NORMAL_MIN;

	if (is_blanking)
		return 0u;
	if (hw_max == 0u)
		hw_max = DIJUN_BL_AUTO_MAX;
	if (v != NULL && v->nonblank_bl_floor_hw >= DIJUN_BL_NORMAL_MIN &&
	    v->nonblank_bl_floor_hw <= hw_max)
		min_floor = v->nonblank_bl_floor_hw;
	if (min_floor > hw_max)
		min_floor = 1u;
	if (hw_bl < min_floor)
		return min_floor;
	if (hw_bl > hw_max)
		return hw_max;
	return hw_bl;
}

void dijun_vdi_als_roi_set_paths(struct dijun_vdi *v, const char *shm_path,
	const char *conf_path)
{
	if (v == NULL)
		return;
	if (v->als_roi.center_x == 0u)
		v->als_roi.center_x = DIJUN_ALS_CWB_CENTER_X_DEFAULT;
	if (v->als_roi.center_y == 0u)
		v->als_roi.center_y = DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
	if (v->als_roi.radius_px == 0u)
		v->als_roi.radius_px = DIJUN_ALS_CWB_RADIUS_DEFAULT;
	if (v->als_roi.shm_page != NULL)
		dijun_als_roi_producer_fini(&v->als_roi, dijun_sys_now_ns());
	if (shm_path != NULL && shm_path[0] == '/' && strstr(shm_path, "..") == NULL) {
		(void)snprintf(v->als_roi.shm_path_override,
			sizeof(v->als_roi.shm_path_override), "%s", shm_path);
	} else {
		v->als_roi.shm_path_override[0] = '\0';
	}
	if (conf_path != NULL && conf_path[0] == '/' && strstr(conf_path, "..") == NULL) {
		(void)snprintf(v->als_roi.conf_path_override,
			sizeof(v->als_roi.conf_path_override), "%s", conf_path);
	} else {
		v->als_roi.conf_path_override[0] = '\0';
	}
	v->als_roi.last_conf_poll_ns = 0ULL;
}

void dijun_vdi_als_roi_set_enabled(struct dijun_vdi *v, int enable)
{
	if (v == NULL)
		return;
	if (v->als_roi.center_x == 0u)
		v->als_roi.center_x = DIJUN_ALS_CWB_CENTER_X_DEFAULT;
	if (v->als_roi.center_y == 0u)
		v->als_roi.center_y = DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
	if (v->als_roi.radius_px == 0u)
		v->als_roi.radius_px = DIJUN_ALS_CWB_RADIUS_DEFAULT;
	v->als_roi.enabled_override_set = 1u;
	v->als_roi.enabled_override_val = enable ? 1u : 0u;
	if (!enable && v->als_roi.shm_page != NULL)
		dijun_als_roi_invalidate(&v->als_roi, dijun_sys_now_ns());
}

void dijun_vdi_als_roi_set_wb_callback(struct dijun_vdi *v,
	dijun_als_roi_wb_readback_fn cb, void *user)
{
	if (v == NULL)
		return;
	v->als_roi.wb_cb = cb;
	v->als_roi.wb_user = user;
}

static uint32_t als_roi_cached_dbv_for(const struct dijun_vdi *v)
{
	if (v == NULL)
		return 0u;
	if (v->last_hw_bl_dbv > 0u)
		return v->last_hw_bl_dbv > DIJUN_BL_AUTO_MAX ? DIJUN_BL_AUTO_MAX : v->last_hw_bl_dbv;
	if (v->cur_backlight_known && v->cur_backlight_level > 0u)
		return dijun_vdi_backlight_map_to_hw(v->cur_backlight_level, DIJUN_BL_AUTO_MAX);
	return 0u;
}

static void als_roi_on_client_commit_ok(struct dijun_vdi *v,
	const struct dijun_vdi_client_buffer *buffer, uint64_t modifier)
{
	uint64_t now_ns;
	int screen_on_normal;
	int hdr_active;
	int high_load;
	int is_yuv = 0;
	uint32_t drm_fmt;

	if (v == NULL || v->is_external || buffer == NULL)
		return;
	if (v->als_roi.center_x == 0u)
		v->als_roi.center_x = DIJUN_ALS_CWB_CENTER_X_DEFAULT;
	if (v->als_roi.center_y == 0u)
		v->als_roi.center_y = DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
	if (v->als_roi.radius_px == 0u)
		v->als_roi.radius_px = DIJUN_ALS_CWB_RADIUS_DEFAULT;
	now_ns = dijun_sys_now_ns();
	screen_on_normal = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && !v->aod_active) ? 1 : 0;
	hdr_active = ((v->color_gamut >= 8 && v->color_gamut <= 10) ||
		v->hdr_meta_active || v->spatial_dap_vision_active ||
		v->hdr_vivid_active || v->peak_hdr_hw_enabled) ? 1 : 0;
	high_load = (v->frame_telemetry_jank_streak >= DIJUN_ALS_CWB_MAX_JANK_STREAK) ? 1 : 0;
	drm_fmt = dijun_vdi_pixel_format_to_drm(buffer->format, &is_yuv);
	(void)dijun_als_roi_producer_on_frame(&v->als_roi, now_ns, screen_on_normal,
		hdr_active, high_load, als_roi_cached_dbv_for(v),
		buffer->fd, is_yuv ? DRM_FORMAT_MOD_INVALID : modifier, drm_fmt,
		buffer->width > 0 ? (uint32_t)buffer->width : 0u,
		buffer->height > 0 ? (uint32_t)buffer->height : 0u,
		buffer->stride > 0 ? (uint32_t)buffer->stride : 0u);
}

static int drm_format_has_no_alpha(uint32_t drm_fmt)
{
	switch (drm_fmt) {
	case DRM_FORMAT_XBGR8888:
	case DRM_FORMAT_XRGB8888:
	case DRM_FORMAT_RGBX8888:
	case DRM_FORMAT_BGRX8888:
	case DRM_FORMAT_XBGR2101010:
	case DRM_FORMAT_XRGB2101010:
	case DRM_FORMAT_RGB565:
	case DRM_FORMAT_BGR565:
	case DRM_FORMAT_RGB888:
	case DRM_FORMAT_BGR888:
		return 1;
	default:
		return 0;
	}
}

static void als_roi_on_layers_commit_ok(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layers, uint32_t count)
{
	const struct dijun_vdi_layer_commit *top_opaque = NULL;
	uint64_t now_ns;
	int screen_on_normal;
	int hdr_active;
	int high_load;
	uint32_t cx;
	uint32_t cy;
	uint32_t rad;
	int64_t roi_x0;
	int64_t roi_y0;
	int64_t roi_x1;
	int64_t roi_y1;
	uint32_t i;
	uint32_t max_translucent_zpos = 0u;
	int has_translucent = 0;
	int top_opaque_dup_zpos = 0;
	int covered_translucent = 0;

	if (v == NULL || v->is_external || layers == NULL || count == 0u)
		return;
	if (v->als_roi.center_x == 0u)
		v->als_roi.center_x = DIJUN_ALS_CWB_CENTER_X_DEFAULT;
	if (v->als_roi.center_y == 0u)
		v->als_roi.center_y = DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
	if (v->als_roi.radius_px == 0u)
		v->als_roi.radius_px = DIJUN_ALS_CWB_RADIUS_DEFAULT;
	now_ns = dijun_sys_now_ns();
	screen_on_normal = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON && !v->aod_active) ? 1 : 0;
	hdr_active = ((v->color_gamut >= 8 && v->color_gamut <= 10) ||
		v->hdr_meta_active || v->spatial_dap_vision_active ||
		v->hdr_vivid_active || v->peak_hdr_hw_enabled) ? 1 : 0;
	high_load = (v->frame_telemetry_jank_streak >= DIJUN_ALS_CWB_MAX_JANK_STREAK) ? 1 : 0;
	cx = v->als_roi.center_x;
	cy = v->als_roi.center_y;
	rad = v->als_roi.radius_px;
	roi_x0 = (int64_t)(cx > rad ? cx - rad : 0u);
	roi_y0 = (int64_t)(cy > rad ? cy - rad : 0u);
	roi_x1 = (int64_t)cx + (int64_t)rad;
	roi_y1 = (int64_t)cy + (int64_t)rad;

	for (i = 0u; i < count; i++) {
		const struct dijun_vdi_layer_commit *lc = &layers[i];
		int64_t x0 = (int64_t)lc->dst_x;
		int64_t y0 = (int64_t)lc->dst_y;
		int64_t lw = (lc->dst_w != 0) ? (int64_t)lc->dst_w : (int64_t)lc->width;
		int64_t lh = (lc->dst_h != 0) ? (int64_t)lc->dst_h : (int64_t)lc->height;
		int64_t x1 = x0 + lw;
		int64_t y1 = y0 + lh;
		int non_empty = (lw > 0 && lh > 0) ? 1 : 0;
		int overlaps_roi = (non_empty && x0 <= roi_x1 && x1 > roi_x0 &&
			y0 <= roi_y1 && y1 > roi_y0) ? 1 : 0;
		int covers_full_roi;
		int is_yuv = 0;
		uint32_t drm_fmt;
		int opaque_blend;
		int unrotated;

		if (lc->is_hdr_layer)
			hdr_active = 1;
		if (!overlaps_roi)
			continue;
		drm_fmt = dijun_vdi_pixel_format_to_drm(lc->format, &is_yuv);
		opaque_blend = (lc->blend_mode == DRM_MODE_BLEND_PIXEL_NONE ||
			drm_format_has_no_alpha(drm_fmt)) ? 1 : 0;
		covers_full_roi = (x0 <= roi_x0 && x1 > roi_x1 &&
			y0 <= roi_y0 && y1 > roi_y1) ? 1 : 0;
		unrotated = (lc->rotation == 0u || lc->rotation == DRM_MODE_ROTATE_0) ? 1 : 0;

		/* Direct single-layer read requires 16-bit DRM alpha == 65535, no per-pixel alpha
		 * blending (PIXEL_NONE or alpha-less pixel format), full ROI rect coverage, and
		 * unrotated (0 or DRM_MODE_ROTATE_0) 1:1 non-scaled mapping. Any intersecting layer
		 * failing these checks forces WB callback or Fail-Closed VALID clear so translucent
		 * overlays (e.g. full-screen RGBA8888 PREMULTIPLIED statusbar/round-corner) are
		 * never misread. */
		if (lc->alpha >= 65535u && opaque_blend && covers_full_roi &&
		    unrotated &&
		    lc->dst_x == 0 && lc->dst_y == 0 &&
		    lc->src_x == 0 && lc->src_y == 0 &&
		    (lc->src_w <= 0 || lc->src_w == lc->width) &&
		    (lc->src_h <= 0 || lc->src_h == lc->height) &&
		    (lc->dst_w <= 0 || lc->dst_w == lc->width) &&
		    (lc->dst_h <= 0 || lc->dst_h == lc->height) &&
		    lc->prebuilt_fb_id == 0u) {
			if (top_opaque == NULL || lc->zpos > top_opaque->zpos) {
				top_opaque = lc;
				top_opaque_dup_zpos = 0;
			} else if (lc->zpos == top_opaque->zpos) {
				top_opaque_dup_zpos = 1;
			}
		} else {
			if (!has_translucent || lc->zpos > max_translucent_zpos)
				max_translucent_zpos = lc->zpos;
			has_translucent = 1;
		}
	}

	covered_translucent = (top_opaque == NULL || top_opaque_dup_zpos ||
		(has_translucent && max_translucent_zpos >= top_opaque->zpos)) ? 1 : 0;

	if (top_opaque != NULL && !covered_translucent) {
		int is_yuv = 0;
		uint32_t drm_fmt = dijun_vdi_pixel_format_to_drm(top_opaque->format, &is_yuv);
		(void)dijun_als_roi_producer_on_frame(&v->als_roi, now_ns, screen_on_normal,
			hdr_active, high_load, als_roi_cached_dbv_for(v),
			top_opaque->fd, is_yuv ? DRM_FORMAT_MOD_INVALID : top_opaque->modifier,
			drm_fmt,
			top_opaque->width > 0 ? (uint32_t)top_opaque->width : 0u,
			top_opaque->height > 0 ? (uint32_t)top_opaque->height : 0u,
			top_opaque->stride > 0 ? (uint32_t)top_opaque->stride : 0u);
	} else {
		/* Multi-layer blended / partial / scaled / rotated ROI: try WB callback else Fail-Closed */
		(void)dijun_als_roi_producer_on_frame(&v->als_roi, now_ns, screen_on_normal,
			hdr_active, high_load, als_roi_cached_dbv_for(v),
			-1, DRM_FORMAT_MOD_INVALID, 0u, 0u, 0u, 0u);
	}
}

static uint16_t encode_cta861_primary(float coord, uint16_t fallback)
{
	float scaled;

	if (coord <= 0.0f || coord > 1.0f)
		return fallback;
	scaled = coord * 50000.0f + 0.5f;
	if (scaled > 50000.0f)
		scaled = 50000.0f;
	return (uint16_t)scaled;
}

static uint16_t encode_cta861_nits(float nits, uint16_t fallback)
{
	if (nits <= 0.0f)
		return fallback;
	if (nits >= 65535.0f)
		return 65535u;
	return (uint16_t)(nits + 0.5f);
}

static uint16_t encode_cta861_min_nits(float nits, uint16_t fallback)
{
	float scaled;

	if (nits <= 0.0f)
		return fallback;
	scaled = nits * 10000.0f + 0.5f;
	if (scaled >= 65535.0f)
		return 65535u;
	return (uint16_t)scaled;
}

int dijun_vdi_set_hdr_metadata(struct dijun_vdi *v, const struct dijun_vdi_hdr_meta_input *in)
{
	uint8_t cta_eotf;
	uint32_t dp_eotf;
	uint16_t rx, ry, gx, gy, bx, by, wx, wy;
	uint16_t max_lum, min_lum, max_cll, max_fall;
	int err = 0;

	if (v == NULL || in == NULL)
		return -EINVAL;
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;

	if (in->eotf == DIJUN_CTA861_EOTF_HLG || v->color_gamut == 9) {
		cta_eotf = DIJUN_CTA861_EOTF_HLG;
		dp_eotf = DIJUN_DP_EOTF_HLG;
	} else if (in->eotf == DIJUN_CTA861_EOTF_SDR && in->max_lum <= 0.0f &&
		   in->max_cll <= 0.0f && in->dyn_size == 0u) {
		cta_eotf = DIJUN_CTA861_EOTF_SDR;
		dp_eotf = DIJUN_DP_EOTF_SDR;
	} else {
		cta_eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
		dp_eotf = DIJUN_DP_EOTF_PQ;
	}

	/* BT.2020 + D65 默认色度坐标（0.00002 单位：R(0.708,0.292)=35400,14600 等） */
	rx = encode_cta861_primary(in->red_x, 35400u);
	ry = encode_cta861_primary(in->red_y, 14600u);
	gx = encode_cta861_primary(in->green_x, 8500u);
	gy = encode_cta861_primary(in->green_y, 39850u);
	bx = encode_cta861_primary(in->blue_x, 6550u);
	by = encode_cta861_primary(in->blue_y, 2300u);
	wx = encode_cta861_primary(in->white_x, 15635u);
	wy = encode_cta861_primary(in->white_y, 16450u);
	max_lum = encode_cta861_nits(in->max_lum, 1000u);
	min_lum = encode_cta861_min_nits(in->min_lum, 5u);
	max_cll = encode_cta861_nits(in->max_cll, max_lum);
	max_fall = encode_cta861_nits(in->max_fall, (uint16_t)(max_lum / 2u));

	memset(&v->dp_static_hdr, 0, sizeof(v->dp_static_hdr));
	v->dp_static_hdr.eotf = dp_eotf;
	v->dp_static_hdr.static_metadata_type = DIJUN_DP_STATIC_METADATA_TYPE_1;
	v->dp_static_hdr.display_primaries_red_x = rx;
	v->dp_static_hdr.display_primaries_red_y = ry;
	v->dp_static_hdr.display_primaries_green_x = gx;
	v->dp_static_hdr.display_primaries_green_y = gy;
	v->dp_static_hdr.display_primaries_blue_x = bx;
	v->dp_static_hdr.display_primaries_blue_y = by;
	v->dp_static_hdr.white_point_x = wx;
	v->dp_static_hdr.white_point_y = wy;
	v->dp_static_hdr.max_display_luminance = max_lum;
	v->dp_static_hdr.min_display_luminance = min_lum;
	v->dp_static_hdr.max_cll = max_cll;
	v->dp_static_hdr.max_fall = max_fall;

	memset(&v->dp_hdr_meta_pkt, 0, sizeof(v->dp_hdr_meta_pkt));
	switch (v->color_gamut) {
	case 2: /* COLOR_GAMUT_STANDARD_BT601 */
		v->dp_hdr_meta_pkt.colorimetry = DIJUN_DP_COLORIMETRY_BT601;
		break;
	case 1: /* COLOR_GAMUT_STANDARD_BT709 */
	case 4: /* COLOR_GAMUT_SRGB */
		v->dp_hdr_meta_pkt.colorimetry = DIJUN_DP_COLORIMETRY_BT709;
		break;
	case 5: /* COLOR_GAMUT_ADOBE_RGB */
		v->dp_hdr_meta_pkt.colorimetry = DIJUN_DP_COLORIMETRY_ADOBE_RGB;
		break;
	case 3: /* COLOR_GAMUT_DCI_P3 */
	case 6: /* COLOR_GAMUT_DISPLAY_P3 */
		v->dp_hdr_meta_pkt.colorimetry = DIJUN_DP_COLORIMETRY_DCIP3;
		break;
	case 8: /* COLOR_GAMUT_BT2020 */
	case 9: /* COLOR_GAMUT_BT2100_PQ */
	case 10: /* COLOR_GAMUT_BT2100_HLG */
	default:
		v->dp_hdr_meta_pkt.colorimetry = DIJUN_DP_COLORIMETRY_BT2020;
		break;
	}
	if (in->dyn_size > 0u) {
		uint32_t copy_len = in->dyn_size <= DIJUN_DP_MAX_METADATA_SIZE ?
			in->dyn_size : DIJUN_DP_MAX_METADATA_SIZE;

		memset(&v->dp_dyn_hdr, 0, sizeof(v->dp_dyn_hdr));
		memcpy(v->dp_dyn_hdr.data, in->dyn_data, copy_len);
		v->dp_dyn_hdr.size = copy_len;
		v->dp_hdr_meta_pkt.type = DIJUN_DP_METADATA_DYNAMIC_HDR10_PLUS;
		v->dp_hdr_meta_pkt.buffer = &v->dp_dyn_hdr;
		v->dp_hdr_meta_pkt.size = sizeof(v->dp_dyn_hdr);
	} else {
		v->dp_hdr_meta_pkt.type = DIJUN_DP_METADATA_STATIC;
		v->dp_hdr_meta_pkt.buffer = &v->dp_static_hdr;
		v->dp_hdr_meta_pkt.size = sizeof(v->dp_static_hdr);
	}

	{
		struct hdr_output_metadata new_std_hdr;
		int reuse_hdr_blob = 0;

		memset(&new_std_hdr, 0, sizeof(new_std_hdr));
		new_std_hdr.metadata_type = 0u;
		new_std_hdr.hdmi_metadata_type1.eotf = cta_eotf;
		new_std_hdr.hdmi_metadata_type1.metadata_type = 0u;
		new_std_hdr.hdmi_metadata_type1.display_primaries[0].x = rx;
		new_std_hdr.hdmi_metadata_type1.display_primaries[0].y = ry;
		new_std_hdr.hdmi_metadata_type1.display_primaries[1].x = gx;
		new_std_hdr.hdmi_metadata_type1.display_primaries[1].y = gy;
		new_std_hdr.hdmi_metadata_type1.display_primaries[2].x = bx;
		new_std_hdr.hdmi_metadata_type1.display_primaries[2].y = by;
		new_std_hdr.hdmi_metadata_type1.white_point.x = wx;
		new_std_hdr.hdmi_metadata_type1.white_point.y = wy;
		new_std_hdr.hdmi_metadata_type1.max_display_mastering_luminance = max_lum;
		new_std_hdr.hdmi_metadata_type1.min_display_mastering_luminance = min_lum;
		new_std_hdr.hdmi_metadata_type1.max_cll = max_cll;
		new_std_hdr.hdmi_metadata_type1.max_fall = max_fall;

		if (v->hdr_meta_active && v->hdr_output_blob != 0u &&
		    memcmp(&v->std_hdr_meta, &new_std_hdr, sizeof(new_std_hdr)) == 0) {
			reuse_hdr_blob = 1;
		}
		memcpy(&v->std_hdr_meta, &new_std_hdr, sizeof(new_std_hdr));

		if (v->conn_hdr_output_meta_prop != 0 && !reuse_hdr_blob) {
			struct drm_mode_create_blob blob;

			memset(&blob, 0, sizeof(blob));
			blob.data = (uint64_t)(uintptr_t)&v->std_hdr_meta;
			blob.length = sizeof(v->std_hdr_meta);
			if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0) {
				if (v->hdr_output_blob != 0u)
					destroy_blob_safe(v->fd, v->hdr_output_blob);
				v->hdr_output_blob = blob.blob_id;
			}
		}
	}

	v->hdr_vivid_active = 0;
	v->spatial_dap_vision_active = 0;
	if (in->dyn_size >= 3u) {
		/* Detect CUVA 005 HDR Vivid ITU-T T.35 (0x26 + 0x0004 BE/LE) & SpatialDap VSIF OUI 0x00D046 */
		if (in->dyn_data[0] == DIJUN_ITUT_T35_COUNTRY_CHINA &&
		    (((uint16_t)in->dyn_data[1] << 8 | in->dyn_data[2]) == DIJUN_ITUT_T35_PROVIDER_CUVA ||
		     ((uint16_t)in->dyn_data[2] << 8 | in->dyn_data[1]) == DIJUN_ITUT_T35_PROVIDER_CUVA)) {
			v->hdr_vivid_active = 1;
		}
		if ((in->dyn_size >= 4u && in->dyn_data[0] == 'D' && in->dyn_data[1] == 'O' &&
		     in->dyn_data[2] == 'V' && in->dyn_data[3] == 'I') ||
		    (in->dyn_size >= 7u && in->dyn_data[4] == 0x46u &&
		     in->dyn_data[5] == 0xD0u && in->dyn_data[6] == 0x00u) ||
		    (in->dyn_size >= 11u && in->dyn_data[0] == 0x01u && in->dyn_data[1] == 0x00u &&
		     in->dyn_data[8] == 0x46u && in->dyn_data[9] == 0xD0u && in->dyn_data[10] == 0x00u)) {
			v->spatial_dap_vision_active = 1;
		}
	}

	v->peak_hdr_mode = (max_lum > 1000u || max_cll > 1000u || in->peak_nit > 1000u ||
		v->hdr_vivid_active || v->spatial_dap_vision_active || v->ultrahdr_headroom >= 1.5f) ?
		DIJUN_DISP_FEATURE_PEAK_HDR_MODE : 0u;
	if (v->peak_hdr_mode != 0u) {
		if (in->sdr_ratio > 0.05f && in->sdr_ratio < 1.0f) {
			/* 12-bit TM_M_NOETF_MAX scale (0..4095) with 50% safe floor (>=2048)
			 * to prevent OLED low-gray R/G collapse on co-displayed SDR UI. */
			uint32_t cap = (uint32_t)((float)DIJUN_TM_OETF_MAX_12BIT * in->sdr_ratio + 0.5f);
			if (cap < 2048u)
				cap = 2048u;
			if (cap > DIJUN_TM_OETF_MAX_12BIT)
				cap = DIJUN_TM_OETF_MAX_12BIT;
			v->sdr_ui_oetf_max = (uint16_t)cap;
		} else {
			/* Do not synthetically dim SDR UI/wizards when framework omits SDRBrightnessRatio */
			v->sdr_ui_oetf_max = DIJUN_TM_OETF_MAX_12BIT;
		}
	} else {
		v->sdr_ui_oetf_max = DIJUN_TM_OETF_MAX_12BIT;
	}
	v->hdr_meta_active = 1;
	if (!v->is_external) {
		sync_mi_disp_peak_hdr(v, (v->peak_hdr_mode == 0u && !v->spatial_dap_vision_active) ? 1 : 0);
		if (v->effect_matrix_active && v->init_state > 0 && v->fd >= 0)
			(void)apply_composed_postpq_matrix(v);
	}
	return 0;
}

void dijun_vdi_clear_hdr_metadata(struct dijun_vdi *v)
{
	if (v == NULL)
		return;
	if (!v->is_external)
		sync_mi_disp_peak_hdr(v, 1);
	if (v->fd >= 0 && v->hdr_output_blob != 0u)
		destroy_blob_safe(v->fd, v->hdr_output_blob);
	v->hdr_output_blob = 0u;
	v->hdr_meta_active = 0;
	v->peak_hdr_mode = 0u;
	v->spatial_dap_vision_active = 0;
	v->hdr_vivid_active = 0;
	v->ultrahdr_headroom = 1.0f;
	v->sdr_ui_oetf_max = DIJUN_TM_OETF_MAX_12BIT;
	v->dp_hdr_meta_pkt.buffer = NULL;
	v->dp_hdr_meta_pkt.size = 0u;
	if (!v->is_external && v->effect_matrix_active && v->init_state > 0 && v->fd >= 0)
		(void)apply_composed_postpq_matrix(v);
}

int dijun_vdi_set_plane_lut3d(struct dijun_vdi *v, uint32_t plane_index,
	const struct dijun_dpu_lut_3d_cfg *cfg)
{
	struct dijun_vdi_plane *p;

	if (v == NULL || cfg == NULL || plane_index >= DIJUN_VDI_MAX_PLANES)
		return -EINVAL;
	if (v->init_state <= 0 || plane_index >= v->hw_plane_count)
		return -ENODEV;
	p = &v->hw_planes[plane_index];
	if (p->staged_lut3d_cfg == NULL) {
		p->staged_lut3d_cfg = (struct dijun_dpu_lut_3d_cfg *)calloc(1u, sizeof(*cfg));
		if (p->staged_lut3d_cfg == NULL)
			return -ENOMEM;
	}
	memcpy(p->staged_lut3d_cfg, cfg, sizeof(*cfg));
	p->staged_lut3d_hash = dijun_dyn_hdr_hash_lut3d(p->staged_lut3d_cfg);
	p->staged_lut3d_active = 1u;
	return 0;
}

void dijun_vdi_clear_plane_lut3d(struct dijun_vdi *v, uint32_t plane_index)
{
	struct dijun_vdi_plane *p;

	if (v == NULL || plane_index >= DIJUN_VDI_MAX_PLANES)
		return;
	p = &v->hw_planes[plane_index];
	p->staged_lut3d_active = 0u;
	p->staged_lut3d_hash = 0ULL;
	v->b6_prepq_staged_plane_mask &= ~(1u << plane_index);
	v->b6_prepq_cached_lut_id[plane_index] = -1;
	if (p->staged_lut3d_cfg != NULL) {
		free(p->staged_lut3d_cfg);
		p->staged_lut3d_cfg = NULL;
	}
}

void dijun_vdi_set_dyn_hdr_lut_provider(struct dijun_vdi *v,
	dijun_dyn_hdr_lut_provider_fn fn, void *user)
{
	if (v == NULL)
		return;
	v->dyn_hdr_lut_provider = fn;
	v->dyn_hdr_lut_provider_user = user;
}

int dijun_vdi_load_dyn_hdr_cfg(struct dijun_vdi *v, const char *cfg_path)
{
	char buf[8192];
	long n;
	int fd;

	if (v == NULL)
		return -EINVAL;
	dijun_dyn_hdr_cfg_seed_defaults(&v->dyn_hdr_disp_cfg);
	if (cfg_path == NULL || cfg_path[0] == '\0')
		return -EINVAL;
	fd = dijun_sys_open_ro(cfg_path);
	if (fd < 0)
		return -ENOENT;
	n = dijun_sys_read(fd, buf, sizeof(buf) - 1u);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return -EIO;
	buf[(size_t)n] = '\0';
	return dijun_dyn_hdr_parse_cfg_text(buf, (size_t)n, &v->dyn_hdr_disp_cfg);
}

int dijun_vdi_apply_dyn_hdr_3dlut(struct dijun_vdi *v, uint32_t plane_index,
	const struct dijun_dyn_hdr_rpu_meta *rpu, enum dijun_dyn_hdr_route *out_route)
{
	struct dijun_dpu_lut_3d_cfg *hw_tmp;
	uint64_t lut_hash = 0ULL;
	enum dijun_dyn_hdr_route route = DIJUN_DYN_HDR_ROUTE_NONE;
	enum dijun_dyn_hdr_lut_source src = DIJUN_DYN_HDR_LUT_SRC_NONE;
	int rc;

	if (out_route != NULL)
		*out_route = DIJUN_DYN_HDR_ROUTE_NONE;
	if (v == NULL || rpu == NULL || plane_index >= DIJUN_VDI_MAX_PLANES)
		return -EINVAL;
	if (v->init_state <= 0 || plane_index >= v->hw_plane_count)
		return -ENODEV;
	if (v->dyn_hdr_disp_cfg.tmax_nits <= 0.0f)
		dijun_dyn_hdr_cfg_seed_defaults(&v->dyn_hdr_disp_cfg);

	route = dijun_dyn_hdr_classify_route(rpu);
	if (out_route != NULL)
		*out_route = route;
	if (route == DIJUN_DYN_HDR_ROUTE_REJECT_DRM) {
		v->dyn_hdr_drm_rejected_count++;
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -EACCES;
	}
	if (route == DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE) {
		v->dyn_hdr_gpu_reshape_count++;
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -EOPNOTSUPP;
	}
	if (route != DIJUN_DYN_HDR_ROUTE_HW_3DLUT) {
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -EINVAL;
	}

	hw_tmp = (struct dijun_dpu_lut_3d_cfg *)calloc(1u, sizeof(*hw_tmp));
	if (hw_tmp == NULL) {
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -ENOMEM;
	}
	rc = dijun_dyn_hdr_build_hw_lut3d(rpu, &v->dyn_hdr_disp_cfg,
		v->dyn_hdr_lut_provider, v->dyn_hdr_lut_provider_user,
		hw_tmp, &lut_hash, &route, &src);
	if (rc == 0) {
		rc = dijun_vdi_set_plane_lut3d(v, plane_index, hw_tmp);
		if (rc == 0) {
			v->b6_prepq_staged_plane_mask &= ~(1u << plane_index);
			v->b6_prepq_cached_lut_id[plane_index] = -1;
			v->dyn_hdr_lut_source_last = (uint32_t)src;
			v->dyn_hdr_hw_3dlut_staged_count++;
		}
	}
	if (rc != 0)
		dijun_vdi_clear_plane_lut3d(v, plane_index);
	free(hw_tmp);
	return rc;
}

int dijun_vdi_apply_dyn_hdr_3dlut_ex(struct dijun_vdi *v, uint32_t plane_index,
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_cb1_cmv4_ext_meta *cmv4,
	uint64_t picture_id, int64_t pts_us,
	enum dijun_dyn_hdr_route *out_route,
	struct dijun_cb1_bridge_report *out_cb1_report)
{
	struct dijun_dpu_lut_3d_cfg *hw_tmp;
	struct dijun_cb1_bridge_report rep;
	enum dijun_dyn_hdr_route route;
	int rc;

	if (out_cb1_report != NULL)
		memset(out_cb1_report, 0, sizeof(*out_cb1_report));
	if (v == NULL || rpu == NULL || plane_index >= DIJUN_VDI_MAX_PLANES)
		return -EINVAL;
	if (!dijun_cb1_bridge_is_enabled(&v->cb1_bridge))
		return dijun_vdi_apply_dyn_hdr_3dlut(v, plane_index, rpu, out_route);
	if (v->init_state <= 0 || plane_index >= v->hw_plane_count)
		return -ENODEV;
	if (v->dyn_hdr_disp_cfg.tmax_nits <= 0.0f)
		dijun_dyn_hdr_cfg_seed_defaults(&v->dyn_hdr_disp_cfg);

	route = dijun_dyn_hdr_classify_route(rpu);
	if (out_route != NULL)
		*out_route = route;
	if (route == DIJUN_DYN_HDR_ROUTE_REJECT_DRM) {
		v->dyn_hdr_drm_rejected_count++;
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -EACCES;
	}
	if (route == DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE) {
		v->dyn_hdr_gpu_reshape_count++;
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -EOPNOTSUPP;
	}
	if (route != DIJUN_DYN_HDR_ROUTE_HW_3DLUT) {
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -EINVAL;
	}

	hw_tmp = (struct dijun_dpu_lut_3d_cfg *)calloc(1u, sizeof(*hw_tmp));
	if (hw_tmp == NULL) {
		dijun_vdi_clear_plane_lut3d(v, plane_index);
		return -ENOMEM;
	}
	memset(&rep, 0, sizeof(rep));
	rc = dijun_cb1_bridge_build_hw_lut3d(&v->cb1_bridge, rpu, cmv4,
		&v->dyn_hdr_disp_cfg, picture_id, pts_us, hw_tmp, &rep);
	if (rc == 0) {
		rc = dijun_vdi_set_plane_lut3d(v, plane_index, hw_tmp);
		if (rc == 0) {
			v->b6_prepq_staged_plane_mask &= ~(1u << plane_index);
			v->b6_prepq_cached_lut_id[plane_index] = -1;
			v->dyn_hdr_lut_source_last = DIJUN_DYN_HDR_LUT_SRC_CB1_DYN_HDR_OPEN;
			v->dyn_hdr_hw_3dlut_staged_count++;
			if (cmv4 != NULL)
				v->cb1_cmv4_apply_calls++;
		}
	}
	if (rc != 0)
		dijun_vdi_clear_plane_lut3d(v, plane_index);
	if (out_cb1_report != NULL)
		*out_cb1_report = rep;
	free(hw_tmp);
	return rc;
}

int dijun_vdi_set_postpq_gamma(struct dijun_vdi *v,
	const struct dijun_dpu_gamma_cfg *cfg, int enable)
{
	struct drm_mode_create_blob blob;
	uint32_t old_blob;
	int err = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	if (!enable || cfg == NULL) {
		old_blob = v->post_gamma_blob;
		v->post_gamma_blob = 0u;
		v->post_gamma_en = 0;
		v->post_gamma_dirty = 1;
		if (v->fd >= 0 && old_blob != 0u)
			destroy_blob_safe(v->fd, old_blob);
		return 0;
	}
	if (v->init_state <= 0 || v->fd < 0)
		return -ENODEV;
	if (v->crtc_post_gamma_prop == 0u || v->crtc_post_gamma_en_prop == 0u)
		return -ENOTSUP;

	memset(&blob, 0, sizeof(blob));
	blob.data = (uint64_t)(uintptr_t)cfg;
	blob.length = (uint32_t)sizeof(*cfg);
	if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0)
		return -err;
	old_blob = v->post_gamma_blob;
	v->post_gamma_blob = blob.blob_id;
	v->post_gamma_en = 1;
	v->post_gamma_dirty = 1;
	v->post_gamma_blob_creates++;
	if (old_blob != 0u)
		destroy_blob_safe(v->fd, old_blob);
	return 0;
}

int dijun_vdi_set_postpq_dither(struct dijun_vdi *v, int enable)
{
	int val = enable ? 1 : 0;
	int rc = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	if (v->post_dither_en != val || v->post_dither_dirty) {
		v->post_dither_en = val;
		v->post_dither_dirty = 1;
		if (v->init_state > 0 && v->fd >= 0 && v->powered_on &&
		    v->crtc_post_dither_en_prop != 0u) {
			int now_ms = dijun_sys_now_ms();
			if (is_active_frame_stream(v, now_ms)) {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			} else if (commit_postpq_standalone(v, 0) == 0) {
				v->post_dither_dirty = 0;
			} else {
				v->postpq_deferred_set_ms = now_ms;
				v->postpq_deferred_count++;
			}
		}
	}
	return rc;
}

void dijun_vdi_set_b6_3dlut_effects(struct dijun_vdi *v,
	uint8_t sre_lch_en, float sre_delta_c,
	uint8_t qingshan_en, uint8_t qingshan_level, uint8_t google_gray_exempt)
{
	if (v == NULL || v->is_external)
		return;
	v->sre_lch_en = sre_lch_en ? 1u : 0u;
	v->sre_delta_c = dijun_b6_isfinite_d((double)sre_delta_c) ? sre_delta_c : 2.0f;
	v->qingshan_eyecare_en = qingshan_en ? 1u : 0u;
	v->qingshan_level = qingshan_level;
	v->qingshan_google_gray_exempt = google_gray_exempt ? 1u : 0u;
	if (qingshan_en && qingshan_level > 0u)
		v->effect_flags |= DIJUN_COLOR_FLAG_QINGSHAN_3DLUT;
	else
		v->effect_flags &= ~DIJUN_COLOR_FLAG_QINGSHAN_3DLUT;
	v->post_3dlut_dirty = 1;
	if (v->init_state > 0 && v->fd >= 0) {
		if (v->cie2015_cached_raw_valid && v->cie2015_cached_raw_14739 != NULL) {
			(void)reapply_b6_3dlut_from_cache(v, v->powered_on ? 1 : 0);
		} else if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) {
			int32_t g = (v->color_gamut != 0) ? v->color_gamut : 6;
			(void)apply_cie2015_for_gamut_ex(v, g, v->cie2015_prefer_d75, 1);
		}
		(void)dijun_vdi_publish_color_runtime_state(v);
	}
}

void dijun_vdi_set_b6_rhythm_eyecare(struct dijun_vdi *v,
	uint8_t enable, uint8_t app_type, uint8_t dark_mode, float local_hour_24)
{
	uint64_t now_ms;

	if (v == NULL || v->is_external)
		return;
	v->rhythm_eyecare_en = enable ? 1u : 0u;
	v->rhythm_app_type = (app_type <= 2u) ? app_type : 0u;
	v->rhythm_dark_mode = dark_mode ? 1u : 0u;
	v->rhythm_local_hour_24 = dijun_b6_isfinite_d((double)local_hour_24) ?
		local_hour_24 : 12.0f;
	if (v->rhythm_eyecare_en)
		v->effect_flags |= DIJUN_COLOR_FLAG_RHYTHM_EYECARE;
	else
		v->effect_flags &= ~DIJUN_COLOR_FLAG_RHYTHM_EYECARE;
	now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
	(void)dijun_rhythm_state_update(&v->rhythm_state, v->rhythm_eyecare_en,
		v->rhythm_app_type, v->rhythm_dark_mode, (double)v->rhythm_local_hour_24, now_ms);
	v->color_transform_dirty = 1;
	if (v->init_state > 0 && v->fd >= 0) {
		(void)apply_composed_postpq_matrix(v);
		(void)dijun_vdi_publish_color_runtime_state(v);
	}
}

int dijun_vdi_set_b6_paper_mode(struct dijun_vdi *v, uint8_t paper_mode,
	uint8_t classic_eyecare_en, uint16_t classic_eyecare_cct_k)
{
	int rc = 0;

	if (v == NULL || paper_mode > 2u)
		return -EINVAL;
	if (classic_eyecare_en != 0u &&
	    (classic_eyecare_cct_k < 3000u || classic_eyecare_cct_k > 8000u))
		return -EINVAL;
	if (v->is_external)
		return 0;
	v->b6_paper_mode = paper_mode;
	v->b6_classic_eyecare_en = classic_eyecare_en ? 1u : 0u;
	v->b6_paper_classic_cct_k = classic_eyecare_en ? classic_eyecare_cct_k : 6500u;
	v->color_transform_dirty = 1;
	if (v->init_state > 0 && v->fd >= 0) {
		rc = apply_composed_postpq_matrix(v);
		(void)dijun_vdi_publish_color_runtime_state(v);
	}
	return rc;
}

static void resolve_tt2_ref_wp_12b(const struct dijun_vdi *v, uint16_t out_wp[3])
{
	/* SPEC-B6-REF.md §1.1: W_ref from cached LUT_P3_D75_0.txt last vertex,
	 * else o2s miLut_3.txt calibrated white point [4037, 4052, 4085]. */
	if (v != NULL && v->cie2015_cached_ref_wp_valid != 0u &&
	    v->cie2015_cached_ref_wp_12b[0] > 0u &&
	    v->cie2015_cached_ref_wp_12b[1] > 0u &&
	    v->cie2015_cached_ref_wp_12b[2] > 0u) {
		out_wp[0] = v->cie2015_cached_ref_wp_12b[0];
		out_wp[1] = v->cie2015_cached_ref_wp_12b[1];
		out_wp[2] = v->cie2015_cached_ref_wp_12b[2];
		return;
	}
	out_wp[0] = 4037u;
	out_wp[1] = 4052u;
	out_wp[2] = 4085u;
}

static void resolve_tt2_mode_wp_12b(const struct dijun_vdi *v, uint16_t out_wp[3])
{
	/* o2s XML TrueTone WritePoint table (natureWritePoint / AcNormalWritePoint / bright / sRGB). */
	if (v != NULL) {
		if (v->color_mode_preset == DIJUN_COLOR_MODE_VIVID ||
		    (v->color_mode_preset == DIJUN_COLOR_MODE_PRO_CIE2015 &&
		     v->cie2015_prefer_d75 != 0)) {
			/* AcNormalWritePoint */
			out_wp[0] = 4045u;
			out_wp[1] = 4093u;
			out_wp[2] = 4085u;
			return;
		}
		if (v->color_mode_preset == DIJUN_COLOR_MODE_BRIGHT ||
		    v->color_mode_preset == DIJUN_COLOR_MODE_SRGB) {
			/* brightWritePoint / SrgbWritePoint */
			out_wp[0] = 4095u;
			out_wp[1] = 4095u;
			out_wp[2] = 4095u;
			return;
		}
	}
	/* Default Pro CIE 2015 / Nature: natureWritePoint [4095, 4039, 3943] */
	out_wp[0] = 4095u;
	out_wp[1] = 4039u;
	out_wp[2] = 3943u;
}

static int apply_tt2_matrix_now(struct dijun_vdi *v, uint64_t now_ms)
{
	double cur_cct;
	double m_tt[9];
	struct dijun_dpu_post_matrix_3x4_cfg cfg;
	uint16_t ref_wp[3];
	uint16_t mode_wp[3];
	int k;
	int rc;

	resolve_tt2_ref_wp_12b(v, ref_wp);
	resolve_tt2_mode_wp_12b(v, mode_wp);
	if (v->tt2_state.mode_lerp_step < DIJUN_TT2_MODE_LERP_STEPS) {
		double lerped[3];
		dijun_tt2_step_mode_wp_lerp(&v->tt2_state, lerped);
		for (k = 0; k < 3; k++) {
			int32_t lv = (int32_t)round(lerped[k]);
			if (lv < 1) lv = 1;
			else if (lv > 4095) lv = 4095;
			mode_wp[k] = (uint16_t)lv;
		}
	}
	cur_cct = dijun_tt2_step_transition(&v->tt2_state, now_ms);
	rc = dijun_tt2_build_pcc_matrix(cur_cct, v->b6_truetone_v2_gallery ? 1 : 0,
		ref_wp, mode_wp, m_tt);
	if (rc != 0)
		return rc;
	for (k = 0; k < 3; k++) {
		v->b6_tt2_last_ref_wp_12b[k] = ref_wp[k];
		v->b6_tt2_last_mode_wp_12b[k] = mode_wp[k];
	}
	v->b6_tt2_last_mode_wp_valid = 1u;
	postpq_set_identity(&cfg);
	for (k = 0; k < 9; k++)
		cfg.matrix[k] = (int32_t)round(m_tt[k] * (double)DIJUN_POSTPQ_Q12_ONE);
	if (!dijun_color_matrix_is_safe(cfg.matrix, cfg.offset_tbl))
		return -ERANGE;
	v->truetone_matrix_cfg = cfg;
	v->truetone_active = postpq_is_identity(&cfg) ? 0u : 1u;
	v->color_transform_dirty = 1;
	if (v->init_state > 0 && v->fd >= 0)
		return apply_composed_postpq_matrix_at(v, now_ms);
	return 0;
}

int dijun_vdi_set_b6_truetone_v2(struct dijun_vdi *v, uint8_t enable, uint8_t is_gallery)
{
	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	v->b6_truetone_v2_en = enable ? 1u : 0u;
	v->b6_truetone_v2_gallery = is_gallery ? 1u : 0u;
	v->truetone_enabled = enable ? 1u : 0u;
	if (!v->tt2_state.initialized)
		dijun_tt2_state_init(&v->tt2_state);
	if (!enable) {
		v->truetone_active = 0u;
		postpq_set_identity(&v->truetone_matrix_cfg);
		v->color_transform_dirty = 1;
		if (v->init_state > 0 && v->fd >= 0)
			return apply_composed_postpq_matrix(v);
		return 0;
	}
	if (v->truetone_sample_valid)
		return apply_tt2_matrix_now(v, (uint64_t)(uint32_t)dijun_sys_now_ms());
	return 0;
}

void dijun_vdi_set_b6_truetone_v2_touch(struct dijun_vdi *v, int is_down, uint64_t now_ms)
{
	if (v == NULL || v->is_external)
		return;
	if (!v->tt2_state.initialized)
		dijun_tt2_state_init(&v->tt2_state);
	dijun_tt2_handle_touch(&v->tt2_state, is_down, now_ms);
}

int dijun_vdi_submit_tt2_dual_als(struct dijun_vdi *v,
	double front_lux, double front_cct_k,
	double back_lux, double back_cct_k,
	double panel_nits, uint64_t now_ms)
{
	double fused_lux = 0.0;
	double fused_cct = 0.0;
	int used_back = 0;
	double cur_cct = 0.0;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	rc = dijun_truetone_fuse_dual_als(front_lux, front_cct_k,
		back_lux, back_cct_k, panel_nits, 1.0,
		&fused_lux, &fused_cct, &used_back);
	if (rc != 0)
		return rc;
	v->b6_tt2_fused_lux = fused_lux;
	v->b6_tt2_fused_cct_k = fused_cct;
	v->b6_tt2_used_back_als = used_back ? 1u : 0u;
	v->truetone_sample_valid = 1u;
	v->truetone_last_lux = (uint32_t)fused_lux;
	v->truetone_last_cct_k = (uint32_t)fused_cct;
	if (!v->b6_truetone_v2_en)
		return 0;
	if (!v->tt2_state.initialized)
		dijun_tt2_state_init(&v->tt2_state);
	rc = dijun_tt2_submit_als(&v->tt2_state, fused_lux, fused_cct, now_ms, &cur_cct);
	if (rc < 0)
		return rc;
	if (rc == 0 && !v->tt2_state.transitioning &&
	    v->tt2_state.mode_lerp_step >= DIJUN_TT2_MODE_LERP_STEPS)
		return 0;
	return apply_tt2_matrix_now(v, now_ms);
}

int dijun_vdi_poll_board_thermal_and_apl(struct dijun_vdi *v,
	int32_t temp_mc, int has_temp_mc, uint64_t now_ms)
{
	int panel_on;
	int rc = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	panel_on = (v->powered_on && v->power_mode == DPU_POWER_MODE_ON) ? 1 : 0;
	v->b6_board_apl_poll_ms = now_ms;
	if (has_temp_mc) {
		rc = dijun_mi_disp_ctrl_update_board_temp_mc(&v->mi_disp_ctrl,
			temp_mc, panel_on, &g_mi_disp_ctrl_ops, v);
		if (rc != 0)
			return rc;
	}
	return dijun_mi_disp_ctrl_step_apl_dimming(&v->mi_disp_ctrl,
		now_ms, panel_on, &g_mi_disp_ctrl_ops, v);
}

int dijun_vdi_step_b6_dynamic_color(struct dijun_vdi *v, uint64_t now_ms)
{
	int need_apply = 0;

	if (v == NULL || v->is_external)
		return 0;
	if (v->b6_truetone_v2_en && v->truetone_enabled &&
	    (v->tt2_state.transitioning ||
	     v->tt2_state.mode_lerp_step < DIJUN_TT2_MODE_LERP_STEPS)) {
		(void)apply_tt2_matrix_now(v, now_ms);
		need_apply = 1;
	}
	if (v->rhythm_state.initialized &&
	    (v->rhythm_state.transitioning ||
	     (v->rhythm_eyecare_en && v->rhythm_state.fade_step < DIJUN_RHY_FADE_STEPS) ||
	     (!v->rhythm_eyecare_en && v->rhythm_state.fade_step > 0u))) {
		if (!need_apply && v->init_state > 0 && v->fd >= 0)
			(void)apply_composed_postpq_matrix_at(v, now_ms);
		need_apply = 1;
	}
	if (v->mi_disp_ctrl.apl_initialized &&
	    v->mi_disp_ctrl.apl_cur_val != v->mi_disp_ctrl.apl_target_val) {
		(void)dijun_vdi_poll_board_thermal_and_apl(v, 0, 0, now_ms);
	}
	return need_apply;
}

void dijun_vdi_set_b6_asset_modes_dir(struct dijun_vdi *v,
	int sre_acad_mode, int hdr_lut_mode, const char *allow_dir_opt)
{
	int used_seeded = 0;
	uint32_t pi;

	if (v == NULL || v->is_external)
		return;
	v->b6_sre_acad_asset_mode = sre_acad_mode;
	v->b6_hdr_lut_asset_mode = hdr_lut_mode;
	if (allow_dir_opt != NULL && allow_dir_opt[0] == '/' &&
	    strstr(allow_dir_opt, "..") == NULL) {
		(void)snprintf(v->b6_asset_dir_override,
			sizeof(v->b6_asset_dir_override), "%s", allow_dir_opt);
	} else {
		v->b6_asset_dir_override[0] = '\0';
	}
	for (pi = 0u; pi < DIJUN_VDI_MAX_PLANES; pi++) {
		v->b6_prepq_cached_lut_id[pi] = -1;
		v->b6_prepq_cached_mode[pi] = -2;
	}
	(void)dijun_b6_load_acad_ltm_assets(sre_acad_mode, allow_dir_opt,
		&v->acad_ltm_data, &used_seeded);
	if (__atomic_load_n(&v->hist_sdr2hdr.initialized, __ATOMIC_ACQUIRE)) {
		uint32_t tmp[DIJUN_SDR2HDR_PRESET_COUNT][DIJUN_SDR2HDR_LUT_STRIDE];
		int hdr_seeded = 0;
		if (dijun_b6_load_sdr2hdr_4x385_asset(hdr_lut_mode, allow_dir_opt,
		    tmp, &hdr_seeded) == 0 && hdr_seeded) {
			pthread_mutex_lock(&v->hist_sdr2hdr.mu);
			memcpy(v->hist_sdr2hdr.presets, tmp, sizeof(tmp));
			pthread_mutex_unlock(&v->hist_sdr2hdr.mu);
			v->b6_sdr2hdr_presets_seeded = 1u;
		} else {
			pthread_mutex_lock(&v->hist_sdr2hdr.mu);
			dijun_sdr2hdr_build_default_presets(v->hist_sdr2hdr.presets);
			pthread_mutex_unlock(&v->hist_sdr2hdr.mu);
			v->b6_sdr2hdr_presets_seeded = 0u;
		}
	} else {
		v->b6_sdr2hdr_presets_seeded = 0u;
	}
}

void dijun_vdi_set_b6_asset_modes(struct dijun_vdi *v,
	int sre_acad_mode, int hdr_lut_mode)
{
	dijun_vdi_set_b6_asset_modes_dir(v, sre_acad_mode, hdr_lut_mode, NULL);
}

int dijun_vdi_select_prepq_hdr_lut_for_layer(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layer,
	const struct dijun_dyn_hdr_rpu_meta *rpu_opt,
	uint8_t hdr_type, uint32_t ambient_lux, uint32_t panel_dbv,
	int *out_prepq_lut_id)
{
	uint8_t is_prot = 0u;
	uint64_t now_ms;

	if (out_prepq_lut_id != NULL)
		*out_prepq_lut_id = -1;
	if (v == NULL)
		return -EINVAL;
	if (layer != NULL && layer->is_protected != 0u)
		is_prot = 1u;
	if (rpu_opt != NULL && dijun_dyn_hdr_classify_route(rpu_opt) == DIJUN_DYN_HDR_ROUTE_REJECT_DRM)
		is_prot = 1u;
	now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
	/* P1-3: Enforce 2.0s debounce in production PrePQ selector. */
	return dijun_b6_select_prepq_hdr_lut_timed(&v->hist_sdr2hdr, is_prot,
		hdr_type, ambient_lux, panel_dbv, now_ms, 0, out_prepq_lut_id);
}

/* Wave H2 B-6 (P0-2): Production PrePQ AdaptiveHDR binder -> select + load + set_plane_lut3d.
 * Returns 1 when a PrePQ 3DLUT is actively bound to plane, 0 when bypassed, -EACCES on DRM. */
int dijun_vdi_stage_prepq_adaptive_hdr_for_layer(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *layer,
	const struct dijun_dyn_hdr_rpu_meta *rpu_opt,
	uint8_t hdr_type)
{
	uint32_t pidx;
	uint32_t ambient_lux;
	uint32_t panel_dbv;
	int lut_id = -1;
	int rc;

	if (v == NULL || layer == NULL)
		return -EINVAL;
	if (v->is_external || v->init_state <= 0)
		return 0;
	pidx = layer->plane_index;
	if (pidx >= v->hw_plane_count || pidx >= DIJUN_VDI_MAX_PLANES)
		return -EINVAL;

	/* Wave A-W2 Widevine L1 redline: immediately clear & reject protected layers */
	if (layer->is_protected != 0u ||
	    (rpu_opt != NULL && dijun_dyn_hdr_classify_route(rpu_opt) == DIJUN_DYN_HDR_ROUTE_REJECT_DRM)) {
		dijun_vdi_clear_plane_lut3d(v, pidx);
		return -EACCES;
	}
	if (!dijun_hist_sdr2hdr_is_adaptive_hdr_enabled(&v->hist_sdr2hdr) ||
	    hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_NONE)
		return 0;

	ambient_lux = v->truetone_sample_valid ? v->truetone_last_lux : 120u;
	panel_dbv = als_roi_cached_dbv_for(v);
	if (panel_dbv == 0u && !v->cur_backlight_known && v->last_hw_bl_dbv == 0u)
		panel_dbv = 4096u;

	rc = dijun_vdi_select_prepq_hdr_lut_for_layer(v, layer, rpu_opt,
		hdr_type, ambient_lux, panel_dbv, &lut_id);
	if (rc < 0) {
		dijun_vdi_clear_plane_lut3d(v, pidx);
		return rc;
	}
	if (rc == 0 || lut_id < 0 || lut_id > 11) {
		v->adaptive_hdr_last_lut_id = -1;
		if ((v->b6_prepq_staged_plane_mask & (1u << pidx)) != 0u)
			dijun_vdi_clear_plane_lut3d(v, pidx);
		return 0;
	}

	v->adaptive_hdr_last_lut_id = lut_id;
	if ((v->b6_prepq_staged_plane_mask & (1u << pidx)) != 0u &&
	    v->hw_planes[pidx].staged_lut3d_active != 0u &&
	    v->b6_prepq_cached_lut_id[pidx] == lut_id &&
	    v->b6_prepq_cached_mode[pidx] == v->b6_hdr_lut_asset_mode) {
		return 1;
	}

	{
		struct dijun_dpu_lut_3d_cfg *hw_tmp;
		const char *allow_dir = v->b6_asset_dir_override[0] == '/' ?
			v->b6_asset_dir_override : NULL;
		int used_seeded = 0;

		hw_tmp = (struct dijun_dpu_lut_3d_cfg *)calloc(1u, sizeof(*hw_tmp));
		if (hw_tmp == NULL)
			return -ENOMEM;
		rc = dijun_b6_load_prepq_lut_asset(v->b6_hdr_lut_asset_mode, allow_dir,
			lut_id, 0u, hw_tmp, &used_seeded);
		if (rc == 0)
			rc = dijun_vdi_set_plane_lut3d(v, pidx, hw_tmp);
		free(hw_tmp);
		if (rc != 0) {
			if ((v->b6_prepq_staged_plane_mask & (1u << pidx)) != 0u)
				dijun_vdi_clear_plane_lut3d(v, pidx);
			return rc;
		}
		v->b6_prepq_staged_plane_mask |= (1u << pidx);
		v->b6_prepq_cached_lut_id[pidx] = lut_id;
		v->b6_prepq_cached_mode[pidx] = v->b6_hdr_lut_asset_mode;
		v->b6_prepq_last_used_seeded = (uint8_t)(used_seeded ? 1u : 0u);
		return 1;
	}
}

int dijun_vdi_register_hist_event(struct dijun_vdi *v, int enable)
{
	struct dpu_drm_event_req req;
	int err = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	if (v->init_state <= 0 || v->fd < 0 || v->crtc_id == 0u)
		return -ENODEV;

	memset(&req, 0, sizeof(req));
	req.object_id = v->crtc_id;
	req.object_type = DRM_MODE_OBJECT_CRTC;
	req.event_type = DRM_PRIVATE_EVENT_HISTOGRAM;
	if (enable) {
		if (__atomic_load_n(&v->hist_event_registered, __ATOMIC_ACQUIRE) != 0u)
			return 0;
		if (io(v->fd, DRM_IOCTL_DPU_REGISTER_EVENT, &req, &err) != 0)
			return -err;
		__atomic_store_n(&v->hist_event_registered, 1u, __ATOMIC_RELEASE);
		v->post_hist_read_mode = DIJUN_HIST_READ_ALWAYS;
		v->post_hist_dirty = 1;
		return 0;
	}
	if (__atomic_load_n(&v->hist_event_registered, __ATOMIC_ACQUIRE) == 0u)
		return 0;
	(void)io(v->fd, DRM_IOCTL_DPU_UNREGISTER_EVENT, &req, &err);
	__atomic_store_n(&v->hist_event_registered, 0u, __ATOMIC_RELEASE);
	v->post_hist_read_mode = DIJUN_HIST_READ_DISABLE;
	v->post_hist_dirty = 1;
	return 0;
}

int dijun_vdi_sync_hist_hw_enable(struct dijun_vdi *v)
{
	int want;
	int rc = 0;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	want = (dijun_hist_sdr2hdr_is_enabled(&v->hist_sdr2hdr) ||
		dijun_cb1_bridge_is_enabled(&v->cb1_bridge)) ? 1 : 0;
	if (v->init_state <= 0 || v->fd < 0)
		return 0;

	if (want) {
		if (v->post_hist_cfg_blob == 0u && v->crtc_post_hist_prop != 0u) {
			struct dijun_dpu_hist_cfg hcfg;
			struct drm_mode_create_blob blob;
			int err = 0;

			memset(&hcfg, 0, sizeof(hcfg));
			hcfg.hist_pos = 1u;
			hcfg.read_mode = DIJUN_HIST_UPDATE_EACH_FRAME;
			hcfg.hist_input_bit = DIJUN_HIST_BIT_TYPE_10;
			hcfg.roi_enable = 0u;
			hcfg.blk_enable = 0u;
			hcfg.roi_se_enable = 0u;
			hcfg.mode_cfg.hist_chnl = DIJUN_HIST_CHNL_TYPE_SINGLE;
			hcfg.mode_cfg.hist_cal_mode = DIJUN_HIST_CALC_MODE_MAXRGB;
			hcfg.hist_left = 1u;

			memset(&blob, 0, sizeof(blob));
			blob.data = (uint64_t)(uintptr_t)&hcfg;
			blob.length = (uint32_t)sizeof(hcfg);
			if (io(v->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) == 0)
				v->post_hist_cfg_blob = blob.blob_id;
			else
				rc = -err;
		}
		v->post_hist_read_mode = DIJUN_HIST_READ_ALWAYS;
		v->post_hist_dirty = 1;
		if (rc == 0)
			(void)dijun_vdi_register_hist_event(v, 1);
	} else {
		(void)dijun_vdi_register_hist_event(v, 0);
		if (v->post_hist_cfg_blob != 0u) {
			destroy_blob_safe(v->fd, v->post_hist_cfg_blob);
			v->post_hist_cfg_blob = 0u;
		}
		v->post_hist_read_mode = DIJUN_HIST_READ_DISABLE;
		v->post_hist_dirty = 1;
		if (v->post_gamma_en != 0)
			(void)dijun_vdi_set_postpq_gamma(v, NULL, 0);
	}
	return rc;
}

int dijun_vdi_read_hist_blob_fd(int fd, uint32_t blob_id,
	uint32_t out_bins[DIJUN_HIST_BIN_COUNT])
{
	struct drm_mode_get_blob gb;
	struct dijun_dpu_hist_data hdata;
	int err = 0;

	if (fd < 0 || blob_id == 0u || out_bins == NULL)
		return -EINVAL;
	memset(&hdata, 0, sizeof(hdata));
	memset(&gb, 0, sizeof(gb));
	gb.blob_id = blob_id;
	gb.length = (uint32_t)sizeof(hdata);
	gb.data = (uint64_t)(uintptr_t)&hdata;
	if (io(fd, DRM_IOCTL_MODE_GETPROPBLOB, &gb, &err) != 0)
		return -err;
	if (gb.length < (uint32_t)sizeof(hdata))
		return -ENODATA;
	memcpy(out_bins, hdata.data, sizeof(hdata.data));
	return 0;
}

int dijun_vdi_update_adaptive_hdr_state(struct dijun_vdi *v)
{
	uint32_t ambient_lux;
	uint32_t bl_nits;
	uint32_t peak_nits;
	uint8_t hdr_type;
	int lut_id = -1;
	int rc;

	if (v == NULL)
		return -EINVAL;
	if (v->is_external)
		return -1;
	{
		uint32_t li;
		uint32_t lcnt = v->last_layer_count <= DIJUN_VDI_MAX_PLANES ?
			v->last_layer_count : DIJUN_VDI_MAX_PLANES;
		for (li = 0u; li < lcnt; li++) {
			if (v->last_layers[li].is_protected != 0u) {
				v->adaptive_hdr_last_lut_id = -1;
				return -EACCES;
			}
		}
	}
	peak_nits = (v->dyn_hdr_disp_cfg.tmax_nits > 0.0f) ?
		(uint32_t)v->dyn_hdr_disp_cfg.tmax_nits : 1700u;
	ambient_lux = v->truetone_sample_valid ? v->truetone_last_lux : 120u;
	if (v->spatial_dap_vision_active)
		hdr_type = DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR;
	else if (v->hdr_meta_active || v->hdr_vivid_active || v->peak_hdr_hw_enabled)
		hdr_type = DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG;
	else
		hdr_type = DIJUN_ADAPTIVE_HDR_TYPE_NONE;

	/* P0-2 / P2-1: Read use_o2s_dbv under hist_sdr2hdr.mu and pass real 14-bit panel DBV. */
	if (dijun_adaptive_hdr_is_o2s_dbv_mode(&v->hist_sdr2hdr)) {
		uint32_t panel_dbv = als_roi_cached_dbv_for(v);
		uint64_t now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();
		if (panel_dbv == 0u && !v->cur_backlight_known && v->last_hw_bl_dbv == 0u)
			panel_dbv = 4096u;
		rc = dijun_b6_select_prepq_hdr_lut_timed(&v->hist_sdr2hdr, 0u,
			hdr_type, ambient_lux, panel_dbv, now_ms, 0, &lut_id);
	} else {
		if (v->last_hw_bl_dbv > 0u) {
			uint32_t dbv = v->last_hw_bl_dbv > 4095u ? 4095u : v->last_hw_bl_dbv;
			bl_nits = (uint32_t)(((uint64_t)dbv * (uint64_t)peak_nits) / 4095ull);
		} else if (v->cur_backlight_known && v->cur_backlight_level > 0u) {
			uint32_t lvl = v->cur_backlight_level > DIJUN_BL_INPUT_MAX ?
				DIJUN_BL_INPUT_MAX : v->cur_backlight_level;
			bl_nits = (uint32_t)(((uint64_t)lvl * (uint64_t)peak_nits) /
				(uint64_t)DIJUN_BL_INPUT_MAX);
		} else {
			bl_nits = 300u;
		}
		rc = dijun_adaptive_hdr_select_lut(&v->hist_sdr2hdr, hdr_type,
			ambient_lux, bl_nits, &lut_id);
	}
	if (rc >= 0) {
		v->adaptive_hdr_last_lut_id = lut_id;
		return lut_id;
	}
	return rc;
}

int dijun_vdi_ingest_dpu_histogram(struct dijun_vdi *v,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT], uint64_t now_ms, int force)
{
	struct dijun_hist_metrics hm;
	struct dijun_dpu_gamma_cfg gamma;
	int irc;
	int src;

	if (v == NULL || bins == NULL)
		return -EINVAL;
	if (v->is_external)
		return 0;
	/* Wave A-W2 Widevine L1 protection: bypass histogram read/ingest when protected layer active */
	{
		uint32_t li;
		uint32_t lcnt = v->last_layer_count <= DIJUN_VDI_MAX_PLANES ?
			v->last_layer_count : DIJUN_VDI_MAX_PLANES;
		for (li = 0u; li < lcnt; li++) {
			if (v->last_layers[li].is_protected != 0u)
				return -EACCES;
		}
	}
	if (!dijun_hist_sdr2hdr_is_enabled(&v->hist_sdr2hdr) &&
	    !dijun_cb1_bridge_is_enabled(&v->cb1_bridge))
		return 0;

	memset(&hm, 0, sizeof(hm));
	/* Wave H2 B-6 Module 7: Sunlight SRE histogram packer + ACAD CDF/LTM evaluation
	 * (runs strictly after Widevine L1 -EACCES gate above). */
	{
		uint16_t acad_curve[DIJUN_B6_ACAD_POINTS];
		double lux_d = (double)(v->truetone_sample_valid ? v->truetone_last_lux : 120u);
		(void)dijun_b6_compute_sre_histogram(bins, &v->sre_hist_state,
			&v->b6_sre_hist_packed);
		(void)dijun_b6_acad_eval_and_dim(&v->acad_state, &v->acad_ltm_data,
			bins, lux_d, 10000.0, 20u, acad_curve);
	}
	if (dijun_hist_sdr2hdr_is_enabled(&v->hist_sdr2hdr)) {
		irc = dijun_hist_sdr2hdr_ingest(&v->hist_sdr2hdr, bins, now_ms, force, &hm);
		if (irc < 0)
			return irc;
		v->hist_events_consumed++;
		(void)dijun_vdi_update_adaptive_hdr_state(v);
		memset(&gamma, 0, sizeof(gamma));
		src = dijun_hist_sdr2hdr_step(&v->hist_sdr2hdr, &gamma, NULL);
		if (src > 0 && v->crtc_post_gamma_prop != 0u && v->crtc_post_gamma_en_prop != 0u)
			(void)dijun_vdi_set_postpq_gamma(v, &gamma, 1);
	} else {
		irc = dijun_hist_analyze_256(bins, 0u, &hm);
		if (irc < 0)
			return irc;
		v->hist_events_consumed++;
		(void)dijun_vdi_update_adaptive_hdr_state(v);
	}

	if (dijun_cb1_bridge_is_enabled(&v->cb1_bridge)) {
		float peak = v->dyn_hdr_disp_cfg.tmax_nits > 0.0f ? v->dyn_hdr_disp_cfg.tmax_nits : 1700.0f;
		(void)dijun_cb1_bridge_push_hist_stats(&v->cb1_bridge, &hm,
			(uint64_t)v->hist_events_consumed, (int64_t)(now_ms * 1000ull), peak);
	}
	return 0;
}

int dijun_vdi_try_veu_2d_offload(struct dijun_vdi *v,
	const struct dijun_vdi_layer_commit *src_layer,
	const struct dijun_vdi_client_buffer *dst_buf, uint64_t dst_modifier,
	struct dijun_veu_job_result *out_res)
{
	struct dijun_veu_surface in_surf;
	struct dijun_veu_job job;
	uint32_t src_fourcc;
	uint32_t dst_fourcc;
	int rc;

	if (out_res != NULL)
		memset(out_res, 0, sizeof(*out_res));
	if (v == NULL || src_layer == NULL || dst_buf == NULL)
		return -EINVAL;
	if (!dijun_veu_is_enabled(&v->veu_ctx))
		return -EOPNOTSUPP;
	if (src_layer->fd < 0 || dst_buf->fd < 0 ||
	    src_layer->width <= 0 || src_layer->height <= 0 || src_layer->stride <= 0 ||
	    dst_buf->width <= 0 || dst_buf->height <= 0 || dst_buf->stride <= 0) {
		v->veu_offload_fallbacks++;
		return -EINVAL;
	}
	src_fourcc = dijun_vdi_pixel_format_to_drm(src_layer->format, NULL);
	dst_fourcc = dijun_vdi_pixel_format_to_drm(dst_buf->format, NULL);
	if (src_fourcc == 0u || dst_fourcc == 0u) {
		v->veu_offload_fallbacks++;
		return -ENOTSUP;
	}

	memset(&in_surf, 0, sizeof(in_surf));
	in_surf.dmabuf_fd = src_layer->fd;
	in_surf.drm_fourcc = src_fourcc;
	in_surf.modifier = src_layer->modifier;
	in_surf.width = (uint32_t)src_layer->width;
	in_surf.height = (uint32_t)src_layer->height;
	in_surf.stride = (uint32_t)src_layer->stride;
	in_surf.crop_x = src_layer->src_x >= 0 ? src_layer->src_x : 0;
	in_surf.crop_y = src_layer->src_y >= 0 ? src_layer->src_y : 0;
	in_surf.crop_w = (src_layer->src_w > 0) ? (int32_t)src_layer->src_w : src_layer->width;
	in_surf.crop_h = (src_layer->src_h > 0) ? (int32_t)src_layer->src_h : src_layer->height;
	in_surf.rotation = src_layer->rotation != 0u ? src_layer->rotation : DRM_MODE_ROTATE_0;
	in_surf.color_space = src_layer->color_space;
	in_surf.perf_level = (src_layer->width >= 1920 || dst_buf->width >= 1920) ? 2 : 1;
	in_surf.is_sec = 0u;

	memset(&job, 0, sizeof(job));
	job.inputs = &in_surf;
	job.input_count = 1u;
	job.output.dmabuf_fd = dst_buf->fd;
	job.output.drm_fourcc = dst_fourcc;
	job.output.modifier = dst_modifier;
	job.output.width = (uint32_t)dst_buf->width;
	job.output.height = (uint32_t)dst_buf->height;
	job.output.stride = (uint32_t)dst_buf->stride;
	job.output.crop_x = 0;
	job.output.crop_y = 0;
	job.output.crop_w = dst_buf->width;
	job.output.crop_h = dst_buf->height;
	job.output.rotation = DRM_MODE_ROTATE_0;
	job.output.color_space = src_layer->color_space;
	job.output.perf_level = in_surf.perf_level;
	job.output.is_sec = 0u;
	job.ddr_bandwidth_hint = DIJUN_VEU_MIN_DDR_BANDWIDTH;

	rc = dijun_veu_submit_2d(&v->veu_ctx, &job, out_res);
	if (rc == 0)
		v->veu_offload_hits++;
	else
		v->veu_offload_fallbacks++;
	return rc;
}

void dijun_vdi_set_dpu_offload_conf_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(v->dpu_offload_conf_override,
			sizeof(v->dpu_offload_conf_override), "%s", path);
	} else {
		v->dpu_offload_conf_override[0] = '\0';
	}
}

int dijun_vdi_reload_dpu_offload_conf(struct dijun_vdi *v, struct dijun_wb_engine *wb)
{
	const char *path;
	char buf[1024];
	int fd;
	ssize_t n;
	char *line;

	if (v == NULL)
		return -EINVAL;
	path = (v->dpu_offload_conf_override[0] == '/') ?
		v->dpu_offload_conf_override : DIJUN_DPU_OFFLOAD_CONF_PATH;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -ENOENT;
	n = read(fd, buf, sizeof(buf) - 1u);
	(void)close(fd);
	if (n <= 0)
		return -EIO;
	buf[(size_t)n] = '\0';
	line = buf;
	while (line != NULL && *line != '\0') {
		char *nl = strchr(line, '\n');
		char *eq;
		uint32_t parsed = 0u;

		if (nl != NULL)
			*nl = '\0';
		while (*line == ' ' || *line == '\t')
			line++;
		eq = strchr(line, '=');
		if (*line != '\0' && *line != '#' && eq != NULL) {
			*eq = '\0';
			if (parse_mi_disp_u32_line(eq + 1, &parsed) == 0 && parsed <= 1u) {
				if (strcmp(line, "wb_offload_enable") == 0 && wb != NULL)
					dijun_vdi_wb_set_enabled(wb, (int)parsed);
				else if (strcmp(line, "veu_offload_enable") == 0)
					dijun_veu_set_enabled(&v->veu_ctx, (int)parsed);
				else if (strcmp(line, "hist_sdr2hdr_enable") == 0)
					dijun_hist_sdr2hdr_set_enabled(&v->hist_sdr2hdr, (int)parsed);
				else if (strcmp(line, "adaptive_hdr_enable") == 0)
					dijun_adaptive_hdr_set_config(&v->hist_sdr2hdr, NULL, (int)parsed);
				else if (strcmp(line, "cb1_24_enable") == 0)
					dijun_cb1_bridge_set_enabled(&v->cb1_bridge, (int)parsed);
			}
		}
		line = (nl != NULL) ? (nl + 1) : NULL;
	}
	(void)dijun_vdi_sync_hist_hw_enable(v);
	(void)dijun_vdi_update_adaptive_hdr_state(v);
	return 0;
}

/* ---------- R4P10-S2 P1-21: thermal_scene.state v2 Display Policy Consumer ---------- */

static const char *thermal_scene_path_for(const struct dijun_vdi *v)
{
	if (v != NULL && v->thermal_scene_path_override[0] != '\0')
		return v->thermal_scene_path_override;
	return DIJUN_R4P10_THERMAL_SCENE_PATH;
}

void dijun_vdi_set_thermal_scene_path(struct dijun_vdi *v, const char *path)
{
	if (v == NULL)
		return;
	if (path != NULL && path[0] != '\0') {
		(void)snprintf(v->thermal_scene_path_override,
			sizeof(v->thermal_scene_path_override), "%s", path);
	} else {
		v->thermal_scene_path_override[0] = '\0';
	}
	v->thermal_last_poll_ms = 0ULL;
}

uint32_t dijun_vdi_thermal_clamp_level_pct(uint32_t level, uint32_t bl_cap_pct)
{
	uint32_t cap_level;

	if (level == 0u || bl_cap_pct == 0u || bl_cap_pct >= 100u)
		return level;
	if (bl_cap_pct < 20u)
		bl_cap_pct = 20u;
	cap_level = (uint32_t)(((uint64_t)DIJUN_BL_INPUT_MAX * (uint64_t)bl_cap_pct) / 100ULL);
	if (cap_level == 0u)
		cap_level = 1u;
	return level > cap_level ? cap_level : level;
}

uint32_t dijun_vdi_thermal_effective_bl_cap_pct(const struct dijun_vdi *v)
{
	/* Strict Priority Order:
	 *   1. OLED_BLANK / BRI=0 / OFF (handled upstream)
	 *   2. AOD (DOZE/DOZE_SUSPEND/aod_active) & FP_ANIM -> STRICTLY EXEMPT (100%)
	 *   3. Screen-ON thermal cap (when v2 valid & perf_hb_is_alive)
	 *   4. User brightness request */
	if (v == NULL || v->is_external || !v->powered_on ||
	    v->power_mode != DPU_POWER_MODE_ON || v->aod_active || v->fp_anim_active ||
	    !v->thermal_cap_active)
		return 100u;
	if (v->thermal_bl_cap_pct == 0u || v->thermal_bl_cap_pct >= 100u)
		return 100u;
	return v->thermal_bl_cap_pct < 20u ? 20u : v->thermal_bl_cap_pct;
}

uint32_t dijun_vdi_thermal_effective_hz_cap(const struct dijun_vdi *v)
{
	if (v == NULL || v->is_external || !v->powered_on ||
	    v->power_mode != DPU_POWER_MODE_ON || v->aod_active || v->fp_anim_active ||
	    !v->thermal_cap_active)
		return 0u;
	return v->thermal_hz_cap;
}

static uint64_t thermal_now_mono_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
	return (uint64_t)(uint32_t)dijun_sys_now_ms();
}

static int parse_u64_strict(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v;

	if (s == NULL || *s == '\0' || *s == '-' || out == NULL)
		return -EINVAL;
	errno = 0;
	v = strtoull(s, &end, 10);
	if (errno != 0 || end == s)
		return -EINVAL;
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
		end++;
	if (*end != '\0')
		return -EINVAL;
	*out = (uint64_t)v;
	return 0;
}

int dijun_vdi_refresh_thermal_scene_cap(struct dijun_vdi *v, uint64_t now_mono_ms)
{
	const char *path;
	char buf[2048];
	int fd;
	struct stat st;
	ssize_t n;
	uint32_t eff_bl_before;
	uint32_t eff_hz_before;
	uint32_t eff_bl_after;
	uint32_t eff_hz_after;
	uint32_t parsed_ver = 0u;
	uint64_t parsed_hb_ms = 0ULL;
	uint32_t parsed_ttl_ms = 0u;
	uint32_t parsed_bl_cap = 100u;
	uint32_t parsed_hz_cap = 0u;
	int have_ver = 0;
	int have_hb = 0;
	bool standby_or_aod;
	bool hb_alive = false;
	uint8_t new_active = 0u;
	uint32_t new_bl_cap = 100u;
	uint32_t new_hz_cap = 0u;

	if (v == NULL || v->is_external)
		return 0;
	if (now_mono_ms == 0ULL)
		now_mono_ms = thermal_now_mono_ms();
	v->thermal_last_poll_ms = now_mono_ms;

	eff_bl_before = dijun_vdi_thermal_effective_bl_cap_pct(v);
	eff_hz_before = dijun_vdi_thermal_effective_hz_cap(v);
	standby_or_aod = (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON || v->aod_active != 0u);

	path = thermal_scene_path_for(v);
	fd = (path != NULL && path[0] == '/') ?
		open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
	if (fd >= 0) {
		if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
		    st.st_size > 0 && st.st_size < (off_t)sizeof(buf)) {
			n = read(fd, buf, sizeof(buf) - 1u);
			if (n > 0) {
				char *p;

				buf[(size_t)n] = '\0';
				p = buf;
				while (*p != '\0') {
					char *nl = strchr(p, '\n');
					char *eq;

					if (nl != NULL)
						*nl = '\0';
					eq = strchr(p, '=');
					if (eq != NULL) {
						uint64_t val = 0ULL;

						*eq = '\0';
						if (parse_u64_strict(eq + 1, &val) == 0) {
							if (strcmp(p, DIJUN_R4P10_TS_KEY_SCHEMA_VERSION) == 0 ||
							    strcmp(p, "version") == 0) {
								parsed_ver = (uint32_t)val;
								have_ver = 1;
							} else if (strcmp(p, DIJUN_R4P10_TS_KEY_PERF_HB_MONO_MS) == 0) {
								parsed_hb_ms = val;
								have_hb = 1;
							} else if (strcmp(p, DIJUN_R4P10_TS_KEY_PERF_HB_TTL_MS) == 0) {
								parsed_ttl_ms = val > 0xFFFFFFFFULL ?
									0xFFFFFFFFu : (uint32_t)val;
							} else if (strcmp(p, "disp_bl_cap_pct") == 0) {
								parsed_bl_cap = val > 100ULL ? 100u : (uint32_t)val;
							} else if (strcmp(p, "disp_hz_cap") == 0) {
								parsed_hz_cap = val > 144ULL ? 0u : (uint32_t)val;
							}
						}
					}
					if (nl == NULL)
						break;
					p = nl + 1;
				}
			}
		}
		(void)close(fd);
	}

	if (have_ver && parsed_ver == DIJUN_R4P10_THERMAL_SCENE_SCHEMA_V2 && have_hb) {
		hb_alive = dijun_r4p10_perf_hb_is_alive(
			parsed_hb_ms, parsed_ttl_ms, standby_or_aod, now_mono_ms);
		v->thermal_last_hb_ms = parsed_hb_ms;
		v->thermal_last_ttl_ms = parsed_ttl_ms;
	}

	if (hb_alive) {
		new_active = 1u;
		new_bl_cap = (parsed_bl_cap == 0u || parsed_bl_cap >= 100u) ? 100u :
			(parsed_bl_cap < 20u ? 20u : parsed_bl_cap);
		new_hz_cap = (parsed_hz_cap == 0u) ? 0u :
			(parsed_hz_cap < 30u ? 60u : parsed_hz_cap);
	} else {
		if (v->thermal_cap_active != 0u)
			v->thermal_hb_expired_count++;
		new_active = 0u;
		new_bl_cap = 100u;
		new_hz_cap = 0u;
	}

	v->thermal_cap_active = new_active;
	v->thermal_bl_cap_pct = new_bl_cap;
	v->thermal_hz_cap = new_hz_cap;

	eff_bl_after = dijun_vdi_thermal_effective_bl_cap_pct(v);
	eff_hz_after = dijun_vdi_thermal_effective_hz_cap(v);

	/* Re-apply display caps/restores only in Screen-ON non-AOD non-FP non-early-pre-on state */
	if (v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
	    !v->aod_active && !v->fp_anim_active && !v->early_pre_on_active) {
		if (eff_bl_after != eff_bl_before && v->cur_backlight_known &&
		    v->cur_backlight_level > 0u && !is_oled_blank_locked()) {
			(void)dijun_vdi_backlight_set_for_vdi(v, v->cur_backlight_level);
		}
		if (eff_hz_after != eff_hz_before && v->init_state > 0 && v->mode_count > 0u) {
			uint32_t cur_hz = v->hw_mode < v->mode_count ?
				dijun_vdi_sanitize_refresh_hz(v, v->modes[v->hw_mode].refresh) : 120u;
			if (eff_hz_after > 0u && cur_hz > eff_hz_after) {
				uint32_t base_id = v->thermal_unclamped_mode_valid &&
					v->thermal_unclamped_mode_id < v->mode_count ?
					v->thermal_unclamped_mode_id : v->hw_mode;
				(void)dijun_vdi_set_mode(v, base_id);
			} else if (v->thermal_unclamped_mode_valid &&
				   v->thermal_unclamped_mode_id < v->mode_count) {
				uint32_t want_id = v->thermal_unclamped_mode_id;
				uint32_t want_hz = dijun_vdi_sanitize_refresh_hz(
					v, v->modes[want_id].refresh);
				if ((eff_hz_after == 0u || want_hz <= eff_hz_after) &&
				    want_id != v->selected_mode) {
					(void)dijun_vdi_set_mode(v, want_id);
				}
			}
		}
	}
	return new_active ? 1 : 0;
}

/* ---------- OLED 安全分段背光 (BYOF / 通用分段背光 LUT) ---------- */

#include "dijun_drm_o2s_bl_lut.h"

static const char *const k_backlight_roots[] = {
	"/sys/class/backlight/panel0-backlight",
	"/sys/class/backlight/backlight",
};

uint32_t dijun_vdi_backlight_map_to_hw(uint32_t level, uint32_t hw_max)
{
	uint32_t normal_min;
	uint32_t normal_max;
	uint32_t hbm_min;

	if (level == 0u || hw_max == 0u)
		return 0u;
	if (hw_max > DIJUN_BL_AUTO_MAX)
		hw_max = DIJUN_BL_AUTO_MAX;
	if (level > DIJUN_BL_INPUT_MAX)
		level = DIJUN_BL_INPUT_MAX;
	normal_min = hw_max >= DIJUN_BL_NORMAL_MIN ? DIJUN_BL_NORMAL_MIN : 1u;
	normal_max = hw_max >= DIJUN_BL_NORMAL_MAX ? DIJUN_BL_NORMAL_MAX : hw_max;
	if (level <= DIJUN_BL_NORMAL_INPUT_MAX) {
		uint64_t num;
		uint64_t den;
		uint32_t target_mnit;
		uint32_t dbv;

		if (level == 1u)
			return normal_min;
		if (level == DIJUN_BL_NORMAL_INPUT_MAX)
			return normal_max;
		num = (uint64_t)(level - 1u) *
			(uint64_t)(DIJUN_O2S_BL_NORM_MAX_MNIT - DIJUN_O2S_BL_MIN_NIT_MNIT);
		den = (uint64_t)(DIJUN_BL_NORMAL_INPUT_MAX - 1u);
		target_mnit = DIJUN_O2S_BL_MIN_NIT_MNIT + (uint32_t)((num + den / 2u) / den);
		dbv = dijun_o2s_nit_to_dbv(target_mnit);
		if (dbv < DIJUN_BL_NORMAL_MIN)
			dbv = DIJUN_BL_NORMAL_MIN;
		if (dbv > DIJUN_BL_NORMAL_MAX)
			dbv = DIJUN_BL_NORMAL_MAX;
		if (normal_min == DIJUN_BL_NORMAL_MIN && normal_max == DIJUN_BL_NORMAL_MAX)
			return dbv;
		{
			uint64_t snum = (uint64_t)(dbv - DIJUN_BL_NORMAL_MIN) *
				(uint64_t)(normal_max - normal_min);
			uint64_t sden = (uint64_t)(DIJUN_BL_NORMAL_MAX - DIJUN_BL_NORMAL_MIN);

			return normal_min + (uint32_t)((snum + sden / 2u) / sden);
		}
	}
	if (hw_max <= normal_max)
		return hw_max;
	hbm_min = hw_max >= DIJUN_BL_HBM_MIN ? DIJUN_BL_HBM_MIN : (normal_max + 1u);
	if (level == DIJUN_BL_NORMAL_INPUT_MAX + 1u)
		return hbm_min;
	if (level == DIJUN_BL_INPUT_MAX)
		return hw_max;
	{
		uint32_t max_mnit = dijun_o2s_dbv_to_nit(hw_max);
		uint64_t num;
		uint64_t den = (uint64_t)(DIJUN_BL_INPUT_MAX - (DIJUN_BL_NORMAL_INPUT_MAX + 1u));
		uint32_t target_mnit;
		uint32_t dbv;

		if (max_mnit <= DIJUN_O2S_BL_HBM_MIN_MNIT)
			return hbm_min;
		num = (uint64_t)(level - (DIJUN_BL_NORMAL_INPUT_MAX + 1u)) *
			(uint64_t)(max_mnit - DIJUN_O2S_BL_HBM_MIN_MNIT);
		target_mnit = DIJUN_O2S_BL_HBM_MIN_MNIT + (uint32_t)((num + den / 2u) / den);
		dbv = dijun_o2s_nit_to_dbv(target_mnit);
		if (dbv < hbm_min)
			dbv = hbm_min;
		if (dbv > hw_max)
			dbv = hw_max;
		return dbv;
	}
}

uint32_t dijun_vdi_backlight_map_from_hw(uint32_t hw, uint32_t hw_max)
{
	uint32_t normal_min;
	uint32_t normal_max;
	uint32_t hbm_min;

	if (hw == 0u || hw_max == 0u)
		return 0u;
	if (hw_max > DIJUN_BL_AUTO_MAX)
		hw_max = DIJUN_BL_AUTO_MAX;
	normal_min = hw_max >= DIJUN_BL_NORMAL_MIN ? DIJUN_BL_NORMAL_MIN : 1u;
	normal_max = hw_max >= DIJUN_BL_NORMAL_MAX ? DIJUN_BL_NORMAL_MAX : hw_max;
	if (hw <= normal_min)
		return 1u;
	if (hw <= normal_max) {
		uint32_t dbv_eff = hw;
		uint32_t nit_mnit;
		uint64_t num;
		uint64_t den = (uint64_t)(DIJUN_O2S_BL_NORM_MAX_MNIT - DIJUN_O2S_BL_MIN_NIT_MNIT);
		uint32_t lvl;

		if (hw == normal_max)
			return DIJUN_BL_NORMAL_INPUT_MAX;
		if (normal_min != DIJUN_BL_NORMAL_MIN || normal_max != DIJUN_BL_NORMAL_MAX) {
			uint64_t snum = (uint64_t)(hw - normal_min) *
				(uint64_t)(DIJUN_BL_NORMAL_MAX - DIJUN_BL_NORMAL_MIN);
			uint64_t sden = (uint64_t)(normal_max - normal_min);

			dbv_eff = (sden == 0u) ? DIJUN_BL_NORMAL_MAX :
				(DIJUN_BL_NORMAL_MIN + (uint32_t)((snum + sden / 2u) / sden));
		}
		nit_mnit = dijun_o2s_dbv_to_nit(dbv_eff);
		if (nit_mnit <= DIJUN_O2S_BL_MIN_NIT_MNIT)
			return 1u;
		if (nit_mnit >= DIJUN_O2S_BL_NORM_MAX_MNIT)
			return DIJUN_BL_NORMAL_INPUT_MAX;
		num = (uint64_t)(nit_mnit - DIJUN_O2S_BL_MIN_NIT_MNIT) *
			(uint64_t)(DIJUN_BL_NORMAL_INPUT_MAX - 1u);
		lvl = 1u + (uint32_t)((num + den / 2u) / den);
		if (lvl > DIJUN_BL_NORMAL_INPUT_MAX)
			lvl = DIJUN_BL_NORMAL_INPUT_MAX;
		return lvl;
	}
	if (hw >= hw_max)
		return DIJUN_BL_INPUT_MAX;
	hbm_min = hw_max >= DIJUN_BL_HBM_MIN ? DIJUN_BL_HBM_MIN : (normal_max + 1u);
	if (hw <= hbm_min)
		return DIJUN_BL_NORMAL_INPUT_MAX + 1u;
	{
		uint32_t max_mnit = dijun_o2s_dbv_to_nit(hw_max);
		uint32_t nit_mnit = dijun_o2s_dbv_to_nit(hw);
		uint64_t num;
		uint64_t den;
		uint32_t lvl;

		if (max_mnit <= DIJUN_O2S_BL_HBM_MIN_MNIT || nit_mnit <= DIJUN_O2S_BL_HBM_MIN_MNIT)
			return DIJUN_BL_NORMAL_INPUT_MAX + 1u;
		if (nit_mnit >= max_mnit)
			return DIJUN_BL_INPUT_MAX;
		den = (uint64_t)(max_mnit - DIJUN_O2S_BL_HBM_MIN_MNIT);
		num = (uint64_t)(nit_mnit - DIJUN_O2S_BL_HBM_MIN_MNIT) *
			(uint64_t)(DIJUN_BL_INPUT_MAX - (DIJUN_BL_NORMAL_INPUT_MAX + 1u));
		lvl = (DIJUN_BL_NORMAL_INPUT_MAX + 1u) + (uint32_t)((num + den / 2u) / den);
		if (lvl > DIJUN_BL_INPUT_MAX)
			lvl = DIJUN_BL_INPUT_MAX;
		return lvl;
	}
}

static int read_uint_file(const char *path, uint32_t *value)
{
	char buffer[32];
	long n;
	int fd;
	char *end = NULL;
	unsigned long parsed;

	fd = dijun_sys_open_ro(path);
	if (fd < 0)
		return -errno;
	n = dijun_read_conf_full(fd, buffer, sizeof(buffer), "sysfs_uint", NULL);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return -EIO;
	parsed = strtoul(buffer, &end, 10);
	if (end == buffer)
		return -EINVAL;
	*value = (uint32_t)parsed;
	return 0;
}

static int find_backlight(char *root, size_t size)
{
	size_t i;

	for (i = 0; i < sizeof(k_backlight_roots) / sizeof(k_backlight_roots[0]); i++) {
		char probe[128];

		(void)snprintf(probe, sizeof(probe), "%s/max_brightness", k_backlight_roots[i]);
		if (dijun_sys_access(probe, R_OK) == 0) {
			(void)snprintf(root, size, "%s", k_backlight_roots[i]);
			return 0;
		}
	}
	return -ENOENT;
}

int dijun_vdi_backlight_get(uint32_t *level)
{
	char root[96];
	char path[128];
	uint32_t max = 0;
	uint32_t current = 0;
	int rc;

	if (level == NULL)
		return -EINVAL;
	rc = find_backlight(root, sizeof(root));
	if (rc != 0)
		return rc;
	(void)snprintf(path, sizeof(path), "%s/max_brightness", root);
	rc = read_uint_file(path, &max);
	if (rc != 0 || max == 0)
		return rc != 0 ? rc : -EINVAL;
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	rc = read_uint_file(path, &current);
	if (rc != 0)
		return rc;
	*level = dijun_vdi_backlight_map_from_hw(current, max);
	return 0;
}

int dijun_vdi_backlight_set(uint32_t level)
{
	char root[96];
	char path[128];
	char buffer[32];
	uint32_t max = 0;
	uint32_t scaled;
	int rc;
	int fd;
	int n;
	int err = 0;

	if (level > DIJUN_BL_INPUT_MAX)
		return -EINVAL;
	if (find_backlight(root, sizeof(root)) != 0)
		return -ENOENT;
	(void)snprintf(path, sizeof(path), "%s/max_brightness", root);
	rc = read_uint_file(path, &max);
	if (rc != 0 || max == 0)
		return rc != 0 ? rc : -EINVAL;
	scaled = dijun_vdi_backlight_map_to_hw(level, max);
	scaled = dijun_vdi_clamp_nonblank_hw_bl(NULL, scaled, max, level == 0u ? 1 : 0);
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	fd = dijun_sys_open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	n = (int)snprintf(buffer, sizeof(buffer), "%u\n", scaled);
	if (dijun_sys_write(fd, buffer, (size_t)n) != n)
		err = errno;
	(void)dijun_sys_close(fd);
	if (err != 0)
		return -err;
	{
		static uint32_t bl_log_count = 0;
		static int bl_last_nonzero = -1;
		int cur_nonzero = scaled > 0u ? 1 : 0;

		if (bl_log_count < DIJUN_VDI_FRAME_LOG_BURST || cur_nonzero != bl_last_nonzero) {
			bl_log_count++;
			bl_last_nonzero = cur_nonzero;
			vdi_log("backlight level=%u hw=%u max=%u", level, scaled, max);
		}
	}
	return 0;
}

/*
 * Alpha R4-B1 (P0-1): Lock-decoupled non-zero backlight writer (never touches struct dijun_vdi
 * or static mutable globals, safe to run outside state.lock concurrently with Commit()).
 * Strictly rejects level == 0 so BRI==0 ALWAYS traverses the synchronous OLED barrier.
 */
int dijun_vdi_backlight_write_nonzero_standalone(uint32_t level,
	int *io_hbm_enabled, uint32_t *out_hw)
{
	char root[96];
	char path[128];
	char buffer[32];
	uint32_t max = 0u;
	uint32_t scaled;
	int rc;
	int fd;
	int n;
	int err = 0;

	if (out_hw != NULL)
		*out_hw = 0u;
	if (level == 0u || level > DIJUN_BL_INPUT_MAX)
		return -EINVAL;
	if (find_backlight(root, sizeof(root)) != 0)
		return -ENOENT;
	(void)snprintf(path, sizeof(path), "%s/max_brightness", root);
	rc = read_uint_file(path, &max);
	if (rc != 0 || max == 0u)
		return rc != 0 ? rc : -EINVAL;
	scaled = dijun_vdi_backlight_map_to_hw(level, max);
	scaled = dijun_vdi_clamp_nonblank_hw_bl(NULL, scaled, max, 0);
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	fd = dijun_sys_open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	n = (int)snprintf(buffer, sizeof(buffer), "%u\n", scaled);
	if (dijun_sys_write(fd, buffer, (size_t)n) != n)
		err = errno != 0 ? errno : EIO;
	(void)dijun_sys_close(fd);
	if (err != 0)
		return -err;
	if (io_hbm_enabled != NULL) {
		int want_hbm = scaled > DIJUN_BL_NORMAL_MAX ? 1 : 0;

		if (want_hbm != *io_hbm_enabled) {
			if (write_mi_disp_param_u32(NULL, DIJUN_MI_DISP_PARAM_HBM,
				want_hbm ? 1u : 0u) == 0)
				*io_hbm_enabled = want_hbm;
		}
	}
	if (out_hw != NULL)
		*out_hw = scaled;
	return 0;
}

uint32_t dijun_vdi_aod_clamp_backlight_level(const struct dijun_vdi *v, uint32_t level)
{
	if (v == NULL)
		return level;
	if (v->power_mode == DPU_POWER_MODE_DOZE ||
	    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
		if (!v->aod_enabled || v->aod_timed_out)
			return 0u;
		if (level > DIJUN_AOD_MAX_HDI_BL)
			return DIJUN_AOD_MAX_HDI_BL;
	}
	return level;
}

uint32_t dijun_vdi_aod_clamp_hw_backlight(const struct dijun_vdi *v, uint32_t hw, uint32_t hw_max)
{
	uint32_t cap;

	if (v == NULL)
		return hw;
	if (v->power_mode == DPU_POWER_MODE_DOZE ||
	    v->power_mode == DPU_POWER_MODE_DOZE_SUSPEND) {
		if (!v->aod_enabled || v->aod_timed_out)
			return 0u;
		cap = aod_compute_hw_cap(hw_max, v->aod_max_hw_bl);
		if (hw > cap)
			return cap;
	}
	return hw;
}

static int read_oobe_status_file_done(const char *path)
{
	struct stat st;
	char buf[2048];
	int fd;
	ssize_t n;
	char *line;

	if (path == NULL || path[0] != '/')
		return -1;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0 || st.st_size >= (off_t)sizeof(buf)) {
		(void)close(fd);
		return -1;
	}
	n = read(fd, buf, (size_t)st.st_size);
	(void)close(fd);
	if (n <= 0)
		return -1;
	buf[(size_t)n] = '\0';
	line = buf;
	while (line != NULL && *line != '\0') {
		char *nl = strchr(line, '\n');
		if (nl != NULL)
			*nl = '\0';
		while (*line == ' ' || *line == '\t')
			line++;
		if (strncmp(line, "oobe_done_in_db=", 16) == 0) {
			const char *p = line + 16;
			while (*p == ' ' || *p == '\t')
				p++;
			if (p[0] == '1')
				return 1;
			if (p[0] == '0')
				return 0;
		}
		line = (nl != NULL) ? (nl + 1) : NULL;
	}
	return -1;
}

/*
 * Read authoritative HMOS 7.0 OOBE completion status written atomically by
 * dijun_oobe_prefs_sync (/data/vendor/dijun/oobe_prefs_sync.status) and
 * dijun_oobe_datashare_guard (/data/vendor/dijun/oobe_datashare_guard.status),
 * both SELinux u:object_r:dijun_sidecar_data_file:s0 readable by composer_host_40.
 * Returns: 1 => oobe_done_in_db=1 (done), 0 => oobe_done_in_db=0 (in OOBE), -1 => absent/unknown.
 */
static int read_oobe_prefs_sync_done(const struct dijun_vdi *v)
{
	const char *primary_path;
	char guard_path[256];
	int rc_primary;
	int rc_guard = -1;

	primary_path = (v != NULL && v->oobe_status_path_override[0] == '/') ?
		v->oobe_status_path_override :
		DIJUN_OOBE_STATUS_PATH_DEFAULT;
	rc_primary = read_oobe_status_file_done(primary_path);
	if (rc_primary == 1)
		return 1;

	guard_path[0] = '\0';
	if (v != NULL && v->oobe_status_path_override[0] == '/') {
		const char *slash = strrchr(v->oobe_status_path_override, '/');
		if (slash != NULL &&
		    strcmp(slash + 1, "oobe_datashare_guard.status") != 0) {
			size_t dir_len = (size_t)(slash - v->oobe_status_path_override);
			if (dir_len > 0u && dir_len + 30u < sizeof(guard_path)) {
				(void)snprintf(guard_path, sizeof(guard_path),
					"%.*s/oobe_datashare_guard.status",
					(int)dir_len, v->oobe_status_path_override);
			}
		}
	} else {
		(void)snprintf(guard_path, sizeof(guard_path),
			"/data/vendor/dijun/oobe_datashare_guard.status");
	}
	if (guard_path[0] == '/')
		rc_guard = read_oobe_status_file_done(guard_path);
	if (rc_guard == 1)
		return 1;
	if (rc_primary == 0 || rc_guard == 0)
		return 0;
	return -1;
}

/*
 * Detect whether real HMOS 7.0 early boot / OOBE (com.huawei.hmos.hwstartupguide)
 * transition is still active.
 * Verified on live b000027 & b000028-r2 hilog/boot_dmesg:
 *   - bootevent.boot.completed=true fires BEFORE OOBE wizard or desktop finishes;
 *   - Closing the guard on bootevent.boot.completed=true alone caused transient
 *     level=0 dark flashes during OOBE.
 * Guard stays active until OOBE is genuinely done (oobe_done_in_db=1 in either
 * status file, or HMOS 7.0 OOBE completion params latch, or bootevent.launcher.ready=true
 * confirms desktop handoff after bootanimation completes).
 */
/* Monotonic safety ceiling for OOBE anti-flicker guard (180s): prevents permanent
 * level=0 / bright-screen deadlock if status files are missing/stuck at 0 and
 * bootevent.launcher.ready never flips to true. */
#define DIJUN_OOBE_GUARD_TIMEOUT_MS_DEFAULT 180000ULL

static int oobe_guard_has_timed_out(struct dijun_vdi *v)
{
	uint64_t now_ms;
	uint64_t limit_ms;

	if (v == NULL)
		return 0;
	now_ms = wake_gate_now_ms();
	if (now_ms == 0ULL)
		now_ms = 1ULL;
	if (v->oobe_guard_start_ms == 0ULL) {
		v->oobe_guard_start_ms = now_ms;
		return 0;
	}
	limit_ms = (v->oobe_guard_timeout_ms > 0ULL) ?
		v->oobe_guard_timeout_ms : DIJUN_OOBE_GUARD_TIMEOUT_MS_DEFAULT;
	if (now_ms >= v->oobe_guard_start_ms &&
	    (now_ms - v->oobe_guard_start_ms) >= limit_ms) {
		v->oobe_window_closed = 1u;
		vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 250u,
			"oobe-guard-timeout elapsed_ms=%llu limit_ms=%llu -> closed",
			(unsigned long long)(now_ms - v->oobe_guard_start_ms),
			(unsigned long long)limit_ms);
		return 1;
	}
	return 0;
}

static int dijun_vdi_is_oobe_guard_active(struct dijun_vdi *v)
{
	char val[32];
	int db_done;
	int rc;

	if (v == NULL || v->is_external || v->oobe_window_closed)
		return 0;

	/* 1. Authoritative settingsdata.db OOBE mirror files (readable by composer_host_40) */
	db_done = read_oobe_prefs_sync_done(v);
	if (db_done == 1) {
		v->oobe_window_closed = 1u;
		return 0;
	}
	if (db_done == 0)
		return oobe_guard_has_timed_out(v) ? 0 : 1;

	/* 2. Real HMOS 7.0 OOBE completion parameters (verified in .130 baseline & b000027 hilog) */
	memset(val, 0, sizeof(val));
	rc = dijun_sys_get_param("persist.edc.after_oobe_customization_status", "",
		val, (uint32_t)sizeof(val));
	if (rc > 0) {
		if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0 ||
		    strcmp(val, "running") == 0)
			return oobe_guard_has_timed_out(v) ? 0 : 1;
		if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0 ||
		    strcmp(val, "done") == 0 || strcmp(val, "completed") == 0) {
			v->oobe_window_closed = 1u;
			return 0;
		}
	}

	memset(val, 0, sizeof(val));
	rc = dijun_sys_get_param("persist.systemui.virtualTouchPadOobeStatus", "",
		val, (uint32_t)sizeof(val));
	if (rc > 0) {
		if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0)
			return oobe_guard_has_timed_out(v) ? 0 : 1;
		if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0) {
			v->oobe_window_closed = 1u;
			return 0;
		}
	}

	/* 3. Early bootanimation / desktop launcher handoff gate (never close on boot.completed alone;
	 *    bounded by CLOCK_MONOTONIC ceiling DIJUN_OOBE_GUARD_TIMEOUT_MS_DEFAULT) */
	memset(val, 0, sizeof(val));
	rc = dijun_sys_get_param("bootevent.bootanimation.finished", "",
		val, (uint32_t)sizeof(val));
	if (rc > 0 && (strcmp(val, "0") == 0 || strcmp(val, "false") == 0))
		return oobe_guard_has_timed_out(v) ? 0 : 1;

	memset(val, 0, sizeof(val));
	rc = dijun_sys_get_param("bootevent.launcher.ready", "",
		val, (uint32_t)sizeof(val));
	if (rc > 0) {
		if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0)
			return oobe_guard_has_timed_out(v) ? 0 : 1;
		if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0) {
			v->oobe_window_closed = 1u;
			return 0;
		}
	}

	memset(val, 0, sizeof(val));
	rc = dijun_sys_get_param("bootevent.boot.completed", "", val, (uint32_t)sizeof(val));
	if (rc > 0) {
		/* boot.completed without launcher.ready or OOBE completion means OOBE/handoff is still active */
		if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0 ||
		    strcmp(val, "1") == 0 || strcmp(val, "true") == 0)
			return oobe_guard_has_timed_out(v) ? 0 : 1;
	}
	return 0;
}

int dijun_vdi_backlight_set_for_vdi(struct dijun_vdi *v, uint32_t level)
{
	char root[96];
	char path[128];
	char buffer[32];
	uint32_t max = 0;
	uint32_t effective_level;
	uint32_t scaled;
	int rc;
	int fd;
	int n;
	int err = 0;

	if (level > DIJUN_BL_INPUT_MAX)
		return -EINVAL;
	if (v != NULL && v->is_external)
		return 0;
	if (v != NULL && !v->is_external &&
	    ((!v->powered_on && v->power_mode == DPU_POWER_MODE_OFF) ||
	     v->early_pre_on_active != 0u)) {
		if (level > 0u) {
			v->cur_backlight_level = level;
			v->cur_backlight_known = 1;
			v->pending_backlight_restore = 1;
			return 0;
		}
		v->cur_backlight_level = 0u;
		v->cur_backlight_known = 1;
		v->pending_backlight_restore = 0;
		v->last_hw_bl_dbv = 0u;
		sync_mi_disp_peak_hdr(v, 1);
		sync_mi_disp_hbm(v, 0u, 1);
		sync_mi_disp_ctrl_all(v, 0u, 1);
		if (v->phase_b_active)
			(void)dijun_vdi_phaseb_restore_normal(v, 0, "bri-zero");
		{
			uint32_t hw_bl = 0u;

			if (read_hw_backlight_raw(&hw_bl) == 0 && hw_bl == 0u)
				return 0;
		}
	}
	if (v != NULL && !v->is_external && level == 0u && v->powered_on &&
	    v->power_mode == DPU_POWER_MODE_ON && !is_oled_blank_locked() &&
	    !v->early_pre_on_active) {
		int oobe_guard = dijun_vdi_is_oobe_guard_active(v);

		if (v->has_pending_mode || v->deferred_modeset_pending != 0u || oobe_guard) {
			uint32_t hw_max = DIJUN_BL_AUTO_MAX;
			uint32_t keep_hw = 0u;
			uint32_t safe_hw;

			if (find_backlight(root, sizeof(root)) == 0) {
				uint32_t probed_max = 0u;
				(void)snprintf(path, sizeof(path), "%s/max_brightness", root);
				if (read_uint_file(path, &probed_max) == 0 && probed_max > 0u)
					hw_max = probed_max;
			}
			/* b000029 T4: Preserve current active brightness instead of clamping down
			 * to DBV=15 (which caused a visible brief dark flash during OOBE). */
			if (v->last_hw_bl_dbv > 0u) {
				keep_hw = v->last_hw_bl_dbv;
			} else {
				uint32_t probed_cur = 0u;
				if (read_hw_backlight_raw(&probed_cur) == 0 && probed_cur > 0u)
					keep_hw = probed_cur;
				else if (v->cur_backlight_known && v->cur_backlight_level > 0u)
					keep_hw = (uint32_t)(((uint64_t)v->cur_backlight_level *
						(uint64_t)hw_max + (DIJUN_BL_INPUT_MAX / 2u)) /
						DIJUN_BL_INPUT_MAX);
			}
			safe_hw = dijun_vdi_clamp_nonblank_hw_bl(v, keep_hw, hw_max, 0);
			rc = write_hw_backlight(safe_hw);
			if (rc == 0) {
				v->last_hw_bl_dbv = safe_hw;
				v->nonblank_bl_clamp_hits++;
				vdi_hilog_mirror(DIJUN_HILOG_SLOT_COLOR, 5, 250u,
					"nonblank-bl-preserve reason=%s req=0 keep=%u hw=%u max=%u",
					oobe_guard ? "oobe-transient" : "modeset-transient",
					keep_hw, safe_hw, hw_max);
			}
			return rc;
		}
	}
	if (v != NULL && level == 0u) {
		v->cur_backlight_level = 0u;
		v->cur_backlight_known = 1;
		v->pending_backlight_restore = 0;
		v->pre_on_bl_fallback_applied = v->pre_on_active ? 2u : 0u;
		v->wake_bl_gate_armed = 0u;
		v->wake_bl_gate_commits_left = 0u;
		v->wake_bl_gate_deadline_ms = 0ULL;
		v->bootanim_window_closed = 1;
		v->bootanim_clamped_user_bl = 0;
		if (!v->is_external) {
			v->last_hw_bl_dbv = 0u;
			sync_mi_disp_peak_hdr(v, 1);
			sync_mi_disp_hbm(v, 0u, 1);
			sync_mi_disp_ctrl_all(v, 0u, 1);
			if (v->phase_b_active)
				(void)dijun_vdi_phaseb_restore_normal(v, 0, "bri-zero");
		}
	}
	if (v == NULL || (v->power_mode != DPU_POWER_MODE_DOZE &&
	    v->power_mode != DPU_POWER_MODE_DOZE_SUSPEND)) {
		if (v != NULL && !v->is_external && level > 0u && v->wake_bl_gate_armed) {
			uint64_t now_ms = wake_gate_now_ms();

			if (now_ms < v->wake_bl_gate_deadline_ms) {
				v->cur_backlight_level = level;
				v->cur_backlight_known = 1;
				v->pending_backlight_restore = 1;
				if (v->pre_on_active)
					v->pre_on_bl_fallback_applied = 2u;
				vdi_log("wake-bl-gate defer level=%u commits_left=%u rem_ms=%llu",
					level, (unsigned)v->wake_bl_gate_commits_left,
					(unsigned long long)(v->wake_bl_gate_deadline_ms - now_ms));
				return 0;
			}
			v->wake_bl_gate_armed = 0u;
			v->wake_bl_gate_commits_left = 0u;
			v->wake_bl_gate_deadline_ms = 0ULL;
			vdi_log("wake-bl-gate release reason=set-bl-timeout level=%u", level);
		}
		if (v != NULL && !v->is_external && level > 0u &&
		    !v->bootanim_window_closed && !is_oled_blank_locked()) {
			int ba_started = 0;
			int ba_finished = 0;

			if (dijun_sys_bootanim_window_state(&ba_started, &ba_finished) == 0) {
				uint64_t now_ms = (uint64_t)(uint32_t)dijun_sys_now_ms();

				if (ba_finished || (v->bootanim_window_started &&
				    now_ms >= v->bootanim_window_start_ms + DIJUN_BOOTANIM_MAX_WINDOW_MS)) {
					v->bootanim_window_closed = 1;
					v->bootanim_clamped_user_bl = 0;
					/* Keep non-blanking DBV>=15 floor active through OOBE transition */
					if (dijun_vdi_is_oobe_guard_active(v) &&
					    v->nonblank_bl_floor_hw < DIJUN_BL_NORMAL_MIN)
						v->nonblank_bl_floor_hw = DIJUN_BL_NORMAL_MIN;
				} else if (ba_started) {
					uint32_t hw_max = 0u;
					char bl_root[96];
					char bl_max_path[128];

					if (!v->bootanim_window_started) {
						v->bootanim_window_started = 1;
						v->bootanim_window_start_ms = now_ms;
					}
					if (find_backlight(bl_root, sizeof(bl_root)) == 0) {
						(void)snprintf(bl_max_path, sizeof(bl_max_path),
							"%s/max_brightness", bl_root);
						if (read_uint_file(bl_max_path, &hw_max) == 0 && hw_max > 0u) {
							uint32_t mapped_hw = dijun_vdi_backlight_map_to_hw(level, hw_max);

							if (mapped_hw < DIJUN_BOOTANIM_MIN_HW_BL) {
								rc = write_hw_backlight(DIJUN_COLDBOOT_STARTUP_HW_BL);
								if (rc == 0) {
									v->cur_backlight_level = level;
									v->cur_backlight_known = 1;
									v->pending_backlight_restore = 0;
									v->bootanim_clamped_user_bl = 1;
									v->coldboot_bl_applied = 1;
									v->bootanim_last_check_ms = now_ms;
									sync_mi_disp_peak_hdr(v, 0);
									dijun_vdi_phaseb_note_activity(v);
									vdi_log("bootanim-bl-guard clamp-dim req_level=%u req_hw=%u floor_hw=%u",
										level, mapped_hw, DIJUN_COLDBOOT_STARTUP_HW_BL);
									return 0;
								}
							} else {
								v->bootanim_clamped_user_bl = 0;
							}
						}
					}
				}
			}
		}
		{
			uint32_t bl_cap_pct = (v != NULL && level > 0u) ?
				dijun_vdi_thermal_effective_bl_cap_pct(v) : 100u;
			uint32_t out_level = dijun_vdi_thermal_clamp_level_pct(level, bl_cap_pct);

			if (v != NULL && out_level < level)
				v->thermal_bl_clamp_count++;
			if (v != NULL && out_level > 0u) {
				uint32_t raw_hw = dijun_vdi_backlight_map_to_hw(out_level, DIJUN_BL_AUTO_MAX);
				uint32_t clamped_hw = dijun_vdi_clamp_nonblank_hw_bl(v, raw_hw,
					DIJUN_BL_AUTO_MAX, 0);
				if (clamped_hw > raw_hw) {
					out_level = dijun_vdi_backlight_map_from_hw(clamped_hw,
						DIJUN_BL_AUTO_MAX);
					v->nonblank_bl_clamp_hits++;
				}
			}
			rc = dijun_vdi_backlight_set(out_level);
		}
		if (rc == 0 && v != NULL && level > 0u) {
			v->cur_backlight_level = level;
			v->cur_backlight_known = 1;
			v->pending_backlight_restore = 0;
			v->pre_on_bl_fallback_applied = v->pre_on_active ? 2u : 0u;
			if (!v->is_external) {
				uint32_t hw_now = 0u;
				int hw_ok = (read_hw_backlight_raw(&hw_now) == 0);
				uint32_t min_bl = v->phase_b_min_bl_threshold >= DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD ?
					v->phase_b_min_bl_threshold : DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD;

				sync_mi_disp_peak_hdr(v, 0);
				if (hw_ok) {
					dijun_vdi_sync_mi_disp_after_backlight(v, hw_now);
					sync_mi_disp_hbm(v, hw_now, 0);
				}
				if (v->phase_b_active && (!hw_ok || hw_now < min_bl)) {
					v->phase_b_low_bl_blocks++;
					(void)dijun_vdi_phaseb_restore_normal(v, 0, "bri-below-411");
				}
				dijun_vdi_phaseb_note_activity(v);
			}
		}
		return rc;
	}

	(void)dijun_vdi_aod_is_enabled(v);
	/*
	 * AOD-BUG-02 & AOD-BUG-04 fix: While hardware AOD is active in DOZE or
	 * DOZE_SUSPEND, brightness is owned 100% by mi_disp doze_brightness (LBM=2 / HBM=1).
	 * NEVER write panel0-backlight/brightness (neither level==0 from HarmonyOS
	 * DisplayPowerMgr nor clamped 327), and NEVER reset doze_brightness=0!
	 */
	if (!v->is_external && v->aod_enabled && !v->aod_timed_out && !v->aod_pocket_occluded) {
		v->cur_backlight_level = level;
		v->cur_backlight_known = 1;
		v->pending_backlight_restore = (level > 0u) ? 1 : 0;
		sync_mi_disp_peak_hdr(v, 1);
		sync_mi_disp_hbm(v, 0u, 1);
		sync_mi_disp_ctrl_all(v, 0u, 1);
		return 0;
	}
	effective_level = dijun_vdi_aod_clamp_backlight_level(v, level);
	if (!v->is_external)
		(void)write_mi_doze_brightness(v, DIJUN_DOZE_BL_NORMAL);
	if (find_backlight(root, sizeof(root)) != 0)
		return -ENOENT;
	(void)snprintf(path, sizeof(path), "%s/max_brightness", root);
	rc = read_uint_file(path, &max);
	if (rc != 0 || max == 0)
		return rc != 0 ? rc : -EINVAL;
	scaled = dijun_vdi_backlight_map_to_hw(effective_level, max);
	scaled = dijun_vdi_aod_clamp_hw_backlight(v, scaled, max);
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	fd = dijun_sys_open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	n = (int)snprintf(buffer, sizeof(buffer), "%u\n", scaled);
	if (dijun_sys_write(fd, buffer, (size_t)n) != n)
		err = errno;
	(void)dijun_sys_close(fd);
	if (err != 0)
		return -err;
	vdi_log("aod-backlight req=%u eff=%u hw=%u max=%u aod_en=%u doze_bl=%u",
		level, effective_level, scaled, max, v->aod_enabled, v->aod_doze_bl_mode);
	return 0;
}

int dijun_vdi_flush_wake_backlight_if_ready(struct dijun_vdi *v, int on_commit)
{
	uint64_t now_ms;
	int timed_out;

	if (v == NULL || v->is_external)
		return 0;
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON) {
		v->wake_bl_gate_armed = 0u;
		v->wake_bl_gate_commits_left = 0u;
		v->wake_bl_gate_deadline_ms = 0ULL;
		return 0;
	}
	/* R11: Strictly ZERO backlight ignition (neither pending_backlight_restore nor
	 * pre-on-anim-bl-fallback) while early PRE_ON awaits PowerManager promotion. */
	if (v->early_pre_on_active)
		return 0;
	if (v->wake_bl_gate_armed) {
		now_ms = wake_gate_now_ms();
		timed_out = (now_ms >= v->wake_bl_gate_deadline_ms) ? 1 : 0;

		if (on_commit && v->wake_bl_gate_commits_left > 0u)
			v->wake_bl_gate_commits_left--;

		if (v->wake_bl_gate_commits_left > 0u && !timed_out)
			return 0;

		v->wake_bl_gate_armed = 0u;
		v->wake_bl_gate_commits_left = 0u;
		v->wake_bl_gate_deadline_ms = 0ULL;
		vdi_log("wake-bl-gate release reason=%s pending=%d cur_bl=%u pre_on=%u",
			timed_out ? "timeout" : "commit",
			v->pending_backlight_restore, v->cur_backlight_level,
			(unsigned)v->pre_on_active);
		if (v->pending_backlight_restore && v->cur_backlight_level > 0u) {
			uint32_t restore_bl = v->cur_backlight_level;

			v->pending_backlight_restore = 0;
			return dijun_vdi_backlight_set_for_vdi(v, restore_bl);
		}
	}
	/*
	 * R3.5.7 P0-1: In PRE_ON (5), if the framework submits a real FOD animation
	 * frame (on_commit != 0) before issuing SetDisplayBacklight, raise a bounded
	 * visible DBV (DIJUN_PRE_ON_ANIM_HW_BL) unless oled_blank.lock is active.
	 * Never light up on timeout-only (on_commit == 0) with zero frames submitted,
	 * and never override an explicit framework SetDisplayBacklight (state == 2).
	 */
	if (on_commit && v->pre_on_active && !v->early_pre_on_active &&
	    v->pre_on_bl_fallback_applied == 0u &&
	    !v->pending_backlight_restore && !is_oled_blank_locked()) {
		uint32_t cur_hw = 0u;

		if (read_hw_backlight_raw(&cur_hw) != 0 || cur_hw < DIJUN_PRE_ON_ANIM_HW_BL) {
			if (write_hw_backlight(DIJUN_PRE_ON_ANIM_HW_BL) == 0) {
				v->pre_on_bl_fallback_applied = 1u;
				vdi_log("pre-on-anim-bl-fallback hw=%u", DIJUN_PRE_ON_ANIM_HW_BL);
			}
		} else {
			v->pre_on_bl_fallback_applied = 1u;
		}
	}
	return 0;
}

/* ---------- Stage D1+: DP-1 EDID CEA-861 音频状态通知（供音频侧切换 MI2S0） ---------- */

static void write_dp_audio_state_file(const struct dijun_edid_audio_info *info)
{
	char text[256];
	int n;
	int fd;

	n = snprintf(text, sizeof(text),
		"connected=%d\naudio_sink=%d\ndai=MI2S0\nsad_count=%u\nmax_channels=%u\nsample_rates_mask=0x%02x\n",
		info->connected ? 1 : 0,
		info->audio_supported ? 1 : 0,
		info->sad_count,
		info->max_channels,
		info->sample_rates_mask);
	if (n <= 0)
		return;
	if (n >= (int)sizeof(text))
		n = (int)sizeof(text) - 1;
	fd = dijun_sys_open_create(DIJUN_DP_AUDIO_STATE_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644u);
	if (fd < 0)
		fd = dijun_sys_open_create(DIJUN_DP_AUDIO_STATE_FALLBACK_PATH,
			O_WRONLY | O_CREAT | O_TRUNC, 0644u);
	if (fd < 0)
		return;
	(void)dijun_sys_write(fd, text, (size_t)n);
	(void)dijun_sys_close(fd);
}

static void parse_edid_cea861_audio(const uint8_t *edid, uint32_t len,
	struct dijun_edid_audio_info *out)
{
	uint32_t ext_count;
	uint32_t ext;

	memset(out, 0, sizeof(*out));
	out->connected = 1;
	if (edid == NULL || len < 128u)
		return;
	ext_count = edid[126];
	for (ext = 1u; ext <= ext_count && (ext + 1u) * 128u <= len; ext++) {
		const uint8_t *blk = edid + ext * 128u;
		uint32_t dtd_off;
		uint32_t pos;

		if (blk[0] != 0x02u) /* CEA-861 Extension Tag */
			continue;
		if ((blk[3] & 0x40u) != 0u) {
			out->audio_supported = 1;
			if (out->max_channels < 2u)
				out->max_channels = 2u;
		}
		dtd_off = blk[2];
		if (dtd_off < 4u || dtd_off > 127u)
			continue;
		pos = 4u;
		while (pos < dtd_off) {
			uint8_t hdr = blk[pos];
			uint8_t tag = (uint8_t)((hdr >> 5u) & 0x07u);
			uint8_t dlen = (uint8_t)(hdr & 0x1fu);

			if (pos + 1u + dlen > dtd_off)
				break;
			if (tag == 1u && dlen >= 3u) { /* Audio Data Block (3-byte SADs) */
				uint32_t k;

				out->audio_supported = 1;
				for (k = 0u; k + 3u <= dlen; k += 3u) {
					const uint8_t *sad = &blk[pos + 1u + k];
					uint32_t ch = (uint32_t)(sad[0] & 0x07u) + 1u;

					out->sad_count++;
					if (ch > out->max_channels)
						out->max_channels = ch;
					out->sample_rates_mask |= (uint32_t)(sad[1] & 0x7fu);
				}
			}
			pos += 1u + dlen;
		}
	}
}

void dijun_vdi_parse_dp_edid_caps(const uint8_t *edid, uint32_t len,
	struct dijun_dp_edid_caps *out)
{
	uint32_t ext_count;
	uint32_t ext;

	if (out == NULL)
		return;
	memset(out, 0, sizeof(*out));
	if (edid == NULL || len < 128u)
		return;
	out->parsed = 1;
	out->supports_srgb_default = 1u;
	out->colorimetry_mask = DIJUN_DP_COLORIMETRY_BT709;
	ext_count = edid[126];
	for (ext = 1u; ext <= ext_count && (ext + 1u) * 128u <= len; ext++) {
		const uint8_t *blk = edid + ext * 128u;
		uint32_t dtd_off;
		uint32_t pos;

		if (blk[0] != 0x02u) /* CEA-861 Extension Tag */
			continue;
		if ((blk[3] & 0x20u) != 0u)
			out->supports_ycbcr444 = 1u;
		if ((blk[3] & 0x10u) != 0u)
			out->supports_ycbcr422 = 1u;
		dtd_off = blk[2];
		if (dtd_off < 4u || dtd_off > 127u)
			continue;
		pos = 4u;
		while (pos < dtd_off) {
			uint8_t hdr = blk[pos];
			uint8_t tag = (uint8_t)((hdr >> 5u) & 0x07u);
			uint8_t dlen = (uint8_t)(hdr & 0x1fu);

			if (pos + 1u + dlen > dtd_off)
				break;
			/* Extended Tag Data Block (tag==7), ext_tag==0x05: CEA-861 Colorimetry DB */
			if (tag == 7u && dlen >= 3u && blk[pos + 1u] == 0x05u) {
				uint8_t c0 = blk[pos + 2u];
				uint8_t c1 = blk[pos + 3u];

				if ((c0 & 0x05u) != 0u) /* xvYCC601 | sYCC601 */
					out->colorimetry_mask |= DIJUN_DP_COLORIMETRY_BT601;
				if ((c0 & 0x02u) != 0u) /* xvYCC709 */
					out->colorimetry_mask |= DIJUN_DP_COLORIMETRY_BT709;
				if ((c0 & 0x18u) != 0u) /* opYCC601 / opRGB (Adobe RGB) */
					out->colorimetry_mask |= DIJUN_DP_COLORIMETRY_ADOBE_RGB;
				if ((c0 & 0x60u) != 0u) { /* BT2020_cYCC | BT2020_YCC */
					out->supports_bt2020_ycc = 1u;
					out->colorimetry_mask |= DIJUN_DP_COLORIMETRY_BT2020;
				}
				if ((c0 & 0x80u) != 0u) { /* BT2020_RGB */
					out->supports_bt2020_rgb = 1u;
					out->colorimetry_mask |= DIJUN_DP_COLORIMETRY_BT2020;
				}
				if ((c1 & 0x80u) != 0u) { /* DCI-P3 (CTA-861-G) */
					out->supports_dcip3 = 1u;
					out->colorimetry_mask |= DIJUN_DP_COLORIMETRY_DCIP3;
				}
			}
			pos += 1u + dlen;
		}
	}
}

int dijun_vdi_sync_dp_edid_audio(struct dijun_vdi *dp)
{
	uint8_t edid[1024];
	uint32_t len = 0;

	if (dp == NULL)
		return -EINVAL;
	memset(&dp->dp_audio, 0, sizeof(dp->dp_audio));
	memset(&dp->dp_edid_caps, 0, sizeof(dp->dp_edid_caps));
	dp->dp_audio.connected = 1;
	if (dijun_vdi_get_edid(dp, edid, sizeof(edid), &len) == 0 && len >= 128u) {
		parse_edid_cea861_audio(edid, len, &dp->dp_audio);
		dijun_vdi_parse_dp_edid_caps(edid, len, &dp->dp_edid_caps);
	}
	write_dp_audio_state_file(&dp->dp_audio);
	vdi_log("dp-audio connected=1 audio_sink=%d sad=%u max_ch=%u rates=0x%02x colorimetry=0x%x dai=MI2S0",
		dp->dp_audio.audio_supported, dp->dp_audio.sad_count,
		dp->dp_audio.max_channels, dp->dp_audio.sample_rates_mask,
		dp->dp_edid_caps.colorimetry_mask);
	return 0;
}

void dijun_vdi_clear_dp_edid_audio(void)
{
	struct dijun_edid_audio_info off;

	memset(&off, 0, sizeof(off));
	write_dp_audio_state_file(&off);
}

/* ---------- Stage D1+: 硬件 Writeback (WB0 在线克隆 + WB1 CRTC-2 离线回写) ---------- */

int dijun_vdi_wb_is_format_supported(uint32_t drm_fmt, uint64_t modifier)
{
	if (modifier == DRM_FORMAT_MOD_LINEAR) {
		switch (drm_fmt) {
		case DRM_FORMAT_ABGR2101010:
		case DRM_FORMAT_ARGB2101010:
		case DRM_FORMAT_XBGR2101010:
		case DRM_FORMAT_XRGB2101010:
		case DRM_FORMAT_RGBA1010102:
		case DRM_FORMAT_BGRA1010102:
		case DRM_FORMAT_RGBX1010102:
		case DRM_FORMAT_BGRX1010102:
		case DRM_FORMAT_ABGR8888:
		case DRM_FORMAT_ARGB8888:
		case DRM_FORMAT_XBGR8888:
		case DRM_FORMAT_XRGB8888:
		case DRM_FORMAT_RGBA8888:
		case DRM_FORMAT_BGRA8888:
		case DRM_FORMAT_RGBX8888:
		case DRM_FORMAT_BGRX8888:
		case DRM_FORMAT_RGB888:
		case DRM_FORMAT_BGR888:
		case DRM_FORMAT_RGB565:
		case DRM_FORMAT_BGR565:
		case DRM_FORMAT_ARGB1555:
		case DRM_FORMAT_ABGR1555:
		case DRM_FORMAT_XRGB1555:
		case DRM_FORMAT_XBGR1555:
		case DRM_FORMAT_NV12:
		case DRM_FORMAT_NV21:
		case DRM_FORMAT_P010:
		case DRM_FORMAT_P016:
			return 1;
		default:
			return 0;
		}
	}

	if (!dijun_dpu_is_mod_supported_618(drm_fmt, modifier))
		return 0;

	/* SPEC §3.4: 硬件 WB AFBC 仅限 7 种像素格式 */
	switch (drm_fmt) {
	case DRM_FORMAT_ABGR2101010: /* AB30 */
	case DRM_FORMAT_ABGR8888:    /* AB24 */
	case DRM_FORMAT_BGR888:      /* BG24 */
	case DRM_FORMAT_BGR565:      /* BG16 */
	case DRM_FORMAT_NV12:
	case DRM_FORMAT_P010:
	case DRM_FORMAT_P016:
		return 1;
	default:
		return 0;
	}
}

int dijun_vdi_wb_init(struct dijun_wb_engine *wb, int drm_fd)
{
	struct dijun_vdi tmp;
	struct dijun_res r;
	struct drm_set_client_cap cap;
	uint32_t planes[64];
	uint32_t count_planes = 0;
	uint32_t wb_found = 0;
	uint32_t i;
	int err = 0;
	int rc;

	if (wb == NULL || drm_fd < 0)
		return -EINVAL;
	if (wb->initialized)
		return 0;

	memset(wb, 0, sizeof(*wb));
	memset(&cap, 0, sizeof(cap));
	cap.capability = DRM_CLIENT_CAP_WRITEBACK_CONNECTORS;
	cap.value = 1ull;
	if (io(drm_fd, DRM_IOCTL_SET_CLIENT_CAP, &cap, &err) == 0)
		wb->wb_cap_set = 1;

	memset(&tmp, 0, sizeof(tmp));
	tmp.fd = drm_fd;
	tmp.shared_fd = 1;
	rc = fetch_resources(&tmp, &r);
	if (rc != 0)
		return rc;

	if (r.res.count_crtcs >= 3u) {
		wb->crtc2_index = 2u;
		wb->crtc2_id = r.crtcs[2];
		(void)object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
			"ACTIVE", &wb->crtc2_active_prop);
		(void)object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
			"MODE_ID", &wb->crtc2_mode_id_prop);
		(void)object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
			"OUT_FENCE_PTR", &wb->crtc2_out_fence_prop);
		if (object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
				"release_fence_ptr", &wb->crtc2_release_fence_prop) != 0)
			wb->crtc2_release_fence_prop = 0;
		(void)object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
			"update_en", &wb->crtc2_update_en_prop);
		if (object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
				"crtc_ext_state", &wb->crtc2_ext_state_prop) != 0) {
			(void)object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
				"ext_state", &wb->crtc2_ext_state_prop);
		}
		(void)object_prop_id(drm_fd, wb->crtc2_id, DRM_MODE_OBJECT_CRTC,
			"DPU_CRTC_FRAME_NUMBER", &wb->crtc2_frame_no_prop);
	}

	for (i = 0; i < r.res.count_connectors && wb_found < DIJUN_VDI_MAX_WB_CONNECTORS; i++) {
		struct dijun_conn_data data;

		if (fetch_connector(&tmp, r.connectors[i], "wb-init", &data) != 0)
			continue;
		if (data.conn.connector_type == DRM_MODE_CONNECTOR_WRITEBACK) {
			struct dijun_wb_connector *slot = &wb->wb[wb_found];
			uint32_t e;

			slot->present = 1;
			slot->hw_wb_id = (int32_t)wb_found;
			slot->connector_id = data.conn.connector_id;
			for (e = 0; e < data.conn.count_encoders; e++) {
				struct drm_mode_get_encoder enc;

				memset(&enc, 0, sizeof(enc));
				enc.encoder_id = data.encoders[e];
				if (io(drm_fd, DRM_IOCTL_MODE_GETENCODER, &enc, &err) == 0) {
					slot->encoder_id = enc.encoder_id;
					slot->possible_crtcs = enc.possible_crtcs;
					break;
				}
			}
			(void)object_prop_id(drm_fd, slot->connector_id,
				DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &slot->crtc_id_prop);
			(void)object_prop_id(drm_fd, slot->connector_id,
				DRM_MODE_OBJECT_CONNECTOR, "WRITEBACK_FB_ID", &slot->wb_fb_id_prop);
			(void)object_prop_id(drm_fd, slot->connector_id,
				DRM_MODE_OBJECT_CONNECTOR, "WRITEBACK_OUT_FENCE_PTR",
				&slot->wb_out_fence_prop);
			wb_found++;
		}
		conn_data_free(&data);
	}

	if (wb->crtc2_id != 0u &&
	    plane_ids_fetch(&tmp, planes, (uint32_t)(sizeof(planes) / sizeof(planes[0])),
		    &count_planes) == 0) {
		uint32_t last_primary_id = 0u;
		uint32_t last_primary_poss = 0u;
		uint32_t last_primary_argb = 0u, last_primary_ten = 0u, last_primary_yuv = 0u;

		/* 1. 选取最后一个支持 CRTC-2 的 PRIMARY 平面 (176)，避免抢占 DSI-1 (34) / DP-1 (105) */
		for (i = 0; i < count_planes; i++) {
			uint32_t argb = 0, tenbit = 0, yuv = 0, count_fmt = 0, poss = 0;
			uint32_t type_prop = 0;
			uint64_t type_val = 0;
			int ferr = 0;

			if (plane_formats_fetch(&tmp, planes[i], &argb, &tenbit, &yuv,
					&count_fmt, &poss, &ferr) != 0)
				continue;
			if ((!argb && !yuv) || !(poss & (1u << wb->crtc2_index)))
				continue;
			if (object_prop_lookup(drm_fd, planes[i], DRM_MODE_OBJECT_PLANE,
					"type", &type_prop, &type_val) != 0)
				type_val = 0;
			if (type_val == DRM_PLANE_TYPE_PRIMARY) {
				last_primary_id = planes[i];
				last_primary_poss = poss;
				last_primary_argb = argb;
				last_primary_ten = tenbit;
				last_primary_yuv = yuv;
			}
		}
		if (last_primary_id != 0u) {
			struct dijun_vdi_plane *pslot = &wb->hw_planes[0];

			memset(pslot, 0, sizeof(*pslot));
			pslot->id = last_primary_id;
			pslot->possible_crtcs = last_primary_poss;
			pslot->type = DRM_PLANE_TYPE_PRIMARY;
			pslot->supports_rgb = (int)last_primary_argb;
			pslot->supports_10bit = (int)last_primary_ten;
			pslot->supports_yuv = (int)last_primary_yuv;
			pslot->active_rch_id = -1;
			if (discover_one_plane_props(&tmp, pslot) == 0) {
				pslot->is_video = pslot->has_cmdlist_node_id ||
					(pslot->has_rch_id && rch_id_is_video(pslot->rch_id)) ||
					(int)last_primary_yuv;
				wb->hw_plane_count = 1u;
			}
		}
		/* 2. 逆序收集尾部 OVERLAY 平面，与从头部顺序分配的 DSI-1 / DP-1 天然错开 */
		for (i = count_planes; i > 0u && wb->hw_plane_count < DIJUN_VDI_MAX_PLANES; i--) {
			uint32_t pid = planes[i - 1u];
			uint32_t argb = 0, tenbit = 0, yuv = 0, count_fmt = 0, poss = 0;
			uint32_t type_prop = 0;
			uint64_t type_val = 0;
			int ferr = 0;
			struct dijun_vdi_plane *pslot;

			if (plane_formats_fetch(&tmp, pid, &argb, &tenbit, &yuv,
					&count_fmt, &poss, &ferr) != 0)
				continue;
			if ((!argb && !yuv) || !(poss & (1u << wb->crtc2_index)))
				continue;
			if (object_prop_lookup(drm_fd, pid, DRM_MODE_OBJECT_PLANE,
					"type", &type_prop, &type_val) != 0)
				type_val = 0;
			if (type_val == DRM_PLANE_TYPE_PRIMARY)
				continue;
			pslot = &wb->hw_planes[wb->hw_plane_count];
			memset(pslot, 0, sizeof(*pslot));
			pslot->id = pid;
			pslot->possible_crtcs = poss;
			pslot->type = (uint32_t)type_val;
			pslot->supports_rgb = (int)argb;
			pslot->supports_10bit = (int)tenbit;
			pslot->supports_yuv = (int)yuv;
			pslot->active_rch_id = -1;
			if (discover_one_plane_props(&tmp, pslot) == 0) {
				pslot->is_video = pslot->has_cmdlist_node_id ||
					(pslot->has_rch_id && rch_id_is_video(pslot->rch_id)) ||
					(int)yuv;
				wb->hw_plane_count++;
			}
		}
	}

	cross_crtc_destroy_slot(wb, wb->crtc2_id);
	wb->offload_enabled = 1;
	wb->initialized = 1;
	if (wb_found > 0u) {
		vdi_log("wb-init ok count=%u wb0=%u wb1=%u crtc2=%u crtc2_rel_fence=%u planes=%u",
			wb_found, wb->wb[0].connector_id, wb->wb[1].connector_id,
			wb->crtc2_id, wb->crtc2_release_fence_prop, wb->hw_plane_count);
	}
	return 0;
}

void dijun_vdi_wb_release_session(struct dijun_wb_engine *wb, struct dijun_vdi *fb_owner)
{
	uint32_t i;

	if (wb == NULL || fb_owner == NULL || fb_owner->fd < 0 || !wb->initialized)
		return;
	if (wb->crtc2_id != 0u && wb->wb[1].present &&
	    (wb->active_wb1_fb_id != 0u || wb->cached_mode_blob != 0u)) {
		struct dijun_vdi wb_vdi_proxy;
		struct dijun_vdi_atomic_req req;
		int rc;

		memset(&wb_vdi_proxy, 0, sizeof(wb_vdi_proxy));
		wb_vdi_proxy.fd = fb_owner->fd;
		wb_vdi_proxy.shared_fd = 1;
		memset(&req, 0, sizeof(req));
		rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id, wb->crtc2_active_prop, 0ull);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id, wb->crtc2_mode_id_prop, 0ull);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, wb->wb[1].connector_id,
				wb->wb[1].crtc_id_prop, 0ull);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, wb->wb[1].connector_id,
				wb->wb[1].wb_fb_id_prop, 0ull);
		for (i = 0; i < wb->hw_plane_count && rc == 0; i++) {
			if (wb->hw_planes[i].active_fb_id != 0u) {
				rc = request_add(&wb_vdi_proxy, &req, wb->hw_planes[i].id,
					wb->hw_planes[i].fb_id_prop, 0ull);
				if (rc == 0)
					rc = request_add(&wb_vdi_proxy, &req, wb->hw_planes[i].id,
						wb->hw_planes[i].crtc_id_prop, 0ull);
			}
		}
		if (rc == 0)
			(void)request_commit(&wb_vdi_proxy, &req, DRM_MODE_ATOMIC_ALLOW_MODESET,
				"wb1-release");
	}
	if (wb->active_wb1_fb_id != 0u) {
		rmfb_safe(fb_owner, wb->active_wb1_fb_id);
		wb->active_wb1_fb_id = 0u;
	}
	wb->active_rch_mask = 0u;
	cross_crtc_clear_slot(wb, wb->crtc2_id);
	for (i = 0; i < wb->hw_plane_count; i++) {
		if (wb->hw_planes[i].active_fb_id != 0u) {
			if (wb->hw_planes[i].active_fb_owned != 0u)
				rmfb_safe(fb_owner, wb->hw_planes[i].active_fb_id);
			wb->hw_planes[i].active_fb_id = 0u;
			wb->hw_planes[i].active_fb_owned = 0u;
		}
		destroy_plane_prepq_blobs(fb_owner, &wb->hw_planes[i]);
	}
	if (wb->cached_mode_blob != 0u) {
		destroy_blob_safe(fb_owner->fd, wb->cached_mode_blob);
		wb->cached_mode_blob = 0u;
		wb->cached_mode_w = 0u;
		wb->cached_mode_h = 0u;
	}
}

void dijun_vdi_wb_fini(struct dijun_wb_engine *wb, int drm_fd)
{
	uint32_t i;

	if (wb == NULL)
		return;
	if (drm_fd >= 0) {
		struct dijun_vdi tmp;

		memset(&tmp, 0, sizeof(tmp));
		tmp.fd = drm_fd;
		tmp.shared_fd = 1;
		if (wb->active_wb1_fb_id != 0u) {
			rmfb_safe(&tmp, wb->active_wb1_fb_id);
			wb->active_wb1_fb_id = 0u;
		}
		for (i = 0; i < wb->hw_plane_count; i++) {
			if (wb->hw_planes[i].active_fb_id != 0u) {
				if (wb->hw_planes[i].active_fb_owned != 0u)
					rmfb_safe(&tmp, wb->hw_planes[i].active_fb_id);
				wb->hw_planes[i].active_fb_id = 0u;
				wb->hw_planes[i].active_fb_owned = 0u;
			}
			destroy_plane_prepq_blobs(&tmp, &wb->hw_planes[i]);
		}
		if (wb->cached_mode_blob != 0u) {
			destroy_blob_safe(drm_fd, wb->cached_mode_blob);
			wb->cached_mode_blob = 0u;
		}
	}
	cross_crtc_destroy_slot(wb, wb->crtc2_id);
	memset(wb, 0, sizeof(*wb));
}

void dijun_vdi_wb_set_enabled(struct dijun_wb_engine *wb, int enable)
{
	if (wb == NULL)
		return;
	wb->offload_enabled = enable ? 1 : 0;
}

int dijun_vdi_wb_is_enabled(const struct dijun_wb_engine *wb)
{
	if (wb == NULL || !wb->initialized)
		return 0;
	return wb->offload_enabled ? 1 : 0;
}

/* SPEC-02 §2.2 XRING O1 hardware crossbar routing rule:
 *   - mixer2 (DPU_CRTC_THIRD / CRTC-2) MUST NOT bind WB0
 *   - mixer1 (DPU_CRTC_SECONDARY / CRTC-1) MUST NOT bind WB1
 *   - Encoder possible_crtcs bitmask (when reported) must include crtc_index. */
int dijun_vdi_wb_routing_allowed(uint32_t mixer_type, int32_t wb_id,
	uint32_t possible_crtcs, uint32_t crtc_index)
{
	if (wb_id != 0 && wb_id != 1)
		return 0;
	if (mixer_type == DPU_CRTC_THIRD && wb_id == 0)
		return 0;
	if (mixer_type == DPU_CRTC_SECONDARY && wb_id == 1)
		return 0;
	if (possible_crtcs != 0u && crtc_index < 32u &&
	    ((possible_crtcs & (1u << crtc_index)) == 0u))
		return 0;
	return 1;
}

int dijun_vdi_wb0_arm_clone_ex(struct dijun_vdi *target, const struct dijun_wb_engine *wb,
	const struct dijun_vdi_client_buffer *wb_buf, uint64_t wb_modifier,
	int32_t color_gamut, int32_t *out_wb_fence)
{
	uint32_t drm_fmt;
	uint32_t mixer_type;
	int32_t dup_fd;

	if (target == NULL || wb == NULL || wb_buf == NULL)
		return -EINVAL;
	if (!wb->initialized || !wb->offload_enabled)
		return -EOPNOTSUPP;
	if (!wb->wb[0].present || wb->wb[0].wb_fb_id_prop == 0u)
		return -ENOTSUP;
	if (wb_buf->fd < 0 || wb_buf->width < 16 || wb_buf->height < 16 ||
	    wb_buf->width > 4096 || wb_buf->height > 4096 || wb_buf->stride <= 0)
		return -EINVAL;
	mixer_type = target->is_external ? DPU_CRTC_SECONDARY : DPU_CRTC_PRIMARY;
	if (!dijun_vdi_wb_routing_allowed(mixer_type, 0, wb->wb[0].possible_crtcs,
			target->crtc_index))
		return -EINVAL;
	drm_fmt = dijun_vdi_pixel_format_to_drm(wb_buf->format, NULL);
	if (drm_fmt == 0u || !dijun_vdi_wb_is_format_supported(drm_fmt, wb_modifier))
		return -EINVAL;

	dup_fd = dijun_sys_dup_cloexec(wb_buf->fd);
	if (dup_fd < 0)
		return -errno;

	/* Release any prior unconsumed WB0 clone FD before re-arming (zero leak) */
	release_wb0_clone_pending(target);
	target->wb0_conn_id = wb->wb[0].connector_id;
	target->wb0_crtc_id_prop = wb->wb[0].crtc_id_prop;
	target->wb0_fb_id_prop = wb->wb[0].wb_fb_id_prop;
	target->wb0_out_fence_prop = wb->wb[0].wb_out_fence_prop;
	target->wb0_buf = *wb_buf;
	target->wb0_buf.fd = dup_fd;
	target->wb0_buf_fd_owned = 1u;
	target->wb0_color_gamut = color_gamut >= 0 ? color_gamut : target->color_gamut;
	target->wb0_modifier = wb_modifier;
	target->wb0_out_fence_ptr = out_wb_fence;
	target->wb0_clone_pending = 1;
	return 0;
}

int dijun_vdi_wb0_arm_clone(struct dijun_vdi *dp, const struct dijun_wb_engine *wb,
	const struct dijun_vdi_client_buffer *wb_buf, uint64_t wb_modifier,
	int32_t *out_wb_fence)
{
	if (dp == NULL || !dp->is_external)
		return -EINVAL;
	return dijun_vdi_wb0_arm_clone_ex(dp, wb, wb_buf, wb_modifier,
		dp->color_gamut, out_wb_fence);
}

int dijun_vdi_wb_commit_offline(struct dijun_wb_engine *wb,
	struct dijun_vdi *fb_owner,
	const struct dijun_vdi_layer_commit *layers, uint32_t count,
	uint16_t busy_rch_mask,
	const struct dijun_vdi_client_buffer *out_buf, uint64_t out_modifier,
	int32_t *out_fence)
{
	struct dijun_vdi_atomic_req req;
	struct dijun_vdi wb_vdi_proxy;
	struct dijun_vdi_layer_commit san_layers[DIJUN_VDI_MAX_PLANES];
	uint32_t san_pidx[DIJUN_VDI_MAX_PLANES];
	int san_is_yuv[DIJUN_VDI_MAX_PLANES];
	int san_is_10bit[DIJUN_VDI_MAX_PLANES];
	int san_is_lin_yuv[DIJUN_VDI_MAX_PLANES];
	int san_rot90[DIJUN_VDI_MAX_PLANES];
	int32_t san_sin_w[DIJUN_VDI_MAX_PLANES];
	int32_t san_sin_h[DIJUN_VDI_MAX_PLANES];
	int san_need_vid[DIJUN_VDI_MAX_PLANES];
	uint32_t in_fbs[DIJUN_VDI_MAX_PLANES];
	uint8_t in_fb_owned[DIJUN_VDI_MAX_PLANES];
	uint32_t in_y2r[DIJUN_VDI_MAX_PLANES];
	uint32_t in_sc[DIJUN_VDI_MAX_PLANES];
	uint32_t in_tm[DIJUN_VDI_MAX_PLANES];
	int32_t layer_rchs[DIJUN_VDI_MAX_PLANES];
	uint8_t layer_is_lin_yuv[DIJUN_VDI_MAX_PLANES];
	int plane_used[DIJUN_VDI_MAX_PLANES];
	int pidx_seen[DIJUN_VDI_MAX_PLANES];
	uint32_t out_fb_id = 0u;
	uint32_t out_drm_fmt;
	uint16_t used_rch_mask = 0u;
	uint64_t wb_token = 0ull;
	int32_t wb_fence = -1;
	uint32_t i;
	int err = 0;
	int rc = 0;

	if (out_fence != NULL)
		*out_fence = -1;
	if (wb == NULL || fb_owner == NULL || fb_owner->fd < 0 ||
	    layers == NULL || out_buf == NULL || count == 0u)
		return -EINVAL;
	if (!wb->initialized) {
		rc = dijun_vdi_wb_init(wb, fb_owner->fd);
		if (rc != 0)
			return rc;
	}
	if (!wb->offload_enabled)
		return -EOPNOTSUPP;
	if (!wb->wb[1].present || wb->crtc2_id == 0u || count > wb->hw_plane_count)
		return -ENOTSUP;
	if (!dijun_vdi_wb_routing_allowed(DPU_CRTC_THIRD, 1, wb->wb[1].possible_crtcs,
			wb->crtc2_index)) {
		wb->wb_routing_rejects++;
		return -EINVAL;
	}
	if (out_buf->fd < 0 || out_buf->width < 16 || out_buf->height < 16 ||
	    out_buf->width > 4096 || out_buf->height > 4096 || out_buf->stride <= 0)
		return -EINVAL;

	out_drm_fmt = dijun_vdi_pixel_format_to_drm(out_buf->format, NULL);
	if (out_drm_fmt == 0u || !dijun_vdi_wb_is_format_supported(out_drm_fmt, out_modifier))
		return -EINVAL;

	memset(in_fbs, 0, sizeof(in_fbs));
	memset(in_fb_owned, 0, sizeof(in_fb_owned));
	memset(in_y2r, 0, sizeof(in_y2r));
	memset(in_sc, 0, sizeof(in_sc));
	memset(in_tm, 0, sizeof(in_tm));
	memset(layer_is_lin_yuv, 0, sizeof(layer_is_lin_yuv));
	for (i = 0u; i < DIJUN_VDI_MAX_PLANES; i++)
		layer_rchs[i] = -1;
	memset(plane_used, 0, sizeof(plane_used));
	memset(pidx_seen, 0, sizeof(pidx_seen));

	memset(&wb_vdi_proxy, 0, sizeof(wb_vdi_proxy));
	wb_vdi_proxy.fd = fb_owner->fd;
	wb_vdi_proxy.shared_fd = 1;
	wb_vdi_proxy.is_external = 1;
	wb_vdi_proxy.fb_width = (uint32_t)out_buf->width;
	wb_vdi_proxy.fb_height = (uint32_t)out_buf->height;

	/* Pre-validate and sanitize all WB1 layers before acquiring cross-CRTC SRAM lock */
	for (i = 0u; i < count; i++) {
		uint32_t pidx = layers[i].plane_index < wb->hw_plane_count ?
			layers[i].plane_index : i;
		uint32_t drm_fmt;
		int is_yuv = 0;

		if (pidx >= wb->hw_plane_count || pidx_seen[pidx])
			return -EINVAL;
		if (layers[i].is_protected != 0u)
			return -EACCES; /* Fail-Closed: forbid protected layers on unprotected WB1 */
		if (layers[i].assigned_rch_id >= (int32_t)DIJUN_RCH_COUNT)
			return -EINVAL;
		if (layers[i].prebuilt_fb_id == 0u && layers[i].fd < 0)
			return -EINVAL;
		san_layers[i] = layers[i];
		if (dijun_vdi_sanitize_layer_rects(&wb_vdi_proxy, &san_layers[i]) != 0)
			return -EINVAL;
		pidx_seen[pidx] = 1;
		san_pidx[i] = pidx;
		drm_fmt = dijun_vdi_pixel_format_to_drm(san_layers[i].format, &is_yuv);
		san_is_yuv[i] = is_yuv;
		san_is_10bit[i] = dijun_vdi_format_is_10bit(san_layers[i].format);
		san_is_lin_yuv[i] = (san_layers[i].modifier == 0ull) &&
			format_is_planar_yuv_multiplane(drm_fmt);
		san_rot90[i] = ((san_layers[i].rotation &
			(DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) ? 1 : 0;
		san_sin_w[i] = san_rot90[i] ? san_layers[i].src_h : san_layers[i].src_w;
		san_sin_h[i] = san_rot90[i] ? san_layers[i].src_w : san_layers[i].src_h;
		san_need_vid[i] = (san_is_yuv[i] || san_rot90[i] ||
			(san_sin_w[i] != san_layers[i].dst_w) ||
			(san_sin_h[i] != san_layers[i].dst_h)) ? 1 : 0;
	}

	/* P0-3-A (R2): Expand ALL cross-CRTC active RCHs (live registry + caller busy_rch_mask)
	 * to full physical SRAM pairs via pair_busy_mask. WB1 MUST NEVER share or one-sidedly
	 * shrink an SRAM pair owned by another live CRTC; explicit pin collisions or exhausted
	 * free pairs MUST reject with -EBUSY. */
	{
		uint16_t chip_other;
		uint16_t pair_busy_mask;
		uint16_t free_vid;
		uint16_t free_gfx;
		struct dijun_cross_crtc_slot *slot;

		pthread_mutex_lock(&g_cross_crtc_mu);
		chip_other = cross_crtc_other_active_locked(wb, wb->crtc2_id);
		pair_busy_mask = dijun_dpu_expand_sram_pair_mask(
			(uint16_t)(chip_other | (busy_rch_mask & 0x03FFu)));
		free_vid = (uint16_t)(DIJUN_DPU_VIDEO_RCH_MASK & ~pair_busy_mask);
		free_gfx = (uint16_t)(DIJUN_DPU_GRAPHIC_RCH_MASK & ~pair_busy_mask);
		used_rch_mask = 0u;

		/* Pass A: validate and claim explicit caller-pinned assigned_rch_id */
		for (i = 0u; i < count && rc == 0; i++) {
			int32_t rch_id = san_layers[i].assigned_rch_id;
			uint32_t pidx = san_pidx[i];

			if (rch_id >= 0) {
				uint16_t rbit = (uint16_t)(1u << (uint32_t)rch_id);

				if (((pair_busy_mask | used_rch_mask) & rbit) != 0u) {
					rc = -EBUSY;
					break;
				}
				free_vid &= (uint16_t)~rbit;
				free_gfx &= (uint16_t)~rbit;
				used_rch_mask |= rbit;
				layer_rchs[pidx] = rch_id;
			}
		}

		/* Pass B1: auto-pick video-needing layers (pack intra-WB1 when other CRTCs active) */
		for (i = 0u; i < count && rc == 0; i++) {
			uint32_t pidx = san_pidx[i];
			uint16_t pref;
			int32_t rch_id;

			if (san_layers[i].assigned_rch_id >= 0 || !san_need_vid[i])
				continue;
			pref = (pair_busy_mask != 0u) ? used_rch_mask : 0u;
			rch_id = dijun_dpu_pick_rch_from_pool_ex(1, san_is_yuv[i], san_rot90[i],
				san_sin_w[i], san_sin_h[i],
				san_layers[i].dst_w, san_layers[i].dst_h,
				&free_vid, &free_gfx, pref);
			if (rch_id < 0) {
				rc = -EBUSY;
				break;
			}
			used_rch_mask |= (uint16_t)(1u << (uint32_t)rch_id);
			layer_rchs[pidx] = rch_id;
		}

		/* Pass B2: auto-pick graphic layers */
		for (i = 0u; i < count && rc == 0; i++) {
			uint32_t pidx = san_pidx[i];
			uint16_t pref;
			int32_t rch_id;

			if (san_layers[i].assigned_rch_id >= 0 || san_need_vid[i])
				continue;
			pref = (pair_busy_mask != 0u) ? used_rch_mask : 0u;
			rch_id = dijun_dpu_pick_rch_from_pool_ex(0, 0, 0,
				san_sin_w[i], san_sin_h[i],
				san_layers[i].dst_w, san_layers[i].dst_h,
				&free_vid, &free_gfx, pref);
			if (rch_id < 0) {
				rc = -EBUSY;
				break;
			}
			used_rch_mask |= (uint16_t)(1u << (uint32_t)rch_id);
			layer_rchs[pidx] = rch_id;
		}

		if (rc == 0) {
			slot = cross_crtc_find_or_alloc_locked(wb, wb->crtc2_id);
			if (slot == NULL)
				rc = -EBUSY;
			else
				rc = cross_crtc_alloc_pending_locked(slot, used_rch_mask, &wb_token);
		}
		pthread_mutex_unlock(&g_cross_crtc_mu);
		if (rc != 0)
			return rc;
	}

	rc = import_fb(fb_owner, out_buf->fd, out_buf->width, out_buf->height,
		out_buf->stride, out_buf->format, out_modifier, 0u, 0u, 0u, 0u, &out_fb_id);
	if (rc != 0) {
		cross_crtc_abort_reserved(wb, wb->crtc2_id, wb_token);
		return rc;
	}

	if (wb->cached_mode_blob == 0u ||
	    wb->cached_mode_w != (uint32_t)out_buf->width ||
	    wb->cached_mode_h != (uint32_t)out_buf->height) {
		struct drm_mode_modeinfo minfo;
		struct drm_mode_create_blob blob;

		memset(&minfo, 0, sizeof(minfo));
		minfo.hdisplay = (uint16_t)out_buf->width;
		minfo.hsync_start = (uint16_t)(out_buf->width + 16);
		minfo.hsync_end = (uint16_t)(out_buf->width + 32);
		minfo.htotal = (uint16_t)(out_buf->width + 64);
		minfo.vdisplay = (uint16_t)out_buf->height;
		minfo.vsync_start = (uint16_t)(out_buf->height + 4);
		minfo.vsync_end = (uint16_t)(out_buf->height + 8);
		minfo.vtotal = (uint16_t)(out_buf->height + 16);
		minfo.vrefresh = 60u;
		minfo.clock = ((uint32_t)minfo.htotal * (uint32_t)minfo.vtotal * 60u) / 1000u;
		minfo.type = DRM_MODE_TYPE_PREFERRED;
		(void)snprintf(minfo.name, sizeof(minfo.name), "%dx%d_wb",
			out_buf->width, out_buf->height);

		memset(&blob, 0, sizeof(blob));
		blob.data = (uint64_t)(uintptr_t)&minfo;
		blob.length = sizeof(minfo);
		if (io(fb_owner->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0) {
			cross_crtc_abort_reserved(wb, wb->crtc2_id, wb_token);
			rmfb_safe(fb_owner, out_fb_id);
			return -err;
		}
		if (wb->cached_mode_blob != 0u)
			destroy_blob_safe(fb_owner->fd, wb->cached_mode_blob);
		wb->cached_mode_blob = blob.blob_id;
		wb->cached_mode_w = (uint32_t)out_buf->width;
		wb->cached_mode_h = (uint32_t)out_buf->height;
	}

	memset(&req, 0, sizeof(req));
	rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id, wb->crtc2_active_prop, 1ull);
	if (rc == 0)
		rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id, wb->crtc2_mode_id_prop,
			wb->cached_mode_blob);
	if (rc == 0) {
		memset(&wb->crtc2_ext, 0, sizeof(wb->crtc2_ext));
		/* SPEC §3.3: CRTC-2 必须携带 mixer_type=DPU_CRTC_THIRD(3) 且 wb_id=1 (WB1)；1:1 非缩放回写 hint 清零 */
		wb->crtc2_ext.mixer_type = DPU_CRTC_THIRD;
		wb->crtc2_ext.wb_reserve_info.wb_id = 1;
		wb->crtc2_ext.wb_reserve_info.wb_scaler_hint_w = 0u;
		wb->crtc2_ext.wb_reserve_info.wb_crop_hint_h = 0u;
		wb->crtc2_ext.lm_width = (uint16_t)out_buf->width;
		wb->crtc2_ext.lm_height = (uint16_t)out_buf->height;
		if (wb->crtc2_update_en_prop != 0u)
			rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id,
				wb->crtc2_update_en_prop, 1ull);
		if (rc == 0 && wb->crtc2_ext_state_prop != 0u)
			rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id,
				wb->crtc2_ext_state_prop, (uint64_t)(uintptr_t)&wb->crtc2_ext);
		if (rc == 0 && wb->crtc2_frame_no_prop != 0u) {
			wb->crtc2_frame_no++;
			rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id,
				wb->crtc2_frame_no_prop, wb->crtc2_frame_no);
		}
		if (rc == 0 && wb->crtc2_release_fence_prop != 0u) {
			rc = request_add(&wb_vdi_proxy, &req, wb->crtc2_id,
				wb->crtc2_release_fence_prop, (uint64_t)(uintptr_t)&wb_fence);
		} else if (rc == 0 && wb->wb[1].wb_out_fence_prop != 0u) {
			/* Fallback to connector WRITEBACK_OUT_FENCE_PTR only when CRTC-2
			 * release_fence_ptr is absent (preserves XRING O1 silicon contract). */
			rc = request_add(&wb_vdi_proxy, &req, wb->wb[1].connector_id,
				wb->wb[1].wb_out_fence_prop, (uint64_t)(uintptr_t)&wb_fence);
		}
	}
	if (rc == 0)
		rc = request_add(&wb_vdi_proxy, &req, wb->wb[1].connector_id,
			wb->wb[1].crtc_id_prop, wb->crtc2_id);
	if (rc == 0)
		rc = request_add(&wb_vdi_proxy, &req, wb->wb[1].connector_id,
			wb->wb[1].wb_fb_id_prop, out_fb_id);

	for (i = 0; i < count && rc == 0; i++) {
		const struct dijun_vdi_layer_commit *lc = &san_layers[i];
		uint32_t pidx = san_pidx[i];
		const struct dijun_vdi_plane *p;
		int32_t rch_id = layer_rchs[pidx];

		if (lc->prebuilt_fb_id != 0u) {
			in_fbs[pidx] = lc->prebuilt_fb_id;
			in_fb_owned[pidx] = 0u;
		} else {
			rc = import_fb(fb_owner, lc->fd, lc->width, lc->height, lc->stride,
				lc->format, lc->modifier, lc->slice_h, lc->buffer_size,
				lc->has_dmta_tail, lc->is_protected, &in_fbs[pidx]);
			if (rc == 0)
				in_fb_owned[pidx] = 1u;
		}
		if (rc != 0)
			break;
		if (lc->fd >= 0 && lc->is_protected == 0u) {
			sync_linear_rgb_dmabuf_for_device(lc->fd, lc->format, lc->modifier,
				lc->acquire_fence_fd, lc->dmabuf_sync_skip, lc->dmabuf_cpu_write);
		}
		plane_used[pidx] = 1;
		layer_is_lin_yuv[pidx] = san_is_lin_yuv[i] ? 1u : 0u;
		p = &wb->hw_planes[pidx];

		{
			struct dijun_prepq_blob_plan wb_plan;

			(void)create_prepq_blobs_for_layer(fb_owner, fb_owner->fd, p, lc,
				san_is_yuv[i], san_is_10bit[i], rch_id, 0, &wb_plan);
			in_y2r[pidx] = wb_plan.y2r_blob;
			in_sc[pidx] = wb_plan.scaler_blob;
			in_tm[pidx] = wb_plan.tm_blob;
		}

		rc = request_add(&wb_vdi_proxy, &req, p->id, p->fb_id_prop, in_fbs[pidx]);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->crtc_id_prop, wb->crtc2_id);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->src_x_prop, (uint64_t)lc->src_x << 16);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->src_y_prop, (uint64_t)lc->src_y << 16);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->src_w_prop, (uint64_t)lc->src_w << 16);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->src_h_prop, (uint64_t)lc->src_h << 16);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->crtc_x_prop, (uint64_t)(uint32_t)lc->dst_x);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->crtc_y_prop, (uint64_t)(uint32_t)lc->dst_y);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->crtc_w_prop, (uint64_t)(uint32_t)lc->dst_w);
		if (rc == 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->crtc_h_prop, (uint64_t)(uint32_t)lc->dst_h);
		if (rc == 0 && p->zpos_prop != 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->zpos_prop, lc->zpos);
		if (rc == 0 && p->alpha_prop != 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->alpha_prop, lc->alpha);
		if (rc == 0 && p->blend_mode_prop != 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->blend_mode_prop, lc->blend_mode);
		if (rc == 0 && p->rotation_prop != 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->rotation_prop, lc->rotation);
		if (rc == 0 && p->acquire_fence_fd_prop != 0)
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->acquire_fence_fd_prop,
				lc->acquire_fence_fd >= 0 ? (uint64_t)(int64_t)lc->acquire_fence_fd :
				(uint64_t)(int64_t)-1);
		if (rc == 0 && p->prepq_y2r_en_prop != 0 && p->prepq_y2r_prop != 0) {
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->prepq_y2r_en_prop,
				in_y2r[pidx] ? 1ull : 0ull);
			if (rc == 0 && in_y2r[pidx] != 0u)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->prepq_y2r_prop,
					in_y2r[pidx]);
		}
		if (rc == 0 && p->prepq_scaler_en_prop != 0 && p->prepq_scaler_prop != 0) {
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->prepq_scaler_en_prop,
				in_sc[pidx] ? 1ull : 0ull);
			if (rc == 0 && in_sc[pidx] != 0u)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->prepq_scaler_prop,
					in_sc[pidx]);
		}
		if (rc == 0 && p->prepq_tm_en_prop != 0 && p->prepq_tm_prop != 0) {
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->prepq_tm_en_prop,
				in_tm[pidx] ? 1ull : 0ull);
			if (rc == 0 && in_tm[pidx] != 0u)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->prepq_tm_prop,
					in_tm[pidx]);
		}
		if (rc == 0 && lc->is_protected != 0u) {
			/* Fail-Closed: forbid routing protected layer into unprotected writeback */
			rc = -EACCES;
		}
		if (rc == 0) {
			memset(&wb->plane_ext[pidx], 0, sizeof(wb->plane_ext[pidx]));
			wb->plane_ext[pidx].axi_id = 1u;
			wb->plane_ext[pidx].protected_en = 0u;
			if (p->protected_prop != 0u)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->protected_prop, 0ull);
			if (rc == 0 && p->ext_state_prop != 0u)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->ext_state_prop,
					(uint64_t)(uintptr_t)&wb->plane_ext[pidx]);
			if (rc == 0 && rch_id >= 0 && rch_id < (int32_t)DIJUN_RCH_COUNT) {
				if (p->rch_id_prop != 0u) {
					rc = request_add(&wb_vdi_proxy, &req, p->id, p->rch_id_prop,
						(uint64_t)(uint32_t)rch_id);
				} else if (!fb_owner->rch_id_prop_absent_logged) {
					fb_owner->rch_id_prop_absent_logged = 1u;
					vdi_log("plane-rch-id-prop absent on wb1 plane=%u rch=%d (fail-soft skip)",
						p->id, rch_id);
				}
			}
			if (rc == 0 && p->cmdlist_node_id_prop != 0u && rch_id >= 0 &&
			    rch_id < (int32_t)DIJUN_RCH_COUNT)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->cmdlist_node_id_prop,
					dijun_dpu_encode_rch_cmdlist_prop((uint8_t)rch_id));
			if (rc == 0 && p->sharefd_prop != 0u)
				rc = request_add(&wb_vdi_proxy, &req, p->id, p->sharefd_prop,
					(uint64_t)(int64_t)lc->fd);
		}
	}

	/* P0-3-A (R2): WB1's reserved RCHs are strictly SRAM-pair-disjoint from all other live
	 * CRTCs. Program plane_sram strictly from WB1's own used_rch_mask so WB1 never performs
	 * a one-sided shrink against another CRTC while intra-WB1 paired layers split cleanly. */
	if (rc == 0) {
		for (i = 0; i < wb->hw_plane_count && rc == 0; i++) {
			const struct dijun_vdi_plane *p = &wb->hw_planes[i];

			if (!plane_used[i] || p->sram_prop == 0u)
				continue;
			dijun_dpu_compute_plane_sram(layer_rchs[i], used_rch_mask,
				layer_is_lin_yuv[i] != 0u ? 1 : 0, &wb->plane_sram[i]);
			rc = request_add(&wb_vdi_proxy, &req, p->id, p->sram_prop,
				(uint64_t)(uintptr_t)&wb->plane_sram[i]);
		}
	}

	for (i = 0; i < wb->hw_plane_count && rc == 0; i++) {
		if (!plane_used[i] && wb->hw_planes[i].active_fb_id != 0u) {
			rc = request_add(&wb_vdi_proxy, &req, wb->hw_planes[i].id,
				wb->hw_planes[i].fb_id_prop, 0ull);
			if (rc == 0)
				rc = request_add(&wb_vdi_proxy, &req, wb->hw_planes[i].id,
					wb->hw_planes[i].crtc_id_prop, 0ull);
		}
	}

	if (rc == 0)
		rc = request_commit(&wb_vdi_proxy, &req, DRM_MODE_ATOMIC_ALLOW_MODESET, "wb1-offline");

	if (rc != 0) {
		cross_crtc_abort_reserved(wb, wb->crtc2_id, wb_token);
		if (wb_fence >= 0)
			dijun_vdi_close_owned_fence(wb_fence);
		rmfb_safe(fb_owner, out_fb_id);
		for (i = 0; i < wb->hw_plane_count; i++) {
			if (in_y2r[i] != 0u)
				destroy_blob_safe(fb_owner->fd, in_y2r[i]);
			if (in_sc[i] != 0u)
				destroy_blob_safe(fb_owner->fd, in_sc[i]);
			if (in_tm[i] != 0u)
				destroy_blob_safe(fb_owner->fd, in_tm[i]);
			if (in_fbs[i] != 0u && in_fb_owned[i] != 0u)
				rmfb_transient_safe(fb_owner, in_fbs[i]);
		}
		return rc;
	}

	if (wb->active_wb1_fb_id != 0u)
		rmfb_transient_safe(fb_owner, wb->active_wb1_fb_id);
	wb->active_wb1_fb_id = out_fb_id;
	wb->active_rch_mask = used_rch_mask;
	wb->wb_color_gamut = fb_owner->color_gamut;
	wb->wb_output_color_space = (count > 0u) ? san_layers[0].color_space : 0;
	cross_crtc_commit_reserved(wb, wb->crtc2_id, wb_token, used_rch_mask);
	for (i = 0; i < wb->hw_plane_count; i++) {
		uint32_t prev = wb->hw_planes[i].active_fb_id;
		uint8_t prev_owned = wb->hw_planes[i].active_fb_owned;

		destroy_plane_prepq_blobs(fb_owner, &wb->hw_planes[i]);
		if (plane_used[i]) {
			wb->hw_planes[i].active_y2r_blob = in_y2r[i];
			wb->hw_planes[i].active_scaler_blob = in_sc[i];
			wb->hw_planes[i].active_tm_blob = in_tm[i];
		}
		wb->hw_planes[i].active_fb_id = plane_used[i] ? in_fbs[i] : 0u;
		wb->hw_planes[i].active_fb_owned = plane_used[i] ? in_fb_owned[i] : 0u;
		if (prev != 0u && prev_owned != 0u && prev != wb->hw_planes[i].active_fb_id)
			rmfb_transient_safe(fb_owner, prev);
	}
	wb->offline_commits++;
	if (out_fence != NULL)
		*out_fence = wb_fence;
	else if (wb_fence >= 0)
		dijun_vdi_close_owned_fence(wb_fence);
	return 0;
}

/* ==========================================================================
 * LTPO Phase B: Async DRM_MODE_ATOMIC_NONBLOCK DDIC Self-Refresh
 * (0xbc1e 120->30Hz / 0x5e0a 60->10Hz / 0x5e01 60->1Hz) + >32ms Hard Fuse
 * ========================================================================== */

static int read_hw_backlight_raw(uint32_t *out_hw)
{
	char root[96];
	char path[128];

	if (out_hw == NULL)
		return -EINVAL;
	if (find_backlight(root, sizeof(root)) != 0)
		return -ENOENT;
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	return read_uint_file(path, out_hw);
}

static int read_hw_actual_or_cur_backlight(uint32_t *out_hw)
{
	char root[96];
	char path[128];

	if (out_hw == NULL)
		return -EINVAL;
	if (find_backlight(root, sizeof(root)) != 0)
		return -ENOENT;
	(void)snprintf(path, sizeof(path), "%s/actual_brightness", root);
	if (read_uint_file(path, out_hw) == 0)
		return 0;
	(void)snprintf(path, sizeof(path), "%s/brightness", root);
	return read_uint_file(path, out_hw);
}

static int parse_perf_status_interactive(const char *buf, long len)
{
	long i = 0;

	while (i < len) {
		long ls = i;
		long le;
		size_t llen;

		while (i < len && buf[i] != '\n' && buf[i] != '\r')
			i++;
		le = i;
		while (i < len && (buf[i] == '\n' || buf[i] == '\r'))
			i++;
		while (ls < le && (buf[ls] == ' ' || buf[ls] == '\t'))
			ls++;
		if (ls >= le || buf[ls] == '#')
			continue;
		llen = (size_t)(le - ls);
		if (llen >= 17u && memcmp(&buf[ls], "state=INTERACTION", 17u) == 0)
			return 1;
		if (llen >= 12u && memcmp(&buf[ls], "frame_busy=1", 12u) == 0)
			return 1;
		if (llen >= 17u && memcmp(&buf[ls], "aod_doze_active=1", 17u) == 0)
			return 1;
		if (llen >= 11u && memcmp(&buf[ls], "screen_on=0", 11u) == 0)
			return 1;
		if (llen >= 14u && memcmp(&buf[ls], "dsi_disabled=1", 14u) == 0)
			return 1;
	}
	return 0;
}

void dijun_vdi_phaseb_sample_env(struct dijun_vdi_phaseb_env *env)
{
	uint32_t hw_bl = 0u;
	int fd;

	if (env == NULL)
		return;
	memset(env, 0, sizeof(*env));
	dijun_vdi_ltpo_read_conf(&env->conf);

	if (read_hw_backlight_raw(&hw_bl) == 0) {
		env->bl_readable = 1;
		env->hw_backlight = hw_bl;
	}

	fd = dijun_sys_open_ro(DIJUN_PERF_STATUS_PATH);
	if (fd >= 0) {
		uint64_t age_ms = 0ull;
		char pbuf[DIJUN_VDI_CONF_BUF_BYTES];
		long n = 0;

		if (dijun_sys_file_age_ms(fd, &age_ms) == 0 &&
		    age_ms <= (uint64_t)env->conf.perf_status_max_age_ms) {
			n = dijun_read_conf_full(fd, pbuf, sizeof(pbuf), "perf_daemon.status", NULL);
			if (n > 0) {
				env->perf_status_fresh = 1;
				env->perf_interactive_locked =
					parse_perf_status_interactive(pbuf, n);
			}
		}
		(void)dijun_sys_close(fd);
	}
}

void dijun_vdi_phaseb_note_activity(struct dijun_vdi *v)
{
	int raw_now;

	if (v == NULL || v->is_external)
		return;
	raw_now = dijun_sys_now_ms();
	if (raw_now >= 0)
		v->phase_b_last_activity_ms = (uint64_t)(uint32_t)raw_now + 1ull;
}

static int vdi_has_refresh_tier(const struct dijun_vdi *v, uint32_t hz)
{
	uint32_t i;

	if (v == NULL)
		return 0;
	for (i = 0; i < v->mode_count; i++) {
		if (v->modes[i].refresh == hz)
			return 1;
	}
	return 0;
}

static uint32_t pick_judder_free_panel_hz(const struct dijun_vdi *v, uint32_t content_fps)
{
	if (content_fps == 24u) {
		if (vdi_has_refresh_tier(v, 24u))
			return 24u;
		if (vdi_has_refresh_tier(v, 48u))
			return 48u;
		return 120u; /* 120 = 24 * 5 exact integer multiple; NEVER 60Hz 3:2 judder */
	}
	if (content_fps == 30u) {
		if (vdi_has_refresh_tier(v, 30u))
			return 30u;
		if (vdi_has_refresh_tier(v, 60u))
			return 60u;
		return 120u;
	}
	if (content_fps == 25u || content_fps == 50u) {
		if (vdi_has_refresh_tier(v, 50u))
			return 50u;
		return 120u;
	}
	if (content_fps == 60u) {
		if (vdi_has_refresh_tier(v, 60u))
			return 60u;
		return 120u;
	}
	return 120u;
}

static uint32_t classify_video_interval_fps(uint32_t dt_us)
{
	if (dt_us >= 7500u && dt_us <= 9200u)
		return 120u;
	if (dt_us >= 15500u && dt_us <= 17800u)
		return 60u;
	if (dt_us >= 19200u && dt_us <= 20800u)
		return 50u;
	if (dt_us >= 31800u && dt_us <= 34800u)
		return 30u;
	if (dt_us >= 39200u && dt_us <= 40800u)
		return 25u;
	if (dt_us >= 41000u && dt_us <= 43200u)
		return 24u;
	return 0u;
}

void dijun_vdi_ltpo_touch_boost(struct dijun_vdi *v, uint64_t now_ns)
{
	uint32_t i;

	if (v == NULL || v->is_external)
		return;
	if (now_ns == 0ull)
		now_ns = dijun_sys_now_ns();
	v->ltpo_last_touch_ns = now_ns;
	v->ltpo_cadence_start_ns = 0ull;
	v->ltpo_cadence_frames = 0u;
	v->ltpo_locked_hz = 120u;
	v->ltpo_touch_boost_count++;
	dijun_vdi_phaseb_note_activity(v);
	/* Wave H2 B-6 (P0-1): Arm TrueTone v2 2000ms touch anti-jump freeze on touch activity. */
	if (v->b6_truetone_v2_en != 0u && v->tt2_state.touch_active == 0u) {
		uint64_t touch_ms = now_ns / 1000000ull;
		dijun_vdi_set_b6_truetone_v2_touch(v, 1, touch_ms);
		dijun_vdi_set_b6_truetone_v2_touch(v, 0, touch_ms);
	}

	/* Cancel any pending down-shift coalescence so interactive response stays < 8ms @ 120Hz */
	if (v->has_pending_mode) {
		for (i = 0; i < v->mode_count; i++) {
			if (v->modes[i].id == v->pending_mode_id && v->modes[i].refresh < 120u) {
				v->has_pending_mode = 0;
				break;
			}
		}
	}
}

void dijun_vdi_ltpo_observe_video_frame(struct dijun_vdi *v, uint64_t now_ns)
{
	uint64_t prev_ns;
	uint64_t dt_us64;
	uint32_t dt_us;
	uint32_t fps;

	if (v == NULL || v->is_external)
		return;
	if (now_ns == 0ull)
		now_ns = dijun_sys_now_ns();
	prev_ns = v->ltpo_last_video_pts_ns;
	v->ltpo_last_video_pts_ns = now_ns;
	dijun_vdi_phaseb_note_activity(v);
	if (prev_ns == 0ull || now_ns <= prev_ns)
		return;
	dt_us64 = (now_ns - prev_ns) / 1000ull;
	if (dt_us64 < 5000ull || dt_us64 > 60000ull) {
		v->ltpo_cadence_frames = 0u;
		v->ltpo_cadence_start_ns = 0ull;
		return;
	}
	dt_us = (uint32_t)dt_us64;
	v->ltpo_avg_frame_us = v->ltpo_avg_frame_us == 0u ?
		dt_us : (uint32_t)((v->ltpo_avg_frame_us * 3u + dt_us + 2u) / 4u);
	fps = classify_video_interval_fps(v->ltpo_avg_frame_us);
	if (fps == 0u || fps != v->ltpo_detected_fps) {
		v->ltpo_detected_fps = fps;
		v->ltpo_cadence_frames = fps != 0u ? 1u : 0u;
		v->ltpo_cadence_start_ns = fps != 0u ? prev_ns : 0ull;
		if (fps == 0u)
			v->ltpo_locked_hz = 120u;
		return;
	}
	v->ltpo_cadence_frames++;
	/* Require >= 1500ms without touch AND >= 1500ms steady video cadence before locking */
	if (v->ltpo_last_touch_ns != 0ull && now_ns > v->ltpo_last_touch_ns &&
	    (now_ns - v->ltpo_last_touch_ns) < 1500000000ull) {
		v->ltpo_locked_hz = 120u;
		return;
	}
	if (v->ltpo_cadence_start_ns != 0ull && now_ns >= v->ltpo_cadence_start_ns &&
	    (now_ns - v->ltpo_cadence_start_ns) >= 1500000000ull &&
	    v->ltpo_cadence_frames >= 8u) {
		v->ltpo_locked_hz = pick_judder_free_panel_hz(v, fps);
	}
}

uint32_t dijun_vdi_ltpo_recommend_hz(struct dijun_vdi *v, uint64_t now_ns)
{
	uint64_t last_act_ns;

	if (v == NULL || v->is_external)
		return 60u;
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON ||
	    (v->cur_backlight_known && v->cur_backlight_level == 0u))
		return 0u;
	if (v->aod_active)
		return 30u;
	if (now_ns == 0ull)
		now_ns = dijun_sys_now_ns();

	/* 1. Touch boost < 1500ms -> immediate 120Hz (clamped by Screen-ON thermal Hz cap) */
	if (v->ltpo_last_touch_ns != 0ull && now_ns >= v->ltpo_last_touch_ns &&
	    (now_ns - v->ltpo_last_touch_ns) < 1500000000ull) {
		uint32_t hz_cap = dijun_vdi_thermal_effective_hz_cap(v);
		return (hz_cap > 0u && hz_cap < 120u) ? hz_cap : 120u;
	}

	/* 2. Active video playback (frame seen within last 250ms) -> locked integer-multiple Hz */
	if (v->ltpo_last_video_pts_ns != 0ull && now_ns >= v->ltpo_last_video_pts_ns &&
	    (now_ns - v->ltpo_last_video_pts_ns) <= 250000000ull && v->ltpo_locked_hz > 0u) {
		uint32_t hz_cap = dijun_vdi_thermal_effective_hz_cap(v);
		return (hz_cap > 0u && v->ltpo_locked_hz > hz_cap) ? hz_cap : v->ltpo_locked_hz;
	}

	/* 3. Static reading >= 3000ms -> smooth step into 10Hz -> 1Hz (when unfused & DBV safe) */
	last_act_ns = v->ltpo_last_touch_ns > v->ltpo_last_video_pts_ns ?
		v->ltpo_last_touch_ns : v->ltpo_last_video_pts_ns;
	if (!v->phase_b_fused &&
	    (!v->cur_backlight_known ||
	     dijun_vdi_backlight_map_to_hw(v->cur_backlight_level, DIJUN_BL_HW_MAX_DEFAULT) >=
	     DIJUN_LTPO_IC_DIMMING_DBV_THRESHOLD)) {
		if (v->phase_b_active && v->phase_b_active_ddic_hz > 0u)
			return v->phase_b_active_ddic_hz;
		if (last_act_ns != 0ull && now_ns > last_act_ns) {
			uint64_t static_ns = now_ns - last_act_ns;
			if (static_ns >= 4500000000ull)
				return 1u;
			if (static_ns >= 3000000000ull)
				return 10u;
		}
	}
	{
		uint32_t rec_hz = v->hw_mode < v->mode_count ? v->modes[v->hw_mode].refresh : 120u;
		uint32_t hz_cap = dijun_vdi_thermal_effective_hz_cap(v);
		return (hz_cap > 0u && rec_hz > hz_cap) ? hz_cap : rec_hz;
	}
}

uint64_t dijun_vdi_ltpo_pack_cadence_state(const struct dijun_vdi *v)
{
	uint64_t rec_hz;

	if (v == NULL)
		return 0ull;
	rec_hz = dijun_vdi_ltpo_recommend_hz((struct dijun_vdi *)v, dijun_sys_now_ns()) & 0xFFu;
	return rec_hz |
		((uint64_t)(v->ltpo_detected_fps & 0xFFu) << 8) |
		((uint64_t)(v->ltpo_locked_hz & 0xFFu) << 16) |
		((uint64_t)(v->ltpo_touch_boost_count & 0xFFFFu) << 24) |
		((uint64_t)(v->hdr_vivid_active ? 1u : 0u) << 40) |
		((uint64_t)(v->spatial_dap_vision_active ? 1u : 0u) << 41) |
		((uint64_t)(v->sdr_ui_oetf_max & 0xFFFu) << 48);
}

const char *dijun_vdi_phaseb_fuse_reason_name(uint32_t reason)
{
	switch (reason) {
	case DIJUN_PHASEB_FUSE_NONE: return "none";
	case DIJUN_PHASEB_FUSE_LATENCY: return "latency_gt_32ms";
	case DIJUN_PHASEB_FUSE_EBUSY: return "consec_ebusy";
	case DIJUN_PHASEB_FUSE_IOCTL_ERR: return "consec_ioctl_err";
	case DIJUN_PHASEB_FUSE_UNSUPPORTED: return "nonblock_unsupported";
	default: return "unknown";
	}
}

static void write_phaseb_state_file(const struct dijun_vdi *v)
{
	char text[512];
	uint32_t base_hz = 0u;
	int n;
	int fd;

	if (v == NULL || v->is_external)
		return;
	if (v->hw_mode < v->mode_count)
		base_hz = v->modes[v->hw_mode].refresh;
	n = snprintf(text, sizeof(text),
		"phase_b_enabled=%d\n"
		"phase_b_active=%d\n"
		"phase_b_fused=%d\n"
		"fuse_reason=%s\n"
		"active_hskew=0x%04x\n"
		"active_ddic_hz=%u\n"
		"base_hz=%u\n"
		"last_ioctl_us=%llu\n"
		"max_ioctl_us=%llu\n"
		"fuse_limit_us=%u\n"
		"enter_count=%u\n"
		"leave_count=%u\n"
		"consec_errors=%u\n"
		"ddic_modes_found=%u\n"
		"thrash_level=%u\n"
		"hysteresis_blocks=%u\n",
		v->phase_b_conf_enabled ? 1 : 0,
		v->phase_b_active ? 1 : 0,
		v->phase_b_fused ? 1 : 0,
		dijun_vdi_phaseb_fuse_reason_name(v->phase_b_fuse_reason),
		(unsigned int)v->phase_b_active_hskew,
		v->phase_b_active_ddic_hz,
		base_hz,
		(unsigned long long)v->phase_b_last_ioctl_us,
		(unsigned long long)v->phase_b_max_ioctl_us,
		v->phase_b_fuse_timeout_us,
		v->phase_b_enter_count,
		v->phase_b_leave_count,
		v->phase_b_consec_errors,
		v->ddic_mode_count,
		v->phase_b_thrash_level,
		v->phase_b_hysteresis_blocks);
	if (n <= 0 || n >= (int)sizeof(text))
		return;
	fd = dijun_sys_open_create(DIJUN_LTPO_PHASEB_STATE_PATH,
		O_WRONLY | O_CREAT | O_TRUNC, 0644u);
	if (fd < 0)
		return;
	(void)dijun_sys_write(fd, text, (size_t)n);
	(void)dijun_sys_close(fd);
}

static uint64_t gamut_status_mix_u64(uint64_t h, uint64_t v)
{
	h ^= v;
	return h * 1099511628211ull;
}

/* Resolve active physical CRTC-0 gamut for RGB layer matching and observability.
 * On cold boot, sync_multipanel_color_and_mi_disp_on_power_on() loads CIE 2015 P3
 * 3DLUT (miLut_16.txt) before RenderService calls SetDisplayColorGamut(), leaving
 * v->color_gamut == 0 while post_3dlut_en == 1. Aligning the effective gamut prevents
 * silent gamut mismatch and false rgb_gamut_hw_allowed == 0. */
int32_t dijun_vdi_effective_crtc_gamut(const struct dijun_vdi *v)
{
	int hdr_bypass;

	if (v == NULL)
		return 0;
	if (v->color_gamut > 0)
		return v->color_gamut;
	/* Match L5599 post-3DLUT HDR bypass gate: when HDR bypasses 3DLUT, never
	 * deduce an SDR P3/sRGB gamut from post_3dlut_en. */
	hdr_bypass = (v->post_3dlut_hdr_bypassed != 0 ||
		(v->color_gamut >= 8 && v->color_gamut <= 10) ||
		v->hdr_meta_active != 0 || v->spatial_dap_vision_active != 0 ||
		v->hdr_vivid_active != 0 || v->peak_hdr_hw_enabled != 0) ? 1 : 0;
	if (v->post_3dlut_en != 0 && !hdr_bypass) {
		switch (v->cie2015_profile_active) {
		case DIJUN_CIE2015_PROFILE_SRGB_D65:
		case DIJUN_CIE2015_PROFILE_SRGB_D75:
			return 4; /* COLOR_GAMUT_SRGB */
		case DIJUN_CIE2015_PROFILE_P3_D65:
		case DIJUN_CIE2015_PROFILE_P3_D75:
			return 6; /* COLOR_GAMUT_DISPLAY_P3 */
		default:
			if (v->color_mode_preset == DIJUN_COLOR_MODE_SRGB)
				return 4;
			if (v->color_mode_preset == DIJUN_COLOR_MODE_PRO_CIE2015)
				return 6;
			break;
		}
	}
	return 0; /* COLOR_GAMUT_NATIVE */
}

void dijun_vdi_maybe_export_gamut_status(struct dijun_vdi *v,
	int rgb_gamut_guard, int force)
{
	uint32_t vsync_drops;
	int32_t eff_gamut;
	uint64_t sig;
	uint64_t now_ms;
	const char *path;
	char text[512];
	int n;
	int fd;

	if (v == NULL || v->is_external)
		return;
	eff_gamut = dijun_vdi_effective_crtc_gamut(v);
	vsync_drops = __atomic_load_n(&v->vsync_short_jitter_drops, __ATOMIC_RELAXED);
	sig = 14695981039346656037ull;
	sig = gamut_status_mix_u64(sig, (uint64_t)v->rgb_gamut_client_fallbacks);
	sig = gamut_status_mix_u64(sig, (uint64_t)v->rgb_gamut_hw_allowed);
	sig = gamut_status_mix_u64(sig, (uint64_t)v->afbc_overlay_client_fallbacks);
	sig = gamut_status_mix_u64(sig, (uint64_t)vsync_drops);
	sig = gamut_status_mix_u64(sig, (uint64_t)v->blend_srcover_premulti_cnt);
	sig = gamut_status_mix_u64(sig, (uint64_t)v->dmta_ignore_alpha_cnt);
	sig = gamut_status_mix_u64(sig, (uint64_t)(uint32_t)eff_gamut);
	sig = gamut_status_mix_u64(sig, (uint64_t)(rgb_gamut_guard ? 1u : 0u));

	if (v->gamut_status_writes > 0u && sig == v->gamut_status_last_sig)
		return;

	now_ms = dijun_sys_now_ns() / 1000000ull;
	if (!force && v->gamut_status_writes > 0u &&
	    v->gamut_status_last_write_ms != 0ull &&
	    now_ms >= v->gamut_status_last_write_ms &&
	    (now_ms - v->gamut_status_last_write_ms) < DIJUN_DPU_GAMUT_STATUS_INTERVAL_MS) {
		return;
	}
	if (!force && v->gamut_status_writes == 0u &&
	    v->gamut_status_last_write_ms != 0ull &&
	    now_ms >= v->gamut_status_last_write_ms &&
	    (now_ms - v->gamut_status_last_write_ms) < DIJUN_DPU_GAMUT_STATUS_INTERVAL_MS) {
		return;
	}

	n = snprintf(text, sizeof(text),
		"rgb_gamut_client_fallbacks=%u\n"
		"rgb_gamut_hw_allowed=%u\n"
		"afbc_overlay_client_fallbacks=%u\n"
		"vsync_short_jitter_drops=%u\n"
		"blend_srcover_premulti_cnt=%u\n"
		"dmta_ignore_alpha_cnt=%u\n"
		"crtc_color_gamut=%d\n"
		"rgb_gamut_match_guard=%d\n",
		v->rgb_gamut_client_fallbacks,
		v->rgb_gamut_hw_allowed,
		v->afbc_overlay_client_fallbacks,
		vsync_drops,
		v->blend_srcover_premulti_cnt,
		v->dmta_ignore_alpha_cnt,
		eff_gamut,
		rgb_gamut_guard ? 1 : 0);
	if (n <= 0 || n >= (int)sizeof(text))
		return;

	path = (v->gamut_status_path_override[0] != '\0') ?
		v->gamut_status_path_override : DIJUN_DPU_GAMUT_STATUS_PATH;
	fd = dijun_sys_open_create(path,
		O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644u);
	v->gamut_status_last_write_ms = now_ms;
	if (fd < 0)
		return;
	(void)dijun_sys_write(fd, text, (size_t)n);
	(void)dijun_sys_close(fd);
	v->gamut_status_last_sig = sig;
	v->gamut_status_writes++;
}

static int phaseb_req_add(struct dijun_vdi_atomic_req *req,
	uint32_t obj, uint32_t prop, uint64_t value)
{
	int i;
	int obj_idx = -1;
	int insert_pos = 0;

	if (prop == 0u)
		return 0;
	if (req->prop_count >= DIJUN_VDI_REQ_PROP)
		return -E2BIG;
	for (i = 0; i < req->obj_count; i++) {
		insert_pos += (int)req->counts[i];
		if (req->objs[i] == obj) {
			obj_idx = i;
			break;
		}
	}
	if (obj_idx >= 0) {
		int tail = req->prop_count - insert_pos;

		if (tail > 0) {
			memmove(&req->props[insert_pos + 1], &req->props[insert_pos],
				(size_t)tail * sizeof(req->props[0]));
			memmove(&req->values[insert_pos + 1], &req->values[insert_pos],
				(size_t)tail * sizeof(req->values[0]));
		}
		req->counts[obj_idx]++;
		req->props[insert_pos] = prop;
		req->values[insert_pos] = value;
		req->prop_count++;
		return 0;
	}
	if (req->obj_count >= DIJUN_VDI_REQ_OBJ)
		return -E2BIG;
	req->objs[req->obj_count] = obj;
	req->counts[req->obj_count] = 1u;
	req->obj_count++;
	req->props[req->prop_count] = prop;
	req->values[req->prop_count] = value;
	req->prop_count++;
	return 0;
}

static int phaseb_add_plane_props_self(const struct dijun_vdi *v,
	struct dijun_vdi_phaseb_job *job, uint32_t plane_idx, uint32_t plane_id,
	uint32_t ext_prop, uint32_t protected_prop, uint32_t sharefd_prop, uint32_t sram_prop,
	uint32_t rch_id_prop, uint32_t cmdlist_prop, int32_t rch_id,
	uint16_t active_rch_mask, int is_linear_planar_yuv, int is_10bit, int is_protected,
	int32_t width, int32_t dma_fd)
{
	uint32_t slot = plane_idx < DIJUN_VDI_MAX_PLANES ? plane_idx : 0u;
	int rc = 0;

	if (is_protected && (ext_prop == 0u || protected_prop == 0u))
		return -EACCES;

	memset(&job->plane_ext[slot], 0, sizeof(job->plane_ext[slot]));
	job->plane_ext[slot].axi_id = (v->is_external || width >= 3840 || is_10bit) ? 1u : 0u;
	job->plane_ext[slot].protected_en = is_protected ? 1u : 0u;
	if (protected_prop != 0u)
		rc = phaseb_req_add(&job->req, plane_id, protected_prop,
			is_protected ? 1ull : 0ull);
	if (rc == 0 && ext_prop != 0u)
		rc = phaseb_req_add(&job->req, plane_id, ext_prop,
			(uint64_t)(uintptr_t)&job->plane_ext[slot]);
	if (rc == 0 && rch_id_prop != 0u && rch_id >= 0 && rch_id < (int32_t)DIJUN_RCH_COUNT)
		rc = phaseb_req_add(&job->req, plane_id, rch_id_prop,
			(uint64_t)(uint32_t)rch_id);
	if (rc == 0 && cmdlist_prop != 0u && rch_id >= 0 && rch_id < (int32_t)DIJUN_RCH_COUNT)
		rc = phaseb_req_add(&job->req, plane_id, cmdlist_prop,
			dijun_dpu_encode_rch_cmdlist_prop((uint8_t)rch_id));
	if (rc == 0 && sharefd_prop != 0u)
		rc = phaseb_req_add(&job->req, plane_id, sharefd_prop,
			dma_fd >= 0 ? (uint64_t)(int64_t)dma_fd : (uint64_t)(int64_t)-1);
	if (rc == 0 && sram_prop != 0u) {
		dijun_dpu_compute_plane_sram(rch_id, active_rch_mask,
			is_linear_planar_yuv, &job->plane_sram[slot]);
		rc = phaseb_req_add(&job->req, plane_id, sram_prop,
			(uint64_t)(uintptr_t)&job->plane_sram[slot]);
	}
	return rc;
}

void dijun_vdi_phaseb_release_job_fds(struct dijun_vdi_phaseb_job *job)
{
	uint32_t i;

	if (job == NULL)
		return;
	if (job->cross_crtc_reserved != 0u) {
		cross_crtc_abort_reserved(job->cross_crtc_owner, job->cross_crtc_id,
			job->cross_crtc_token);
		job->cross_crtc_reserved = 0u;
		job->cross_crtc_token = 0ull;
	}
	for (i = 0u; i < job->owned_fd_count && i < DIJUN_VDI_MAX_PLANES; i++) {
		if (job->owned_fds[i] >= 0) {
			(void)dijun_sys_close(job->owned_fds[i]);
			job->owned_fds[i] = -1;
		}
	}
	job->owned_fd_count = 0u;
}

static int phaseb_dup_res_fd(struct dijun_vdi_phaseb_job *job, int32_t res_fd,
	int32_t *out_fd)
{
	int32_t dup_fd;

	if (out_fd == NULL)
		return -EINVAL;
	*out_fd = -1;
	if (res_fd < 0)
		return 0;
	if (job == NULL || job->owned_fd_count >= DIJUN_VDI_MAX_PLANES)
		return -EMFILE;
	dup_fd = dijun_sys_dup_cloexec(res_fd);
	if (dup_fd < 0)
		return -(errno != 0 ? errno : EBADF);
	job->owned_fds[job->owned_fd_count++] = dup_fd;
	*out_fd = dup_fd;
	return 0;
}

static int phaseb_build_atomic_req(const struct dijun_vdi *v,
	struct dijun_vdi_phaseb_job *job, uint32_t mode_blob_id)
{
	uint32_t i;
	int rc = 0;
	int attached_any = 0;

	memset(&job->req, 0, sizeof(job->req));
	memset(&job->crtc_ext, 0, sizeof(job->crtc_ext));
	for (i = 0u; i < DIJUN_VDI_MAX_PLANES; i++)
		job->owned_fds[i] = -1;
	job->owned_fd_count = 0u;
	job->cross_crtc_owner = NULL;
	job->cross_crtc_id = 0u;
	job->cross_crtc_rch_mask = 0u;
	job->cross_crtc_reserved = 0u;
	job->cross_crtc_token = 0ull;
	job->crtc_ext.mixer_type = DPU_CRTC_NONE;
	job->crtc_ext.lm_width = v->fb_width <= 4096u ? (uint16_t)v->fb_width : 4096u;
	job->crtc_ext.lm_height = v->fb_height <= 4096u ? (uint16_t)v->fb_height : 4096u;
	job->committed_frame_no = v->xring_frame_no + 1ull;

	rc = phaseb_req_add(&job->req, v->crtc_id, v->crtc_active_prop, 1ull);
	if (rc == 0)
		rc = phaseb_req_add(&job->req, v->crtc_id, v->crtc_mode_id_prop,
			(uint64_t)mode_blob_id);
	if (rc == 0 && v->crtc_update_en_prop != 0u)
		rc = phaseb_req_add(&job->req, v->crtc_id, v->crtc_update_en_prop, 1ull);
	if (rc == 0 && v->crtc_ext_state_prop != 0u && v->fb_width > 0u && v->fb_height > 0u)
		rc = phaseb_req_add(&job->req, v->crtc_id, v->crtc_ext_state_prop,
			(uint64_t)(uintptr_t)&job->crtc_ext);
	if (rc == 0 && v->crtc_frame_no_prop != 0u)
		rc = phaseb_req_add(&job->req, v->crtc_id, v->crtc_frame_no_prop,
			job->committed_frame_no);
	if (rc == 0)
		rc = phaseb_req_add(&job->req, v->connector_id, v->conn_crtc_id_prop,
			(uint64_t)v->crtc_id);
	if (rc == 0 && v->hdr_meta_active && v->conn_hdr_output_meta_prop != 0u &&
	    v->hdr_output_blob != 0u)
		rc = phaseb_req_add(&job->req, v->connector_id, v->conn_hdr_output_meta_prop,
			(uint64_t)v->hdr_output_blob);
	if (rc != 0)
		return rc;

	/* Attach resident planes using stack-local job buffers (zero pointers into v) */
	if (v->last_commit_was_layers && v->last_layer_count > 0u) {
		int plane_used[DIJUN_VDI_MAX_PLANES];
		int scan_used[DIJUN_VDI_MAX_PLANES];
		uint16_t phaseb_rch_mask = 0u;

		memset(scan_used, 0, sizeof(scan_used));
		for (i = 0; i < v->last_layer_count; i++) {
			const struct dijun_vdi_layer_commit *lc = &v->last_layers[i];
			const struct dijun_vdi_plane *p;
			int32_t rch_id;

			if (lc->plane_index >= v->hw_plane_count || scan_used[lc->plane_index])
				continue;
			if (v->hw_planes[lc->plane_index].active_fb_id == 0u)
				continue;
			scan_used[lc->plane_index] = 1;
			p = &v->hw_planes[lc->plane_index];
			if (v->has_cmdlist_rch_pool) {
				rch_id = p->active_rch_id;
				if (rch_id < 0 || rch_id >= (int32_t)DIJUN_RCH_COUNT)
					return -EINVAL;
				if ((phaseb_rch_mask & (uint16_t)(1u << (uint32_t)rch_id)) != 0u)
					return -EINVAL;
			} else {
				rch_id = p->active_rch_id >= 0 ? p->active_rch_id :
					(p->has_rch_id ? (int32_t)p->rch_id : (int32_t)DIJUN_RCH_G_0);
			}
			if (rch_id >= 0 && rch_id < (int32_t)DIJUN_RCH_COUNT)
				phaseb_rch_mask |= (uint16_t)(1u << (uint32_t)rch_id);
		}
		if (phaseb_rch_mask != 0u) {
			rc = cross_crtc_try_reserve_mask(v, v->crtc_id, phaseb_rch_mask, 0u,
				&job->cross_crtc_token);
			if (rc != 0)
				return rc;
			job->cross_crtc_owner = v;
			job->cross_crtc_id = v->crtc_id;
			job->cross_crtc_rch_mask = phaseb_rch_mask;
			job->cross_crtc_reserved = 1u;
		}

		memset(plane_used, 0, sizeof(plane_used));
		for (i = 0; i < v->last_layer_count && rc == 0; i++) {
			const struct dijun_vdi_layer_commit *lc = &v->last_layers[i];
			const struct dijun_vdi_plane *p;
			uint32_t fb_id;
			uint32_t drm_fmt;
			int is_lin_yuv;
			int is_10bit;
			int32_t rch_id;
			int32_t res_fd;

			if (lc->plane_index >= v->hw_plane_count || plane_used[lc->plane_index])
				continue;
			fb_id = v->hw_planes[lc->plane_index].active_fb_id;
			if (fb_id == 0u)
				continue;
			plane_used[lc->plane_index] = 1;
			attached_any = 1;
			p = &v->hw_planes[lc->plane_index];
			drm_fmt = dijun_vdi_pixel_format_to_drm(lc->format, NULL);
			is_lin_yuv = (lc->modifier == 0ull) && format_is_planar_yuv_multiplane(drm_fmt);
			is_10bit = dijun_vdi_format_is_10bit(lc->format);
			rch_id = p->active_rch_id >= 0 ? p->active_rch_id :
				(p->has_rch_id ? (int32_t)p->rch_id : (int32_t)DIJUN_RCH_G_0);
			res_fd = (p->resident_fd_valid != 0u && p->resident_fd >= 0) ?
				p->resident_fd : -1;
			{
				int32_t dup_res_fd = -1;
				rc = phaseb_dup_res_fd(job, res_fd, &dup_res_fd);
				res_fd = dup_res_fd;
			}
			if (rc != 0)
				break;

			rc = phaseb_req_add(&job->req, p->id, p->fb_id_prop, fb_id);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->crtc_id_prop, v->crtc_id);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->src_x_prop,
					(uint64_t)(uint32_t)lc->src_x << 16);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->src_y_prop,
					(uint64_t)(uint32_t)lc->src_y << 16);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->src_w_prop,
					(uint64_t)(uint32_t)lc->src_w << 16);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->src_h_prop,
					(uint64_t)(uint32_t)lc->src_h << 16);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->crtc_x_prop,
					(uint64_t)(uint32_t)lc->dst_x);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->crtc_y_prop,
					(uint64_t)(uint32_t)lc->dst_y);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->crtc_w_prop,
					(uint64_t)(uint32_t)lc->dst_w);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, p->id, p->crtc_h_prop,
					(uint64_t)(uint32_t)lc->dst_h);
			if (rc == 0 && p->zpos_prop != 0u)
				rc = phaseb_req_add(&job->req, p->id, p->zpos_prop, lc->zpos);
			if (rc == 0 && p->alpha_prop != 0u)
				rc = phaseb_req_add(&job->req, p->id, p->alpha_prop, lc->alpha);
			if (rc == 0 && p->blend_mode_prop != 0u)
				rc = phaseb_req_add(&job->req, p->id, p->blend_mode_prop,
					lc->blend_mode);
			if (rc == 0 && p->rotation_prop != 0u)
				rc = phaseb_req_add(&job->req, p->id, p->rotation_prop,
					lc->rotation);
			if (rc == 0 && p->acquire_fence_fd_prop != 0u)
				rc = phaseb_req_add(&job->req, p->id, p->acquire_fence_fd_prop,
					(uint64_t)(int64_t)-1);
			if (rc == 0 && p->prepq_y2r_en_prop != 0u) {
				uint32_t y2r_blob = p->prepq_y2r_prop != 0u ?
					p->active_y2r_blob : 0u;

				rc = phaseb_req_add(&job->req, p->id, p->prepq_y2r_en_prop,
					y2r_blob ? 1ull : 0ull);
				if (rc == 0 && y2r_blob != 0u)
					rc = phaseb_req_add(&job->req, p->id, p->prepq_y2r_prop,
						y2r_blob);
			}
			if (rc == 0 && p->prepq_scaler_en_prop != 0u) {
				uint32_t sc_blob = p->prepq_scaler_prop != 0u ?
					p->active_scaler_blob : 0u;

				rc = phaseb_req_add(&job->req, p->id, p->prepq_scaler_en_prop,
					sc_blob ? 1ull : 0ull);
				if (rc == 0 && sc_blob != 0u)
					rc = phaseb_req_add(&job->req, p->id, p->prepq_scaler_prop,
						sc_blob);
			}
			if (rc == 0 && p->prepq_tm_en_prop != 0u) {
				uint32_t tm_blob = p->prepq_tm_prop != 0u ?
					p->active_tm_blob : 0u;

				rc = phaseb_req_add(&job->req, p->id, p->prepq_tm_en_prop,
					tm_blob ? 1ull : 0ull);
				if (rc == 0 && tm_blob != 0u)
					rc = phaseb_req_add(&job->req, p->id, p->prepq_tm_prop,
						tm_blob);
			}
			if (rc == 0)
				rc = phaseb_add_plane_props_self(v, job, lc->plane_index, p->id,
					p->ext_state_prop, p->protected_prop, p->sharefd_prop,
					p->sram_prop, p->rch_id_prop, p->cmdlist_node_id_prop,
					rch_id, phaseb_rch_mask, is_lin_yuv, is_10bit,
					lc->is_protected != 0u, lc->width, res_fd);
		}
	}
	if (!attached_any && rc == 0) {
		uint32_t fb_id = v->active_client_fb != 0u ? v->active_client_fb :
			((v->splash_fb_id[0] != 0u && v->frame_commit_count == 0u) ?
				v->splash_fb_id[0] : v->fb_id[0]);

		if (fb_id != 0u) {
			uint32_t rch_prop = v->hw_plane_count > 0u ?
				v->hw_planes[0].rch_id_prop : 0u;
			uint32_t cmd_prop = v->hw_plane_count > 0u ?
				v->hw_planes[0].cmdlist_node_id_prop : 0u;
			uint32_t sram_prop = v->hw_plane_count > 0u ?
				v->hw_planes[0].sram_prop : 0u;
			int32_t def_rch = v->last_client_rch_id >= 0 ?
				v->last_client_rch_id :
				((v->hw_plane_count > 0u && !v->has_cmdlist_rch_pool &&
				  v->hw_planes[0].has_rch_id) ?
					(int32_t)v->hw_planes[0].rch_id :
					(int32_t)DIJUN_RCH_G_0);
			int32_t client_res_fd = (fb_id == v->active_client_fb &&
				v->active_client_fd_valid != 0u && v->active_client_fd >= 0) ?
				v->active_client_fd : -1;
			{
				int32_t dup_client_fd = -1;
				rc = phaseb_dup_res_fd(job, client_res_fd, &dup_client_fd);
				client_res_fd = dup_client_fd;
			}
			int client_10bit = (fb_id == v->active_client_fb) ?
				dijun_vdi_format_is_10bit(v->last_client_format) : 0;
			int client_lin_yuv = 0;

			if (fb_id == v->active_client_fb) {
				uint32_t client_drm_fmt =
					dijun_vdi_pixel_format_to_drm(v->last_client_format, NULL);
				client_lin_yuv = (v->last_client_modifier == 0ull) &&
					format_is_planar_yuv_multiplane(client_drm_fmt);
			}
			if (rc == 0) {
				if (def_rch < 0 || def_rch >= (int32_t)DIJUN_RCH_COUNT) {
					rc = -EINVAL;
				} else {
					uint16_t def_mask = (uint16_t)(1u << (uint32_t)def_rch);

					rc = cross_crtc_try_reserve_mask(v, v->crtc_id, def_mask, 0u,
						&job->cross_crtc_token);
					if (rc == 0) {
						job->cross_crtc_owner = v;
						job->cross_crtc_id = v->crtc_id;
						job->cross_crtc_rch_mask = def_mask;
						job->cross_crtc_reserved = 1u;
					}
				}
			}

			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_fb_id_prop, fb_id);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_crtc_id_prop,
					v->crtc_id);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_src_x_prop, 0ull);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_src_y_prop, 0ull);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_src_w_prop,
					((uint64_t)v->fb_width << 16));
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_src_h_prop,
					((uint64_t)v->fb_height << 16));
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_crtc_x_prop, 0ull);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_crtc_y_prop, 0ull);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_crtc_w_prop,
					v->fb_width);
			if (rc == 0)
				rc = phaseb_req_add(&job->req, v->plane_id, v->plane_crtc_h_prop,
					v->fb_height);
			if (rc == 0 && v->hw_plane_count > 0u) {
				const struct dijun_vdi_plane *p0 = &v->hw_planes[0];

				if (p0->zpos_prop != 0u)
					rc = phaseb_req_add(&job->req, v->plane_id,
						p0->zpos_prop, 0ull);
				if (rc == 0 && p0->acquire_fence_fd_prop != 0u)
					rc = phaseb_req_add(&job->req, v->plane_id,
						p0->acquire_fence_fd_prop,
						(uint64_t)(int64_t)-1);
				if (rc == 0 && p0->prepq_y2r_en_prop != 0u)
					rc = phaseb_req_add(&job->req, v->plane_id,
						p0->prepq_y2r_en_prop, 0ull);
				if (rc == 0 && p0->prepq_scaler_en_prop != 0u) {
					uint32_t sc_blob = (fb_id == v->active_client_fb &&
						p0->prepq_scaler_prop != 0u) ?
						p0->active_scaler_blob : 0u;

					rc = phaseb_req_add(&job->req, v->plane_id,
						p0->prepq_scaler_en_prop, sc_blob ? 1ull : 0ull);
					if (rc == 0 && sc_blob != 0u)
						rc = phaseb_req_add(&job->req, v->plane_id,
							p0->prepq_scaler_prop, sc_blob);
				}
				if (rc == 0 && p0->prepq_tm_en_prop != 0u)
					rc = phaseb_req_add(&job->req, v->plane_id,
						p0->prepq_tm_en_prop, 0ull);
			}
			if (rc == 0) {
				uint16_t def_mask = (def_rch >= 0 && def_rch < (int32_t)DIJUN_RCH_COUNT) ?
					(uint16_t)(1u << (uint32_t)def_rch) : 0u;
				uint32_t prot_prop = v->hw_plane_count > 0u ?
					v->hw_planes[0].protected_prop : 0u;

				rc = phaseb_add_plane_props_self(v, job, 0u, v->plane_id,
					v->plane_ext_state_prop, prot_prop, v->plane_sharefd_prop,
					sram_prop, rch_prop, cmd_prop, def_rch, def_mask,
					client_lin_yuv, client_10bit, 0,
					(int32_t)v->fb_width, client_res_fd);
			}
		}
	}
	if (rc != 0)
		dijun_vdi_phaseb_release_job_fds(job);
	return rc;
}

static int phaseb_find_ddic_by_hskew(const struct dijun_vdi *v, uint16_t hskew)
{
	uint32_t i;

	for (i = 0; i < v->ddic_mode_count && i < DIJUN_VDI_MAX_DDIC_MODES; i++) {
		if (v->ddic_modes[i].hskew == hskew &&
		    v->ddic_modes[i].width == v->fb_width &&
		    v->ddic_modes[i].height == v->fb_height)
			return (int)i;
	}
	return -1;
}

static int phaseb_pick_ddic_index(const struct dijun_vdi *v,
	const struct dijun_vdi_ltpo_conf *cfg, uint64_t idle_elapsed_ms)
{
	uint32_t base_hz;
	uint64_t step_ms = cfg->idle_ms;
	int idx = -1;

	if (v == NULL || cfg == NULL || v->ddic_mode_count == 0u || idle_elapsed_ms < step_ms)
		return -1;
	if (cfg->target_hskew != 0u)
		return phaseb_find_ddic_by_hskew(v, cfg->target_hskew);

	base_hz = v->hw_mode < v->mode_count ? v->modes[v->hw_mode].refresh : 120u;
	if (base_hz >= 120u) {
		if (idle_elapsed_ms >= step_ms * 3ull && cfg->min_vrr_hz <= 1u)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_1HZ);
		if (idx < 0 && idle_elapsed_ms >= step_ms * 2ull && cfg->min_vrr_hz <= 10u)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ);
		if (idx < 0)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_AUTO_120_TO_30HZ);
		if (idx < 0 && cfg->min_vrr_hz <= 10u)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ);
	} else {
		if (idle_elapsed_ms >= step_ms * 2ull && cfg->min_vrr_hz <= 1u)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_1HZ);
		if (idx < 0 && cfg->min_vrr_hz <= 10u)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ);
		if (idx < 0 && cfg->min_vrr_hz <= 10u)
			idx = phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_AUTO_60_TO_10HZ);
	}
	return idx;
}

static void phaseb_trip_fuse_locked(struct dijun_vdi *v, uint32_t reason,
	uint64_t elapsed_us, int err_code)
{
	if (v == NULL)
		return;
	if (!v->phase_b_fused) {
		v->phase_b_fused = 1;
		v->phase_b_fuse_reason = reason;
		v->phase_b_fuse_latency_us = elapsed_us;
		vdi_log("ltpo-phaseb FUSED permanent=1 reason=%s elapsed_us=%llu limit_us=%u errno=%d fallback=phase-a",
			dijun_vdi_phaseb_fuse_reason_name(reason),
			(unsigned long long)elapsed_us,
			v->phase_b_fuse_timeout_us, err_code);
	}
	write_phaseb_state_file(v);
}

#define DIJUN_PHASEB_SHORT_DWELL_MS 3000ull
#define DIJUN_PHASEB_THRASH_DECAY_MS 15000ull
#define DIJUN_PHASEB_COOLDOWN_CAP_MS 10000ull
#define DIJUN_PHASEB_MAX_THRASH_LEVEL 4u

static uint64_t phaseb_now_ms_nonzero(void)
{
	int raw_now = dijun_sys_now_ms();

	return raw_now >= 0 ? ((uint64_t)(uint32_t)raw_now + 1ull) : 0ull;
}

static void phaseb_record_leave_dwell(struct dijun_vdi *v)
{
	uint64_t now_ms = phaseb_now_ms_nonzero();

	if (v == NULL || now_ms == 0ull)
		return;
	v->phase_b_last_leave_ms = now_ms;
	if (v->phase_b_last_enter_ms > 0ull && now_ms >= v->phase_b_last_enter_ms) {
		uint64_t dwell_ms = now_ms - v->phase_b_last_enter_ms;

		if (dwell_ms < DIJUN_PHASEB_SHORT_DWELL_MS) {
			if (v->phase_b_thrash_level < DIJUN_PHASEB_MAX_THRASH_LEVEL)
				v->phase_b_thrash_level++;
			v->phase_b_last_thrash_ms = now_ms;
		} else {
			v->phase_b_thrash_level = 0u;
			v->phase_b_last_thrash_ms = 0ull;
		}
	}
	v->phase_b_last_enter_ms = 0ull;
}

int dijun_vdi_phaseb_prepare_job(struct dijun_vdi *v,
	const struct dijun_vdi_phaseb_env *env,
	int dp_active, int wb_active,
	struct dijun_vdi_phaseb_job *job)
{
	int gates_ok = 1;
	int raw_now;
	uint64_t now_ms;
	uint64_t idle_elapsed_ms = 0ull;
	int target_idx;
	uint32_t eff_min_bl;
	const char *leave_reason = NULL;

	if (v == NULL || env == NULL || job == NULL)
		return DIJUN_PHASEB_ACTION_NONE;
	memset(job, 0, sizeof(*job));
	job->action = DIJUN_PHASEB_ACTION_NONE;
	job->fd = -1;

	if (v->is_external || v->init_state <= 0 || v->fd < 0 || v->ddic_mode_count == 0u)
		return DIJUN_PHASEB_ACTION_NONE;

	/* Refresh runtime policy thresholds (preserving permanent phase_b_fused!) */
	dijun_vdi_apply_ltpo_conf(v, &env->conf, 0);
	eff_min_bl = v->phase_b_min_bl_threshold;

	/* Never touch DRM when panel is off, in DOZE/AOD, PRE_ON, or handoff incomplete */
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON ||
	    v->aod_active || v->pre_on_active || !v->handoff_done) {
		if (v->phase_b_active)
			phaseb_clear_active_fields(v);
		v->phase_b_last_enter_ms = 0ull;
		v->phase_b_thrash_level = 0u;
		v->phase_b_last_thrash_ms = 0ull;
		return DIJUN_PHASEB_ACTION_NONE;
	}

	/* Evaluate all 6 safety gates */
	if (v->phase_b_fused) {
		gates_ok = 0;
		leave_reason = "fused";
	} else if (!v->phase_b_conf_enabled) {
		gates_ok = 0;
		leave_reason = "conf-off";
	} else if (!env->bl_readable || env->hw_backlight < eff_min_bl ||
		   (v->cur_backlight_known && v->cur_backlight_level == 0u)) {
		gates_ok = 0;
		leave_reason = "bri-low";
		v->phase_b_low_bl_blocks++;
	} else if (dp_active) {
		gates_ok = 0;
		leave_reason = "dp-active";
	} else if (wb_active) {
		gates_ok = 0;
		leave_reason = "wb-active";
	} else if (env->perf_status_fresh && env->perf_interactive_locked) {
		gates_ok = 0;
		leave_reason = "perf-interactive";
	}

	raw_now = dijun_sys_now_ms();
	now_ms = raw_now >= 0 ? ((uint64_t)(uint32_t)raw_now + 1ull) : 0ull;
	if (gates_ok) {
		if (now_ms == 0ull || v->phase_b_last_activity_ms == 0ull ||
		    now_ms <= v->phase_b_last_activity_ms) {
			gates_ok = 0;
			leave_reason = "active";
		} else {
			uint64_t eff_idle_ms = (uint64_t)env->conf.idle_ms;

			if (v->phase_b_last_thrash_ms > 0ull &&
			    (now_ms < v->phase_b_last_thrash_ms ||
			     (now_ms - v->phase_b_last_thrash_ms) >= DIJUN_PHASEB_THRASH_DECAY_MS)) {
				v->phase_b_thrash_level = 0u;
				v->phase_b_last_thrash_ms = 0ull;
			}
			if (!v->phase_b_active && v->phase_b_thrash_level > 0u) {
				uint64_t scaled = eff_idle_ms;

				if (scaled < DIJUN_PHASEB_COOLDOWN_CAP_MS)
					scaled = eff_idle_ms << v->phase_b_thrash_level;
				if (scaled > DIJUN_PHASEB_COOLDOWN_CAP_MS)
					scaled = DIJUN_PHASEB_COOLDOWN_CAP_MS;
				if (scaled > eff_idle_ms)
					eff_idle_ms = scaled;
			}
			idle_elapsed_ms = now_ms - v->phase_b_last_activity_ms;
			if (idle_elapsed_ms < eff_idle_ms) {
				gates_ok = 0;
				if (!v->phase_b_active && v->phase_b_thrash_level > 0u &&
				    idle_elapsed_ms >= (uint64_t)env->conf.idle_ms) {
					leave_reason = "thrash-cooldown";
					v->phase_b_hysteresis_blocks++;
				} else {
					leave_reason = "not-idle";
				}
			}
		}
	}

	if (!gates_ok) {
		if (v->phase_b_active && !v->phase_b_need_sync_restore && v->hw_mode_blob != 0u) {
			if (phaseb_build_atomic_req(v, job, v->hw_mode_blob) == 0) {
				job->action = DIJUN_PHASEB_ACTION_LEAVE;
				job->fd = v->fd;
				job->crtc_mode_id_prop = v->crtc_mode_id_prop;
				job->target_blob_id = v->hw_mode_blob;
				job->fuse_timeout_us = v->phase_b_fuse_timeout_us;
				snprintf(job->reason, sizeof(job->reason), "%s",
					leave_reason != NULL ? leave_reason : "gate-revoke");
				return DIJUN_PHASEB_ACTION_LEAVE;
			}
		}
		return DIJUN_PHASEB_ACTION_NONE;
	}

	target_idx = phaseb_pick_ddic_index(v, &env->conf, idle_elapsed_ms);
	if (target_idx < 0 || (uint32_t)target_idx >= v->ddic_mode_count)
		return DIJUN_PHASEB_ACTION_NONE;

	/* Already in the desired DDIC self-refresh tier -> zero redundant ioctl */
	if (v->phase_b_active && v->phase_b_active_ddic_idx == (uint32_t)target_idx &&
	    v->phase_b_active_hskew == v->ddic_modes[target_idx].hskew)
		return DIJUN_PHASEB_ACTION_NONE;

	{
		const struct dijun_vdi_ddic_mode *dm = &v->ddic_modes[target_idx];

		if (phaseb_build_atomic_req(v, job, dm->blob_id) != 0)
			return DIJUN_PHASEB_ACTION_NONE;
		job->action = DIJUN_PHASEB_ACTION_ENTER;
		job->fd = v->fd;
		job->crtc_mode_id_prop = v->crtc_mode_id_prop;
		job->target_ddic_idx = (uint32_t)target_idx;
		job->target_blob_id = dm->blob_id;
		job->target_ddic_hz = dm->ddic_min_hz;
		job->target_hskew = dm->hskew;
		job->fuse_timeout_us = v->phase_b_fuse_timeout_us;
		memcpy(job->raw_mode_bytes, dm->raw_bytes, sizeof(job->raw_mode_bytes));
		snprintf(job->reason, sizeof(job->reason), "idle-%llums",
			(unsigned long long)idle_elapsed_ms);
		return DIJUN_PHASEB_ACTION_ENTER;
	}
}

void dijun_vdi_phaseb_execute_job(struct dijun_vdi_phaseb_job *job)
{
	struct drm_mode_atomic atomic;
	uint64_t t0_ns;
	uint64_t t1_ns;
	int t0_ms;
	int t1_ms;
	uint64_t ns_us;
	uint64_t ms_us;
	int err = 0;

	if (job == NULL || job->action == DIJUN_PHASEB_ACTION_NONE || job->fd < 0) {
		dijun_vdi_phaseb_release_job_fds(job);
		return;
	}

	job->ioctl_rc = 0;
	job->ioctl_errno = 0;
	job->elapsed_us = 0ull;
	job->created_blob_id = 0u;

	/* Lazily create DDIC mode blob outside state.lock on first use */
	if (job->action == DIJUN_PHASEB_ACTION_ENTER && job->target_blob_id == 0u) {
		struct drm_mode_create_blob blob;
		int k;

		memset(&blob, 0, sizeof(blob));
		blob.data = (uint64_t)(uintptr_t)job->raw_mode_bytes;
		blob.length = sizeof(struct drm_mode_modeinfo);
		if (io(job->fd, DRM_IOCTL_MODE_CREATEPROPBLOB, &blob, &err) != 0) {
			job->ioctl_rc = -err;
			job->ioctl_errno = err;
			dijun_vdi_phaseb_release_job_fds(job);
			return;
		}
		job->created_blob_id = blob.blob_id;
		job->target_blob_id = blob.blob_id;
		for (k = 0; k < job->req.prop_count; k++) {
			if (job->req.props[k] == job->crtc_mode_id_prop) {
				job->req.values[k] = (uint64_t)blob.blob_id;
				break;
			}
		}
	}

	{
		int has_mode_id = 0;
		int k;

		for (k = 0; k < job->req.prop_count; k++) {
			if (job->crtc_mode_id_prop != 0u &&
			    job->req.props[k] == job->crtc_mode_id_prop) {
				has_mode_id = 1;
				break;
			}
		}
		memset(&atomic, 0, sizeof(atomic));
		atomic.flags = DRM_MODE_ATOMIC_NONBLOCK |
			(has_mode_id ? DRM_MODE_ATOMIC_ALLOW_MODESET : 0u);
	}
	atomic.count_objs = (uint32_t)job->req.obj_count;
	atomic.objs_ptr = (uint64_t)(uintptr_t)job->req.objs;
	atomic.count_props_ptr = (uint64_t)(uintptr_t)job->req.counts;
	atomic.props_ptr = (uint64_t)(uintptr_t)job->req.props;
	atomic.prop_values_ptr = (uint64_t)(uintptr_t)job->req.values;
	atomic.user_data = 0ull;

	t0_ns = dijun_sys_now_ns();
	t0_ms = dijun_sys_now_ms();
	if (io(job->fd, DRM_IOCTL_MODE_ATOMIC, &atomic, &err) != 0) {
		job->ioctl_rc = -(err != 0 ? err : EIO);
		job->ioctl_errno = err != 0 ? err : EIO;
	}
	t1_ns = dijun_sys_now_ns();
	t1_ms = dijun_sys_now_ms();

	ns_us = (t1_ns >= t0_ns) ? ((t1_ns - t0_ns) / 1000ull) : 0ull;
	ms_us = (t1_ms > t0_ms) ? ((uint64_t)(uint32_t)(t1_ms - t0_ms) * 1000ull) : 0ull;
	job->elapsed_us = (ms_us > ns_us) ? ms_us : ns_us;
	if (job->cross_crtc_reserved != 0u) {
		if (job->ioctl_rc == 0)
			cross_crtc_commit_reserved(job->cross_crtc_owner, job->cross_crtc_id,
				job->cross_crtc_token, job->cross_crtc_rch_mask);
		else
			cross_crtc_abort_reserved(job->cross_crtc_owner, job->cross_crtc_id,
				job->cross_crtc_token);
		job->cross_crtc_reserved = 0u;
		job->cross_crtc_token = 0ull;
	}
	dijun_vdi_phaseb_release_job_fds(job);
}

int dijun_vdi_phaseb_complete_job(struct dijun_vdi *v,
	const struct dijun_vdi_phaseb_job *job,
	int gen_current)
{
	int state_changed = 0;
	uint32_t fuse_limit_us;

	if (v == NULL || job == NULL || job->action == DIJUN_PHASEB_ACTION_NONE)
		return 0;

	/* Retain lazily created DDIC mode blob or release duplicate */
	if (job->created_blob_id != 0u) {
		if (job->target_ddic_idx < v->ddic_mode_count &&
		    job->target_ddic_idx < DIJUN_VDI_MAX_DDIC_MODES &&
		    v->ddic_modes[job->target_ddic_idx].blob_id == 0u) {
			v->ddic_modes[job->target_ddic_idx].blob_id = job->created_blob_id;
		} else if (v->fd >= 0) {
			destroy_blob_safe(v->fd, job->created_blob_id);
		}
	}

	v->phase_b_nonblock_commits++;
	v->phase_b_last_ioctl_us = job->elapsed_us;
	if (job->elapsed_us > v->phase_b_max_ioctl_us)
		v->phase_b_max_ioctl_us = job->elapsed_us;
	fuse_limit_us = v->phase_b_fuse_timeout_us > 0u ?
		v->phase_b_fuse_timeout_us : (DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS * 1000u);

	if (job->ioctl_rc == 0) {
		v->phase_b_consec_errors = 0u;
		v->commit_count++;
		if (gen_current != 0 && v->powered_on != 0 &&
		    job->committed_frame_no > v->xring_frame_no &&
		    job->cross_crtc_rch_mask != 0u)
			v->active_rch_mask = job->cross_crtc_rch_mask;
		if (v->powered_on != 0 && job->committed_frame_no > v->xring_frame_no)
			v->xring_frame_no = job->committed_frame_no;
		if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON) {
			phaseb_clear_active_fields(v);
		} else if (job->action == DIJUN_PHASEB_ACTION_ENTER) {
			int was_active = v->phase_b_active;

			v->phase_b_active = 1;
			v->phase_b_active_ddic_idx = job->target_ddic_idx;
			v->phase_b_active_hskew = job->target_hskew;
			v->phase_b_active_ddic_hz = job->target_ddic_hz;
			v->phase_b_active_blob = job->target_blob_id;
			v->phase_b_enter_count++;
			if (!was_active)
				v->phase_b_last_enter_ms = phaseb_now_ms_nonzero();
			state_changed = 1;
			if (v->phase_b_enter_count <= DIJUN_VDI_FRAME_LOG_BURST ||
			    (v->phase_b_enter_count % 50u) == 0u) {
				vdi_log("ltpo-phaseb enter hskew=0x%04x ddic_hz=%u elapsed_us=%llu reason=%s",
					(unsigned int)job->target_hskew, job->target_ddic_hz,
					(unsigned long long)job->elapsed_us, job->reason);
			}
		} else if (job->action == DIJUN_PHASEB_ACTION_LEAVE) {
			phaseb_record_leave_dwell(v);
			v->phase_b_leave_count++;
			phaseb_clear_active_fields(v);
			state_changed = 1;
			if (v->phase_b_leave_count <= DIJUN_VDI_FRAME_LOG_BURST ||
			    (v->phase_b_leave_count % 50u) == 0u) {
				vdi_log("ltpo-phaseb leave ok elapsed_us=%llu reason=%s",
					(unsigned long long)job->elapsed_us, job->reason);
			}
		}
	} else {
		if (job->ioctl_errno == EBUSY || job->ioctl_errno == EAGAIN ||
		    job->ioctl_errno == EINTR) {
			v->phase_b_consec_errors++;
			if (job->action == DIJUN_PHASEB_ACTION_LEAVE && v->phase_b_active)
				v->phase_b_need_sync_restore = 1;
			else if (job->action == DIJUN_PHASEB_ACTION_ENTER)
				dijun_vdi_phaseb_note_activity(v);
			if (v->phase_b_consec_errors <= DIJUN_VDI_FRAME_LOG_BURST ||
			    (v->phase_b_consec_errors % 50u) == 0u) {
				vdi_log("ltpo-phaseb transient action=%d err=%d consec=%u elapsed_us=%llu fallback=phase-a fused=0",
					job->action, job->ioctl_errno, v->phase_b_consec_errors,
					(unsigned long long)job->elapsed_us);
			}
			write_phaseb_state_file(v);
			if (job->elapsed_us > (uint64_t)fuse_limit_us) {
				phaseb_trip_fuse_locked(v, DIJUN_PHASEB_FUSE_LATENCY,
					job->elapsed_us, job->ioctl_errno);
				return -ETIMEDOUT;
			}
			return -job->ioctl_errno;
		}
		if (job->ioctl_errno == EINVAL || job->ioctl_errno == ENOTSUP ||
		    job->ioctl_errno == EOPNOTSUPP) {
			if (job->action == DIJUN_PHASEB_ACTION_LEAVE && v->phase_b_active)
				v->phase_b_need_sync_restore = 1;
			phaseb_trip_fuse_locked(v, DIJUN_PHASEB_FUSE_UNSUPPORTED,
				job->elapsed_us, job->ioctl_errno);
			return -job->ioctl_errno;
		}
		v->phase_b_consec_errors++;
		vdi_log("ltpo-phaseb nonblock action=%d err=%d consec=%u/%u elapsed_us=%llu",
			job->action, job->ioctl_errno, v->phase_b_consec_errors,
			v->phase_b_max_consec_errors, (unsigned long long)job->elapsed_us);
		if (v->phase_b_consec_errors >=
		    (v->phase_b_max_consec_errors > 0u ?
		     v->phase_b_max_consec_errors : DIJUN_LTPO_PHASEB_DEFAULT_MAX_ERRORS)) {
			if (job->action == DIJUN_PHASEB_ACTION_LEAVE && v->phase_b_active)
				v->phase_b_need_sync_restore = 1;
			phaseb_trip_fuse_locked(v, DIJUN_PHASEB_FUSE_IOCTL_ERR,
				job->elapsed_us, job->ioctl_errno);
			return -job->ioctl_errno;
		}
	}

	/* Hard real-time >32ms fuse check (evaluated on EVERY enter & leave ioctl!) */
	if (job->elapsed_us > (uint64_t)fuse_limit_us) {
		phaseb_trip_fuse_locked(v, DIJUN_PHASEB_FUSE_LATENCY,
			job->elapsed_us, job->ioctl_errno);
		return -ETIMEDOUT;
	}

	if (!gen_current && v->powered_on && v->power_mode == DPU_POWER_MODE_ON &&
	    job->action == DIJUN_PHASEB_ACTION_ENTER && job->ioctl_rc == 0) {
		/* Activity raced while NONBLOCK enter was in flight: caller must restore normal */
		v->phase_b_need_sync_restore = 1;
	}
	if (state_changed)
		write_phaseb_state_file(v);
	return job->ioctl_rc;
}

int dijun_vdi_phaseb_restore_normal(struct dijun_vdi *v,
	int allow_sync_fallback, const char *reason)
{
	struct dijun_vdi_phaseb_job job;
	uint32_t fuse_limit_us;
	int rc;

	if (v == NULL || v->is_external)
		return 0;
	if (!v->phase_b_active && !v->phase_b_need_sync_restore)
		return 0;
	if (!v->powered_on || v->power_mode != DPU_POWER_MODE_ON || v->fd < 0) {
		phaseb_clear_active_fields(v);
		return 0;
	}
	if (v->hw_mode_blob == 0u) {
		uint32_t active_blob = 0u;

		if (ensure_hw_mode_blob(v, &active_blob) != 0 || active_blob == 0u) {
			phaseb_clear_active_fields(v);
			return -EINVAL;
		}
	}

	memset(&job, 0, sizeof(job));
	rc = phaseb_build_atomic_req(v, &job, v->hw_mode_blob);
	if (rc != 0) {
		v->phase_b_need_sync_restore = 1;
		return rc;
	}
	job.action = DIJUN_PHASEB_ACTION_LEAVE;
	job.fd = v->fd;
	job.crtc_mode_id_prop = v->crtc_mode_id_prop;
	job.target_blob_id = v->hw_mode_blob;
	job.fuse_timeout_us = v->phase_b_fuse_timeout_us > 0u ?
		v->phase_b_fuse_timeout_us : (DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS * 1000u);
	snprintf(job.reason, sizeof(job.reason), "%s", reason != NULL ? reason : "restore");

	dijun_vdi_phaseb_execute_job(&job);
	rc = dijun_vdi_phaseb_complete_job(v, &job, 1);
	if (rc == 0 || !v->phase_b_active) {
		v->phase_b_need_sync_restore = 0;
		return rc;
	}

	/*
	 * Redline: NEVER issue synchronous ALLOW_MODESET when BRI==0, panel is off,
	 * or outside an active live Commit (allow_sync_fallback == 0).
	 */
	if (!allow_sync_fallback) {
		v->phase_b_need_sync_restore = 1;
		return rc;
	}
	{
		uint32_t hw_bl = 0u;

		if ((v->cur_backlight_known && v->cur_backlight_level == 0u) ||
		    (read_hw_backlight_raw(&hw_bl) == 0 && hw_bl == 0u)) {
			v->phase_b_need_sync_restore = 1;
			return rc;
		}
	}

	/* Live Commit fallback: synchronous tear-free return to hskew==0, then permanently fuse */
	{
		uint64_t t0_ns = dijun_sys_now_ns();
		int t0_ms = dijun_sys_now_ms();
		int sync_rc = apply_live_mode_commit(v, v->hw_mode);
		uint64_t t1_ns = dijun_sys_now_ns();
		int t1_ms = dijun_sys_now_ms();
		uint64_t ns_us = (t1_ns >= t0_ns) ? ((t1_ns - t0_ns) / 1000ull) : 0ull;
		uint64_t ms_us = (t1_ms > t0_ms) ? ((uint64_t)(uint32_t)(t1_ms - t0_ms) * 1000ull) : 0ull;
		uint64_t total_us = job.elapsed_us + ((ms_us > ns_us) ? ms_us : ns_us);

		fuse_limit_us = v->phase_b_fuse_timeout_us > 0u ?
			v->phase_b_fuse_timeout_us : (DIJUN_LTPO_PHASEB_DEFAULT_FUSE_MS * 1000u);
		if (sync_rc == 0) {
			phaseb_record_leave_dwell(v);
			v->phase_b_leave_count++;
			phaseb_clear_active_fields(v);
		}
		if (total_us > (uint64_t)fuse_limit_us) {
			phaseb_trip_fuse_locked(v, DIJUN_PHASEB_FUSE_LATENCY, total_us,
				sync_rc < 0 ? -sync_rc : 0);
		} else if (job.ioctl_errno != EBUSY && job.ioctl_errno != EAGAIN &&
			   job.ioctl_errno != EINTR) {
			phaseb_trip_fuse_locked(v, DIJUN_PHASEB_FUSE_UNSUPPORTED, total_us,
				job.ioctl_errno);
		} else {
			write_phaseb_state_file(v);
		}
		return sync_rc;
	}
}

uint64_t dijun_vdi_phaseb_pack_cap(const struct dijun_vdi *v)
{
	uint64_t cap = 0ull;

	if (v == NULL || v->is_external)
		return 0ull;
	if (v->ddic_mode_count > 0u)
		cap |= 1ull << 0;
	if (phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_AUTO_120_TO_30HZ) >= 0)
		cap |= 1ull << 1;
	if (phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ) >= 0)
		cap |= 1ull << 2;
	if (phaseb_find_ddic_by_hskew(v, DIJUN_LTPO_HSKEW_IDLE_60_TO_1HZ) >= 0)
		cap |= 1ull << 3;
	cap |= 1ull << 4; /* >32ms hard latency fuse */
	cap |= 1ull << 5; /* >=411 IC dimming DBV guard */
	return cap;
}

uint64_t dijun_vdi_phaseb_pack_state(const struct dijun_vdi *v)
{
	uint64_t packed = 0ull;
	uint64_t lat_clamped;
	uint64_t cnt_clamped;

	if (v == NULL || v->is_external)
		return 0ull;
	if (v->phase_b_conf_enabled)
		packed |= 1ull << 0;
	if (v->phase_b_active)
		packed |= 1ull << 1;
	if (v->phase_b_fused)
		packed |= 1ull << 2;
	packed |= (uint64_t)(v->phase_b_fuse_reason & 0xFu) << 4;
	packed |= (uint64_t)(v->phase_b_active_ddic_hz & 0xFFu) << 8;
	packed |= (uint64_t)(v->phase_b_active_hskew & 0xFFFFu) << 16;
	lat_clamped = v->phase_b_last_ioctl_us > 0xFFFFull ? 0xFFFFull : v->phase_b_last_ioctl_us;
	cnt_clamped = v->phase_b_enter_count > 0xFFFFu ? 0xFFFFull : (uint64_t)v->phase_b_enter_count;
	packed |= lat_clamped << 32;
	packed |= cnt_clamped << 48;
	return packed;
}
