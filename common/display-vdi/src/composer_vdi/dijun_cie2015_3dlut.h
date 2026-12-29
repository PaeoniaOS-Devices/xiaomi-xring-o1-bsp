/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_cie2015_3dlut.h - Xiaomi factory per-unit CIE 2015 persist calibration
 * loader & XRING O1 DPU PostPQ 17x17x17 3DLUT (31,216 B) builder.
 *
 * Grounded in OS4.0.5.0 libpqservice.so (PanelCalibrationCheck / readLutData),
 * libcolormanager.so (getLut3dRegTbl), kernel xring_dpu_color.h (struct dpu_lut_3d_cfg),
 * dpu_post_color.c (DPU_CRTC_POSTPQ_3DLUT / DPU_CRTC_POSTPQ_3DLUT_EN), and
 * mi_dsi_display.c (wp_info sysfs).
 *
 * Strict Fail-Closed invariants:
 *   - NEVER fabricates calibration data when persist files or wp_info are missing,
 *     corrupted, symlinked, panel-mismatched, or fail anti-blackout checks.
 *   - Caller safely falls back to existing PostPQ 3x4 gamut matrix (sRGB / P3).
 *   - Zero libm, zero chmod/fchmod/abort/assert/exit; all hot paths static inline so
 *     legacy display-vdi build harnesses remain 100% link-compatible.
 */
#ifndef DIJUN_CIE2015_3DLUT_H
#define DIJUN_CIE2015_3DLUT_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dijun_dyn_hdr_3dlut.h"
#include "dijun_eyecare_sre_3dlut.h"
#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_CIE2015_PERSIST_DIR_PRIMARY   "/mnt/vendor/persist/display"
#define DIJUN_CIE2015_PERSIST_DIR_FALLBACK  "/persist/display"
#define DIJUN_CIE2015_VENDOR_DIR_FALLBACK   "/vendor/etc/display/o2s_42_02_0a"
#define DIJUN_CIE2015_ENV_PERSIST_DIR       "DIJUN_CIE2015_PERSIST_DIR"
#define DIJUN_CIE2015_ENV_VENDOR_DIR        "DIJUN_CIE2015_VENDOR_DIR"
#define DIJUN_CIE2015_PANEL_INFO_FILE       "screenColorCal_panelInfo.txt"
#define DIJUN_CIE2015_WP_INFO_PATH          "/sys/class/mi_display/disp-DSI-0/wp_info"
#define DIJUN_CIE2015_ENV_WP_INFO_PATH      "DIJUN_WP_INFO_PATH"
#define DIJUN_CIE2015_MAX_LUT_FILE_BYTES    (512u * 1024u)
#define DIJUN_CIE2015_PANEL_INFO_MAX_BYTES  128u
#define DIJUN_CIE2015_SCAN_MAX_ENTRIES      128u
#define DIJUN_CIE2015_SCAN_MAX_SUBDIRS      4u
#define DIJUN_CIE2015_LUT_POINTS            (17u * 17u * 17u) /* 4913 */
#define DIJUN_CIE2015_LUT_VALUES            (DIJUN_CIE2015_LUT_POINTS * 3u) /* 14739 */
#define DIJUN_CIE2015_WHITE_MIN_12B         1024u /* anti-blackout guard */
#define DIJUN_CIE2015_BLACK_MAX_12B         1024u /* anti-washed-black guard */

#define DIJUN_CCT_PCC_FILENAME              "cct_pcc.txt"
#define DIJUN_CCT_PCC_MIN_K                 3000u
#define DIJUN_CCT_PCC_MAX_K                 8000u
#define DIJUN_CCT_PCC_STEP_K                50u
#define DIJUN_CCT_PCC_LEVELS                101u
#define DIJUN_CCT_PCC_D65_INDEX             70u /* 3000 + 70 * 50 = 6500K */
#define DIJUN_CCT_PCC_MAX_FILE_BYTES        (32u * 1024u)

enum dijun_cie2015_source {
	DIJUN_CIE2015_SOURCE_NONE       = 0,
	DIJUN_CIE2015_SOURCE_PERSIST    = 1,
	DIJUN_CIE2015_SOURCE_VENDOR_O2S = 2,
};

static inline const char *dijun_cie2015_source_name(int src)
{
	switch (src) {
	case DIJUN_CIE2015_SOURCE_PERSIST:
		return "persist";
	case DIJUN_CIE2015_SOURCE_VENDOR_O2S:
		return "vendor_o2s";
	case DIJUN_CIE2015_SOURCE_NONE:
	default:
		return "fallback_none";
	}
}

enum dijun_color_mode_preset {
	DIJUN_COLOR_MODE_PRO_CIE2015 = 0, /* 专业原色 / 小米屏幕多屏同色 CIE 2015 */
	DIJUN_COLOR_MODE_VIVID       = 1, /* 生动 */
	DIJUN_COLOR_MODE_BRIGHT      = 2, /* 鲜艳 */
	DIJUN_COLOR_MODE_SRGB        = 3, /* 标准 sRGB */
};

enum dijun_cie2015_profile {
	DIJUN_CIE2015_PROFILE_NONE     = 0,
	DIJUN_CIE2015_PROFILE_SRGB_D65 = 1,
	DIJUN_CIE2015_PROFILE_SRGB_D75 = 2,
	DIJUN_CIE2015_PROFILE_P3_D65   = 3,
	DIJUN_CIE2015_PROFILE_P3_D75   = 4,
	DIJUN_CIE2015_PROFILE_VIVID    = 5,
	DIJUN_CIE2015_PROFILE_BRIGHT   = 6,
};

enum dijun_cie2015_status {
	DIJUN_CIE2015_STATUS_UNINIT         = 0,
	DIJUN_CIE2015_STATUS_ACTIVE         = 1,
	DIJUN_CIE2015_STATUS_BYPASSED_HDR   = 2,
	DIJUN_CIE2015_STATUS_BYPASSED_GAMUT = 3,
	DIJUN_CIE2015_STATUS_NO_PERSIST     = 4,
	DIJUN_CIE2015_STATUS_PANEL_MISMATCH = 5,
	DIJUN_CIE2015_STATUS_PARSE_ERROR    = 6,
	DIJUN_CIE2015_STATUS_NO_DRM_PROP    = 7,
	DIJUN_CIE2015_STATUS_PERM_DENIED    = 8,
};

static inline const char *dijun_cie2015_status_name(int status)
{
	switch (status) {
	case DIJUN_CIE2015_STATUS_ACTIVE:
		return "ACTIVE";
	case DIJUN_CIE2015_STATUS_BYPASSED_HDR:
		return "BYPASSED_HDR";
	case DIJUN_CIE2015_STATUS_BYPASSED_GAMUT:
		return "BYPASSED_GAMUT";
	case DIJUN_CIE2015_STATUS_NO_PERSIST:
		return "NO_PERSIST";
	case DIJUN_CIE2015_STATUS_PANEL_MISMATCH:
		return "PANEL_MISMATCH";
	case DIJUN_CIE2015_STATUS_PARSE_ERROR:
		return "PARSE_ERROR";
	case DIJUN_CIE2015_STATUS_NO_DRM_PROP:
		return "NO_DRM_PROP";
	case DIJUN_CIE2015_STATUS_PERM_DENIED:
		return "PERM_DENIED";
	case DIJUN_CIE2015_STATUS_UNINIT:
	default:
		return "UNINIT";
	}
}

static inline char dijun_cie2015_tolower_ascii(char c)
{
	if (c >= 'A' && c <= 'Z')
		return (char)(c + ('a' - 'A'));
	return c;
}

static inline int dijun_cie2015_strcasestr_ascii(const char *hay, const char *needle)
{
	size_t nlen;
	size_t i;

	if (hay == NULL || needle == NULL || needle[0] == '\0')
		return 0;
	nlen = strlen(needle);
	for (; *hay != '\0'; hay++) {
		for (i = 0u; i < nlen; i++) {
			if (hay[i] == '\0')
				return 0;
			if (dijun_cie2015_tolower_ascii(hay[i]) !=
			    dijun_cie2015_tolower_ascii(needle[i]))
				break;
		}
		if (i == nlen)
			return 1;
	}
	return 0;
}

static inline int dijun_cie2015_strcasecmp_ascii(const char *a, const char *b)
{
	if (a == NULL || b == NULL)
		return (a == b) ? 0 : (a == NULL ? -1 : 1);
	while (*a != '\0' && *b != '\0') {
		char ca = dijun_cie2015_tolower_ascii(*a);
		char cb = dijun_cie2015_tolower_ascii(*b);
		if (ca != cb)
			return (int)(unsigned char)ca - (int)(unsigned char)cb;
		a++;
		b++;
	}
	return (int)(unsigned char)dijun_cie2015_tolower_ascii(*a) -
	       (int)(unsigned char)dijun_cie2015_tolower_ascii(*b);
}

static inline int dijun_cie2015_has_lut_ext(const char *name)
{
	const char *dot;

	if (name == NULL)
		return 0;
	dot = strrchr(name, '.');
	if (dot == NULL)
		return 0;
	return (dijun_cie2015_strcasecmp_ascii(dot, ".txt") == 0 ||
	        dijun_cie2015_strcasecmp_ascii(dot, ".lut") == 0 ||
	        dijun_cie2015_strcasecmp_ascii(dot, ".cube") == 0 ||
	        dijun_cie2015_strcasecmp_ascii(dot, ".cub") == 0 ||
	        dijun_cie2015_strcasecmp_ascii(dot, ".dat") == 0) ? 1 : 0;
}

static inline int dijun_cie2015_is_panel_info_name(const char *name)
{
	if (name == NULL)
		return 0;
	if (!dijun_cie2015_strcasestr_ascii(name, "panelinfo") &&
	    !dijun_cie2015_strcasestr_ascii(name, "panel_info") &&
	    !dijun_cie2015_strcasestr_ascii(name, "wp_info"))
		return 0;
	return dijun_cie2015_has_lut_ext(name);
}

static inline int dijun_cie2015_score_lut_filename(const char *name, int profile,
	const char *wp_id, int require_wp_tag)
{
	int is_srgb_req = (profile == DIJUN_CIE2015_PROFILE_SRGB_D65 ||
	                   profile == DIJUN_CIE2015_PROFILE_SRGB_D75);
	int is_d75_req = (profile == DIJUN_CIE2015_PROFILE_SRGB_D75 ||
	                  profile == DIJUN_CIE2015_PROFILE_P3_D75);
	int has_srgb;
	int has_p3;
	int has_d65;
	int has_d75;
	int has_wp;
	int score = 0;

	if (name == NULL || name[0] == '.' || !dijun_cie2015_has_lut_ext(name))
		return 0;
	if (dijun_cie2015_is_panel_info_name(name))
		return 0;

	has_wp = (wp_id != NULL && wp_id[0] != '\0' &&
	          dijun_cie2015_strcasestr_ascii(name, wp_id)) ? 1 : 0;
	if (require_wp_tag && !has_wp)
		return 0;

	has_srgb = dijun_cie2015_strcasestr_ascii(name, "srgb");
	has_p3 = (dijun_cie2015_strcasestr_ascii(name, "p3") ||
	          dijun_cie2015_strcasestr_ascii(name, "dcip3") ||
	          dijun_cie2015_strcasestr_ascii(name, "dci_p3")) ? 1 : 0;
	if (is_srgb_req) {
		if (!has_srgb || has_p3)
			return 0;
	} else {
		if (!has_p3 || has_srgb)
			return 0;
	}

	has_d65 = dijun_cie2015_strcasestr_ascii(name, "d65");
	has_d75 = dijun_cie2015_strcasestr_ascii(name, "d75");
	if (is_d75_req) {
		if (has_d65 && !has_d75)
			return 0;
		score += has_d75 ? 100 : 50;
	} else {
		if (has_d75 && !has_d65)
			return 0;
		score += has_d65 ? 100 : 50;
	}

	if (dijun_cie2015_strcasestr_ascii(name, "lut") ||
	    dijun_cie2015_strcasestr_ascii(name, "cie2015") ||
	    dijun_cie2015_strcasestr_ascii(name, "3dlut"))
		score += 20;
	if (dijun_cie2015_strcasestr_ascii(name, "o2s") ||
	    dijun_cie2015_strcasestr_ascii(name, "cal"))
		score += 10;
	if (has_wp)
		score += 30;
	return score;
}

static inline int dijun_cie2015_is_hex_ascii(char c)
{
	return (c >= '0' && c <= '9') ||
	       (c >= 'a' && c <= 'f') ||
	       (c >= 'A' && c <= 'F');
}

/* Normalize and validate a panel wp_info hex identifier.
 * Rejects empty strings, non-hex chars, length < 8, all-zero, or "00000000" sentinel
 * (matching kernel mi_dsi_display.c:566 and OS4 libpqservice.so::PanelCalibrationCheck). */
static inline int dijun_cie2015_normalize_panel_id(const char *raw, char *out, size_t out_cap)
{
	size_t i = 0u;
	size_t n = 0u;
	int all_zero = 1;

	if (raw == NULL || out == NULL || out_cap < 17u)
		return -EINVAL;
	while (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')
		i++;
	if (raw[i] == '0' && (raw[i + 1u] == 'x' || raw[i + 1u] == 'X'))
		i += 2u;
	while (raw[i] != '\0' && raw[i] != '\r' && raw[i] != '\n' &&
	       raw[i] != ' ' && raw[i] != '\t') {
		char lc;

		if (!dijun_cie2015_is_hex_ascii(raw[i]))
			return -EBADMSG;
		if (n + 1u >= out_cap)
			return -ERANGE;
		lc = dijun_cie2015_tolower_ascii(raw[i]);
		if (lc != '0')
			all_zero = 0;
		out[n++] = lc;
		i++;
	}
	while (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')
		i++;
	if (raw[i] != '\0')
		return -EBADMSG;
	out[n] = '\0';
	if (n < 8u || n > 64u || all_zero)
		return -EBADMSG;
	return 0;
}

static inline int dijun_cie2015_read_small_file(const char *path, int require_regular,
	char *buf, size_t cap)
{
	struct stat st;
	ssize_t n;
	int fd;

	if (path == NULL || path[0] != '/' || buf == NULL || cap < 2u)
		return -EINVAL;
	if (strstr(path, "..") != NULL)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -(errno != 0 ? errno : ENOENT);
	if (fstat(fd, &st) != 0) {
		(void)close(fd);
		return -EIO;
	}
	if (require_regular && (!S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (size_t)st.st_size >= cap)) {
		(void)close(fd);
		return -EBADMSG;
	}
	n = read(fd, buf, cap - 1u);
	(void)close(fd);
	if (n <= 0)
		return -EIO;
	buf[(size_t)n] = '\0';
	return 0;
}

/* Verify persist calibration panel binding strictly matches live hardware wp_info.
 * Checks canonical screenColorCal_panelInfo.txt first, then scans persist_dir for
 * Xiaomi 15S Pro case/prefix variants (*panelInfo*.txt, <wp_id>/ subdir, or <wp_id>-tagged LUTs).
 * Rejects symlinks (O_NOFOLLOW) and strictly returns -EPROTO on panel ID mismatch. */
static inline int dijun_cie2015_check_panel_match_ex(const char *persist_dir,
	const char *wp_info_path, char *out_matched_id, size_t out_cap,
	char *out_search_dir, size_t search_dir_cap, int *out_require_wp_tag)
{
	char panel_path[320];
	char cal_raw[DIJUN_CIE2015_PANEL_INFO_MAX_BYTES];
	char wp_raw[DIJUN_CIE2015_PANEL_INFO_MAX_BYTES];
	char cal_id[72];
	char wp_id[72];
	DIR *dp;
	struct dirent *de;
	uint32_t entries = 0u;
	int found_wp_tagged_lut = 0;
	int n;
	int rc;

	if (out_require_wp_tag != NULL)
		*out_require_wp_tag = 0;
	if (persist_dir == NULL || persist_dir[0] != '/')
		return -EINVAL;
	if (strstr(persist_dir, "..") != NULL)
		return -EINVAL;
	if (wp_info_path == NULL || wp_info_path[0] != '/')
		wp_info_path = DIJUN_CIE2015_WP_INFO_PATH;
	if (out_search_dir != NULL && search_dir_cap > 0u)
		(void)snprintf(out_search_dir, search_dir_cap, "%s", persist_dir);

	/* sysfs wp_info may report st_size==4096 even with 17 bytes content, so require_regular=0 */
	rc = dijun_cie2015_read_small_file(wp_info_path, 0, wp_raw, sizeof(wp_raw));
	if (rc != 0)
		return rc;
	rc = dijun_cie2015_normalize_panel_id(wp_raw, wp_id, sizeof(wp_id));
	if (rc != 0)
		return rc;

	n = snprintf(panel_path, sizeof(panel_path), "%s/%s",
		persist_dir, DIJUN_CIE2015_PANEL_INFO_FILE);
	if (n <= 0 || (size_t)n >= sizeof(panel_path))
		return -ENAMETOOLONG;

	rc = dijun_cie2015_read_small_file(panel_path, 1, cal_raw, sizeof(cal_raw));
	if (rc == 0) {
		rc = dijun_cie2015_normalize_panel_id(cal_raw, cal_id, sizeof(cal_id));
		if (rc != 0)
			return rc;
		/* Use -EPROTO for panel ID mismatch so real DAC/SELinux -EACCES from open()
		 * is never misclassified as STATUS_PANEL_MISMATCH. */
		if (strcmp(cal_id, wp_id) != 0)
			return -EPROTO;
		if (out_matched_id != NULL && out_cap > 0u)
			(void)snprintf(out_matched_id, out_cap, "%s", cal_id);
		return 0;
	}
	/* Reject symlink (-ELOOP), permission error (-EACCES/-EPERM), or corrupted file immediately. */
	if (rc != -ENOENT)
		return rc;

	/* Canonical screenColorCal_panelInfo.txt absent: scan persist_dir safely (fd_delta == 0). */
	dp = opendir(persist_dir);
	if (dp == NULL)
		return -(errno != 0 ? errno : ENOENT);

	while ((de = readdir(dp)) != NULL && entries < DIJUN_CIE2015_SCAN_MAX_ENTRIES) {
		char full[384];
		struct stat st;

		if (de->d_name[0] == '.')
			continue;
		entries++;
		n = snprintf(full, sizeof(full), "%s/%s", persist_dir, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(full))
			continue;
		if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode))
			continue;

		if (S_ISREG(st.st_mode) && dijun_cie2015_is_panel_info_name(de->d_name)) {
			rc = dijun_cie2015_read_small_file(full, 1, cal_raw, sizeof(cal_raw));
			(void)closedir(dp);
			if (rc != 0)
				return rc;
			rc = dijun_cie2015_normalize_panel_id(cal_raw, cal_id, sizeof(cal_id));
			if (rc != 0)
				return rc;
			if (strcmp(cal_id, wp_id) != 0)
				return -EPROTO;
			if (out_matched_id != NULL && out_cap > 0u)
				(void)snprintf(out_matched_id, out_cap, "%s", cal_id);
			return 0;
		}
		if (S_ISDIR(st.st_mode) && dijun_cie2015_strcasecmp_ascii(de->d_name, wp_id) == 0) {
			if (out_search_dir != NULL && search_dir_cap > 0u)
				(void)snprintf(out_search_dir, search_dir_cap, "%s", full);
			if (out_matched_id != NULL && out_cap > 0u)
				(void)snprintf(out_matched_id, out_cap, "%s", wp_id);
			(void)closedir(dp);
			return 0;
		}
		if (S_ISREG(st.st_mode) && dijun_cie2015_has_lut_ext(de->d_name) &&
		    dijun_cie2015_strcasestr_ascii(de->d_name, wp_id)) {
			found_wp_tagged_lut = 1;
		}
	}
	(void)closedir(dp);

	if (found_wp_tagged_lut) {
		if (out_require_wp_tag != NULL)
			*out_require_wp_tag = 1;
		if (out_matched_id != NULL && out_cap > 0u)
			(void)snprintf(out_matched_id, out_cap, "%s", wp_id);
		return 0;
	}
	return -ENOENT;
}

/* Verify screenColorCal_panelInfo.txt strictly matches live hardware wp_info */
static inline int dijun_cie2015_check_panel_match(const char *persist_dir,
	const char *wp_info_path, char *out_matched_id, size_t out_cap)
{
	return dijun_cie2015_check_panel_match_ex(persist_dir, wp_info_path,
		out_matched_id, out_cap, NULL, 0u, NULL);
}

static inline const char *dijun_cie2015_profile_filename(int profile)
{
	switch (profile) {
	case DIJUN_CIE2015_PROFILE_SRGB_D65:
		return "LUT_sRGB_D65_0.txt";
	case DIJUN_CIE2015_PROFILE_SRGB_D75:
		return "LUT_sRGB_D75_0.txt";
	case DIJUN_CIE2015_PROFILE_P3_D65:
		return "LUT_P3_D65_0.txt";
	case DIJUN_CIE2015_PROFILE_P3_D75:
		return "LUT_P3_D75_0.txt";
	default:
		return NULL;
	}
}

/* Map OHOS ColorGamut enum to Xiaomi CIE 2015 calibration profile */
static inline int dijun_cie2015_profile_for_gamut(int32_t gamut, int prefer_d75)
{
	switch (gamut) {
	case 1: /* BT601 */
	case 2: /* BT709 */
	case 4: /* SRGB */
		return prefer_d75 ? DIJUN_CIE2015_PROFILE_SRGB_D75 : DIJUN_CIE2015_PROFILE_SRGB_D65;
	case 3: /* DCI_P3 */
	case 6: /* DISPLAY_P3 */
		return prefer_d75 ? DIJUN_CIE2015_PROFILE_P3_D75 : DIJUN_CIE2015_PROFILE_P3_D65;
	default:
		return DIJUN_CIE2015_PROFILE_NONE;
	}
}

static inline int dijun_cie2015_parse_u32_token_bounded(const char **pp,
	const char *end, uint32_t *out)
{
	const char *p;
	uint32_t val = 0u;
	int digits = 0;

	if (pp == NULL || *pp == NULL || end == NULL || out == NULL)
		return -EINVAL;
	p = *pp;
	while (p < end && (*p == ' ' || *p == '\t'))
		p++;
	if (p >= end || *p < '0' || *p > '9')
		return -EBADMSG;
	while (p < end && *p >= '0' && *p <= '9') {
		uint32_t d = (uint32_t)(*p - '0');
		if (val > 40950u)
			return -ERANGE;
		val = val * 10u + d;
		digits++;
		p++;
	}
	if (digits == 0)
		return -EBADMSG;
	if (p < end && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '\0')
		return -EBADMSG;
	*pp = p;
	*out = val;
	return 0;
}

static inline int dijun_cie2015_parse_u32_token(const char **pp, uint32_t *out)
{
	if (pp == NULL || *pp == NULL || out == NULL)
		return -EINVAL;
	return dijun_cie2015_parse_u32_token_bounded(pp, *pp + strlen(*pp), out);
}

/* Lossless unpack of packed 31,216 B DPU 3DLUT back to 14,739 12-bit vertex values */
static inline int dijun_cie2015_unpack_hw_to_raw(const struct dijun_dpu_lut_3d_cfg *hw,
	uint16_t out_raw[DIJUN_CIE2015_LUT_VALUES])
{
	uint32_t row;
	uint32_t col;

	if (hw == NULL || out_raw == NULL)
		return -EINVAL;
	for (row = 0u; row < DIJUN_DPU_LUT_3D_ROWS; row++) {
		uint32_t hw_base = row * DIJUN_DPU_LUT_3D_ROW_STRIDE;
		uint32_t raw_base = row * DIJUN_DPU_LUT_3D_ROW_ACTIVE;

		for (col = 0u; col < DIJUN_DPU_LUT_3D_ROW_ACTIVE; col++) {
			uint16_t v = hw->lut_3d[hw_base + col];
			out_raw[raw_base + col] = (v <= DIJUN_DPU_LUT_3D_MAX_VAL) ?
				v : DIJUN_DPU_LUT_3D_MAX_VAL;
		}
	}
	return 0;
}

/* Parse Xiaomi 4913-line CIE 2015 LUT text into 31,216-byte struct dijun_dpu_lut_3d_cfg.
 * Supports both canonical 6-column (in_r in_g in_b out_r out_g out_b) and 3-column
 * (out_r out_g out_b) integer 12-bit factory formats, plus optional leading # comments.
 * Validates exact 4913 rows, 17x17x17 grid ordering (in 6-column mode), 12-bit [0..4095]
 * output bounds, anti-blackout white/black corners, and neutral diagonal monotonicity. */
/* Extract the calibrated white-point last vertex (16,16,16) from a packed 31,216 B 3DLUT */
static inline int dijun_cie2015_extract_ref_wp_12b(const struct dijun_dpu_lut_3d_cfg *hw,
	uint16_t out_wp[3])
{
	const uint32_t base = (DIJUN_DPU_LUT_3D_ROWS - 1u) * DIJUN_DPU_LUT_3D_ROW_STRIDE +
		(DIJUN_DPU_LUT_3D_ROW_ACTIVE - 3u);

	if (hw == NULL || out_wp == NULL)
		return -EINVAL;
	out_wp[0] = hw->lut_3d[base + 0u];
	out_wp[1] = hw->lut_3d[base + 1u];
	out_wp[2] = hw->lut_3d[base + 2u];
	if (out_wp[0] < DIJUN_CIE2015_WHITE_MIN_12B ||
	    out_wp[1] < DIJUN_CIE2015_WHITE_MIN_12B ||
	    out_wp[2] < DIJUN_CIE2015_WHITE_MIN_12B)
		return -EBADMSG;
	return 0;
}

/* Parse Xiaomi 4913-line CIE 2015 LUT text with optional B-6 SRE LCH / Qingshan 3DLUT
 * vertex transforms applied strictly between unpack and HW pack.
 * When sre_lch_en == 0 and (qingshan_en == 0 || qingshan_level == 0), output is 0-LSB identical. */
static inline int dijun_cie2015_parse_lut_text_b6(const char *text, size_t text_len,
	uint8_t sre_lch_en, float sre_delta_c,
	uint8_t qingshan_en, uint8_t qingshan_level, uint8_t google_gray_exempt,
	const uint16_t cct_pcc_table_q12[DIJUN_B6_CCT_PCC_LEVELS][3],
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash)
{
	static const uint16_t k_grid[17] = {
		0u, 256u, 512u, 768u, 1024u, 1280u, 1536u, 1792u,
		2048u, 2303u, 2559u, 2815u, 3071u, 3327u, 3583u, 3839u, 4095u
	};
	uint16_t *raw;
	const char *p;
	const char *end;
	uint32_t idx = 0u;
	uint32_t t;
	int cols_mode = 0; /* 0 = undecided, 3 = 3-col output-only, 6 = 6-col input+output */
	int rc;

	if (text == NULL || text_len == 0u || out_hw == NULL)
		return -EINVAL;
	if (text_len > DIJUN_CIE2015_MAX_LUT_FILE_BYTES)
		return -EFBIG;

	raw = (uint16_t *)malloc(DIJUN_CIE2015_LUT_VALUES * sizeof(uint16_t));
	if (raw == NULL)
		return -ENOMEM;

	p = text;
	end = text + text_len;
	while (p < end) {
		uint32_t v0, v1, v2, out_r, out_g, out_b;

		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
			p++;
		if (p >= end)
			break;
		/* Allow leading comment/header lines strictly before row 0 (bounds-safe) */
		if (idx == 0u && (*p == '#' || (*p == '/' && (size_t)(end - p) >= 2u && p[1] == '/') ||
		    ((size_t)(end - p) >= 5u && memcmp(p, "TITLE", 5u) == 0) ||
		    ((size_t)(end - p) >= 11u && memcmp(p, "LUT_3D_SIZE", 11u) == 0) ||
		    ((size_t)(end - p) >= 10u && memcmp(p, "DOMAIN_MIN", 10u) == 0) ||
		    ((size_t)(end - p) >= 10u && memcmp(p, "DOMAIN_MAX", 10u) == 0))) {
			while (p < end && *p != '\n')
				p++;
			continue;
		}
		if (idx >= DIJUN_CIE2015_LUT_POINTS) {
			free(raw);
			return -EBADMSG; /* > 4913 lines */
		}
		if (dijun_cie2015_parse_u32_token_bounded(&p, end, &v0) != 0 ||
		    dijun_cie2015_parse_u32_token_bounded(&p, end, &v1) != 0 ||
		    dijun_cie2015_parse_u32_token_bounded(&p, end, &v2) != 0) {
			free(raw);
			return -EBADMSG;
		}
		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r'))
			p++;
		if (cols_mode == 0)
			cols_mode = (p >= end || *p == '\n') ? 3 : 6;

		if (cols_mode == 6) {
			uint32_t er, eg, eb;
			int32_t dr, dg, db;

			if (dijun_cie2015_parse_u32_token_bounded(&p, end, &out_r) != 0 ||
			    dijun_cie2015_parse_u32_token_bounded(&p, end, &out_g) != 0 ||
			    dijun_cie2015_parse_u32_token_bounded(&p, end, &out_b) != 0) {
				free(raw);
				return -EBADMSG;
			}
			while (p < end && (*p == ' ' || *p == '\t' || *p == '\r'))
				p++;
			if (p < end && *p != '\n') {
				free(raw);
				return -EBADMSG; /* trailing garbage */
			}
			er = idx % 17u;
			eg = (idx / 17u) % 17u;
			eb = idx / 289u;
			dr = (int32_t)v0 - (int32_t)k_grid[er];
			dg = (int32_t)v1 - (int32_t)k_grid[eg];
			db = (int32_t)v2 - (int32_t)k_grid[eb];
			if (dr < -2 || dr > 2 || dg < -2 || dg > 2 || db < -2 || db > 2) {
				free(raw);
				return -EBADMSG; /* input grid mismatch */
			}
		} else {
			if (p < end && *p != '\n') {
				free(raw);
				return -EBADMSG; /* trailing garbage in 3-col mode */
			}
			out_r = v0;
			out_g = v1;
			out_b = v2;
		}
		if (p < end && *p == '\n')
			p++;

		if (out_r > DIJUN_DPU_LUT_3D_MAX_VAL + 1u ||
		    out_g > DIJUN_DPU_LUT_3D_MAX_VAL + 1u ||
		    out_b > DIJUN_DPU_LUT_3D_MAX_VAL + 1u) {
			free(raw);
			return -ERANGE;
		}
		/* Stock OS4 miLut_18.txt contains a single 1-LSB rounding entry (4096); clamp to 4095. */
		if (out_r > DIJUN_DPU_LUT_3D_MAX_VAL)
			out_r = DIJUN_DPU_LUT_3D_MAX_VAL;
		if (out_g > DIJUN_DPU_LUT_3D_MAX_VAL)
			out_g = DIJUN_DPU_LUT_3D_MAX_VAL;
		if (out_b > DIJUN_DPU_LUT_3D_MAX_VAL)
			out_b = DIJUN_DPU_LUT_3D_MAX_VAL;

		raw[idx * 3u + 0u] = (uint16_t)out_r;
		raw[idx * 3u + 1u] = (uint16_t)out_g;
		raw[idx * 3u + 2u] = (uint16_t)out_b;
		idx++;
	}

	if (idx != DIJUN_CIE2015_LUT_POINTS) {
		free(raw);
		return -EBADMSG; /* truncated LUT */
	}

	/* Anti-blackout & neutral-axis sanity verification */
	if (raw[0] > DIJUN_CIE2015_BLACK_MAX_12B ||
	    raw[1] > DIJUN_CIE2015_BLACK_MAX_12B ||
	    raw[2] > DIJUN_CIE2015_BLACK_MAX_12B) {
		free(raw);
		return -EBADMSG;
	}
	{
		const uint32_t widx = (DIJUN_CIE2015_LUT_POINTS - 1u) * 3u;
		if (raw[widx + 0u] < DIJUN_CIE2015_WHITE_MIN_12B ||
		    raw[widx + 1u] < DIJUN_CIE2015_WHITE_MIN_12B ||
		    raw[widx + 2u] < DIJUN_CIE2015_WHITE_MIN_12B) {
			free(raw);
			return -EBADMSG;
		}
	}
	for (t = 1u; t < 17u; t++) {
		uint32_t prev_p = ((t - 1u) * 289u + (t - 1u) * 17u + (t - 1u)) * 3u;
		uint32_t cur_p = (t * 289u + t * 17u + t) * 3u;
		uint32_t ch;

		for (ch = 0u; ch < 3u; ch++) {
			if ((uint32_t)raw[cur_p + ch] + 16u < (uint32_t)raw[prev_p + ch]) {
				free(raw);
				return -EBADMSG; /* inverted/corrupted neutral curve */
			}
		}
	}
	{
		uint32_t p0 = 0u;
		uint32_t p8 = (8u * 289u + 8u * 17u + 8u) * 3u;
		uint32_t p16 = (16u * 289u + 16u * 17u + 16u) * 3u;
		uint32_t ch;

		for (ch = 0u; ch < 3u; ch++) {
			if (!(raw[p16 + ch] > raw[p8 + ch] && raw[p8 + ch] > raw[p0 + ch])) {
				free(raw);
				return -EBADMSG;
			}
		}
	}

	if (sre_lch_en != 0u || (qingshan_en != 0u && qingshan_level != 0u)) {
		rc = dijun_b6_transform_3dlut_inplace(raw, sre_lch_en, sre_delta_c,
			qingshan_en, qingshan_level, google_gray_exempt, cct_pcc_table_q12);
		if (rc != 0) {
			free(raw);
			return rc;
		}
		{
			const uint32_t widx = (DIJUN_CIE2015_LUT_POINTS - 1u) * 3u;
			if (raw[widx + 0u] < DIJUN_CIE2015_WHITE_MIN_12B ||
			    raw[widx + 1u] < DIJUN_CIE2015_WHITE_MIN_12B ||
			    raw[widx + 2u] < DIJUN_CIE2015_WHITE_MIN_12B) {
				free(raw);
				return -EBADMSG;
			}
		}
	}

	rc = dijun_dyn_hdr_pack_lut3d_17_to_hw(raw, out_hw);
	free(raw);
	if (rc != 0)
		return rc;
	if (out_hash != NULL)
		*out_hash = dijun_dyn_hdr_hash_lut3d(out_hw);
	return 0;
}

static inline int dijun_cie2015_parse_lut_text(const char *text, size_t text_len,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash)
{
	return dijun_cie2015_parse_lut_text_b6(text, text_len,
		0u, 0.0f, 0u, 0u, 0u, NULL, out_hw, out_hash);
}

static inline int dijun_cie2015_load_lut_file_b6(const char *path,
	uint8_t sre_lch_en, float sre_delta_c,
	uint8_t qingshan_en, uint8_t qingshan_level, uint8_t google_gray_exempt,
	const uint16_t cct_pcc_table_q12[DIJUN_B6_CCT_PCC_LEVELS][3],
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash)
{
	struct stat st;
	char *buf;
	size_t fsz;
	size_t got = 0u;
	int fd;
	int rc;

	if (path == NULL || path[0] != '/' || out_hw == NULL || strstr(path, "..") != NULL)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -(errno != 0 ? errno : ENOENT);
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (size_t)st.st_size > DIJUN_CIE2015_MAX_LUT_FILE_BYTES) {
		(void)close(fd);
		return -EBADMSG;
	}
	fsz = (size_t)st.st_size;
	buf = (char *)malloc(fsz + 1u);
	if (buf == NULL) {
		(void)close(fd);
		return -ENOMEM;
	}
	while (got < fsz) {
		ssize_t n = read(fd, buf + got, fsz - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			(void)close(fd);
			return -EIO;
		}
		if (n == 0)
			break;
		got += (size_t)n;
	}
	(void)close(fd);
	if (got != fsz) {
		free(buf);
		return -EIO;
	}
	buf[fsz] = '\0';
	rc = dijun_cie2015_parse_lut_text_b6(buf, fsz, sre_lch_en, sre_delta_c,
		qingshan_en, qingshan_level, google_gray_exempt, cct_pcc_table_q12,
		out_hw, out_hash);
	free(buf);
	return rc;
}

static inline int dijun_cie2015_load_lut_file(const char *path,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash)
{
	return dijun_cie2015_load_lut_file_b6(path,
		0u, 0.0f, 0u, 0u, 0u, NULL, out_hw, out_hash);
}

/* Scan a persist directory (and safe 1-level subdirs) for the best matching CIE 2015 LUT file.
 * Fast-paths the canonical filename first; otherwise enumerates regular non-symlink files
 * deterministically while recording a compact diagnostic list of discovered entries (fd_delta == 0). */
static inline int dijun_cie2015_find_lut_in_dir(const char *search_dir, int profile,
	const char *wp_id, int require_wp_tag, int depth,
	char *out_path, size_t out_cap,
	char *out_diag, size_t diag_cap)
{
	const char *canon;
	DIR *dp;
	struct dirent *de;
	char best_path[384];
	char best_name[128];
	char subdirs[DIJUN_CIE2015_SCAN_MAX_SUBDIRS][384];
	uint32_t sub_count = 0u;
	uint32_t entries = 0u;
	int best_score = 0;
	size_t diag_used = 0u;
	int diag_items = 0;

	if (search_dir == NULL || search_dir[0] != '/' || out_path == NULL || out_cap < 4u)
		return -EINVAL;
	if (strstr(search_dir, "..") != NULL)
		return -EINVAL;
	out_path[0] = '\0';
	if (out_diag != NULL && diag_cap > 0u && depth == 0)
		out_diag[0] = '\0';

	/* Fast path: canonical filename if it exists (even if mode 0000 -> caller gets -EACCES) */
	canon = dijun_cie2015_profile_filename(profile);
	if (!require_wp_tag && canon != NULL) {
		char cand[384];
		struct stat st;
		int n = snprintf(cand, sizeof(cand), "%s/%s", search_dir, canon);

		if (n > 0 && (size_t)n < sizeof(cand) && lstat(cand, &st) == 0) {
			if (S_ISLNK(st.st_mode))
				return -ELOOP;
			if (S_ISREG(st.st_mode)) {
				(void)snprintf(out_path, out_cap, "%s", cand);
				return 0;
			}
		}
	}

	dp = opendir(search_dir);
	if (dp == NULL)
		return -(errno != 0 ? errno : ENOENT);

	best_path[0] = '\0';
	best_name[0] = '\0';
	if (out_diag != NULL && diag_cap > 16u && depth == 0) {
		int wn = snprintf(out_diag, diag_cap, "dir=%s entries=[", search_dir);
		if (wn > 0 && (size_t)wn < diag_cap)
			diag_used = (size_t)wn;
	}

	while ((de = readdir(dp)) != NULL && entries < DIJUN_CIE2015_SCAN_MAX_ENTRIES) {
		char full[384];
		struct stat st;
		int n;

		if (de->d_name[0] == '.')
			continue;
		entries++;
		if (out_diag != NULL && diag_used > 0u && diag_items < 8 &&
		    diag_used + strlen(de->d_name) + 4u < diag_cap) {
			int wn = snprintf(out_diag + diag_used, diag_cap - diag_used, "%s%s",
				diag_items > 0 ? "," : "", de->d_name);
			if (wn > 0) {
				diag_used += (size_t)wn;
				diag_items++;
			}
		}
		n = snprintf(full, sizeof(full), "%s/%s", search_dir, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(full))
			continue;
		if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode))
			continue;

		if (S_ISREG(st.st_mode)) {
			int sc = dijun_cie2015_score_lut_filename(de->d_name, profile,
				wp_id, require_wp_tag);
			if (sc > best_score ||
			    (sc > 0 && sc == best_score && strcmp(de->d_name, best_name) < 0)) {
				best_score = sc;
				(void)snprintf(best_path, sizeof(best_path), "%s", full);
				(void)snprintf(best_name, sizeof(best_name), "%s", de->d_name);
			}
		} else if (S_ISDIR(st.st_mode) && depth == 0 &&
		           sub_count < DIJUN_CIE2015_SCAN_MAX_SUBDIRS) {
			if (dijun_cie2015_strcasestr_ascii(de->d_name, "cal") ||
			    dijun_cie2015_strcasestr_ascii(de->d_name, "lut") ||
			    dijun_cie2015_strcasestr_ascii(de->d_name, "cie") ||
			    dijun_cie2015_strcasestr_ascii(de->d_name, "o2s") ||
			    dijun_cie2015_strcasestr_ascii(de->d_name, "panel") ||
			    (wp_id != NULL && wp_id[0] != '\0' &&
			     dijun_cie2015_strcasestr_ascii(de->d_name, wp_id))) {
				(void)snprintf(subdirs[sub_count], sizeof(subdirs[sub_count]),
					"%s", full);
				sub_count++;
			}
		}
	}
	(void)closedir(dp);

	if (out_diag != NULL && diag_used > 0u && diag_used + 2u < diag_cap && depth == 0) {
		out_diag[diag_used++] = ']';
		out_diag[diag_used] = '\0';
	}

	if (best_score > 0 && best_path[0] == '/') {
		(void)snprintf(out_path, out_cap, "%s", best_path);
		return 0;
	}

	if (depth == 0) {
		uint32_t s;
		for (s = 0u; s < sub_count; s++) {
			if (dijun_cie2015_find_lut_in_dir(subdirs[s], profile, wp_id,
			    require_wp_tag, 1, out_path, out_cap, NULL, 0u) == 0)
				return 0;
		}
	}
	return -ENOENT;
}

/* Resolve persist directory (with auto-scan fallback) and load panel-verified CIE 2015 LUT */
static inline int dijun_cie2015_load_for_gamut_ex(const char *persist_dir_override,
	const char *wp_info_path_override, int32_t gamut, int prefer_d75,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash,
	int *out_profile, int *out_status,
	char *out_matched_file, size_t matched_cap,
	char *out_scan_diag, size_t diag_cap)
{
	const char *candidates[2];
	const char *wp_path;
	const char *env_dir;
	const char *env_wp;
	int profile;
	int n_cand = 0;
	int i;
	int last_rc = -ENOENT;
	int last_status = DIJUN_CIE2015_STATUS_NO_PERSIST;

	if (out_profile != NULL)
		*out_profile = DIJUN_CIE2015_PROFILE_NONE;
	if (out_status != NULL)
		*out_status = DIJUN_CIE2015_STATUS_UNINIT;
	if (out_matched_file != NULL && matched_cap > 0u)
		out_matched_file[0] = '\0';
	if (out_scan_diag != NULL && diag_cap > 0u)
		out_scan_diag[0] = '\0';
	if (out_hw == NULL)
		return -EINVAL;

	profile = dijun_cie2015_profile_for_gamut(gamut, prefer_d75);
	if (profile == DIJUN_CIE2015_PROFILE_NONE) {
		if (out_status != NULL)
			*out_status = DIJUN_CIE2015_STATUS_BYPASSED_GAMUT;
		return -ENOTSUP;
	}

	if (persist_dir_override != NULL && persist_dir_override[0] == '/') {
		candidates[n_cand++] = persist_dir_override;
	} else {
		env_dir = getenv(DIJUN_CIE2015_ENV_PERSIST_DIR);
		if (env_dir != NULL && env_dir[0] == '/' && strstr(env_dir, "..") == NULL) {
			candidates[n_cand++] = env_dir;
		} else {
			candidates[n_cand++] = DIJUN_CIE2015_PERSIST_DIR_PRIMARY;
			candidates[n_cand++] = DIJUN_CIE2015_PERSIST_DIR_FALLBACK;
		}
	}

	if (wp_info_path_override != NULL && wp_info_path_override[0] == '/') {
		wp_path = wp_info_path_override;
	} else {
		env_wp = getenv(DIJUN_CIE2015_ENV_WP_INFO_PATH);
		wp_path = (env_wp != NULL && env_wp[0] == '/' && strstr(env_wp, "..") == NULL) ?
			env_wp : DIJUN_CIE2015_WP_INFO_PATH;
	}

	for (i = 0; i < n_cand; i++) {
		char matched_id[72];
		char search_dir[384];
		char lut_path[384];
		int require_wp_tag = 0;
		int rc;

		matched_id[0] = '\0';
		search_dir[0] = '\0';
		lut_path[0] = '\0';

		rc = dijun_cie2015_check_panel_match_ex(candidates[i], wp_path,
			matched_id, sizeof(matched_id),
			search_dir, sizeof(search_dir), &require_wp_tag);
		if (rc != 0) {
			last_rc = rc;
			if (rc == -EPROTO)
				last_status = DIJUN_CIE2015_STATUS_PANEL_MISMATCH;
			else if (rc == -EACCES || rc == -EPERM)
				last_status = DIJUN_CIE2015_STATUS_PERM_DENIED;
			else
				last_status = DIJUN_CIE2015_STATUS_NO_PERSIST;
			if (out_scan_diag != NULL && diag_cap > 0u && out_scan_diag[0] == '\0') {
				char dummy_path[384];
				(void)dijun_cie2015_find_lut_in_dir(candidates[i], profile,
					matched_id, 0, 0, dummy_path, sizeof(dummy_path),
					out_scan_diag, diag_cap);
			}
			continue;
		}
		rc = dijun_cie2015_find_lut_in_dir(
			search_dir[0] ? search_dir : candidates[i],
			profile, matched_id, require_wp_tag, 0,
			lut_path, sizeof(lut_path), out_scan_diag, diag_cap);
		if (rc != 0) {
			last_rc = rc;
			if (rc == -EACCES || rc == -EPERM)
				last_status = DIJUN_CIE2015_STATUS_PERM_DENIED;
			else if (rc == -ENOENT)
				last_status = DIJUN_CIE2015_STATUS_NO_PERSIST;
			else
				last_status = DIJUN_CIE2015_STATUS_PARSE_ERROR;
			continue;
		}
		rc = dijun_cie2015_load_lut_file(lut_path, out_hw, out_hash);
		if (rc == 0) {
			if (out_profile != NULL)
				*out_profile = profile;
			if (out_status != NULL)
				*out_status = DIJUN_CIE2015_STATUS_ACTIVE;
			if (out_matched_file != NULL && matched_cap > 0u)
				(void)snprintf(out_matched_file, matched_cap, "%s", lut_path);
			return 0;
		}
		last_rc = rc;
		if (rc == -EACCES || rc == -EPERM)
			last_status = DIJUN_CIE2015_STATUS_PERM_DENIED;
		else if (rc == -ENOENT)
			last_status = DIJUN_CIE2015_STATUS_NO_PERSIST;
		else
			last_status = DIJUN_CIE2015_STATUS_PARSE_ERROR;
	}

	if (out_status != NULL)
		*out_status = last_status;
	return last_rc;
}

static inline int dijun_cie2015_load_for_gamut(const char *persist_dir_override,
	const char *wp_info_path_override, int32_t gamut, int prefer_d75,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash,
	int *out_profile, int *out_status)
{
	return dijun_cie2015_load_for_gamut_ex(persist_dir_override, wp_info_path_override,
		gamut, prefer_d75, out_hw, out_hash, out_profile, out_status,
		NULL, 0u, NULL, 0u);
}

/*
 * Map (color_mode_preset, gamut, prefer_d75) to ordered OS4 stock o2s_42_02_0a 3DLUT
 * candidate filenames (grounded in real primaries/whitepoint analysis of miLut_0..25.txt):
 *   - Preset 0 (Pro CIE 2015 Multi-Panel Same-Color):
 *       * D75 -> miLut_2.txt (cold D75 white 4046/4060/4095), fallback miLut_16.txt, miLut_1.txt
 *       * sRGB D65 -> miLut_15.txt (CIE 2015 sRGB D65), fallback miLut_0.txt
 *       * P3/Default D65 -> miLut_16.txt (CIE 2015 P3 D65), fallback miLut_1.txt
 *   - Preset 1 (Vivid):  miLut_4.txt (wide native gentle convergence), fallback miLut_1.txt
 *   - Preset 2 (Bright): miLut_5.txt (native full panel gamut), fallback miLut_4.txt
 *   - Preset 3 (Standard sRGB):
 *       * D75 -> miLut_2.txt, fallback miLut_0.txt
 *       * D65 -> miLut_0.txt, fallback miLut_15.txt
 */
static inline uint32_t dijun_cie2015_vendor_lut_candidates(int color_mode_preset,
	int32_t gamut, int prefer_d75, const char *out_names[3], int *out_profile)
{
	int is_srgb_gamut = (gamut == 1 || gamut == 2 || gamut == 4) ? 1 : 0;

	switch (color_mode_preset) {
	case DIJUN_COLOR_MODE_VIVID:
		if (out_profile != NULL)
			*out_profile = DIJUN_CIE2015_PROFILE_VIVID;
		out_names[0] = "miLut_4.txt";
		out_names[1] = "miLut_1.txt";
		return 2u;
	case DIJUN_COLOR_MODE_BRIGHT:
		if (out_profile != NULL)
			*out_profile = DIJUN_CIE2015_PROFILE_BRIGHT;
		out_names[0] = "miLut_5.txt";
		out_names[1] = "miLut_4.txt";
		return 2u;
	case DIJUN_COLOR_MODE_SRGB:
		if (prefer_d75) {
			if (out_profile != NULL)
				*out_profile = DIJUN_CIE2015_PROFILE_SRGB_D75;
			out_names[0] = "miLut_2.txt";
			out_names[1] = "miLut_0.txt";
			return 2u;
		}
		if (out_profile != NULL)
			*out_profile = DIJUN_CIE2015_PROFILE_SRGB_D65;
		out_names[0] = "miLut_0.txt";
		out_names[1] = "miLut_15.txt";
		return 2u;
	case DIJUN_COLOR_MODE_PRO_CIE2015:
	default:
		if (prefer_d75) {
			if (out_profile != NULL)
				*out_profile = is_srgb_gamut ?
					DIJUN_CIE2015_PROFILE_SRGB_D75 :
					DIJUN_CIE2015_PROFILE_P3_D75;
			out_names[0] = "miLut_2.txt";
			out_names[1] = "miLut_16.txt";
			out_names[2] = "miLut_1.txt";
			return 3u;
		}
		if (is_srgb_gamut) {
			if (out_profile != NULL)
				*out_profile = DIJUN_CIE2015_PROFILE_SRGB_D65;
			out_names[0] = "miLut_15.txt";
			out_names[1] = "miLut_0.txt";
			return 2u;
		}
		if (out_profile != NULL)
			*out_profile = DIJUN_CIE2015_PROFILE_P3_D65;
		out_names[0] = "miLut_16.txt";
		out_names[1] = "miLut_1.txt";
		return 2u;
	}
}

static inline int dijun_cie2015_load_from_vendor_dir(const char *vendor_dir,
	int color_mode_preset, int32_t gamut, int prefer_d75,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash,
	int *out_profile, char *out_matched_file, size_t matched_cap)
{
	struct stat dst;
	const char *cands[3] = { NULL, NULL, NULL };
	uint32_t n_cands;
	uint32_t i;
	int profile = DIJUN_CIE2015_PROFILE_NONE;
	int last_rc = -ENOENT;

	if (vendor_dir == NULL || vendor_dir[0] != '/' || strstr(vendor_dir, "..") != NULL ||
	    out_hw == NULL)
		return -EINVAL;
	if (lstat(vendor_dir, &dst) != 0)
		return -(errno != 0 ? errno : ENOENT);
	if (S_ISLNK(dst.st_mode) || !S_ISDIR(dst.st_mode))
		return -ELOOP;

	n_cands = dijun_cie2015_vendor_lut_candidates(color_mode_preset, gamut,
		prefer_d75, cands, &profile);
	for (i = 0u; i < n_cands; i++) {
		char lut_path[384];
		int n;
		int rc;

		if (cands[i] == NULL)
			continue;
		n = snprintf(lut_path, sizeof(lut_path), "%s/%s", vendor_dir, cands[i]);
		if (n <= 0 || (size_t)n >= sizeof(lut_path))
			continue;
		rc = dijun_cie2015_load_lut_file(lut_path, out_hw, out_hash);
		if (rc == 0) {
			if (out_profile != NULL)
				*out_profile = profile;
			if (out_matched_file != NULL && matched_cap > 0u)
				(void)snprintf(out_matched_file, matched_cap, "%s", lut_path);
			return 0;
		}
		last_rc = rc;
	}
	return last_rc;
}

/*
 * 3-tier CIE 2015 / OS4 color-mode 3DLUT loader:
 *   Tier 1: /mnt/vendor/persist/display (per-unit factory calibration, wp_info verified)
 *   Tier 2: /persist/display            (per-unit calibration mirror, wp_info verified)
 *   Tier 3: /vendor/etc/display/o2s_42_02_0a (read-only stock OS4 fallback assets)
 *
 * Strictly preserves persist-first priority for Pro CIE 2015 (preset 0) and Standard sRGB (preset 3).
 * When persist fails and Tier 3 is absent, preserves Tier 1/2 status & rc (e.g. PANEL_MISMATCH /
 * PERM_DENIED / NO_PERSIST) so fail-closed diagnostics and existing tests remain exact.
 */
static inline int dijun_cie2015_load_for_mode_ex(const char *persist_dir_override,
	const char *wp_info_path_override, const char *vendor_dir_override,
	int color_mode_preset, int multi_screen_same_color,
	int32_t gamut, int prefer_d75,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash,
	int *out_profile, int *out_status, int *out_source,
	char *out_matched_file, size_t matched_cap,
	char *out_scan_diag, size_t diag_cap)
{
	const char *vendor_dir = NULL;
	int persist_rc = -ENOENT;
	int persist_status = DIJUN_CIE2015_STATUS_NO_PERSIST;
	int try_persist = 0;
	int rc;

	if (out_profile != NULL)
		*out_profile = DIJUN_CIE2015_PROFILE_NONE;
	if (out_status != NULL)
		*out_status = DIJUN_CIE2015_STATUS_UNINIT;
	if (out_source != NULL)
		*out_source = DIJUN_CIE2015_SOURCE_NONE;
	if (out_matched_file != NULL && matched_cap > 0u)
		out_matched_file[0] = '\0';
	if (out_scan_diag != NULL && diag_cap > 0u)
		out_scan_diag[0] = '\0';
	if (out_hw == NULL)
		return -EINVAL;
	if (color_mode_preset < DIJUN_COLOR_MODE_PRO_CIE2015 ||
	    color_mode_preset > DIJUN_COLOR_MODE_SRGB)
		return -EINVAL;

	if (color_mode_preset == DIJUN_COLOR_MODE_PRO_CIE2015 && !multi_screen_same_color) {
		if (out_status != NULL)
			*out_status = DIJUN_CIE2015_STATUS_BYPASSED_GAMUT;
		return -ENOTSUP;
	}

	if (vendor_dir_override != NULL && vendor_dir_override[0] == '/' &&
	    strstr(vendor_dir_override, "..") == NULL) {
		vendor_dir = vendor_dir_override;
	} else {
		const char *env_vdir = getenv(DIJUN_CIE2015_ENV_VENDOR_DIR);
		if (env_vdir != NULL && env_vdir[0] == '/' && strstr(env_vdir, "..") == NULL)
			vendor_dir = env_vdir;
		else
			vendor_dir = DIJUN_CIE2015_VENDOR_DIR_FALLBACK;
	}

	/* Tier 1 & Tier 2: per-unit persist calibration takes strict priority for Pro CIE 2015 & Standard sRGB */
	try_persist = (color_mode_preset == DIJUN_COLOR_MODE_PRO_CIE2015 ||
		color_mode_preset == DIJUN_COLOR_MODE_SRGB) ? 1 : 0;
	if (try_persist) {
		int32_t eff_gamut = (color_mode_preset == DIJUN_COLOR_MODE_SRGB) ? 4 /* SRGB */ : gamut;

		if (eff_gamut == 0)
			eff_gamut = 6; /* DISPLAY_P3 default */
		persist_rc = dijun_cie2015_load_for_gamut_ex(persist_dir_override,
			wp_info_path_override, eff_gamut, prefer_d75, out_hw, out_hash,
			out_profile, &persist_status, out_matched_file, matched_cap,
			out_scan_diag, diag_cap);
		if (persist_rc == 0) {
			if (out_status != NULL)
				*out_status = DIJUN_CIE2015_STATUS_ACTIVE;
			if (out_source != NULL)
				*out_source = DIJUN_CIE2015_SOURCE_PERSIST;
			return 0;
		}
		if (persist_status == DIJUN_CIE2015_STATUS_BYPASSED_GAMUT) {
			if (out_status != NULL)
				*out_status = persist_status;
			return persist_rc;
		}
		/* Never silently mask explicit panel mismatch (-EPROTO) or permission denial (-EACCES/-EPERM)
		 * when caller pinned a specific persist_dir_override without a vendor_dir_override. */
		if (persist_dir_override != NULL && vendor_dir_override == NULL &&
		    (persist_rc == -EPROTO || persist_rc == -EACCES || persist_rc == -EPERM)) {
			if (out_status != NULL)
				*out_status = persist_status;
			return persist_rc;
		}
	}

	/* Tier 3: read-only vendor_b stock OS4 o2s_42_02_0a 3DLUT fallback */
	rc = dijun_cie2015_load_from_vendor_dir(vendor_dir, color_mode_preset,
		gamut, prefer_d75, out_hw, out_hash, out_profile,
		out_matched_file, matched_cap);
	if (rc == 0) {
		if (out_status != NULL)
			*out_status = DIJUN_CIE2015_STATUS_ACTIVE;
		if (out_source != NULL)
			*out_source = DIJUN_CIE2015_SOURCE_VENDOR_O2S;
		return 0;
	}

	if (try_persist) {
		if (out_status != NULL)
			*out_status = persist_status;
		return persist_rc;
	}
	if (out_status != NULL) {
		if (rc == -EACCES || rc == -EPERM)
			*out_status = DIJUN_CIE2015_STATUS_PERM_DENIED;
		else if (rc == -ENOENT)
			*out_status = DIJUN_CIE2015_STATUS_NO_PERSIST;
		else
			*out_status = DIJUN_CIE2015_STATUS_PARSE_ERROR;
	}
	return rc;
}

/*
 * Stock OS4 101-level 50K CCT PCC table (3000K..8000K) parser & pure-integer linear
 * interpolator (zero libm, zero locale dependency, zero symlink follow).
 */
struct dijun_cct_pcc_table {
	uint8_t loaded;
	uint8_t pad[3];
	uint16_t r_q12[DIJUN_CCT_PCC_LEVELS];
	uint16_t g_q12[DIJUN_CCT_PCC_LEVELS];
	uint16_t b_q12[DIJUN_CCT_PCC_LEVELS];
};

static inline int dijun_cct_pcc_parse_q12_token_bounded(const char **pp,
	const char *end, uint16_t *out_q12)
{
	const char *p;
	uint64_t int_part = 0ull;
	uint64_t frac_part = 0ull;
	uint64_t frac_scale = 1ull;
	uint64_t q12;
	int digits = 0;

	if (pp == NULL || *pp == NULL || end == NULL || out_q12 == NULL)
		return -EINVAL;
	p = *pp;
	while (p < end && (*p == ' ' || *p == '\t'))
		p++;
	if (p >= end || *p < '0' || *p > '9')
		return -EBADMSG;
	while (p < end && *p >= '0' && *p <= '9') {
		int_part = int_part * 10ull + (uint64_t)(*p - '0');
		if (int_part > 2ull)
			return -ERANGE;
		digits++;
		p++;
	}
	if (p < end && *p == '.') {
		p++;
		while (p < end && *p >= '0' && *p <= '9') {
			if (frac_scale < 1000000ull) {
				frac_part = frac_part * 10ull + (uint64_t)(*p - '0');
				frac_scale *= 10ull;
			}
			digits++;
			p++;
		}
	}
	if (digits == 0)
		return -EBADMSG;
	if (p < end && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '\0')
		return -EBADMSG;
	q12 = int_part * 4096ull + (frac_part * 4096ull + (frac_scale / 2ull)) / frac_scale;
	if (q12 > 8192ull)
		return -ERANGE;
	*pp = p;
	*out_q12 = (uint16_t)q12;
	return 0;
}

static inline int dijun_cct_pcc_parse_q12_token(const char **pp, uint16_t *out_q12)
{
	if (pp == NULL || *pp == NULL || out_q12 == NULL)
		return -EINVAL;
	return dijun_cct_pcc_parse_q12_token_bounded(pp, *pp + strlen(*pp), out_q12);
}

static inline int dijun_cct_pcc_parse_text(const char *text, size_t text_len,
	struct dijun_cct_pcc_table *out_tbl)
{
	struct dijun_cct_pcc_table tmp;
	const char *p;
	const char *end;
	uint32_t row = 0u;
	int cols_mode = 0; /* 0 = auto, 3 = r g b, 4 = kelvin r g b (stock OS4 cct_pcc.txt) */

	if (text == NULL || text_len == 0u || out_tbl == NULL)
		return -EINVAL;
	if (text_len > DIJUN_CCT_PCC_MAX_FILE_BYTES)
		return -EFBIG;

	memset(&tmp, 0, sizeof(tmp));
	p = text;
	end = text + text_len;
	while (p < end) {
		uint16_t rq = 0u, gq = 0u, bq = 0u;

		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
			p++;
		if (p >= end)
			break;
		if (*p == '#') {
			while (p < end && *p != '\n')
				p++;
			continue;
		}
		if (row >= DIJUN_CCT_PCC_LEVELS)
			return -EBADMSG;
		if (cols_mode == 0) {
			/* Detect 4-column stock OS4 format ("3000\t1\t0.6308\t0.239") vs 3-column */
			const char *probe = p;
			uint32_t maybe_k = 0u;
			if (dijun_cie2015_parse_u32_token_bounded(&probe, end, &maybe_k) == 0 &&
			    maybe_k == DIJUN_CCT_PCC_MIN_K)
				cols_mode = 4;
			else
				cols_mode = 3;
		}
		if (cols_mode == 4) {
			uint32_t kelvin = 0u;
			uint32_t expected_k = DIJUN_CCT_PCC_MIN_K + row * DIJUN_CCT_PCC_STEP_K;

			if (dijun_cie2015_parse_u32_token_bounded(&p, end, &kelvin) != 0 ||
			    kelvin != expected_k)
				return -EBADMSG;
		}
		if (dijun_cct_pcc_parse_q12_token_bounded(&p, end, &rq) != 0 ||
		    dijun_cct_pcc_parse_q12_token_bounded(&p, end, &gq) != 0 ||
		    dijun_cct_pcc_parse_q12_token_bounded(&p, end, &bq) != 0)
			return -EBADMSG;
		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r'))
			p++;
		if (p < end && *p != '\n')
			return -EBADMSG;
		if (p < end && *p == '\n')
			p++;
		if (rq < 512u || gq < 512u || bq < 512u)
			return -EBADMSG;
		tmp.r_q12[row] = rq;
		tmp.g_q12[row] = gq;
		tmp.b_q12[row] = bq;
		row++;
	}
	if (row != DIJUN_CCT_PCC_LEVELS)
		return -EBADMSG;
	if (tmp.r_q12[DIJUN_CCT_PCC_D65_INDEX] < 2048u ||
	    tmp.g_q12[DIJUN_CCT_PCC_D65_INDEX] < 2048u ||
	    tmp.b_q12[DIJUN_CCT_PCC_D65_INDEX] < 2048u)
		return -EBADMSG;

	tmp.loaded = 1u;
	*out_tbl = tmp;
	return 0;
}

static inline int dijun_cct_pcc_load_file(const char *path,
	struct dijun_cct_pcc_table *out_tbl)
{
	struct stat st;
	char *buf;
	size_t fsz;
	size_t got = 0u;
	int fd;
	int rc;

	if (path == NULL || path[0] != '/' || out_tbl == NULL || strstr(path, "..") != NULL)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -(errno != 0 ? errno : ENOENT);
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (size_t)st.st_size > DIJUN_CCT_PCC_MAX_FILE_BYTES) {
		(void)close(fd);
		return -EBADMSG;
	}
	fsz = (size_t)st.st_size;
	buf = (char *)malloc(fsz + 1u);
	if (buf == NULL) {
		(void)close(fd);
		return -ENOMEM;
	}
	while (got < fsz) {
		ssize_t n = read(fd, buf + got, fsz - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			(void)close(fd);
			return -EIO;
		}
		if (n == 0)
			break;
		got += (size_t)n;
	}
	(void)close(fd);
	if (got != fsz) {
		free(buf);
		return -EIO;
	}
	buf[fsz] = '\0';
	rc = dijun_cct_pcc_parse_text(buf, fsz, out_tbl);
	free(buf);
	return rc;
}

/*
 * Interpolate 101-level 50K stock cct_pcc.txt gains at cct_kelvin, normalize relative to
 * D65 (index 70 = 6500K) with peak-channel preservation (max == 4096), and blend gently
 * (alpha ~ 0.35 in Q12) so 6500K yields exact D65 identity (4096, 4096, 4096), warm
 * ambient yields R=4096 > G > B, and cool ambient yields B=4096 > G > R.
 */
static inline int dijun_cct_pcc_compute_q12_gains(const struct dijun_cct_pcc_table *tbl,
	uint32_t cct_kelvin, int32_t *out_r, int32_t *out_g, int32_t *out_b)
{
	uint32_t clamped;
	uint32_t offset;
	uint32_t idx;
	uint32_t rem;
	uint32_t r_raw, g_raw, b_raw;
	uint32_t nr, ng, nb, max_n;
	uint32_t gr, gg, gb;
	const uint32_t alpha_q12 = 1434u; /* ~0.35 adaptation strength */

	if (tbl == NULL || tbl->loaded == 0u || out_r == NULL || out_g == NULL || out_b == NULL)
		return -EINVAL;
	if (cct_kelvin == 6500u) {
		*out_r = 4096;
		*out_g = 4096;
		*out_b = 4096;
		return 0;
	}
	clamped = cct_kelvin;
	if (clamped < DIJUN_CCT_PCC_MIN_K)
		clamped = DIJUN_CCT_PCC_MIN_K;
	else if (clamped > DIJUN_CCT_PCC_MAX_K)
		clamped = DIJUN_CCT_PCC_MAX_K;

	offset = clamped - DIJUN_CCT_PCC_MIN_K;
	idx = offset / DIJUN_CCT_PCC_STEP_K;
	rem = offset % DIJUN_CCT_PCC_STEP_K;
	if (idx >= DIJUN_CCT_PCC_LEVELS - 1u) {
		idx = DIJUN_CCT_PCC_LEVELS - 1u;
		rem = 0u;
	}
	if (rem == 0u) {
		r_raw = (uint32_t)tbl->r_q12[idx];
		g_raw = (uint32_t)tbl->g_q12[idx];
		b_raw = (uint32_t)tbl->b_q12[idx];
	} else {
		uint32_t w1 = rem;
		uint32_t w0 = DIJUN_CCT_PCC_STEP_K - rem;
		r_raw = ((uint32_t)tbl->r_q12[idx] * w0 + (uint32_t)tbl->r_q12[idx + 1u] * w1 + 25u) /
			DIJUN_CCT_PCC_STEP_K;
		g_raw = ((uint32_t)tbl->g_q12[idx] * w0 + (uint32_t)tbl->g_q12[idx + 1u] * w1 + 25u) /
			DIJUN_CCT_PCC_STEP_K;
		b_raw = ((uint32_t)tbl->b_q12[idx] * w0 + (uint32_t)tbl->b_q12[idx + 1u] * w1 + 25u) /
			DIJUN_CCT_PCC_STEP_K;
	}

	nr = (r_raw * 4096u + (uint32_t)tbl->r_q12[DIJUN_CCT_PCC_D65_INDEX] / 2u) /
		(uint32_t)tbl->r_q12[DIJUN_CCT_PCC_D65_INDEX];
	ng = (g_raw * 4096u + (uint32_t)tbl->g_q12[DIJUN_CCT_PCC_D65_INDEX] / 2u) /
		(uint32_t)tbl->g_q12[DIJUN_CCT_PCC_D65_INDEX];
	nb = (b_raw * 4096u + (uint32_t)tbl->b_q12[DIJUN_CCT_PCC_D65_INDEX] / 2u) /
		(uint32_t)tbl->b_q12[DIJUN_CCT_PCC_D65_INDEX];

	max_n = nr;
	if (ng > max_n)
		max_n = ng;
	if (nb > max_n)
		max_n = nb;
	if (max_n == 0u)
		return -EBADMSG;

	nr = (nr * 4096u + max_n / 2u) / max_n;
	ng = (ng * 4096u + max_n / 2u) / max_n;
	nb = (nb * 4096u + max_n / 2u) / max_n;
	if (nr > 4096u) nr = 4096u;
	if (ng > 4096u) ng = 4096u;
	if (nb > 4096u) nb = 4096u;

	gr = 4096u - ((4096u - nr) * alpha_q12 + 2048u) / 4096u;
	gg = 4096u - ((4096u - ng) * alpha_q12 + 2048u) / 4096u;
	gb = 4096u - ((4096u - nb) * alpha_q12 + 2048u) / 4096u;
	if (gr < 2458u) gr = 2458u;
	if (gg < 2458u) gg = 2458u;
	if (gb < 2458u) gb = 2458u;

	*out_r = (int32_t)gr;
	*out_g = (int32_t)gg;
	*out_b = (int32_t)gb;
	return 0;
}

static inline void dijun_cct_pcc_to_matrix_q12(const struct dijun_cct_pcc_table *tbl,
	uint16_t out[DIJUN_CCT_PCC_LEVELS][3])
{
	uint32_t i;

	if (tbl == NULL || out == NULL)
		return;
	for (i = 0u; i < DIJUN_CCT_PCC_LEVELS; i++) {
		out[i][0] = tbl->r_q12[i];
		out[i][1] = tbl->g_q12[i];
		out[i][2] = tbl->b_q12[i];
	}
}

/* Standalone compilation unit anchor exported from dijun_cie2015_3dlut.c */
const char *dijun_cie2015_3dlut_module_tag(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CIE2015_3DLUT_H */
