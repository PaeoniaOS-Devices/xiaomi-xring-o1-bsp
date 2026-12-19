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
#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_CIE2015_PERSIST_DIR_PRIMARY   "/mnt/vendor/persist/display"
#define DIJUN_CIE2015_PERSIST_DIR_FALLBACK  "/persist/display"
#define DIJUN_CIE2015_ENV_PERSIST_DIR       "DIJUN_CIE2015_PERSIST_DIR"
#define DIJUN_CIE2015_PANEL_INFO_FILE       "screenColorCal_panelInfo.txt"
#define DIJUN_CIE2015_WP_INFO_PATH          "/sys/class/mi_display/disp-DSI-0/wp_info"
#define DIJUN_CIE2015_ENV_WP_INFO_PATH      "DIJUN_WP_INFO_PATH"
#define DIJUN_CIE2015_MAX_LUT_FILE_BYTES    (512u * 1024u)
#define DIJUN_CIE2015_PANEL_INFO_MAX_BYTES  128u
#define DIJUN_CIE2015_LUT_POINTS            (17u * 17u * 17u) /* 4913 */
#define DIJUN_CIE2015_LUT_VALUES            (DIJUN_CIE2015_LUT_POINTS * 3u) /* 14739 */
#define DIJUN_CIE2015_WHITE_MIN_12B         1024u /* anti-blackout guard */
#define DIJUN_CIE2015_BLACK_MAX_12B         1024u /* anti-washed-black guard */

enum dijun_cie2015_profile {
	DIJUN_CIE2015_PROFILE_NONE     = 0,
	DIJUN_CIE2015_PROFILE_SRGB_D65 = 1,
	DIJUN_CIE2015_PROFILE_SRGB_D75 = 2,
	DIJUN_CIE2015_PROFILE_P3_D65   = 3,
	DIJUN_CIE2015_PROFILE_P3_D75   = 4,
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
};

static inline char dijun_cie2015_tolower_ascii(char c)
{
	if (c >= 'A' && c <= 'Z')
		return (char)(c + ('a' - 'A'));
	return c;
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

/* Verify screenColorCal_panelInfo.txt strictly matches live hardware wp_info */
static inline int dijun_cie2015_check_panel_match(const char *persist_dir,
	const char *wp_info_path, char *out_matched_id, size_t out_cap)
{
	char panel_path[320];
	char cal_raw[DIJUN_CIE2015_PANEL_INFO_MAX_BYTES];
	char wp_raw[DIJUN_CIE2015_PANEL_INFO_MAX_BYTES];
	char cal_id[72];
	char wp_id[72];
	int n;
	int rc;

	if (persist_dir == NULL || persist_dir[0] != '/')
		return -EINVAL;
	if (wp_info_path == NULL || wp_info_path[0] != '/')
		wp_info_path = DIJUN_CIE2015_WP_INFO_PATH;

	n = snprintf(panel_path, sizeof(panel_path), "%s/%s",
		persist_dir, DIJUN_CIE2015_PANEL_INFO_FILE);
	if (n <= 0 || (size_t)n >= sizeof(panel_path))
		return -ENAMETOOLONG;

	rc = dijun_cie2015_read_small_file(panel_path, 1, cal_raw, sizeof(cal_raw));
	if (rc != 0)
		return rc;
	rc = dijun_cie2015_normalize_panel_id(cal_raw, cal_id, sizeof(cal_id));
	if (rc != 0)
		return rc;

	/* sysfs wp_info may report st_size==4096 even with 17 bytes content, so require_regular=0 */
	rc = dijun_cie2015_read_small_file(wp_info_path, 0, wp_raw, sizeof(wp_raw));
	if (rc != 0)
		return rc;
	rc = dijun_cie2015_normalize_panel_id(wp_raw, wp_id, sizeof(wp_id));
	if (rc != 0)
		return rc;

	if (strcmp(cal_id, wp_id) != 0)
		return -EACCES;

	if (out_matched_id != NULL && out_cap > 0u)
		(void)snprintf(out_matched_id, out_cap, "%s", cal_id);
	return 0;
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

static inline int dijun_cie2015_parse_u32_token(const char **pp, uint32_t *out)
{
	const char *p;
	uint32_t val = 0u;
	int digits = 0;

	if (pp == NULL || *pp == NULL || out == NULL)
		return -EINVAL;
	p = *pp;
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p < '0' || *p > '9')
		return -EBADMSG;
	while (*p >= '0' && *p <= '9') {
		uint32_t d = (uint32_t)(*p - '0');
		if (val > 40950u)
			return -ERANGE;
		val = val * 10u + d;
		digits++;
		p++;
	}
	if (digits == 0)
		return -EBADMSG;
	if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != '\0')
		return -EBADMSG;
	*pp = p;
	*out = val;
	return 0;
}

/* Parse Xiaomi 4913-line 6-column CIE 2015 LUT text into 31,216-byte struct dijun_dpu_lut_3d_cfg.
 * Validates exact 4913 rows, 17x17x17 grid ordering (R fastest, G middle, B slowest),
 * 12-bit [0..4095] output bounds, anti-blackout white/black corners, and neutral diagonal trend. */
static inline int dijun_cie2015_parse_lut_text(const char *text, size_t text_len,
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
		uint32_t in_r, in_g, in_b, out_r, out_g, out_b;
		uint32_t er, eg, eb;
		int32_t dr, dg, db;

		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
			p++;
		if (p >= end)
			break;
		if (idx >= DIJUN_CIE2015_LUT_POINTS) {
			free(raw);
			return -EBADMSG; /* > 4913 lines */
		}
		if (dijun_cie2015_parse_u32_token(&p, &in_r) != 0 ||
		    dijun_cie2015_parse_u32_token(&p, &in_g) != 0 ||
		    dijun_cie2015_parse_u32_token(&p, &in_b) != 0 ||
		    dijun_cie2015_parse_u32_token(&p, &out_r) != 0 ||
		    dijun_cie2015_parse_u32_token(&p, &out_g) != 0 ||
		    dijun_cie2015_parse_u32_token(&p, &out_b) != 0) {
			free(raw);
			return -EBADMSG;
		}
		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r'))
			p++;
		if (p < end && *p != '\n') {
			free(raw);
			return -EBADMSG; /* trailing garbage */
		}
		if (p < end && *p == '\n')
			p++;

		if (out_r > DIJUN_DPU_LUT_3D_MAX_VAL ||
		    out_g > DIJUN_DPU_LUT_3D_MAX_VAL ||
		    out_b > DIJUN_DPU_LUT_3D_MAX_VAL) {
			free(raw);
			return -ERANGE;
		}

		er = idx % 17u;
		eg = (idx / 17u) % 17u;
		eb = idx / 289u;
		dr = (int32_t)in_r - (int32_t)k_grid[er];
		dg = (int32_t)in_g - (int32_t)k_grid[eg];
		db = (int32_t)in_b - (int32_t)k_grid[eb];
		if (dr < -2 || dr > 2 || dg < -2 || dg > 2 || db < -2 || db > 2) {
			free(raw);
			return -EBADMSG; /* input grid mismatch */
		}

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

	rc = dijun_dyn_hdr_pack_lut3d_17_to_hw(raw, out_hw);
	free(raw);
	if (rc != 0)
		return rc;
	if (out_hash != NULL)
		*out_hash = dijun_dyn_hdr_hash_lut3d(out_hw);
	return 0;
}

static inline int dijun_cie2015_load_lut_file(const char *path,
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
	rc = dijun_cie2015_parse_lut_text(buf, fsz, out_hw, out_hash);
	free(buf);
	return rc;
}

/* Resolve persist directory and load panel-verified CIE 2015 LUT for requested gamut */
static inline int dijun_cie2015_load_for_gamut(const char *persist_dir_override,
	const char *wp_info_path_override, int32_t gamut, int prefer_d75,
	struct dijun_dpu_lut_3d_cfg *out_hw, uint64_t *out_hash,
	int *out_profile, int *out_status)
{
	const char *candidates[2];
	const char *wp_path;
	const char *fname;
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
	if (out_hw == NULL)
		return -EINVAL;

	profile = dijun_cie2015_profile_for_gamut(gamut, prefer_d75);
	if (profile == DIJUN_CIE2015_PROFILE_NONE) {
		if (out_status != NULL)
			*out_status = DIJUN_CIE2015_STATUS_BYPASSED_GAMUT;
		return -ENOTSUP;
	}
	fname = dijun_cie2015_profile_filename(profile);
	if (fname == NULL)
		return -ENOTSUP;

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
		char lut_path[320];
		int n;
		int rc;

		rc = dijun_cie2015_check_panel_match(candidates[i], wp_path, NULL, 0u);
		if (rc != 0) {
			last_rc = rc;
			last_status = (rc == -EACCES) ?
				DIJUN_CIE2015_STATUS_PANEL_MISMATCH :
				DIJUN_CIE2015_STATUS_NO_PERSIST;
			continue;
		}
		n = snprintf(lut_path, sizeof(lut_path), "%s/%s", candidates[i], fname);
		if (n <= 0 || (size_t)n >= sizeof(lut_path)) {
			last_rc = -ENAMETOOLONG;
			last_status = DIJUN_CIE2015_STATUS_PARSE_ERROR;
			continue;
		}
		rc = dijun_cie2015_load_lut_file(lut_path, out_hw, out_hash);
		if (rc == 0) {
			if (out_profile != NULL)
				*out_profile = profile;
			if (out_status != NULL)
				*out_status = DIJUN_CIE2015_STATUS_ACTIVE;
			return 0;
		}
		last_rc = rc;
		last_status = (rc == -ENOENT) ?
			DIJUN_CIE2015_STATUS_NO_PERSIST :
			DIJUN_CIE2015_STATUS_PARSE_ERROR;
	}

	if (out_status != NULL)
		*out_status = last_status;
	return last_rc;
}

/* Standalone compilation unit anchor exported from dijun_cie2015_3dlut.c */
const char *dijun_cie2015_3dlut_module_tag(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CIE2015_3DLUT_H */
