/* SPDX-License-Identifier: Apache-2.0
 * dijun_dyn_hdr_3dlut.h - Cleartext SpatialDap Vision DPU blk_pre_3dlut (17x17x17 -> 31,216 B)
 * unified engine for Xiaomi 15S Pro (dijun / XRING O1).
 *
 * Bridges Sidecar libspatial_dapdpu.so (IDK SW_4.5.2 / DM 4.0 + spatial_dap_vision.cfg Tmax=1700,
 * zero Keybox) and open-source cb1-dyn_hdr CMv4.0 fallback onto xring-drm.ko PLANE_COLOR_LUT3D.
 *
 * Strict security & architectural boundary:
 *   - Cleartext Profile 8.1 / 8.4 -> DIJUN_DYN_HDR_ROUTE_HW_3DLUT (direct DPU blk_pre_3dlut)
 *   - Cleartext Profile 5 / 7     -> DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE (GPU reshape path first)
 *   - Encrypted Widevine L1 DRM   -> DIJUN_DYN_HDR_ROUTE_REJECT_DRM (Android container S4B only)
 */
#ifndef DIJUN_DYN_HDR_3DLUT_H
#define DIJUN_DYN_HDR_3DLUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_DYN_HDR_CFG_PRIMARY_PATH   "/vendor/etc/spatial_dap_vision.cfg"
#define DIJUN_DYN_HDR_CFG_FALLBACK_PATH  "/odm/etc/spatial_dap_vision.cfg"
#define DIJUN_DYN_HDR_LIB_PRIMARY_PATH   "/vendor/lib64/libspatial_dapdpu.so"
#define DIJUN_DYN_HDR_LIB_FALLBACK_PATH  "/sidecar/vendor/lib64/libspatial_dapdpu.so"
#define DIJUN_DYN_HDR_MAX_PIC_MODES      4u

enum dijun_dyn_hdr_profile {
	DIJUN_DYN_HDR_PROFILE_NONE = 0,
	DIJUN_DYN_HDR_PROFILE_5    = 5,  /* IPTPQc2 single-layer -> GPU Reshape */
	DIJUN_DYN_HDR_PROFILE_7    = 7,  /* Dual-layer MEL/FEL -> GPU Reshape */
	DIJUN_DYN_HDR_PROFILE_8_1  = 81, /* HDR10 BL + RPU -> HW blk_pre_3dlut direct */
	DIJUN_DYN_HDR_PROFILE_8_2  = 82, /* SDR BL + RPU -> HW blk_pre_3dlut direct */
	DIJUN_DYN_HDR_PROFILE_8_4  = 84, /* HLG BL + RPU -> HW blk_pre_3dlut direct */
};

enum dijun_dyn_hdr_route {
	DIJUN_DYN_HDR_ROUTE_NONE        = 0,
	DIJUN_DYN_HDR_ROUTE_HW_3DLUT    = 1, /* Direct xring-drm PLANE_COLOR_LUT3D */
	DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE = 2, /* Profile 5/7 GPU reshape shader required */
	DIJUN_DYN_HDR_ROUTE_REJECT_DRM  = 3, /* Encrypted DRM (Widevine L1) refused in native OHOS */
};

enum dijun_dyn_hdr_lut_source {
	DIJUN_DYN_HDR_LUT_SRC_NONE          = 0,
	DIJUN_DYN_HDR_LUT_SRC_SIDECAR_DM40  = 1, /* libspatial_dapdpu.so IDK SW_4.5.2 / DM 4.0 */
	DIJUN_DYN_HDR_LUT_SRC_CB1_DYN_HDR_OPEN = 2, /* Deterministic open-source cb1-dyn_hdr CMv4.0 */
};

struct dijun_dyn_hdr_pic_mode_cfg {
	int   mode_id;
	char  name[48];
	float d_brightness;
	float d_saturation;
	int   ambient_en;
	int   supports_dm3;
};

struct dijun_dyn_hdr_display_cfg {
	int   loaded_from_file;
	char  idk_version[32];
	char  dm_sw_version[16];
	float tmax_nits;
	float tmin_nits;
	float tgamma;
	int   ref_dark_mode_idx;
	uint32_t pic_mode_count;
	struct dijun_dyn_hdr_pic_mode_cfg pic_modes[DIJUN_DYN_HDR_MAX_PIC_MODES];
};

struct dijun_dyn_hdr_rpu_meta {
	uint32_t profile;          /* enum dijun_dyn_hdr_profile (5, 7, 81, 82, 84) */
	uint32_t is_encrypted_drm; /* 1 = Widevine L1 / protected DRM -> REJECT_DRM */
	uint32_t pic_mode;         /* 0=Bright, 1=Vivid, 2=Dark, 10=DVE */
	uint32_t has_fel_el;       /* 1 = Profile 7 FEL enhancement layer present */
	uint16_t l1_min_pq;        /* 12-bit PQ code (0..4095) */
	uint16_t l1_max_pq;        /* 12-bit PQ code (0..4095), typical 3079 (~1000 nit) */
	uint16_t l1_avg_pq;        /* 12-bit PQ code (0..4095) */
	int16_t  l2_trim_slope;    /* -2048..2047 (0 = neutral) */
	int16_t  l2_trim_offset;   /* -2048..2047 (0 = neutral) */
	int16_t  l2_trim_power;    /* -2048..2047 (0 = neutral) */
	int16_t  l2_trim_chroma;   /* -2048..2047 (0 = neutral) */
	int16_t  l2_trim_sat_gain; /* -2048..2047 (0 = neutral) */
	uint32_t target_max_nits;  /* 0 = use spatial_dap_vision.cfg Tmax (1700) */
};

/* Optional pluggable Sidecar libspatial_dapdpu.so 17x17x17x3 3DLUT generator callback.
 * Returns 0 on success having filled out_lut_14739[14739] with 12-bit values (0..4095). */
typedef int (*dijun_dyn_hdr_lut_provider_fn)(void *user,
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_dyn_hdr_display_cfg *disp_cfg,
	uint16_t *out_lut_14739);

/* Seed Xiaomi O2S dijun OS4.0.5.0 spatial_dap_vision.cfg baseline (Tmax=1700, SW_4.5.2, DM 4.0) */
static inline void dijun_dyn_hdr_cfg_seed_defaults(struct dijun_dyn_hdr_display_cfg *cfg)
{
	if (cfg == NULL)
		return;
	memset(cfg, 0, sizeof(*cfg));
	cfg->loaded_from_file = 0;
	memcpy(cfg->idk_version, "SW_4.5.2", 9u);
	memcpy(cfg->dm_sw_version, "4.0", 4u);
	cfg->tmax_nits = 1700.0f;
	cfg->tmin_nits = 0.0001f;
	cfg->tgamma = 2.2f;
	cfg->ref_dark_mode_idx = 2;
	cfg->pic_mode_count = 4u;

	cfg->pic_modes[0].mode_id = 0;
	memcpy(cfg->pic_modes[0].name, "SpatialDap Vision Bright", 20u);
	cfg->pic_modes[0].d_brightness = 0.3f;
	cfg->pic_modes[0].d_saturation = 0.0f;

	cfg->pic_modes[1].mode_id = 1;
	memcpy(cfg->pic_modes[1].name, "SpatialDap Vision Vivid", 19u);
	cfg->pic_modes[1].d_brightness = 0.3f;
	cfg->pic_modes[1].d_saturation = 0.1f;

	cfg->pic_modes[2].mode_id = 2;
	memcpy(cfg->pic_modes[2].name, "SpatialDap Vision Dark", 18u);
	cfg->pic_modes[2].d_brightness = 0.0f;
	cfg->pic_modes[2].d_saturation = 0.0f;
	cfg->pic_modes[2].supports_dm3 = 1;

	cfg->pic_modes[3].mode_id = 10;
	memcpy(cfg->pic_modes[3].name, "Dynamic Video Enhancement", 26u);
	cfg->pic_modes[3].d_brightness = 0.3f;
	cfg->pic_modes[3].d_saturation = 0.3f;
	cfg->pic_modes[3].ambient_en = 1;
}

/* Classify SpatialDap Vision stream into HW 3DLUT direct, GPU Reshape, or DRM-rejected */
static inline enum dijun_dyn_hdr_route dijun_dyn_hdr_classify_route(
	const struct dijun_dyn_hdr_rpu_meta *rpu)
{
	if (rpu == NULL)
		return DIJUN_DYN_HDR_ROUTE_NONE;
	/* Hard redline: encrypted Widevine L1 stays in Android container S4B only */
	if (rpu->is_encrypted_drm != 0u)
		return DIJUN_DYN_HDR_ROUTE_REJECT_DRM;
	if (rpu->profile == DIJUN_DYN_HDR_PROFILE_8_1 ||
	    rpu->profile == DIJUN_DYN_HDR_PROFILE_8_2 ||
	    rpu->profile == DIJUN_DYN_HDR_PROFILE_8_4)
		return DIJUN_DYN_HDR_ROUTE_HW_3DLUT;
	if (rpu->profile == DIJUN_DYN_HDR_PROFILE_5 ||
	    rpu->profile == DIJUN_DYN_HDR_PROFILE_7)
		return DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE;
	return DIJUN_DYN_HDR_ROUTE_NONE;
}

/*
 * Bit-exact OS4 libcolormanager.so::getLut3dRegTbl (0x3ac80) packer:
 * Packs 14,739 (17x17x17x3) 12-bit values into 15,606 uint16_t (289 rows x 54),
 * inserting 3 zero uint16_t after every 51 active entries, with zeroed 4-byte
 * alignment tail -> exact 31,216-byte (0x79f0) struct dijun_dpu_lut_3d_cfg.
 */
static inline int dijun_dyn_hdr_pack_lut3d_17_to_hw(
	const uint16_t *in_14739,
	struct dijun_dpu_lut_3d_cfg *out_hw)
{
	uint32_t row;
	uint32_t col;

	if (in_14739 == NULL || out_hw == NULL)
		return -22; /* -EINVAL */

	memset(out_hw, 0, sizeof(*out_hw));
	for (row = 0u; row < DIJUN_DPU_LUT_3D_ROWS; row++) {
		const uint16_t *src = in_14739 + row * DIJUN_DPU_LUT_3D_ROW_ACTIVE;
		uint16_t *dst = out_hw->lut_3d + row * DIJUN_DPU_LUT_3D_ROW_STRIDE;

		for (col = 0u; col < DIJUN_DPU_LUT_3D_ROW_ACTIVE; col++) {
			uint16_t v = src[col];
			if (v > DIJUN_DPU_LUT_3D_MAX_VAL)
				v = DIJUN_DPU_LUT_3D_MAX_VAL;
			dst[col] = v;
		}
		dst[DIJUN_DPU_LUT_3D_ROW_ACTIVE + 0u] = 0u;
		dst[DIJUN_DPU_LUT_3D_ROW_ACTIVE + 1u] = 0u;
		dst[DIJUN_DPU_LUT_3D_ROW_ACTIVE + 2u] = 0u;
	}
	return 0;
}

/* Deterministic 64-bit FNV-1a content hash for 31,216 B 3DLUT blob deduplication */
static inline uint64_t dijun_dyn_hdr_hash_lut3d(const struct dijun_dpu_lut_3d_cfg *hw)
{
	const uint8_t *p = (const uint8_t *)hw;
	uint64_t h = 14695981039346656037ULL;
	size_t i;

	if (hw == NULL)
		return 0ULL;
	for (i = 0u; i < sizeof(*hw); i++) {
		h ^= (uint64_t)p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static inline float dijun_dyn_hdr_clampf(float v, float lo, float hi)
{
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static inline float dijun_dyn_hdr_parse_f32_simple(const char *s, float fallback)
{
	float sign = 1.0f;
	float val = 0.0f;
	float frac = 0.0f;
	float div = 1.0f;
	int seen_digit = 0;

	if (s == NULL)
		return fallback;
	while (*s == ' ' || *s == '\t')
		s++;
	if (*s == '-') {
		sign = -1.0f;
		s++;
	} else if (*s == '+') {
		s++;
	}
	while (*s >= '0' && *s <= '9') {
		val = val * 10.0f + (float)(*s - '0');
		seen_digit = 1;
		s++;
	}
	if (*s == '.') {
		s++;
		while (*s >= '0' && *s <= '9') {
			frac = frac * 10.0f + (float)(*s - '0');
			div *= 10.0f;
			seen_digit = 1;
			s++;
		}
	}
	return seen_digit ? sign * (val + frac / div) : fallback;
}

static inline int dijun_dyn_hdr_parse_i32_simple(const char *s, int fallback)
{
	int sign = 1;
	int val = 0;
	int seen = 0;

	if (s == NULL)
		return fallback;
	while (*s == ' ' || *s == '\t')
		s++;
	if (*s == '-') {
		sign = -1;
		s++;
	} else if (*s == '+') {
		s++;
	}
	while (*s >= '0' && *s <= '9') {
		val = val * 10 + (*s - '0');
		seen = 1;
		s++;
	}
	return seen ? sign * val : fallback;
}

/* Parse Xiaomi OS4 spatial_dap_vision.cfg text buffer (safe bounded line scan, zero stdio/libm) */
static inline int dijun_dyn_hdr_parse_cfg_text(const char *text, size_t len,
	struct dijun_dyn_hdr_display_cfg *out)
{
	size_t pos = 0u;
	int cur_mode_slot = -1;
	int parsed_global_keys = 0;

	if (out == NULL)
		return -22;
	dijun_dyn_hdr_cfg_seed_defaults(out);
	if (text == NULL || len == 0u)
		return -22;

	while (pos < len) {
		size_t line_start = pos;
		size_t line_end;
		char line[160];
		size_t lcopy;
		char *p;
		char *eq;

		while (pos < len && text[pos] != '\n' && text[pos] != '\r')
			pos++;
		line_end = pos;
		while (pos < len && (text[pos] == '\n' || text[pos] == '\r'))
			pos++;

		lcopy = line_end - line_start;
		if (lcopy >= sizeof(line))
			lcopy = sizeof(line) - 1u;
		memcpy(line, text + line_start, lcopy);
		line[lcopy] = '\0';

		p = line;
		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '\0' || *p == '#')
			continue;

		if (*p == '[') {
			if (strncmp(p, "[PictureMode", 12u) == 0) {
				eq = strchr(p, '=');
				if (eq != NULL) {
					int mid = dijun_dyn_hdr_parse_i32_simple(eq + 1, -1);
					cur_mode_slot = -1;
					for (uint32_t m = 0u; m < out->pic_mode_count; m++) {
						if (out->pic_modes[m].mode_id == mid) {
							cur_mode_slot = (int)m;
							break;
						}
					}
				}
			} else {
				cur_mode_slot = -1;
			}
			continue;
		}

		eq = strchr(p, '=');
		if (eq == NULL)
			continue;
		*eq = '\0';
		char *val = eq + 1;
		while (*val == ' ' || *val == '\t')
			val++;
		size_t vlen = strlen(val);
		while (vlen > 0u && (val[vlen - 1u] == ' ' || val[vlen - 1u] == '\t'))
			val[--vlen] = '\0';

		size_t klen = strlen(p);
		while (klen > 0u && (p[klen - 1u] == ' ' || p[klen - 1u] == '\t'))
			p[--klen] = '\0';

		if (cur_mode_slot < 0) {
			if (strcmp(p, "Tmax") == 0) {
				float tmax = dijun_dyn_hdr_parse_f32_simple(val, 1700.0f);
				if (tmax >= 100.0f && tmax <= 10000.0f) {
					out->tmax_nits = tmax;
					parsed_global_keys++;
				}
			} else if (strcmp(p, "Tmin") == 0) {
				float tmin = dijun_dyn_hdr_parse_f32_simple(val, 0.0001f);
				if (tmin >= 0.0f && tmin <= 10.0f) {
					out->tmin_nits = tmin;
					parsed_global_keys++;
				}
			} else if (strcmp(p, "Tgamma") == 0) {
				float tg = dijun_dyn_hdr_parse_f32_simple(val, 2.2f);
				if (tg >= 1.0f && tg <= 3.0f)
					out->tgamma = tg;
			} else if (strcmp(p, "IDK_Version") == 0) {
				size_t n = strlen(val);
				if (n >= sizeof(out->idk_version))
					n = sizeof(out->idk_version) - 1u;
				memcpy(out->idk_version, val, n);
				out->idk_version[n] = '\0';
				parsed_global_keys++;
			} else if (strcmp(p, "DMSwVersion") == 0) {
				size_t n = strlen(val);
				if (n >= sizeof(out->dm_sw_version))
					n = sizeof(out->dm_sw_version) - 1u;
				memcpy(out->dm_sw_version, val, n);
				out->dm_sw_version[n] = '\0';
				parsed_global_keys++;
			} else if (strcmp(p, "ReferenceDarkPicModeIndex") == 0) {
				out->ref_dark_mode_idx = dijun_dyn_hdr_parse_i32_simple(val, 2);
			}
		} else {
			struct dijun_dyn_hdr_pic_mode_cfg *pm = &out->pic_modes[cur_mode_slot];
			if (strcmp(p, "DBrightness") == 0) {
				pm->d_brightness = dijun_dyn_hdr_clampf(
					dijun_dyn_hdr_parse_f32_simple(val, pm->d_brightness), -1.0f, 1.0f);
			} else if (strcmp(p, "DSaturation") == 0) {
				pm->d_saturation = dijun_dyn_hdr_clampf(
					dijun_dyn_hdr_parse_f32_simple(val, pm->d_saturation), -1.0f, 1.0f);
			} else if (strcmp(p, "Ambient") == 0) {
				pm->ambient_en = dijun_dyn_hdr_parse_i32_simple(val, pm->ambient_en) ? 1 : 0;
			} else if (strcmp(p, "SupportsDM3") == 0) {
				pm->supports_dm3 = dijun_dyn_hdr_parse_i32_simple(val, pm->supports_dm3) ? 1 : 0;
			}
		}
	}

	if (parsed_global_keys >= 2) {
		out->loaded_from_file = 1;
		return 0;
	}
	return -22;
}

/*
 * Deterministic pure-C open-source cb1-dyn_hdr CMv4.0 17x17x17 12-bit 3DLUT generator.
 * Uses pure rational Hermite tone mapping (zero libm dependency, bit-identical across
 * x86_64/ARM64/Clang/GCC) driven by spatial_dap_vision.cfg Tmax=1700, PictureMode trims,
 * and SpatialDap Vision RPU L1/L2 metadata.
 */
static inline int dijun_dyn_hdr_generate_cb1_lut3d(
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_dyn_hdr_display_cfg *disp_cfg,
	uint16_t *out_lut_14739)
{
	struct dijun_dyn_hdr_display_cfg def_cfg;
	const struct dijun_dyn_hdr_display_cfg *cfg = disp_cfg;
	float tmax_nits;
	float target_pq_cap;
	float src_max_pq;
	float src_min_pq;
	float slope_gain;
	float offset_bias;
	float sat_gain;
	float hlg_lift;
	uint32_t r_i, g_i, b_i;

	if (rpu == NULL || out_lut_14739 == NULL)
		return -22;
	if (cfg == NULL) {
		dijun_dyn_hdr_cfg_seed_defaults(&def_cfg);
		cfg = &def_cfg;
	}

	tmax_nits = (rpu->target_max_nits >= 100u && rpu->target_max_nits <= 10000u) ?
		(float)rpu->target_max_nits : cfg->tmax_nits;
	if (tmax_nits < 100.0f)
		tmax_nits = 1700.0f;

	/* Approximate PQ code ceiling for target panel luminance (1000 nit ~0.752, 1700 nit ~0.808, 4000 nit ~0.903) */
	if (tmax_nits <= 1000.0f) {
		target_pq_cap = 0.508f + 0.244f * (tmax_nits / 1000.0f);
	} else if (tmax_nits <= 4000.0f) {
		target_pq_cap = 0.752f + 0.151f * ((tmax_nits - 1000.0f) / 3000.0f);
	} else {
		target_pq_cap = 0.903f + 0.097f * dijun_dyn_hdr_clampf((tmax_nits - 4000.0f) / 6000.0f, 0.0f, 1.0f);
	}

	src_min_pq = dijun_dyn_hdr_clampf((float)rpu->l1_min_pq / 4095.0f, 0.0f, 0.25f);
	src_max_pq = (rpu->l1_max_pq > 256u) ?
		dijun_dyn_hdr_clampf((float)rpu->l1_max_pq / 4095.0f, 0.50f, 1.0f) : 0.752f;

	/* PictureMode brightness/saturation offsets from spatial_dap_vision.cfg */
	float pm_bright = 0.0f;
	float pm_sat = 0.0f;
	for (uint32_t m = 0u; m < cfg->pic_mode_count && m < DIJUN_DYN_HDR_MAX_PIC_MODES; m++) {
		if ((uint32_t)cfg->pic_modes[m].mode_id == rpu->pic_mode) {
			pm_bright = cfg->pic_modes[m].d_brightness;
			pm_sat = cfg->pic_modes[m].d_saturation;
			break;
		}
	}

	slope_gain = dijun_dyn_hdr_clampf(1.0f + ((float)rpu->l2_trim_slope / 4096.0f) * 0.35f, 0.70f, 1.35f);
	offset_bias = dijun_dyn_hdr_clampf(((float)rpu->l2_trim_offset / 4096.0f) * 0.10f + pm_bright * 0.045f,
		-0.08f, 0.08f);
	sat_gain = dijun_dyn_hdr_clampf(1.0f + ((float)rpu->l2_trim_sat_gain / 4096.0f) * 0.30f + pm_sat * 0.25f,
		0.70f, 1.35f);
	hlg_lift = (rpu->profile == DIJUN_DYN_HDR_PROFILE_8_4) ? 0.035f : 0.0f;

	/* Soft-knee rolloff parameters when content L1 max_pq exceeds panel target_pq_cap */
	float knee_start = target_pq_cap * 0.80f;
	float knee_span_in = (src_max_pq > knee_start + 0.01f) ? (src_max_pq - knee_start) : 0.01f;
	float knee_span_out = (target_pq_cap > knee_start + 0.01f) ? (target_pq_cap - knee_start) : 0.01f;

	for (b_i = 0u; b_i < DIJUN_DPU_LUT_3D_GRID_SIZE; b_i++) {
		float b0 = (float)b_i / 16.0f;
		for (g_i = 0u; g_i < DIJUN_DPU_LUT_3D_GRID_SIZE; g_i++) {
			float g0 = (float)g_i / 16.0f;
			for (r_i = 0u; r_i < DIJUN_DPU_LUT_3D_GRID_SIZE; r_i++) {
				float r0 = (float)r_i / 16.0f;
				float rgb[3] = { r0, g0, b0 };
				float luma = 0.2627f * r0 + 0.6780f * g0 + 0.0593f * b0;
				float mapped_luma = luma;

				if (luma > src_min_pq) {
					float norm = (luma - src_min_pq) / (1.0f - src_min_pq);
					mapped_luma = norm * slope_gain + offset_bias + hlg_lift * norm * (1.0f - norm);
					if (mapped_luma > knee_start && src_max_pq > target_pq_cap) {
						float u = dijun_dyn_hdr_clampf((mapped_luma - knee_start) / knee_span_in, 0.0f, 1.0f);
						/* C1 Hermite soft rolloff: h(u) = u*(2 - u) */
						mapped_luma = knee_start + knee_span_out * (u * (2.0f - u));
					}
					mapped_luma = dijun_dyn_hdr_clampf(mapped_luma, 0.0f, target_pq_cap);
				}

				float scale = (luma > 0.001f) ? (mapped_luma / luma) : slope_gain;
				uint32_t idx = ((b_i * 17u + g_i) * 17u + r_i) * 3u;
				for (uint32_t c = 0u; c < 3u; c++) {
					float v_luma = rgb[c] * scale;
					float v_sat = mapped_luma + (v_luma - mapped_luma) * sat_gain;
					float clamped = dijun_dyn_hdr_clampf(v_sat, 0.0f, 1.0f);
					uint32_t q12 = (uint32_t)(clamped * 4095.0f + 0.5f);
					if (q12 > DIJUN_DPU_LUT_3D_MAX_VAL)
						q12 = DIJUN_DPU_LUT_3D_MAX_VAL;
					out_lut_14739[idx + c] = (uint16_t)q12;
				}
			}
		}
	}
	return 0;
}

/* Unified entry: classifies route, prefers Sidecar libspatial_dapdpu.so provider if installed,
 * falls back to cb1-dyn_hdr open generator, packs 14,739 -> 31,216 B hardware blob & hash. */
static inline int dijun_dyn_hdr_build_hw_lut3d(
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_dyn_hdr_display_cfg *disp_cfg,
	dijun_dyn_hdr_lut_provider_fn sidecar_provider,
	void *sidecar_user,
	struct dijun_dpu_lut_3d_cfg *out_hw,
	uint64_t *out_hash,
	enum dijun_dyn_hdr_route *out_route,
	enum dijun_dyn_hdr_lut_source *out_src)
{
	enum dijun_dyn_hdr_route route = dijun_dyn_hdr_classify_route(rpu);
	uint16_t *raw_14739 = NULL;
	int rc;

	if (out_route != NULL)
		*out_route = route;
	if (out_src != NULL)
		*out_src = DIJUN_DYN_HDR_LUT_SRC_NONE;
	if (out_hash != NULL)
		*out_hash = 0ULL;

	if (route == DIJUN_DYN_HDR_ROUTE_REJECT_DRM)
		return -13; /* -EACCES: Widevine L1 DRM belongs to Android S4B only */
	if (route == DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE)
		return -95; /* -EOPNOTSUPP for direct HW 3DLUT: caller must use GPU Reshape */
	if (route != DIJUN_DYN_HDR_ROUTE_HW_3DLUT || out_hw == NULL)
		return -22;

	/* R4P10 P2-02: heap-allocate 29,478 B intermediate LUT (avoid ~30 KiB stack frame) */
	raw_14739 = (uint16_t *)calloc(DIJUN_DPU_LUT_3D_IN_COUNT, sizeof(uint16_t));
	if (raw_14739 == NULL)
		return -12; /* -ENOMEM */

	if (sidecar_provider != NULL &&
	    sidecar_provider(sidecar_user, rpu, disp_cfg, raw_14739) == 0) {
		if (out_src != NULL)
			*out_src = DIJUN_DYN_HDR_LUT_SRC_SIDECAR_DM40;
	} else {
		rc = dijun_dyn_hdr_generate_cb1_lut3d(rpu, disp_cfg, raw_14739);
		if (rc != 0) {
			free(raw_14739);
			return rc;
		}
		if (out_src != NULL)
			*out_src = DIJUN_DYN_HDR_LUT_SRC_CB1_DYN_HDR_OPEN;
	}

	rc = dijun_dyn_hdr_pack_lut3d_17_to_hw(raw_14739, out_hw);
	free(raw_14739);
	if (rc != 0)
		return rc;
	if (out_hash != NULL)
		*out_hash = dijun_dyn_hdr_hash_lut3d(out_hw);
	return 0;
}

/* Non-inline ABI symbols exported from dijun_dyn_hdr_3dlut.c */
int dijun_dyn_hdr_load_cfg_file(const char *path, struct dijun_dyn_hdr_display_cfg *out);

#ifdef __cplusplus
}
#endif
#endif /* DIJUN_DYN_HDR_3DLUT_H */
