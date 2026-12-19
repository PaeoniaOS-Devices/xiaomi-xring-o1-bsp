/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Track 1: Xiaomi o2s 1Hz GRAM Hardware AOD Pure-Black Renderer.
 *
 * Renders into a linear DRM_FORMAT_XRGB8888 dumb_buffer:
 *   - 100% pure black background (0x00000000, OLED subpixels completely off);
 *   - Thin-stroke HH:MM digital clock, date/weekday & battery% + charging badge;
 *   - 16-step +/-16px even-aligned Lissajous anti-burn-in orbit for upper text;
 *   - Goodix 3D ultrasonic fingerprint guide ring at (720, 2502), r=92px on
 *     1440x3200 with <= +/-2px micro-jitter and rotating dashed phase (zero
 *     optical HBM bright spot);
 *   - Live OPR verification enforcing lit_pixels < 0.8% (< 8000 ppm).
 */
#ifndef DIJUN_AOD_RENDERER_H
#define DIJUN_AOD_RENDERER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_AOD_PANEL_REF_W            1440u
#define DIJUN_AOD_PANEL_REF_H            3200u
#define DIJUN_AOD_FP_REF_CX              720
#define DIJUN_AOD_FP_REF_CY              2502
#define DIJUN_AOD_FP_REF_RADIUS          92
#define DIJUN_AOD_FP_CORE_REF_RADIUS     24
#define DIJUN_AOD_FP_CENTER_Y_THOUSANDTH 782u
#define DIJUN_AOD_FP_OLED_HBM_SPOT       0u
#define DIJUN_AOD_FP_ANIM_MAX_FRAMES     32u
#define DIJUN_AOD_FP_CONF_MAX_BYTES      4096u
#define DIJUN_AOD_FP_THEMES_DEFAULT_ROOT "/sys_prod/resource/fpthemes"
#define DIJUN_AOD_FP_THEME_PARAM         "persist.dijun.fp_theme"
#define DIJUN_AOD_FP_THEME_CONF_PATH     "/data/vendor/dijun/fp_theme.conf"
#define DIJUN_AOD_MAX_OPR_PPM            8000u /* 0.8% = 8000 ppm (< 1.0% redline) */
#define DIJUN_AOD_LISSAJOUS_STEPS        16u
#define DIJUN_AOD_LISSAJOUS_MAX_PX       16
#define DIJUN_AOD_FP_JITTER_MAX_PX       2

struct dijun_aod_frame_info {
	uint8_t  hour;          /* 0..23 */
	uint8_t  minute;        /* 0..59 */
	uint8_t  month;         /* 1..12 */
	uint8_t  mday;          /* 1..31 */
	uint8_t  wday;          /* 0=SUN .. 6=SAT */
	uint8_t  battery_pct;   /* 0..100 */
	uint8_t  charging;      /* 0 or 1 */
	uint8_t  show_fp_ring;  /* 1 = render ultrasonic guide ring at (720, 2502) */
	uint32_t shift_step;    /* Monotonic minute/tick index */
};

struct dijun_aod_render_stats {
	uint64_t total_pixels;
	uint64_t lit_pixels;
	uint32_t opr_ppm;       /* lit_pixels * 1,000,000 / total_pixels */
	int32_t  clock_dx;      /* [-16..+16] even Lissajous X offset */
	int32_t  clock_dy;      /* [-16..+16] even Lissajous Y offset */
	int32_t  fp_cx;         /* Actual fingerprint ring center X */
	int32_t  fp_cy;         /* Actual fingerprint ring center Y */
	int32_t  fp_dx;         /* [-2..+2] ultrasonic micro-jitter X */
	int32_t  fp_dy;         /* [-2..+2] ultrasonic micro-jitter Y */
	int32_t  fp_radius;     /* Ring outer radius in pixels */
	uint32_t center_pixel;  /* Pixel at exact sensor center (must be 0x00000000, no optical spot) */
};

void dijun_aod_lissajous_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy);
void dijun_aod_fp_micro_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy);
void dijun_aod_sample_env_info(uint32_t shift_step, struct dijun_aod_frame_info *out_info);

int dijun_aod_render_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *info,
	struct dijun_aod_render_stats *out_stats);

/*
 * Alpha R4-B1 (R4-08B): Self-contained pure-C11 PNG decoder & dynamic frame
 * cache for HarmonyOS .130 /sys_prod/resource/fpthemes/theme{1..4}/res/black/
 * (12 frames 001.png..012.png, indexed palette + tRNS alpha; compatible with
 * 1..32 frames and RGBA/RGB/Gray PNGs). Strict physical center lock y=782
 * ((720, 2502) on 1440x3200 @ 640 DPI) and oled_hbm_spot == 0.
 */
struct dijun_aod_fp_rgba_frame {
	uint32_t width;
	uint32_t height;
	uint8_t *rgba; /* width * height * 4 bytes (R,G,B,A) */
};

struct dijun_aod_fp_anim_cache {
	uint8_t  loaded;
	uint8_t  used_fallback_light;
	uint8_t  oled_hbm_spot; /* Always 0 (ultrasonic sensor, zero optical white spot) */
	uint8_t  pad0;
	uint32_t frame_count;
	uint32_t decoded_count;
	char     resolved_theme[40];
	char     resolved_dir[320];
	char     frame_paths[DIJUN_AOD_FP_ANIM_MAX_FRAMES][384];
	struct dijun_aod_fp_rgba_frame frames[DIJUN_AOD_FP_ANIM_MAX_FRAMES];
};

struct dijun_aod_fp_anim_stats {
	uint32_t frame_index;
	uint32_t frame_count;
	uint32_t src_width;
	uint32_t src_height;
	int32_t  center_x;
	int32_t  center_y;
	uint32_t oled_hbm_spot; /* Strictly 0 */
	uint32_t center_pixel;  /* Pixel at (center_x, center_y) */
	uint64_t blended_pixels;
	uint64_t lit_pixels;
};

int dijun_aod_decode_png_rgba(const uint8_t *png_bytes, size_t png_len,
	uint32_t *out_w, uint32_t *out_h, uint8_t **out_rgba);

void dijun_aod_fp_anim_init(struct dijun_aod_fp_anim_cache *cache);
void dijun_aod_fp_anim_release(struct dijun_aod_fp_anim_cache *cache);

int dijun_aod_fp_anim_load(struct dijun_aod_fp_anim_cache *cache,
	const char *fpthemes_root, const char *theme_override);

int dijun_aod_fp_anim_get_frame(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, const struct dijun_aod_fp_rgba_frame **out_frame);

void dijun_aod_fp_center_px(uint32_t fb_width, uint32_t fb_height,
	int32_t *out_cx, int32_t *out_cy);

int32_t dijun_aod_fp_core_radius_px(uint32_t fb_width, uint32_t fb_height);

uint64_t dijun_aod_clear_fp_core_disc(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int32_t cx, int32_t cy, int32_t radius_px);

int dijun_aod_verify_fp_core_disc_black(const uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int32_t cx, int32_t cy, int32_t radius_px);

int dijun_aod_fp_anim_composite_xrgb8888(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int clear_black_first,
	struct dijun_aod_fp_anim_stats *out_stats);

int dijun_aod_fp_anim_composite_dirty_xrgb8888(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int has_prev_dirty,
	int32_t prev_x0, int32_t prev_y0, int32_t prev_x1, int32_t prev_y1,
	int32_t *out_x0, int32_t *out_y0, int32_t *out_x1, int32_t *out_y1,
	struct dijun_aod_fp_anim_stats *out_stats);

int dijun_aod_render_fp_anim_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *aod_info,
	int include_aod_base, struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, struct dijun_aod_render_stats *out_aod_stats,
	struct dijun_aod_fp_anim_stats *out_fp_stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AOD_RENDERER_H */
