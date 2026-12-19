/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Track 1: Xiaomi o2s 1Hz GRAM Hardware AOD Pure-Black Renderer.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "dijun_aod_renderer.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "dijun_sys.h"

/*
 * 16-step closed Lissajous (3:2 phase) orbit in [-16, +16] with strictly even
 * pixel coordinates so every shift preserves 2-pixel subpixel symmetry.
 */
static const int8_t k_lissajous_16[DIJUN_AOD_LISSAJOUS_STEPS][2] = {
	{   0,   0 },
	{   6,   8 },
	{  12,  14 },
	{  16,  16 },
	{  14,  10 },
	{   8,   2 },
	{   0,  -6 },
	{  -8, -14 },
	{ -14, -16 },
	{ -16, -12 },
	{ -12,  -4 },
	{  -6,   4 },
	{   2,  12 },
	{  10,  16 },
	{  16,  10 },
	{  10,   2 }
};

/*
 * Ultrasonic sensor micro-jitter bounded strictly within [-2, +2] px around
 * (720, 2502) so OLED subpixels alternate without moving the thumb off the
 * Goodix 3D ultrasonic transducer window.
 */
static const int8_t k_fp_micro_8[8][2] = {
	{  0,  0 },
	{  2,  0 },
	{  2,  2 },
	{  0,  2 },
	{ -2,  0 },
	{ -2, -2 },
	{  0, -2 },
	{  2, -2 }
};

void dijun_aod_lissajous_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy)
{
	uint32_t idx = step % DIJUN_AOD_LISSAJOUS_STEPS;

	if (out_dx != NULL)
		*out_dx = (int32_t)k_lissajous_16[idx][0];
	if (out_dy != NULL)
		*out_dy = (int32_t)k_lissajous_16[idx][1];
}

void dijun_aod_fp_micro_offset(uint32_t step, int32_t *out_dx, int32_t *out_dy)
{
	uint32_t idx = step & 7u;

	if (out_dx != NULL)
		*out_dx = (int32_t)k_fp_micro_8[idx][0];
	if (out_dy != NULL)
		*out_dy = (int32_t)k_fp_micro_8[idx][1];
}

static int read_small_sysfs_text(const char *path, char *buf, size_t cap)
{
	int fd;
	size_t total = 0u;
	int eintr_left = 8;

	if (path == NULL || buf == NULL || cap < 2u)
		return -1;
	fd = dijun_sys_open_ro(path);
	if (fd < 0)
		return -1;
	while (total < cap - 1u) {
		long n = dijun_sys_read(fd, buf + total, cap - 1u - total);
		if (n < 0) {
			if (errno == EINTR && eintr_left > 0) {
				eintr_left--;
				continue;
			}
			(void)dijun_sys_close(fd);
			return -1;
		}
		if (n == 0)
			break;
		if ((size_t)n > (cap - 1u - total))
			n = (long)(cap - 1u - total);
		total += (size_t)n;
	}
	(void)dijun_sys_close(fd);
	if (total == 0u)
		return -1;
	buf[total] = '\0';
	return (int)total;
}

void dijun_aod_sample_env_info(uint32_t shift_step, struct dijun_aod_frame_info *out_info)
{
	char buf[64];
	time_t now_sec = 0;
	struct tm tm_val;

	if (out_info == NULL)
		return;
	memset(out_info, 0, sizeof(*out_info));
	out_info->month = 1u;
	out_info->mday = 1u;
	out_info->battery_pct = 80u;
	out_info->charging = 0u;
	out_info->show_fp_ring = 1u;
	out_info->shift_step = shift_step;

	now_sec = time(NULL);
	if (now_sec > 0 && localtime_r(&now_sec, &tm_val) != NULL) {
		out_info->hour = (uint8_t)(tm_val.tm_hour >= 0 ? (tm_val.tm_hour % 24) : 0);
		out_info->minute = (uint8_t)(tm_val.tm_min >= 0 ? (tm_val.tm_min % 60) : 0);
		out_info->month = (uint8_t)((tm_val.tm_mon >= 0 && tm_val.tm_mon < 12) ? (tm_val.tm_mon + 1) : 1);
		out_info->mday = (uint8_t)((tm_val.tm_mday >= 1 && tm_val.tm_mday <= 31) ? tm_val.tm_mday : 1);
		out_info->wday = (uint8_t)((tm_val.tm_wday >= 0 && tm_val.tm_wday <= 6) ? tm_val.tm_wday : 0);
	}

	if (read_small_sysfs_text("/sys/class/power_supply/battery/capacity", buf, sizeof(buf)) > 0) {
		char *endp = NULL;
		unsigned long v = strtoul(buf, &endp, 10);
		if (endp != buf) {
			if (v > 100ul)
				v = 100ul;
			out_info->battery_pct = (uint8_t)v;
		}
	}
	if (read_small_sysfs_text("/sys/class/power_supply/battery/status", buf, sizeof(buf)) > 0) {
		if (strncmp(buf, "Charging", 8) == 0 || strncmp(buf, "Full", 4) == 0)
			out_info->charging = 1u;
	}
}

struct aod_canvas {
	uint32_t *pixels;
	uint32_t width;
	uint32_t height;
	uint32_t row_elems;
	uint64_t lit_count;
	uint64_t max_lit_budget;
};

static inline void put_px(struct aod_canvas *cv, int32_t x, int32_t y, uint32_t xrgb)
{
	uint32_t *dst;

	if (xrgb == 0u || x < 0 || y < 0 ||
	    (uint32_t)x >= cv->width || (uint32_t)y >= cv->height)
		return;
	dst = &cv->pixels[(size_t)(uint32_t)y * cv->row_elems + (uint32_t)x];
	if (*dst == 0u) {
		if (cv->lit_count >= cv->max_lit_budget)
			return;
		cv->lit_count++;
	}
	*dst = xrgb;
}

static void fill_rect_clamped(struct aod_canvas *cv, int32_t x0, int32_t y0,
	int32_t w, int32_t h, uint32_t xrgb)
{
	int32_t x, y;

	if (w <= 0 || h <= 0 || xrgb == 0u)
		return;
	for (y = y0; y < y0 + h; y++) {
		if (y < 0 || (uint32_t)y >= cv->height)
			continue;
		for (x = x0; x < x0 + w; x++)
			put_px(cv, x, y, xrgb);
	}
}

/*
 * 7-segment thin-stroke large clock digit:
 * bit0=top, bit1=top-left, bit2=top-right, bit3=mid,
 * bit4=bot-left, bit5=bot-right, bit6=bottom.
 */
static const uint8_t k_seg7_digits[10] = {
	0x77u, /* 0: 0,1,2,4,5,6 */
	0x24u, /* 1: 2,5 */
	0x5Du, /* 2: 0,2,3,4,6 */
	0x6Du, /* 3: 0,2,3,5,6 */
	0x2Eu, /* 4: 1,2,3,5 */
	0x6Bu, /* 5: 0,1,3,5,6 */
	0x7Bu, /* 6: 0,1,3,4,5,6 */
	0x25u, /* 7: 0,2,5 */
	0x7Fu, /* 8: all */
	0x6Fu  /* 9: 0,1,2,3,5,6 */
};

static void draw_seg7_digit(struct aod_canvas *cv, int32_t x, int32_t y,
	int32_t dw, int32_t dh, int32_t thick, uint8_t digit, uint32_t color)
{
	uint8_t m = k_seg7_digits[digit % 10u];
	int32_t half_h = dh / 2;
	int32_t pad = thick > 2 ? 2 : 1;

	if (m & 0x01u) /* top */
		fill_rect_clamped(cv, x + pad, y, dw - 2 * pad, thick, color);
	if (m & 0x02u) /* top-left */
		fill_rect_clamped(cv, x, y + pad, thick, half_h - pad, color);
	if (m & 0x04u) /* top-right */
		fill_rect_clamped(cv, x + dw - thick, y + pad, thick, half_h - pad, color);
	if (m & 0x08u) /* mid */
		fill_rect_clamped(cv, x + pad, y + half_h - thick / 2, dw - 2 * pad, thick, color);
	if (m & 0x10u) /* bot-left */
		fill_rect_clamped(cv, x, y + half_h + pad / 2, thick, dh - half_h - pad, color);
	if (m & 0x20u) /* bot-right */
		fill_rect_clamped(cv, x + dw - thick, y + half_h + pad / 2, thick, dh - half_h - pad, color);
	if (m & 0x40u) /* bottom */
		fill_rect_clamped(cv, x + pad, y + dh - thick, dw - 2 * pad, thick, color);
}

/* Compact 5x7 glyph rows (5 LSBs per row, bit4 = left column) */
struct glyph_5x7 {
	char ch;
	uint8_t rows[7];
};

static const struct glyph_5x7 k_glyphs_5x7[] = {
	{ '0', { 0x0Eu, 0x11u, 0x13u, 0x15u, 0x19u, 0x11u, 0x0Eu } },
	{ '1', { 0x04u, 0x0Cu, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu } },
	{ '2', { 0x0Eu, 0x11u, 0x01u, 0x06u, 0x08u, 0x10u, 0x1Fu } },
	{ '3', { 0x1Eu, 0x01u, 0x01u, 0x0Eu, 0x01u, 0x01u, 0x1Eu } },
	{ '4', { 0x02u, 0x06u, 0x0Au, 0x12u, 0x1Fu, 0x02u, 0x02u } },
	{ '5', { 0x1Fu, 0x10u, 0x1Eu, 0x01u, 0x01u, 0x11u, 0x0Eu } },
	{ '6', { 0x06u, 0x08u, 0x10u, 0x1Eu, 0x11u, 0x11u, 0x0Eu } },
	{ '7', { 0x1Fu, 0x01u, 0x02u, 0x04u, 0x08u, 0x08u, 0x08u } },
	{ '8', { 0x0Eu, 0x11u, 0x11u, 0x0Eu, 0x11u, 0x11u, 0x0Eu } },
	{ '9', { 0x0Eu, 0x11u, 0x11u, 0x0Fu, 0x01u, 0x02u, 0x0Cu } },
	{ '-', { 0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u } },
	{ '/', { 0x01u, 0x02u, 0x02u, 0x04u, 0x08u, 0x08u, 0x10u } },
	{ ':', { 0x00u, 0x04u, 0x04u, 0x00u, 0x04u, 0x04u, 0x00u } },
	{ '%', { 0x19u, 0x19u, 0x02u, 0x04u, 0x08u, 0x13u, 0x13u } },
	{ '+', { 0x00u, 0x04u, 0x04u, 0x1Fu, 0x04u, 0x04u, 0x00u } },
	{ ' ', { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u } },
	{ 'A', { 0x0Eu, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u, 0x11u } },
	{ 'C', { 0x0Eu, 0x11u, 0x10u, 0x10u, 0x10u, 0x11u, 0x0Eu } },
	{ 'D', { 0x1Eu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x1Eu } },
	{ 'E', { 0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x1Fu } },
	{ 'F', { 0x1Fu, 0x10u, 0x10u, 0x1Eu, 0x10u, 0x10u, 0x10u } },
	{ 'G', { 0x0Eu, 0x11u, 0x10u, 0x17u, 0x11u, 0x11u, 0x0Fu } },
	{ 'H', { 0x11u, 0x11u, 0x11u, 0x1Fu, 0x11u, 0x11u, 0x11u } },
	{ 'I', { 0x0Eu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x0Eu } },
	{ 'M', { 0x11u, 0x1Bu, 0x15u, 0x15u, 0x11u, 0x11u, 0x11u } },
	{ 'N', { 0x11u, 0x19u, 0x15u, 0x13u, 0x11u, 0x11u, 0x11u } },
	{ 'O', { 0x0Eu, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu } },
	{ 'R', { 0x1Eu, 0x11u, 0x11u, 0x1Eu, 0x14u, 0x12u, 0x11u } },
	{ 'S', { 0x0Fu, 0x10u, 0x10u, 0x0Eu, 0x01u, 0x01u, 0x1Eu } },
	{ 'T', { 0x1Fu, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u, 0x04u } },
	{ 'U', { 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x11u, 0x0Eu } },
	{ 'W', { 0x11u, 0x11u, 0x11u, 0x15u, 0x15u, 0x1Bu, 0x11u } }
};

static const uint8_t *lookup_glyph_5x7(char ch)
{
	size_t i;

	for (i = 0; i < sizeof(k_glyphs_5x7) / sizeof(k_glyphs_5x7[0]); i++) {
		if (k_glyphs_5x7[i].ch == ch)
			return k_glyphs_5x7[i].rows;
	}
	return k_glyphs_5x7[15].rows; /* ' ' */
}

static void draw_text_5x7(struct aod_canvas *cv, int32_t x0, int32_t y0,
	int32_t scale, const char *s, uint32_t color)
{
	int32_t cx = x0;
	int32_t adv;

	if (scale < 1 || s == NULL)
		return;
	adv = 6 * scale;
	while (*s != '\0') {
		const uint8_t *rows = lookup_glyph_5x7(*s);
		int32_t r, c;

		for (r = 0; r < 7; r++) {
			uint8_t bits = rows[r];
			for (c = 0; c < 5; c++) {
				if ((bits & (uint8_t)(1u << (4 - c))) != 0u) {
					fill_rect_clamped(cv,
						cx + c * scale,
						y0 + r * scale,
						scale, scale, color);
				}
			}
		}
		cx += adv;
		s++;
	}
}

/*
 * Draw Goodix 3D ultrasonic fingerprint guide ring:
 *   - Outer dashed ring at radius r_outer (92px on 1440x3200) with phase rotation
 *     driven by shift_step so lit segments rotate every minute;
 *   - Two subtle inner concentric acoustic wave arcs (r_inner1, r_inner2),
 *     leaving the center (r < r_inner2 - 4) 100% pure black (0x00000000) —
 *     strictly ZERO optical HBM white circle.
 */
static void draw_ultrasonic_fp_ring(struct aod_canvas *cv, int32_t cx, int32_t cy,
	int32_t r_outer, int32_t thick, uint32_t step, uint32_t ring_color,
	uint32_t wave_color)
{
	int32_t dy, dx;
	int32_t r_min, r_max, r_min_sq, r_max_sq;
	int32_t r_w1_min_sq, r_w1_max_sq;
	int32_t r_w2_min_sq, r_w2_max_sq;
	int32_t w1_r = (r_outer * 66) / 100;
	int32_t w2_r = (r_outer * 42) / 100;
	uint32_t phase = step & 15u;

	if (r_outer < 8)
		return;
	if (thick < 1)
		thick = 1;
	r_min = r_outer - thick;
	if (r_min < 2)
		r_min = 2;
	r_max = r_outer;
	r_min_sq = r_min * r_min;
	r_max_sq = r_max * r_max;

	r_w1_min_sq = (w1_r - 1) * (w1_r - 1);
	r_w1_max_sq = w1_r * w1_r;
	r_w2_min_sq = (w2_r - 1) * (w2_r - 1);
	r_w2_max_sq = w2_r * w2_r;

	for (dy = -r_max; dy <= r_max; dy++) {
		for (dx = -r_max; dx <= r_max; dx++) {
			int32_t d2 = dx * dx + dy * dy;

			if (d2 >= r_min_sq && d2 <= r_max_sq) {
				/* 16-sector octant-subdivided dashed ring with step phase rotation */
				uint32_t adx = (uint32_t)(dx >= 0 ? dx : -dx);
				uint32_t ady = (uint32_t)(dy >= 0 ? dy : -dy);
				uint32_t oct = 0u;
				if (dx >= 0 && dy >= 0)
					oct = (adx >= ady) ? 0u : 1u;
				else if (dx < 0 && dy >= 0)
					oct = (ady >= adx) ? 2u : 3u;
				else if (dx < 0 && dy < 0)
					oct = (adx >= ady) ? 4u : 5u;
				else
					oct = (ady >= adx) ? 6u : 7u;
				/* Subdivide each octant into 2 sectors (16 total) + checkerboard subpixel duty */
				uint32_t sub = ((adx + ady) >> 4) & 1u;
				uint32_t sec = ((oct * 2u + sub) + phase) & 3u;
				if (sec != 3u && (((uint32_t)(cx + dx + cy + dy + (int32_t)step) & 1u) == 0u || thick == 1))
					put_px(cv, cx + dx, cy + dy, ring_color);
			} else if (w1_r >= 8 && d2 >= r_w1_min_sq && d2 <= r_w1_max_sq) {
				/* Upper & lower subtle ultrasonic acoustic arcs (never touching center) */
				int32_t adx = dx >= 0 ? dx : -dx;
				int32_t ady = dy >= 0 ? dy : -dy;
				if (ady > adx && (((uint32_t)(dx + dy + (int32_t)step) & 1u) == 0u))
					put_px(cv, cx + dx, cy + dy, wave_color);
			} else if (w2_r >= 6 && d2 >= r_w2_min_sq && d2 <= r_w2_max_sq) {
				int32_t adx = dx >= 0 ? dx : -dx;
				int32_t ady = dy >= 0 ? dy : -dy;
				if (ady > (adx * 3) / 2 && (((uint32_t)(dx + dy + (int32_t)step) & 1u) == 0u))
					put_px(cv, cx + dx, cy + dy, wave_color);
			}
		}
	}
}

int dijun_aod_render_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *info,
	struct dijun_aod_render_stats *out_stats)
{
	static const char *const k_wdays[7] = {
		"SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"
	};
	struct dijun_aod_frame_info local_info;
	struct aod_canvas cv;
	uint32_t row_elems;
	uint64_t total_px;
	int32_t clk_dx = 0, clk_dy = 0;
	int32_t fp_dx = 0, fp_dy = 0;
	int32_t fp_base_cx, fp_base_cy, fp_cx, fp_cy, fp_r, fp_thick;
	int32_t dig_w, dig_h, dig_thick, dig_gap, colon_w, total_clk_w, clk_x, clk_y;
	int32_t text_scale;
	char sub_line[64];
	size_t sub_len;
	int32_t sub_w, sub_x, sub_y;
	uint32_t y;

	if (pixels == NULL || width < 64u || height < 64u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u)
		return -EINVAL;

	if (info != NULL) {
		local_info = *info;
	} else {
		dijun_aod_sample_env_info(0u, &local_info);
	}

	row_elems = stride_bytes / 4u;
	total_px = (uint64_t)width * (uint64_t)height;

	/* Pure black 0x00000000 clear across entire scanout surface (0 mA OLED background) */
	for (y = 0u; y < height; y++)
		memset(&pixels[(size_t)y * row_elems], 0, (size_t)width * sizeof(uint32_t));

	cv.pixels = pixels;
	cv.width = width;
	cv.height = height;
	cv.row_elems = row_elems;
	cv.lit_count = 0ull;
	/* Hard safety ceiling: strictly < 0.78% (7800 ppm < 8000 ppm = 0.8%) */
	cv.max_lit_budget = (total_px * 7800ull) / 1000000ull;
	if (cv.max_lit_budget < 16ull)
		cv.max_lit_budget = 16ull;

	dijun_aod_lissajous_offset(local_info.shift_step, &clk_dx, &clk_dy);
	dijun_aod_fp_micro_offset(local_info.shift_step, &fp_dx, &fp_dy);

	/* Scale clock & text gracefully for smaller unit-test buffers while exact on 1440x3200 */
	if (width >= 1080u && height >= 1920u) {
		dig_w = 84;
		dig_h = 168;
		dig_thick = 5;
		dig_gap = 22;
		colon_w = 24;
		text_scale = 3;
	} else {
		dig_w = (int32_t)(width / 18u);
		if (dig_w < 8)
			dig_w = 8;
		dig_h = dig_w * 2;
		dig_thick = 1;
		dig_gap = dig_w / 4 > 2 ? dig_w / 4 : 2;
		colon_w = dig_gap + 2;
		text_scale = 1;
		clk_dx = (clk_dx * (int32_t)width) / (int32_t)DIJUN_AOD_PANEL_REF_W;
		clk_dy = (clk_dy * (int32_t)height) / (int32_t)DIJUN_AOD_PANEL_REF_H;
		clk_dx &= ~1;
		clk_dy &= ~1;
	}

	total_clk_w = 4 * dig_w + 2 * dig_gap + colon_w;
	clk_x = ((int32_t)width - total_clk_w) / 2 + clk_dx;
	clk_y = (int32_t)((height * 21u) / 100u) + clk_dy;

	/* Neutral soft silver-white XRGB8888 (0x00DCDCDC) for 1Hz GRAM LBM/HBM legibility */
	{
		const uint32_t k_clk_color = 0x00DCDCDCu;
		const uint32_t k_sub_color = 0x00A8B0B8u;
		const uint32_t k_chg_color = 0x0058D68Du;
		uint8_t hh = local_info.hour % 24u;
		uint8_t mm = local_info.minute % 60u;
		int32_t cx = clk_x;

		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, hh / 10u, k_clk_color);
		cx += dig_w + dig_gap;
		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, hh % 10u, k_clk_color);
		cx += dig_w;

		/* Colon dots */
		fill_rect_clamped(&cv, cx + (colon_w - dig_thick) / 2,
			clk_y + dig_h / 3 - dig_thick / 2, dig_thick, dig_thick, k_clk_color);
		fill_rect_clamped(&cv, cx + (colon_w - dig_thick) / 2,
			clk_y + (dig_h * 2) / 3 - dig_thick / 2, dig_thick, dig_thick, k_clk_color);
		cx += colon_w;

		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, mm / 10u, k_clk_color);
		cx += dig_w + dig_gap;
		draw_seg7_digit(&cv, cx, clk_y, dig_w, dig_h, dig_thick, mm % 10u, k_clk_color);

		(void)snprintf(sub_line, sizeof(sub_line), "%02u-%02u %s  %u%%%s",
			(unsigned)(local_info.month >= 1u && local_info.month <= 12u ? local_info.month : 1u),
			(unsigned)(local_info.mday >= 1u && local_info.mday <= 31u ? local_info.mday : 1u),
			k_wdays[local_info.wday % 7u],
			(unsigned)(local_info.battery_pct <= 100u ? local_info.battery_pct : 100u),
			local_info.charging ? " CHG+" : "");
		sub_len = strlen(sub_line);
		sub_w = (int32_t)sub_len * 6 * text_scale;
		sub_x = ((int32_t)width - sub_w) / 2 + clk_dx;
		sub_y = clk_y + dig_h + (dig_h / 4);
		draw_text_5x7(&cv, sub_x, sub_y, text_scale, sub_line,
			local_info.charging ? k_chg_color : k_sub_color);
	}

	if (width == DIJUN_AOD_PANEL_REF_W && height == DIJUN_AOD_PANEL_REF_H) {
		fp_base_cx = DIJUN_AOD_FP_REF_CX;
		fp_base_cy = DIJUN_AOD_FP_REF_CY;
		fp_r = DIJUN_AOD_FP_REF_RADIUS;
		fp_thick = 3;
	} else {
		fp_base_cx = (int32_t)((uint64_t)width * DIJUN_AOD_FP_REF_CX / DIJUN_AOD_PANEL_REF_W);
		fp_base_cy = (int32_t)((uint64_t)height * DIJUN_AOD_FP_REF_CY / DIJUN_AOD_PANEL_REF_H);
		fp_r = (int32_t)((uint64_t)width * DIJUN_AOD_FP_REF_RADIUS / DIJUN_AOD_PANEL_REF_W);
		if (fp_r < 10)
			fp_r = 10;
		fp_thick = (width >= 1080u) ? 3 : 1;
	}
	fp_cx = fp_base_cx + fp_dx;
	fp_cy = fp_base_cy + fp_dy;

	if (local_info.show_fp_ring) {
		draw_ultrasonic_fp_ring(&cv, fp_cx, fp_cy, fp_r, fp_thick,
			local_info.shift_step, 0x0078B8DCu, 0x00487898u);
	}

	/* R4P10 P0-11: Clear entire ultrasonic sensor disc (720, 2502) r=24px to pure black 0x00000000 */
	{
		int32_t core_r = dijun_aod_fp_core_radius_px(width, height);
		uint64_t cleared = dijun_aod_clear_fp_core_disc(pixels, width, height,
			stride_bytes, fp_base_cx, fp_base_cy, core_r);
		if (cleared <= cv.lit_count)
			cv.lit_count -= cleared;
		else
			cv.lit_count = 0ull;
	}

	if (out_stats != NULL) {
		memset(out_stats, 0, sizeof(*out_stats));
		out_stats->total_pixels = total_px;
		out_stats->lit_pixels = cv.lit_count;
		out_stats->opr_ppm = (uint32_t)((cv.lit_count * 1000000ull) / total_px);
		out_stats->clock_dx = clk_dx;
		out_stats->clock_dy = clk_dy;
		out_stats->fp_cx = fp_cx;
		out_stats->fp_cy = fp_cy;
		out_stats->fp_dx = fp_dx;
		out_stats->fp_dy = fp_dy;
		out_stats->fp_radius = fp_r;
		if (fp_base_cx >= 0 && (uint32_t)fp_base_cx < width &&
		    fp_base_cy >= 0 && (uint32_t)fp_base_cy < height) {
			out_stats->center_pixel =
				pixels[(size_t)(uint32_t)fp_base_cy * row_elems + (uint32_t)fp_base_cx];
		}
	}

	if (((cv.lit_count * 1000000ull) / total_px) >= DIJUN_AOD_MAX_OPR_PPM)
		return -EOVERFLOW;
	return 0;
}

/* =========================================================================
 * Alpha R4-B1 (R4-08B): Self-contained pure-C11 RFC 1950/1951 Inflate +
 * PNG decoder and dynamic .130 fpthemes res/black/ animation compositor.
 * Zero external library dependencies (DT_NEEDED remains [libc++.so, libc.so]).
 * ========================================================================= */

#define DIJUN_PNG_MAX_FILE_BYTES  (2u * 1024u * 1024u)
#define DIJUN_PNG_MAX_IDAT_BYTES  (4u * 1024u * 1024u)
#define DIJUN_PNG_MAX_DIM         1024u
#define DIJUN_PNG_MAX_PIXELS      (1024u * 1024u)
#define DIJUN_INFLATE_MAXBITS     15
#define DIJUN_INFLATE_MAXLCODES   286
#define DIJUN_INFLATE_MAXDCODES   30
#define DIJUN_INFLATE_MAXCODES    (DIJUN_INFLATE_MAXLCODES + DIJUN_INFLATE_MAXDCODES)
#define DIJUN_INFLATE_FIXLCODES   288

struct dijun_bit_reader {
	const uint8_t *in;
	size_t in_len;
	size_t in_pos;
	uint32_t bitbuf;
	int bitcnt;
};

struct dijun_huff {
	int16_t count[DIJUN_INFLATE_MAXBITS + 1];
	int16_t symbol[DIJUN_INFLATE_FIXLCODES];
};

static uint32_t read_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24u) | ((uint32_t)p[1] << 16u) |
	       ((uint32_t)p[2] << 8u) | (uint32_t)p[3];
}

static int bit_pull(struct dijun_bit_reader *br, int need, uint32_t *out_val)
{
	uint32_t val = br->bitbuf;

	while (br->bitcnt < need) {
		if (br->in_pos >= br->in_len)
			return -EILSEQ;
		val |= (uint32_t)br->in[br->in_pos++] << (uint32_t)br->bitcnt;
		br->bitcnt += 8;
	}
	br->bitbuf = val >> (uint32_t)need;
	br->bitcnt -= need;
	*out_val = val & ((1u << (uint32_t)need) - 1u);
	return 0;
}

static int huff_construct(struct dijun_huff *h, const int16_t *lengths, int n, int max_syms)
{
	int offs[DIJUN_INFLATE_MAXBITS + 1];
	int len;
	int sym;
	int left;

	if (n <= 0 || n > max_syms || max_syms > DIJUN_INFLATE_FIXLCODES)
		return -EINVAL;
	memset(h->count, 0, sizeof(h->count));
	for (sym = 0; sym < n; sym++) {
		if (lengths[sym] < 0 || lengths[sym] > DIJUN_INFLATE_MAXBITS)
			return -EILSEQ;
		h->count[lengths[sym]]++;
	}
	if (h->count[0] == n)
		return 0;

	left = 1;
	for (len = 1; len <= DIJUN_INFLATE_MAXBITS; len++) {
		left <<= 1;
		left -= h->count[len];
		if (left < 0)
			return -EILSEQ; /* oversubscribed */
	}

	offs[1] = 0;
	for (len = 1; len < DIJUN_INFLATE_MAXBITS; len++)
		offs[len + 1] = offs[len] + h->count[len];

	for (sym = 0; sym < n; sym++) {
		if (lengths[sym] != 0)
			h->symbol[offs[lengths[sym]]++] = (int16_t)sym;
	}
	return left;
}

static int huff_decode(struct dijun_bit_reader *br, const struct dijun_huff *h, int *out_sym)
{
	int len;
	int code = 0;
	int first = 0;
	int index = 0;

	for (len = 1; len <= DIJUN_INFLATE_MAXBITS; len++) {
		uint32_t bit = 0u;
		int count;

		if (bit_pull(br, 1, &bit) != 0)
			return -EILSEQ;
		code |= (int)bit;
		count = h->count[len];
		if (code - count < first) {
			*out_sym = h->symbol[index + (code - first)];
			return 0;
		}
		index += count;
		first += count;
		first <<= 1;
		code <<= 1;
	}
	return -EILSEQ;
}

static int inflate_codes(struct dijun_bit_reader *br,
	const struct dijun_huff *lencode, const struct dijun_huff *distcode,
	uint8_t *out, size_t out_cap, size_t *io_out_pos)
{
	static const uint16_t k_lens[29] = {
		3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
		35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
	};
	static const uint8_t k_lext[29] = {
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
		3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
	};
	static const uint16_t k_dists[30] = {
		1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
		257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
		8193, 12289, 16385, 24577
	};
	static const uint8_t k_dext[30] = {
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
		7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
	};
	size_t out_pos = *io_out_pos;

	for (;;) {
		int sym = 0;

		if (huff_decode(br, lencode, &sym) != 0)
			return -EILSEQ;
		if (sym < 0)
			return -EILSEQ;
		if (sym < 256) {
			if (out_pos >= out_cap)
				return -EOVERFLOW;
			out[out_pos++] = (uint8_t)sym;
		} else if (sym == 256) {
			*io_out_pos = out_pos;
			return 0;
		} else {
			uint32_t extra = 0u;
			uint32_t len;
			uint32_t dist;
			int dsym = 0;

			sym -= 257;
			if (sym >= 29)
				return -EILSEQ;
			if (k_lext[sym] > 0u && bit_pull(br, (int)k_lext[sym], &extra) != 0)
				return -EILSEQ;
			len = (uint32_t)k_lens[sym] + extra;

			if (huff_decode(br, distcode, &dsym) != 0)
				return -EILSEQ;
			if (dsym < 0 || dsym >= 30)
				return -EILSEQ;
			extra = 0u;
			if (k_dext[dsym] > 0u && bit_pull(br, (int)k_dext[dsym], &extra) != 0)
				return -EILSEQ;
			dist = (uint32_t)k_dists[dsym] + extra;
			if (dist == 0u || (size_t)dist > out_pos)
				return -EILSEQ;
			if (len > out_cap - out_pos)
				return -EOVERFLOW;
			while (len-- > 0u) {
				out[out_pos] = out[out_pos - (size_t)dist];
				out_pos++;
			}
		}
	}
}

static int inflate_stored(struct dijun_bit_reader *br,
	uint8_t *out, size_t out_cap, size_t *io_out_pos)
{
	uint32_t len;
	uint32_t nlen;
	size_t out_pos = *io_out_pos;

	br->bitbuf = 0u;
	br->bitcnt = 0;
	if (br->in_len - br->in_pos < 4u)
		return -EILSEQ;
	len = (uint32_t)br->in[br->in_pos] | ((uint32_t)br->in[br->in_pos + 1u] << 8u);
	nlen = (uint32_t)br->in[br->in_pos + 2u] | ((uint32_t)br->in[br->in_pos + 3u] << 8u);
	br->in_pos += 4u;
	if ((len ^ 0xFFFFu) != nlen)
		return -EILSEQ;
	if ((size_t)len > br->in_len - br->in_pos)
		return -EILSEQ;
	if ((size_t)len > out_cap - out_pos)
		return -EOVERFLOW;
	if (len > 0u) {
		memcpy(out + out_pos, br->in + br->in_pos, (size_t)len);
		br->in_pos += (size_t)len;
		out_pos += (size_t)len;
	}
	*io_out_pos = out_pos;
	return 0;
}

static int inflate_fixed(struct dijun_bit_reader *br,
	uint8_t *out, size_t out_cap, size_t *io_out_pos)
{
	int16_t lengths[DIJUN_INFLATE_FIXLCODES];
	struct dijun_huff lencode;
	struct dijun_huff distcode;
	int sym;

	for (sym = 0; sym < 144; sym++)
		lengths[sym] = 8;
	for (; sym < 256; sym++)
		lengths[sym] = 9;
	for (; sym < 280; sym++)
		lengths[sym] = 7;
	for (; sym < 288; sym++)
		lengths[sym] = 8;
	if (huff_construct(&lencode, lengths, DIJUN_INFLATE_FIXLCODES, DIJUN_INFLATE_FIXLCODES) < 0)
		return -EILSEQ;

	for (sym = 0; sym < DIJUN_INFLATE_MAXDCODES; sym++)
		lengths[sym] = 5;
	if (huff_construct(&distcode, lengths, DIJUN_INFLATE_MAXDCODES, DIJUN_INFLATE_FIXLCODES) < 0)
		return -EILSEQ;

	return inflate_codes(br, &lencode, &distcode, out, out_cap, io_out_pos);
}

static int inflate_dynamic(struct dijun_bit_reader *br,
	uint8_t *out, size_t out_cap, size_t *io_out_pos)
{
	static const uint8_t k_order[19] = {
		16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
	};
	uint32_t v_nlen = 0u, v_ndist = 0u, v_ncode = 0u;
	int nlen, ndist, ncode, idx;
	int16_t lengths[DIJUN_INFLATE_MAXCODES];
	struct dijun_huff lencode;
	struct dijun_huff distcode;

	if (bit_pull(br, 5, &v_nlen) != 0 ||
	    bit_pull(br, 5, &v_ndist) != 0 ||
	    bit_pull(br, 4, &v_ncode) != 0)
		return -EILSEQ;
	nlen = (int)v_nlen + 257;
	ndist = (int)v_ndist + 1;
	ncode = (int)v_ncode + 4;
	if (nlen > DIJUN_INFLATE_MAXLCODES || ndist > DIJUN_INFLATE_MAXDCODES)
		return -EILSEQ;

	memset(lengths, 0, sizeof(lengths));
	for (idx = 0; idx < ncode; idx++) {
		uint32_t cl = 0u;
		if (bit_pull(br, 3, &cl) != 0)
			return -EILSEQ;
		lengths[k_order[idx]] = (int16_t)cl;
	}
	if (huff_construct(&lencode, lengths, 19, DIJUN_INFLATE_FIXLCODES) != 0)
		return -EILSEQ;

	idx = 0;
	while (idx < nlen + ndist) {
		int sym = 0;
		int len_val = 0;
		uint32_t rep = 0u;

		if (huff_decode(br, &lencode, &sym) != 0)
			return -EILSEQ;
		if (sym < 16) {
			lengths[idx++] = (int16_t)sym;
		} else {
			if (sym == 16) {
				if (idx == 0 || bit_pull(br, 2, &rep) != 0)
					return -EILSEQ;
				len_val = lengths[idx - 1];
				rep += 3u;
			} else if (sym == 17) {
				if (bit_pull(br, 3, &rep) != 0)
					return -EILSEQ;
				rep += 3u;
			} else if (sym == 18) {
				if (bit_pull(br, 7, &rep) != 0)
					return -EILSEQ;
				rep += 11u;
			} else {
				return -EILSEQ;
			}
			if (idx + (int)rep > nlen + ndist)
				return -EILSEQ;
			while (rep-- > 0u)
				lengths[idx++] = (int16_t)len_val;
		}
	}
	if (lengths[256] == 0)
		return -EILSEQ;

	if (huff_construct(&lencode, lengths, nlen, DIJUN_INFLATE_FIXLCODES) < 0)
		return -EILSEQ;
	if (huff_construct(&distcode, lengths + nlen, ndist, DIJUN_INFLATE_FIXLCODES) < 0)
		return -EILSEQ;

	return inflate_codes(br, &lencode, &distcode, out, out_cap, io_out_pos);
}

static uint32_t zlib_adler32(const uint8_t *buf, size_t len)
{
	uint32_t s1 = 1u;
	uint32_t s2 = 0u;
	size_t i;

	for (i = 0u; i < len; i++) {
		s1 += (uint32_t)buf[i];
		if (s1 >= 65521u)
			s1 -= 65521u;
		s2 += s1;
		if (s2 >= 65521u)
			s2 -= 65521u;
	}
	return (s2 << 16u) | s1;
}

static int zlib_inflate_exact(const uint8_t *zdata, size_t zlen,
	uint8_t *out, size_t expected_out)
{
	struct dijun_bit_reader br;
	size_t out_pos = 0u;
	uint8_t cmf, flg;
	uint32_t bfinal = 0u;
	uint32_t want_adler;

	if (zdata == NULL || out == NULL || zlen < 6u)
		return -EINVAL;
	cmf = zdata[0];
	flg = zdata[1];
	if ((cmf & 0x0Fu) != 8u || (cmf >> 4u) > 7u)
		return -EILSEQ;
	if ((((uint32_t)cmf * 256u + (uint32_t)flg) % 31u) != 0u)
		return -EILSEQ;
	if ((flg & 0x20u) != 0u) /* preset dictionary unsupported in PNG */
		return -EILSEQ;

	/* Exclude 2-byte zlib header and 4-byte Adler-32 trailer from DEFLATE bitstream */
	memset(&br, 0, sizeof(br));
	br.in = zdata + 2u;
	br.in_len = zlen - 6u;
	br.in_pos = 0u;

	do {
		uint32_t btype = 0u;
		int rc;

		if (bit_pull(&br, 1, &bfinal) != 0 || bit_pull(&br, 2, &btype) != 0)
			return -EILSEQ;
		if (btype == 0u)
			rc = inflate_stored(&br, out, expected_out, &out_pos);
		else if (btype == 1u)
			rc = inflate_fixed(&br, out, expected_out, &out_pos);
		else if (btype == 2u)
			rc = inflate_dynamic(&br, out, expected_out, &out_pos);
		else
			rc = -EILSEQ;
		if (rc != 0)
			return rc;
	} while (bfinal == 0u);

	if (out_pos != expected_out)
		return -EILSEQ;
	want_adler = read_be32(zdata + zlen - 4u);
	if (zlib_adler32(out, expected_out) != want_adler)
		return -EILSEQ;
	return 0;
}

static uint8_t png_paeth(uint8_t a, uint8_t b, uint8_t c)
{
	int p = (int)a + (int)b - (int)c;
	int pa = p - (int)a;
	int pb = p - (int)b;
	int pc = p - (int)c;

	if (pa < 0)
		pa = -pa;
	if (pb < 0)
		pb = -pb;
	if (pc < 0)
		pc = -pc;
	if (pa <= pb && pa <= pc)
		return a;
	if (pb <= pc)
		return b;
	return c;
}

static uint8_t scale_sample_to_8(uint8_t v, uint8_t bit_depth)
{
	switch (bit_depth) {
	case 1u:
		return v ? 255u : 0u;
	case 2u:
		return (uint8_t)(v * 85u);
	case 4u:
		return (uint8_t)(v * 17u);
	case 8u:
	default:
		return v;
	}
}

int dijun_aod_decode_png_rgba(const uint8_t *png_bytes, size_t png_len,
	uint32_t *out_w, uint32_t *out_h, uint8_t **out_rgba)
{
	static const uint8_t k_png_sig[8] = {
		0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au
	};
	size_t pos = 8u;
	uint32_t w = 0u, h = 0u;
	uint8_t bit_depth = 0u, color_type = 0u;
	int seen_ihdr = 0, seen_iend = 0;
	uint8_t palette[256][3];
	uint32_t palette_entries = 0u;
	uint8_t trns_alpha[256];
	int has_trns_key = 0;
	uint16_t trns_r = 0u, trns_g = 0u, trns_b = 0u;
	uint8_t *idat = NULL;
	size_t idat_len = 0u;
	size_t idat_cap = 0u;
	uint8_t *raw_scan = NULL;
	uint8_t *rgba = NULL;
	size_t channels = 0u;
	size_t row_bytes = 0u;
	size_t filter_bpp = 1u;
	size_t expected_raw = 0u;
	uint32_t y;
	int rc = 0;

	if (out_w != NULL)
		*out_w = 0u;
	if (out_h != NULL)
		*out_h = 0u;
	if (out_rgba != NULL)
		*out_rgba = NULL;
	if (png_bytes == NULL || out_w == NULL || out_h == NULL || out_rgba == NULL)
		return -EINVAL;
	if (png_len < 33u || png_len > DIJUN_PNG_MAX_FILE_BYTES)
		return -EINVAL;
	if (memcmp(png_bytes, k_png_sig, sizeof(k_png_sig)) != 0)
		return -EINVAL;

	memset(palette, 0, sizeof(palette));
	memset(trns_alpha, 0xFF, sizeof(trns_alpha));

	while (pos + 12u <= png_len) {
		uint32_t clen = read_be32(png_bytes + pos);
		const uint8_t *ctype = png_bytes + pos + 4u;
		const uint8_t *cdata = png_bytes + pos + 8u;

		if ((size_t)clen > png_len - pos - 12u) {
			rc = -EILSEQ;
			goto fail;
		}
		if (memcmp(ctype, "IHDR", 4) == 0) {
			if (seen_ihdr || clen != 13u) {
				rc = -EILSEQ;
				goto fail;
			}
			w = read_be32(cdata);
			h = read_be32(cdata + 4u);
			bit_depth = cdata[8];
			color_type = cdata[9];
			if (w == 0u || h == 0u || w > DIJUN_PNG_MAX_DIM || h > DIJUN_PNG_MAX_DIM ||
			    (uint64_t)w * (uint64_t)h > (uint64_t)DIJUN_PNG_MAX_PIXELS) {
				rc = -EOVERFLOW;
				goto fail;
			}
			if (cdata[10] != 0u || cdata[11] != 0u || cdata[12] != 0u) {
				rc = -ENOTSUP; /* non-standard compression/filter or interlaced */
				goto fail;
			}
			if (color_type == 3u) {
				if (bit_depth != 1u && bit_depth != 2u && bit_depth != 4u && bit_depth != 8u) {
					rc = -ENOTSUP;
					goto fail;
				}
				channels = 1u;
			} else if (color_type == 0u) {
				if (bit_depth != 1u && bit_depth != 2u && bit_depth != 4u && bit_depth != 8u) {
					rc = -ENOTSUP;
					goto fail;
				}
				channels = 1u;
			} else if (color_type == 2u) {
				if (bit_depth != 8u) {
					rc = -ENOTSUP;
					goto fail;
				}
				channels = 3u;
			} else if (color_type == 4u) {
				if (bit_depth != 8u) {
					rc = -ENOTSUP;
					goto fail;
				}
				channels = 2u;
			} else if (color_type == 6u) {
				if (bit_depth != 8u) {
					rc = -ENOTSUP;
					goto fail;
				}
				channels = 4u;
			} else {
				rc = -ENOTSUP;
				goto fail;
			}
			seen_ihdr = 1;
		} else if (memcmp(ctype, "PLTE", 4) == 0) {
			uint32_t i;

			if (!seen_ihdr || clen == 0u || (clen % 3u) != 0u || clen > 768u) {
				rc = -EILSEQ;
				goto fail;
			}
			palette_entries = clen / 3u;
			for (i = 0u; i < palette_entries; i++) {
				palette[i][0] = cdata[i * 3u];
				palette[i][1] = cdata[i * 3u + 1u];
				palette[i][2] = cdata[i * 3u + 2u];
			}
		} else if (memcmp(ctype, "tRNS", 4) == 0) {
			if (!seen_ihdr) {
				rc = -EILSEQ;
				goto fail;
			}
			if (color_type == 3u) {
				if (clen > 256u || (palette_entries > 0u && clen > palette_entries)) {
					rc = -EILSEQ;
					goto fail;
				}
				if (clen > 0u)
					memcpy(trns_alpha, cdata, clen);
			} else if (color_type == 0u && clen == 2u) {
				trns_r = (uint16_t)(((uint16_t)cdata[0] << 8u) | cdata[1]);
				has_trns_key = 1;
			} else if (color_type == 2u && clen == 6u) {
				trns_r = (uint16_t)(((uint16_t)cdata[0] << 8u) | cdata[1]);
				trns_g = (uint16_t)(((uint16_t)cdata[2] << 8u) | cdata[3]);
				trns_b = (uint16_t)(((uint16_t)cdata[4] << 8u) | cdata[5]);
				has_trns_key = 1;
			}
		} else if (memcmp(ctype, "IDAT", 4) == 0) {
			if (!seen_ihdr) {
				rc = -EILSEQ;
				goto fail;
			}
			if (clen > DIJUN_PNG_MAX_IDAT_BYTES || idat_len > DIJUN_PNG_MAX_IDAT_BYTES - clen) {
				rc = -EOVERFLOW;
				goto fail;
			}
			if (idat_len + clen > idat_cap) {
				size_t new_cap = idat_cap == 0u ? 16384u : idat_cap * 2u;
				uint8_t *grown;

				while (new_cap < idat_len + clen)
					new_cap *= 2u;
				if (new_cap > DIJUN_PNG_MAX_IDAT_BYTES)
					new_cap = DIJUN_PNG_MAX_IDAT_BYTES;
				grown = (uint8_t *)realloc(idat, new_cap);
				if (grown == NULL) {
					rc = -ENOMEM;
					goto fail;
				}
				idat = grown;
				idat_cap = new_cap;
			}
			if (clen > 0u) {
				memcpy(idat + idat_len, cdata, clen);
				idat_len += clen;
			}
		} else if (memcmp(ctype, "IEND", 4) == 0) {
			seen_iend = 1;
			break;
		}
		pos += 12u + (size_t)clen;
	}

	if (!seen_ihdr || !seen_iend || idat == NULL || idat_len == 0u) {
		rc = -EILSEQ;
		goto fail;
	}
	if (color_type == 3u && palette_entries == 0u) {
		rc = -EILSEQ;
		goto fail;
	}

	row_bytes = ((size_t)w * channels * (size_t)bit_depth + 7u) / 8u;
	filter_bpp = (channels * (size_t)bit_depth + 7u) / 8u;
	if (filter_bpp == 0u)
		filter_bpp = 1u;
	expected_raw = (size_t)h * (1u + row_bytes);

	raw_scan = (uint8_t *)malloc(expected_raw);
	if (raw_scan == NULL) {
		rc = -ENOMEM;
		goto fail;
	}
	rc = zlib_inflate_exact(idat, idat_len, raw_scan, expected_raw);
	if (rc != 0)
		goto fail;

	/* Unfilter all scanlines in-place */
	for (y = 0u; y < h; y++) {
		uint8_t *row = raw_scan + (size_t)y * (1u + row_bytes) + 1u;
		const uint8_t *prev = (y > 0u) ? (row - (1u + row_bytes)) : NULL;
		uint8_t ftype = raw_scan[(size_t)y * (1u + row_bytes)];
		size_t i;

		if (ftype == 0u) {
			continue;
		} else if (ftype == 1u) {
			for (i = filter_bpp; i < row_bytes; i++)
				row[i] = (uint8_t)(row[i] + row[i - filter_bpp]);
		} else if (ftype == 2u) {
			if (prev != NULL) {
				for (i = 0u; i < row_bytes; i++)
					row[i] = (uint8_t)(row[i] + prev[i]);
			}
		} else if (ftype == 3u) {
			for (i = 0u; i < row_bytes; i++) {
				uint32_t a = (i >= filter_bpp) ? row[i - filter_bpp] : 0u;
				uint32_t b = (prev != NULL) ? prev[i] : 0u;
				row[i] = (uint8_t)(row[i] + ((a + b) >> 1u));
			}
		} else if (ftype == 4u) {
			for (i = 0u; i < row_bytes; i++) {
				uint8_t a = (i >= filter_bpp) ? row[i - filter_bpp] : 0u;
				uint8_t b = (prev != NULL) ? prev[i] : 0u;
				uint8_t c = (prev != NULL && i >= filter_bpp) ? prev[i - filter_bpp] : 0u;
				row[i] = (uint8_t)(row[i] + png_paeth(a, b, c));
			}
		} else {
			rc = -EILSEQ;
			goto fail;
		}
	}

	rgba = (uint8_t *)malloc((size_t)w * (size_t)h * 4u);
	if (rgba == NULL) {
		rc = -ENOMEM;
		goto fail;
	}
	for (y = 0u; y < h; y++) {
		const uint8_t *src = raw_scan + (size_t)y * (1u + row_bytes) + 1u;
		uint8_t *dst = rgba + (size_t)y * (size_t)w * 4u;
		uint32_t x;

		if (color_type == 3u) {
			for (x = 0u; x < w; x++) {
				uint8_t idx = 0u;

				if (bit_depth == 8u) {
					idx = src[x];
				} else if (bit_depth == 4u) {
					idx = (uint8_t)((src[x >> 1u] >> (4u * (1u - (x & 1u)))) & 0x0Fu);
				} else if (bit_depth == 2u) {
					idx = (uint8_t)((src[x >> 2u] >> (2u * (3u - (x & 3u)))) & 0x03u);
				} else {
					idx = (uint8_t)((src[x >> 3u] >> (7u - (x & 7u))) & 0x01u);
				}
				if (idx < palette_entries) {
					dst[x * 4u + 0u] = palette[idx][0];
					dst[x * 4u + 1u] = palette[idx][1];
					dst[x * 4u + 2u] = palette[idx][2];
					dst[x * 4u + 3u] = trns_alpha[idx];
				} else {
					dst[x * 4u + 0u] = 0u;
					dst[x * 4u + 1u] = 0u;
					dst[x * 4u + 2u] = 0u;
					dst[x * 4u + 3u] = 0u;
				}
			}
		} else if (color_type == 6u) {
			memcpy(dst, src, (size_t)w * 4u);
		} else if (color_type == 2u) {
			for (x = 0u; x < w; x++) {
				uint8_t r = src[x * 3u + 0u];
				uint8_t g = src[x * 3u + 1u];
				uint8_t b = src[x * 3u + 2u];
				uint8_t a = (has_trns_key && r == trns_r && g == trns_g && b == trns_b) ? 0u : 255u;

				dst[x * 4u + 0u] = r;
				dst[x * 4u + 1u] = g;
				dst[x * 4u + 2u] = b;
				dst[x * 4u + 3u] = a;
			}
		} else if (color_type == 4u) {
			for (x = 0u; x < w; x++) {
				uint8_t gv = src[x * 2u + 0u];
				uint8_t av = src[x * 2u + 1u];

				dst[x * 4u + 0u] = gv;
				dst[x * 4u + 1u] = gv;
				dst[x * 4u + 2u] = gv;
				dst[x * 4u + 3u] = av;
			}
		} else { /* color_type == 0 */
			for (x = 0u; x < w; x++) {
				uint8_t rawv = 0u;
				uint8_t g8;

				if (bit_depth == 8u) {
					rawv = src[x];
				} else if (bit_depth == 4u) {
					rawv = (uint8_t)((src[x >> 1u] >> (4u * (1u - (x & 1u)))) & 0x0Fu);
				} else if (bit_depth == 2u) {
					rawv = (uint8_t)((src[x >> 2u] >> (2u * (3u - (x & 3u)))) & 0x03u);
				} else {
					rawv = (uint8_t)((src[x >> 3u] >> (7u - (x & 7u))) & 0x01u);
				}
				g8 = scale_sample_to_8(rawv, bit_depth);
				dst[x * 4u + 0u] = g8;
				dst[x * 4u + 1u] = g8;
				dst[x * 4u + 2u] = g8;
				dst[x * 4u + 3u] = (has_trns_key && rawv == trns_r) ? 0u : 255u;
			}
		}
	}

	free(raw_scan);
	free(idat);
	*out_w = w;
	*out_h = h;
	*out_rgba = rgba;
	return 0;

fail:
	free(rgba);
	free(raw_scan);
	free(idat);
	return rc != 0 ? rc : -EILSEQ;
}

static int sanitize_theme_name(const char *raw, char *out, size_t cap)
{
	size_t i = 0u;
	size_t o = 0u;

	if (raw == NULL || out == NULL || cap < 2u)
		return -EINVAL;
	while (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')
		i++;
	while (raw[i] != '\0' && raw[i] != '\r' && raw[i] != '\n' &&
	       raw[i] != ' ' && raw[i] != '\t') {
		char ch = raw[i++];

		if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		      (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'))
			return -EINVAL;
		if (o + 1u >= cap)
			return -ENAMETOOLONG;
		out[o++] = ch;
	}
	if (o == 0u)
		return -EINVAL;
	out[o] = '\0';
	return 0;
}

static int read_real_small_file(const char *path, uint8_t **out_buf, size_t *out_len, size_t max_bytes)
{
	struct stat st;
	uint8_t *buf;
	size_t total = 0u;
	int fd;

	if (path == NULL || out_buf == NULL || out_len == NULL || max_bytes == 0u)
		return -EINVAL;
	*out_buf = NULL;
	*out_len = 0u;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -(errno != 0 ? errno : ENOENT);
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
		(void)close(fd);
		return -EINVAL;
	}
	buf = (uint8_t *)malloc((size_t)st.st_size + 1u);
	if (buf == NULL) {
		(void)close(fd);
		return -ENOMEM;
	}
	while (total < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + total, (size_t)st.st_size - total);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			(void)close(fd);
			return -(errno != 0 ? errno : EIO);
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	(void)close(fd);
	if (total == 0u) {
		free(buf);
		return -EIO;
	}
	buf[total] = 0u;
	*out_buf = buf;
	*out_len = total;
	return 0;
}

static int parse_png_frame_name_order(const char *a, const char *b)
{
	const char *ba = strrchr(a, '/');
	const char *bb = strrchr(b, '/');
	char *ea = NULL;
	char *eb = NULL;
	unsigned long va;
	unsigned long vb;

	ba = (ba != NULL) ? (ba + 1) : a;
	bb = (bb != NULL) ? (bb + 1) : b;
	va = strtoul(ba, &ea, 10);
	vb = strtoul(bb, &eb, 10);
	if (ea != ba && eb != bb && va != vb)
		return va < vb ? -1 : 1;
	return strcmp(ba, bb);
}

static uint32_t enumerate_png_dir(const char *dir_path,
	char out_paths[DIJUN_AOD_FP_ANIM_MAX_FRAMES][384])
{
	DIR *dp;
	struct dirent *de;
	uint32_t count = 0u;

	if (dir_path == NULL || dir_path[0] == '\0')
		return 0u;
	dp = opendir(dir_path);
	if (dp == NULL)
		return 0u;
	/* Maintain a deterministic sorted top-K (K=DIJUN_AOD_FP_ANIM_MAX_FRAMES) across ALL entries
	 * so filesystem readdir() hash order never drops 001.png when >32 files exist. */
	while ((de = readdir(dp)) != NULL) {
		size_t nl = strlen(de->d_name);
		char cand[384];
		uint32_t j;
		int n;

		if (nl < 5u || de->d_name[0] == '.')
			continue;
		if (strcmp(de->d_name + nl - 4u, ".png") != 0 &&
		    strcmp(de->d_name + nl - 4u, ".PNG") != 0)
			continue;
		n = snprintf(cand, sizeof(cand), "%s/%s", dir_path, de->d_name);
		if (n <= 0 || (size_t)n >= sizeof(cand))
			continue;
		if (count < DIJUN_AOD_FP_ANIM_MAX_FRAMES) {
			j = count++;
			while (j > 0u && parse_png_frame_name_order(out_paths[j - 1u], cand) > 0) {
				memcpy(out_paths[j], out_paths[j - 1u], sizeof(cand));
				j--;
			}
			memcpy(out_paths[j], cand, sizeof(cand));
		} else if (parse_png_frame_name_order(cand, out_paths[DIJUN_AOD_FP_ANIM_MAX_FRAMES - 1u]) < 0) {
			j = DIJUN_AOD_FP_ANIM_MAX_FRAMES - 1u;
			while (j > 0u && parse_png_frame_name_order(out_paths[j - 1u], cand) > 0) {
				memcpy(out_paths[j], out_paths[j - 1u], sizeof(cand));
				j--;
			}
			memcpy(out_paths[j], cand, sizeof(cand));
		}
	}
	(void)closedir(dp);
	return count;
}

static int parse_theme_conf_buf(const char *buf, size_t len, char *out_theme, size_t cap)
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
			size_t ll = (size_t)(line_end - p);
			char line_tmp[64];

			if (ll > 6u && strncmp(p, "theme=", 6) == 0) {
				size_t vl = ll - 6u;
				if (vl >= sizeof(line_tmp))
					vl = sizeof(line_tmp) - 1u;
				memcpy(line_tmp, p + 6, vl);
				line_tmp[vl] = '\0';
				if (sanitize_theme_name(line_tmp, out_theme, cap) == 0)
					return 0;
			}
		}
		p = line_end;
		while (p < end && (*p == '\n' || *p == '\r'))
			p++;
	}
	return -ENOENT;
}

static void resolve_active_fp_theme(const char *root, const char *theme_override,
	char *out_theme, size_t cap)
{
	uint8_t *buf = NULL;
	size_t len = 0u;
	char param_val[64];
	char def_path[320];

	if (theme_override != NULL && theme_override[0] != '\0' &&
	    sanitize_theme_name(theme_override, out_theme, cap) == 0)
		return;

	/* Optional runtime system parameter (persist.dijun.fp_theme) */
	param_val[0] = '\0';
	if (dijun_sys_get_param(DIJUN_AOD_FP_THEME_PARAM, "", param_val,
		(uint32_t)sizeof(param_val)) >= 0 &&
	    param_val[0] != '\0' &&
	    sanitize_theme_name(param_val, out_theme, cap) == 0)
		return;

	/* Optional user theme override file (/data/vendor/dijun/fp_theme.conf: theme=themeX) */
	if (read_real_small_file(DIJUN_AOD_FP_THEME_CONF_PATH, &buf, &len,
	                         DIJUN_AOD_FP_CONF_MAX_BYTES) == 0 && buf != NULL) {
		if (parse_theme_conf_buf((const char *)buf, len, out_theme, cap) == 0) {
			free(buf);
			return;
		}
		free(buf);
		buf = NULL;
	}

	/* Stock .130 /sys_prod/resource/fpthemes/default (6 B: "theme1") */
	if (root != NULL && root[0] != '\0') {
		int n = snprintf(def_path, sizeof(def_path), "%s/default", root);
		if (n > 0 && (size_t)n < sizeof(def_path) &&
		    read_real_small_file(def_path, &buf, &len, 128u) == 0 && buf != NULL) {
			if (sanitize_theme_name((const char *)buf, out_theme, cap) == 0) {
				free(buf);
				return;
			}
			free(buf);
			buf = NULL;
		}
	}
	(void)snprintf(out_theme, cap, "theme1");
}

void dijun_aod_fp_anim_init(struct dijun_aod_fp_anim_cache *cache)
{
	if (cache == NULL)
		return;
	memset(cache, 0, sizeof(*cache));
	cache->oled_hbm_spot = (uint8_t)DIJUN_AOD_FP_OLED_HBM_SPOT;
}

void dijun_aod_fp_anim_release(struct dijun_aod_fp_anim_cache *cache)
{
	uint32_t i;

	if (cache == NULL)
		return;
	for (i = 0u; i < DIJUN_AOD_FP_ANIM_MAX_FRAMES; i++) {
		free(cache->frames[i].rgba);
		cache->frames[i].rgba = NULL;
		cache->frames[i].width = 0u;
		cache->frames[i].height = 0u;
	}
	memset(cache, 0, sizeof(*cache));
	cache->oled_hbm_spot = (uint8_t)DIJUN_AOD_FP_OLED_HBM_SPOT;
}

int dijun_aod_fp_anim_load(struct dijun_aod_fp_anim_cache *cache,
	const char *fpthemes_root, const char *theme_override)
{
	const char *root;
	char cand_dir[320];
	uint32_t cnt = 0u;
	int n;

	if (cache == NULL)
		return -EINVAL;
	dijun_aod_fp_anim_release(cache);

	root = (fpthemes_root != NULL && fpthemes_root[0] != '\0') ?
		fpthemes_root : DIJUN_AOD_FP_THEMES_DEFAULT_ROOT;
	resolve_active_fp_theme(root, theme_override,
		cache->resolved_theme, sizeof(cache->resolved_theme));

	/* 1) Primary .130 off-screen / AOD path: <root>/<theme>/res/black/ */
	n = snprintf(cand_dir, sizeof(cand_dir), "%s/%s/res/black", root, cache->resolved_theme);
	if (n > 0 && (size_t)n < sizeof(cand_dir))
		cnt = enumerate_png_dir(cand_dir, cache->frame_paths);

	/* 2) Fallback to theme1/res/black/ if selected theme dir missing */
	if (cnt == 0u && strcmp(cache->resolved_theme, "theme1") != 0) {
		n = snprintf(cand_dir, sizeof(cand_dir), "%s/theme1/res/black", root);
		if (n > 0 && (size_t)n < sizeof(cand_dir)) {
			cnt = enumerate_png_dir(cand_dir, cache->frame_paths);
			if (cnt > 0u)
				(void)snprintf(cache->resolved_theme, sizeof(cache->resolved_theme), "theme1");
		}
	}

	/* 3) Fail-Safe fallback to <root>/<theme>/res/light/ */
	if (cnt == 0u) {
		n = snprintf(cand_dir, sizeof(cand_dir), "%s/%s/res/light", root, cache->resolved_theme);
		if (n > 0 && (size_t)n < sizeof(cand_dir)) {
			cnt = enumerate_png_dir(cand_dir, cache->frame_paths);
			if (cnt > 0u)
				cache->used_fallback_light = 1u;
		}
	}

	/* 4) Final Fail-Safe fallback to <root>/theme1/res/light/ */
	if (cnt == 0u && strcmp(cache->resolved_theme, "theme1") != 0) {
		n = snprintf(cand_dir, sizeof(cand_dir), "%s/theme1/res/light", root);
		if (n > 0 && (size_t)n < sizeof(cand_dir)) {
			cnt = enumerate_png_dir(cand_dir, cache->frame_paths);
			if (cnt > 0u) {
				(void)snprintf(cache->resolved_theme, sizeof(cache->resolved_theme), "theme1");
				cache->used_fallback_light = 1u;
			}
		}
	}

	if (cnt == 0u)
		return -ENOENT;

	cache->loaded = 1u;
	cache->oled_hbm_spot = (uint8_t)DIJUN_AOD_FP_OLED_HBM_SPOT;
	cache->frame_count = cnt;
	(void)snprintf(cache->resolved_dir, sizeof(cache->resolved_dir), "%s", cand_dir);
	return 0;
}

int dijun_aod_fp_anim_get_frame(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, const struct dijun_aod_fp_rgba_frame **out_frame)
{
	struct dijun_aod_fp_rgba_frame *slot;
	uint8_t *file_buf = NULL;
	size_t file_len = 0u;
	uint32_t w = 0u, h = 0u;
	uint8_t *rgba = NULL;
	int rc;

	if (out_frame != NULL)
		*out_frame = NULL;
	if (cache == NULL || !cache->loaded || cache->frame_count == 0u || out_frame == NULL)
		return -ENOENT;
	if (frame_idx >= cache->frame_count)
		return -ERANGE;

	slot = &cache->frames[frame_idx];
	if (slot->rgba != NULL && slot->width > 0u && slot->height > 0u) {
		*out_frame = slot;
		return 0;
	}
	rc = read_real_small_file(cache->frame_paths[frame_idx], &file_buf, &file_len,
		DIJUN_PNG_MAX_FILE_BYTES);
	if (rc != 0)
		return rc;
	rc = dijun_aod_decode_png_rgba(file_buf, file_len, &w, &h, &rgba);
	free(file_buf);
	if (rc != 0)
		return rc;

	slot->width = w;
	slot->height = h;
	slot->rgba = rgba;
	cache->decoded_count++;
	*out_frame = slot;
	return 0;
}

void dijun_aod_fp_center_px(uint32_t fb_width, uint32_t fb_height,
	int32_t *out_cx, int32_t *out_cy)
{
	int32_t cx;
	int32_t cy;

	if (fb_width == DIJUN_AOD_PANEL_REF_W && fb_height == DIJUN_AOD_PANEL_REF_H) {
		cx = DIJUN_AOD_FP_REF_CX;
		cy = DIJUN_AOD_FP_REF_CY;
	} else {
		cx = (int32_t)(fb_width / 2u);
		cy = (int32_t)(((uint64_t)fb_height * DIJUN_AOD_FP_CENTER_Y_THOUSANDTH + 500ull) / 1000ull);
	}
	if (out_cx != NULL)
		*out_cx = cx;
	if (out_cy != NULL)
		*out_cy = cy;
}

int32_t dijun_aod_fp_core_radius_px(uint32_t fb_width, uint32_t fb_height)
{
	int32_t r;

	if (fb_width == DIJUN_AOD_PANEL_REF_W && fb_height == DIJUN_AOD_PANEL_REF_H)
		return DIJUN_AOD_FP_CORE_REF_RADIUS;
	r = (int32_t)(((uint64_t)fb_width * (uint64_t)DIJUN_AOD_FP_CORE_REF_RADIUS +
		(uint64_t)(DIJUN_AOD_PANEL_REF_W / 2u)) / (uint64_t)DIJUN_AOD_PANEL_REF_W);
	if (r < 1)
		r = 1;
	return r;
}

uint64_t dijun_aod_clear_fp_core_disc(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int32_t cx, int32_t cy, int32_t radius_px)
{
	uint32_t row_elems;
	int32_t dy, dx;
	int32_t r2;
	uint64_t cleared = 0ull;

	if (pixels == NULL || width == 0u || height == 0u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u || radius_px < 0)
		return 0ull;
	row_elems = stride_bytes / 4u;
	r2 = radius_px * radius_px;
	for (dy = -radius_px; dy <= radius_px; dy++) {
		int32_t y = cy + dy;
		uint32_t *row;

		if (y < 0 || (uint32_t)y >= height)
			continue;
		row = pixels + (size_t)(uint32_t)y * row_elems;
		for (dx = -radius_px; dx <= radius_px; dx++) {
			int32_t x = cx + dx;
			if (x < 0 || (uint32_t)x >= width)
				continue;
			if (dx * dx + dy * dy <= r2) {
				if ((row[(uint32_t)x] & 0x00FFFFFFu) != 0u)
					cleared++;
				row[(uint32_t)x] = 0x00000000u;
			}
		}
	}
	return cleared;
}

int dijun_aod_verify_fp_core_disc_black(const uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int32_t cx, int32_t cy, int32_t radius_px)
{
	uint32_t row_elems;
	int32_t dy, dx;
	int32_t r2;

	if (pixels == NULL || width == 0u || height == 0u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u || radius_px < 0)
		return 0;
	row_elems = stride_bytes / 4u;
	r2 = radius_px * radius_px;
	for (dy = -radius_px; dy <= radius_px; dy++) {
		int32_t y = cy + dy;
		const uint32_t *row;

		if (y < 0 || (uint32_t)y >= height)
			continue;
		row = pixels + (size_t)(uint32_t)y * row_elems;
		for (dx = -radius_px; dx <= radius_px; dx++) {
			int32_t x = cx + dx;
			if (x < 0 || (uint32_t)x >= width)
				continue;
			if (dx * dx + dy * dy <= r2) {
				if ((row[(uint32_t)x] & 0x00FFFFFFu) != 0u)
					return 0;
			}
		}
	}
	return 1;
}

int dijun_aod_fp_anim_composite_xrgb8888(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int clear_black_first,
	struct dijun_aod_fp_anim_stats *out_stats)
{
	return dijun_aod_fp_anim_composite_dirty_xrgb8888(cache, frame_idx, pixels,
		width, height, stride_bytes,
		clear_black_first ? 1 : 0,
		0, 0, (int32_t)width, (int32_t)height,
		NULL, NULL, NULL, NULL, out_stats);
}

int dijun_aod_fp_anim_composite_dirty_xrgb8888(struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, int has_prev_dirty,
	int32_t prev_x0, int32_t prev_y0, int32_t prev_x1, int32_t prev_y1,
	int32_t *out_x0, int32_t *out_y0, int32_t *out_x1, int32_t *out_y1,
	struct dijun_aod_fp_anim_stats *out_stats)
{
	const struct dijun_aod_fp_rgba_frame *frame = NULL;
	uint32_t row_elems;
	int32_t cx = 0, cy = 0;
	int32_t origin_x, origin_y;
	int32_t cur_x0, cur_y0, cur_x1, cur_y1;
	uint32_t sy, sx;
	uint64_t blended = 0ull;
	uint64_t lit = 0ull;
	int rc;

	if (pixels == NULL || width < 64u || height < 64u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u)
		return -EINVAL;
	if (cache == NULL || !cache->loaded || cache->frame_count == 0u)
		return -ENOENT;
	if (frame_idx >= cache->frame_count)
		return -ERANGE;

	rc = dijun_aod_fp_anim_get_frame(cache, frame_idx, &frame);
	if (rc != 0 || frame == NULL || frame->rgba == NULL)
		return rc != 0 ? rc : -EIO;

	row_elems = stride_bytes / 4u;
	if (has_prev_dirty) {
		int32_t cx0 = prev_x0 < 0 ? 0 : prev_x0;
		int32_t cy0 = prev_y0 < 0 ? 0 : prev_y0;
		int32_t cx1 = prev_x1 > (int32_t)width ? (int32_t)width : prev_x1;
		int32_t cy1 = prev_y1 > (int32_t)height ? (int32_t)height : prev_y1;

		if (cx0 < cx1 && cy0 < cy1) {
			size_t clear_bytes = (size_t)(uint32_t)(cx1 - cx0) * sizeof(uint32_t);
			int32_t y;

			for (y = cy0; y < cy1; y++)
				memset(&pixels[(size_t)(uint32_t)y * row_elems + (uint32_t)cx0],
					0, clear_bytes);
		}
	}

	/* Strictly lock fingerprint animation center to physical y=782 ((720, 2502) on 1440x3200) */
	dijun_aod_fp_center_px(width, height, &cx, &cy);
	origin_x = cx - (int32_t)(frame->width / 2u);
	origin_y = cy - (int32_t)(frame->height / 2u);
	cur_x0 = origin_x < 0 ? 0 : origin_x;
	cur_y0 = origin_y < 0 ? 0 : origin_y;
	cur_x1 = origin_x + (int32_t)frame->width;
	cur_y1 = origin_y + (int32_t)frame->height;
	if (cur_x1 > (int32_t)width)
		cur_x1 = (int32_t)width;
	if (cur_y1 > (int32_t)height)
		cur_y1 = (int32_t)height;
	if (out_x0 != NULL)
		*out_x0 = cur_x0;
	if (out_y0 != NULL)
		*out_y0 = cur_y0;
	if (out_x1 != NULL)
		*out_x1 = cur_x1;
	if (out_y1 != NULL)
		*out_y1 = cur_y1;

	for (sy = 0u; sy < frame->height; sy++) {
		int32_t dy = origin_y + (int32_t)sy;
		const uint8_t *srow;
		uint32_t *drow;

		if (dy < 0 || (uint32_t)dy >= height)
			continue;
		srow = frame->rgba + (size_t)sy * (size_t)frame->width * 4u;
		drow = pixels + (size_t)(uint32_t)dy * row_elems;
		for (sx = 0u; sx < frame->width; sx++) {
			int32_t dx = origin_x + (int32_t)sx;
			uint32_t sr, sg, sb, sa;
			uint32_t dst_px, dr, dg, db, inv_a;
			uint32_t or_, og_, ob_, out_px;

			if (dx < 0 || (uint32_t)dx >= width)
				continue;
			sa = srow[sx * 4u + 3u];
			if (sa == 0u)
				continue;
			sr = srow[sx * 4u + 0u];
			sg = srow[sx * 4u + 1u];
			sb = srow[sx * 4u + 2u];
			if (sa == 255u) {
				or_ = sr;
				og_ = sg;
				ob_ = sb;
			} else {
				dst_px = drow[(uint32_t)dx];
				dr = (dst_px >> 16u) & 0xFFu;
				dg = (dst_px >> 8u) & 0xFFu;
				db = dst_px & 0xFFu;
				inv_a = 255u - sa;
				or_ = (sr * sa + dr * inv_a + 127u) / 255u;
				og_ = (sg * sa + dg * inv_a + 127u) / 255u;
				ob_ = (sb * sa + db * inv_a + 127u) / 255u;
			}
			out_px = (or_ << 16u) | (og_ << 8u) | ob_;
			drow[(uint32_t)dx] = out_px;
			blended++;
			if (out_px != 0u)
				lit++;
		}
	}

	/* R4P10 P0-11: Redline oled_hbm_spot == 0, clear ENTIRE r=24px ultrasonic disc at (720, 2502) */
	{
		int32_t core_r = dijun_aod_fp_core_radius_px(width, height);
		uint64_t cleared = dijun_aod_clear_fp_core_disc(pixels, width, height,
			stride_bytes, cx, cy, core_r);
		if (cleared <= lit)
			lit -= cleared;
		else
			lit = 0ull;
	}

	if (out_stats != NULL) {
		memset(out_stats, 0, sizeof(*out_stats));
		out_stats->frame_index = frame_idx;
		out_stats->frame_count = cache->frame_count;
		out_stats->src_width = frame->width;
		out_stats->src_height = frame->height;
		out_stats->center_x = cx;
		out_stats->center_y = cy;
		out_stats->oled_hbm_spot = DIJUN_AOD_FP_OLED_HBM_SPOT;
		if (cx >= 0 && (uint32_t)cx < width && cy >= 0 && (uint32_t)cy < height)
			out_stats->center_pixel =
				pixels[(size_t)(uint32_t)cy * row_elems + (uint32_t)cx];
		out_stats->blended_pixels = blended;
		out_stats->lit_pixels = lit;
	}
	return 0;
}

int dijun_aod_render_fp_anim_frame(uint32_t *pixels, uint32_t width, uint32_t height,
	uint32_t stride_bytes, const struct dijun_aod_frame_info *aod_info,
	int include_aod_base, struct dijun_aod_fp_anim_cache *cache,
	uint32_t frame_idx, struct dijun_aod_render_stats *out_aod_stats,
	struct dijun_aod_fp_anim_stats *out_fp_stats)
{
	int rc;

	if (pixels == NULL || width < 64u || height < 64u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u)
		return -EINVAL;

	if (include_aod_base) {
		struct dijun_aod_frame_info info_copy;

		if (aod_info != NULL) {
			info_copy = *aod_info;
		} else {
			dijun_aod_sample_env_info(0u, &info_copy);
		}
		/* Hide static guide ring during active ripple burst so PNG glow sits cleanly at (720, 2502) */
		info_copy.show_fp_ring = 0u;
		rc = dijun_aod_render_frame(pixels, width, height, stride_bytes,
			&info_copy, out_aod_stats);
		if (rc != 0)
			return rc;
	}

	rc = dijun_aod_fp_anim_composite_xrgb8888(cache, frame_idx, pixels, width, height,
		stride_bytes, include_aod_base ? 0 : 1, out_fp_stats);
	return rc;
}
