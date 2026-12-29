/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared binary color-effect state contract between
 * libdisplay_engine_wrapper_service_1.1.z.so and libdisplay_composer_vdi_impl.z.so.
 *
 * Pure integer Q12 fixed-point (4096 = 1.0), libm-free, IEEE CRC32 protected,
 * atomically published via O_CREAT|O_EXCL|O_NOFOLLOW (0644) + rename.
 */
#ifndef DIJUN_COLOR_STATE_H
#define DIJUN_COLOR_STATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_COLOR_STATE_MAGIC    0x44434C52u /* 'DCLR' */
#define DIJUN_COLOR_STATE_VERSION  1u
#define DIJUN_COLOR_STATE_PATH     "/data/vendor/display/display_color.state"
#define DIJUN_COLOR_STATE_ENV_KEY  "DIJUN_COLOR_STATE_PATH"

#define DIJUN_COLOR_Q12_ONE        4096
#define DIJUN_COLOR_MAT_MIN        (-16384)
#define DIJUN_COLOR_MAT_MAX        16384
#define DIJUN_COLOR_OFF_MIN        (-4096)
#define DIJUN_COLOR_OFF_MAX        4095

/* Minimum white-point channel sum & luminance guards (anti-blackout, Q12) */
#define DIJUN_COLOR_MIN_ROW_SUM    410   /* ~0.10 per channel */
#define DIJUN_COLOR_MAX_ROW_SUM    8192  /*  2.00 per channel */
#define DIJUN_COLOR_MIN_LUMA_SUM   1024  /* ~0.25 BT.601 luma */

#define DIJUN_COLOR_FLAG_ACTIVE        (1u << 0)
#define DIJUN_COLOR_FLAG_HAS_XCC       (1u << 1)
#define DIJUN_COLOR_FLAG_HAS_GMP       (1u << 2)
#define DIJUN_COLOR_FLAG_EBOOK           (1u << 3)
#define DIJUN_COLOR_FLAG_NATURAL_TONE    (1u << 4)
#define DIJUN_COLOR_FLAG_RHYTHM_EYECARE  (1u << 5)
#define DIJUN_COLOR_FLAG_QINGSHAN_3DLUT  (1u << 6)

struct dijun_color_effect_state {
	uint32_t magic;      /* DIJUN_COLOR_STATE_MAGIC */
	uint32_t version;    /* DIJUN_COLOR_STATE_VERSION */
	uint32_t seq;        /* Monotonic sequence incremented on publish */
	uint32_t flags;      /* DIJUN_COLOR_FLAG_* */
	int32_t  color_mode; /* Latest GMP mode */
	int32_t  xcc_mode;   /* Latest XCC mode */
	int32_t  matrix[9];  /* Row-major 3x3 Q12 (4096 = 1.0) */
	int32_t  offset[3];  /* RGB offset Q12 */
	uint32_t crc32;      /* IEEE 802.3 CRC32 over bytes [0..offsetof(crc32)) */
	uint32_t reserved;   /* Must be 0 */
};

#ifdef __cplusplus
static_assert(sizeof(struct dijun_color_effect_state) == 80u,
	"dijun_color_effect_state must be 80 bytes");
static_assert(offsetof(struct dijun_color_effect_state, crc32) == 72u,
	"dijun_color_effect_state.crc32 offset mismatch");
#else
_Static_assert(sizeof(struct dijun_color_effect_state) == 80u,
	"dijun_color_effect_state must be 80 bytes");
_Static_assert(offsetof(struct dijun_color_effect_state, crc32) == 72u,
	"dijun_color_effect_state.crc32 offset mismatch");
#endif

static inline uint32_t dijun_color_state_crc32(const struct dijun_color_effect_state *st)
{
	const uint8_t *p = (const uint8_t *)st;
	const size_t len = offsetof(struct dijun_color_effect_state, crc32);
	uint32_t crc = 0xFFFFFFFFu;
	size_t i;

	if (st == NULL)
		return 0u;
	for (i = 0u; i < len; i++) {
		uint32_t bit;

		crc ^= (uint32_t)p[i];
		for (bit = 0u; bit < 8u; bit++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

static inline int dijun_color_matrix_is_safe(const int32_t matrix[9], const int32_t offset[3])
{
	int64_t lin_rsum[3];
	int64_t tot_rsum[3];
	int64_t lin_luma;
	int64_t tot_luma;
	int nonzero = 0;
	int i;

	if (matrix == NULL)
		return 0;
	for (i = 0; i < 9; i++) {
		if (matrix[i] < DIJUN_COLOR_MAT_MIN || matrix[i] > DIJUN_COLOR_MAT_MAX)
			return 0;
		if (matrix[i] != 0)
			nonzero = 1;
	}
	if (!nonzero)
		return 0;
	for (i = 0; i < 3; i++) {
		int32_t off = (offset != NULL) ? offset[i] : 0;

		if (off < DIJUN_COLOR_OFF_MIN || off > DIJUN_COLOR_OFF_MAX)
			return 0;
		/* Guard linear matrix rows separately so offset cannot mask zero-contrast matrices. */
		lin_rsum[i] = (int64_t)matrix[i * 3 + 0] +
			(int64_t)matrix[i * 3 + 1] +
			(int64_t)matrix[i * 3 + 2];
		if (lin_rsum[i] < DIJUN_COLOR_MIN_ROW_SUM || lin_rsum[i] > DIJUN_COLOR_MAX_ROW_SUM)
			return 0;
		tot_rsum[i] = lin_rsum[i] + (int64_t)off;
		if (tot_rsum[i] < DIJUN_COLOR_MIN_ROW_SUM || tot_rsum[i] > DIJUN_COLOR_MAX_ROW_SUM)
			return 0;
	}
	lin_luma = (77ll * lin_rsum[0] + 150ll * lin_rsum[1] + 29ll * lin_rsum[2]) >> 8;
	if (lin_luma < DIJUN_COLOR_MIN_LUMA_SUM || lin_luma > DIJUN_COLOR_MAX_ROW_SUM)
		return 0;
	tot_luma = (77ll * tot_rsum[0] + 150ll * tot_rsum[1] + 29ll * tot_rsum[2]) >> 8;
	if (tot_luma < DIJUN_COLOR_MIN_LUMA_SUM || tot_luma > DIJUN_COLOR_MAX_ROW_SUM)
		return 0;
	return 1;
}

static inline int dijun_color_state_is_valid(const struct dijun_color_effect_state *st)
{
	if (st == NULL)
		return 0;
	if (st->magic != DIJUN_COLOR_STATE_MAGIC || st->version != DIJUN_COLOR_STATE_VERSION)
		return 0;
	if (st->reserved != 0u)
		return 0;
	if (dijun_color_state_crc32(st) != st->crc32)
		return 0;
	if ((st->flags & DIJUN_COLOR_FLAG_ACTIVE) != 0u &&
	    !dijun_color_matrix_is_safe(st->matrix, st->offset))
		return 0;
	return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_COLOR_STATE_H */
