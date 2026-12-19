/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_als_cwb_roi.h - (821, 230) under-display ALS ROI leakage sampling ABI
 * (64-byte seqlock shared page) & zero-libm pure-integer linear RGB sampler.
 *
 * Contract aligned with R8-r9 Lane D Section 6 & R8-r10 Stage 1D R2:
 *   - Shared memory page: /data/vendor/dijun/als_cwb_roi.bin (0644, 4 KiB, dijun_sidecar_data_file)
 *     Host /data/vendor/dijun is bind-mounted into Sidecar so composer_host writes and
 *     dijun_sensor_bridge (u:r:dijun_sidecar_bridge:s0) mmaps PROT_READ cross-namespace.
 *   - 64-byte struct dijun_als_cwb_roi_v1 with even/odd seqlock + IEEE 802.3 CRC32
 *   - ROI geometry: center (821, 230), radius 30 px, PowPara = 2.2 Q16 integer LUT
 *   - Rate-limited <= 10 Hz (>= 100 ms), auto-paused & VALID cleared on screen-off,
 *     DOZE, HDR, high load, external DP-1, or AFBC/unreadable input (Fail-Closed).
 *   - Zero libm, zero chmod/fchmod/abort/assert/exit; all hot paths static inline so
 *     legacy display-vdi build harnesses remain 100% link-compatible.
 */
#ifndef DIJUN_ALS_CWB_ROI_H
#define DIJUN_ALS_CWB_ROI_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_ALS_CWB_MAGIC             0x43574231u /* 'CWB1' */
#define DIJUN_ALS_CWB_VERSION           1u
#define DIJUN_ALS_CWB_FLAG_VALID        (1u << 0)
#define DIJUN_ALS_CWB_FLAG_SRC_LINEAR   (1u << 1)
#define DIJUN_ALS_CWB_FLAG_SRC_WB       (1u << 2)

#define DIJUN_ALS_CWB_ROI_PATH          "/data/vendor/dijun/als_cwb_roi.bin"
#define DIJUN_ALS_CWB_ROI_ENV_PATH      "DIJUN_ALS_CWB_ROI_PATH"
#define DIJUN_ALS_CWB_ROI_CONF_PATH     "/data/vendor/dijun/als_cwb_roi.conf"
#define DIJUN_ALS_CWB_ROI_RO_CONF_PATH  "/vendor/etc/dijun/als_cwb_roi.conf"
#define DIJUN_ALS_CWB_ROI_ENV_ENABLE    "DIJUN_ALS_CWB_ROI_ENABLE"
#define DIJUN_ALS_CWB_ROI_PARAM_ENABLE  "persist.dijun.als.cwb.enable"

#define DIJUN_ALS_CWB_CENTER_X_DEFAULT  821u
#define DIJUN_ALS_CWB_CENTER_Y_DEFAULT  230u
#define DIJUN_ALS_CWB_RADIUS_DEFAULT    30u
#define DIJUN_ALS_CWB_RADIUS_MIN        4u
#define DIJUN_ALS_CWB_RADIUS_MAX        128u
#define DIJUN_ALS_CWB_DBV_MAX           16383u
#define DIJUN_ALS_CWB_Q16_ONE           65536u
#define DIJUN_ALS_CWB_PAGE_BYTES        4096u
#define DIJUN_ALS_CWB_MIN_INTERVAL_NS   100000000ULL /* 100 ms -> <= 10 Hz */
#define DIJUN_ALS_CWB_STALE_TIMEOUT_NS  500000000ULL /* 500 ms */
#define DIJUN_ALS_CWB_RETRY_COOLDOWN_NS 2000000000ULL
#define DIJUN_ALS_CWB_MAX_JANK_STREAK   2u

#define DIJUN_ALS_CWB_DMABUF_SYNC_IOCTL 0x40086200ul
#define DIJUN_ALS_CWB_DMABUF_SYNC_READ  (1ULL << 0)
#define DIJUN_ALS_CWB_DMABUF_SYNC_START (0ULL << 2)
#define DIJUN_ALS_CWB_DMABUF_SYNC_END   (1ULL << 2)

struct dijun_als_cwb_roi_v1 {
	uint32_t seq;          /* offset 0: even=stable, odd=writing (acquire/release) */
	uint32_t magic;        /* offset 4: DIJUN_ALS_CWB_MAGIC */
	uint16_t version;      /* offset 8: DIJUN_ALS_CWB_VERSION (1) */
	uint16_t flags;        /* offset 10: bit0=VALID */
	uint16_t center_x;     /* offset 12: 821 */
	uint16_t center_y;     /* offset 14: 230 */
	uint16_t radius_px;    /* offset 16: 30 */
	uint16_t dbv_raw;      /* offset 18: 0..16383 */
	uint32_t crc32;        /* offset 20: IEEE 802.3 CRC32 (crc32 field zeroed) */
	uint64_t mono_ts_ns;   /* offset 24: CLOCK_MONOTONIC ns (8B aligned) */
	uint32_t lin_r_q16;    /* offset 32: linear ROI avg R [0..65536] */
	uint32_t lin_g_q16;    /* offset 36: linear ROI avg G [0..65536] */
	uint32_t lin_b_q16;    /* offset 40: linear ROI avg B [0..65536] */
	uint32_t apl_q16;      /* offset 44: full-frame APL estimate [0..65536] (0=unknown) */
	uint32_t reserved[4];  /* offset 48..63: must be 0 */
};

#if defined(__cplusplus)
static_assert(sizeof(struct dijun_als_cwb_roi_v1) == 64u, "dijun_als_cwb_roi_v1 must be 64B");
static_assert(offsetof(struct dijun_als_cwb_roi_v1, mono_ts_ns) == 24u, "mono_ts_ns must be 8B aligned");
#else
_Static_assert(sizeof(struct dijun_als_cwb_roi_v1) == 64u, "dijun_als_cwb_roi_v1 must be 64B");
_Static_assert(offsetof(struct dijun_als_cwb_roi_v1, mono_ts_ns) == 24u, "mono_ts_ns must be 8B aligned");
#endif

struct dijun_als_roi_rgb_sample {
	uint32_t lin_r_q16;
	uint32_t lin_g_q16;
	uint32_t lin_b_q16;
	uint32_t apl_q16;
	uint32_t sample_count;
	uint16_t source_flag; /* DIJUN_ALS_CWB_FLAG_SRC_LINEAR or DIJUN_ALS_CWB_FLAG_SRC_WB */
	uint16_t pad;
};

/* Optional WB/readback fallback callback for AFBC or multi-layer GPU-composed frames */
typedef int (*dijun_als_roi_wb_readback_fn)(void *user,
	uint32_t center_x, uint32_t center_y, uint32_t radius_px,
	struct dijun_als_roi_rgb_sample *out_sample);

struct dijun_als_roi_producer {
	char shm_path_override[256];
	char conf_path_override[256];
	struct dijun_als_cwb_roi_v1 *shm_page;
	uint8_t enabled_override_set;
	uint8_t enabled_override_val;
	uint8_t conf_enabled;
	uint8_t last_valid;
	uint16_t center_x;
	uint16_t center_y;
	uint16_t radius_px;
	uint16_t pad0;
	uint64_t last_sample_ns;
	uint64_t last_open_try_ns;
	uint64_t last_conf_poll_ns;
	uint32_t publish_count;
	uint32_t invalidate_count;
	uint32_t rate_skip_count;
	uint32_t afbc_failclosed_count;
	uint32_t wb_fallback_count;
	uint32_t open_error_count;
	dijun_als_roi_wb_readback_fn wb_cb;
	void *wb_user;
};

static inline uint32_t dijun_als_cwb_crc32_bytes(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFFu;
	size_t i;

	for (i = 0u; i < len; i++) {
		uint32_t bit;

		crc ^= (uint32_t)data[i];
		for (bit = 0u; bit < 8u; bit++) {
			uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
			crc = (crc >> 1) ^ (0xEDB88320u & mask);
		}
	}
	return ~crc;
}

static inline uint32_t dijun_als_cwb_compute_crc32(const struct dijun_als_cwb_roi_v1 *rec)
{
	struct dijun_als_cwb_roi_v1 copy;

	if (rec == NULL)
		return 0u;
	memcpy(&copy, rec, sizeof(copy));
	copy.crc32 = 0u;
	return dijun_als_cwb_crc32_bytes((const uint8_t *)&copy, sizeof(copy));
}

static inline int dijun_als_cwb_record_struct_valid(const struct dijun_als_cwb_roi_v1 *rec)
{
	if (rec == NULL)
		return 0;
	if ((rec->seq & 1u) != 0u || rec->seq == 0u)
		return 0;
	if (rec->magic != DIJUN_ALS_CWB_MAGIC || rec->version != DIJUN_ALS_CWB_VERSION)
		return 0;
	if (rec->dbv_raw > DIJUN_ALS_CWB_DBV_MAX)
		return 0;
	if (rec->lin_r_q16 > DIJUN_ALS_CWB_Q16_ONE ||
	    rec->lin_g_q16 > DIJUN_ALS_CWB_Q16_ONE ||
	    rec->lin_b_q16 > DIJUN_ALS_CWB_Q16_ONE ||
	    rec->apl_q16 > DIJUN_ALS_CWB_Q16_ONE)
		return 0;
	if (rec->reserved[0] != 0u || rec->reserved[1] != 0u ||
	    rec->reserved[2] != 0u || rec->reserved[3] != 0u)
		return 0;
	if (rec->crc32 != dijun_als_cwb_compute_crc32(rec))
		return 0;
	return 1;
}

/* Lockless atomic seqlock write (TSan-clean: all 16 uint32 words accessed atomically) */
static inline void dijun_als_cwb_write_seqlock(struct dijun_als_cwb_roi_v1 *shm,
	const struct dijun_als_cwb_roi_v1 *in)
{
	uint32_t *dst_w;
	const uint32_t *src_w;
	struct dijun_als_cwb_roi_v1 tmp;
	uint32_t cur_seq;
	uint32_t odd_seq;
	uint32_t even_seq;
	size_t i;

	if (shm == NULL || in == NULL)
		return;
	dst_w = (uint32_t *)(void *)shm;
	cur_seq = __atomic_load_n(&dst_w[0], __ATOMIC_RELAXED);
	odd_seq = ((cur_seq & 1u) != 0u) ? cur_seq : (cur_seq + 1u);
	even_seq = odd_seq + 1u;
	if (even_seq == 0u) {
		odd_seq = 1u;
		even_seq = 2u;
	}

	memcpy(&tmp, in, sizeof(tmp));
	tmp.seq = even_seq;
	tmp.magic = DIJUN_ALS_CWB_MAGIC;
	tmp.version = DIJUN_ALS_CWB_VERSION;
	tmp.reserved[0] = 0u;
	tmp.reserved[1] = 0u;
	tmp.reserved[2] = 0u;
	tmp.reserved[3] = 0u;
	tmp.crc32 = 0u;
	tmp.crc32 = dijun_als_cwb_compute_crc32(&tmp);
	src_w = (const uint32_t *)(const void *)&tmp;

	__atomic_store_n(&dst_w[0], odd_seq, __ATOMIC_RELEASE);
	/* ARM64 release fence (dmb ish): prevent subsequent relaxed payload stores
	 * from reordering before odd_seq on weakly-ordered AArch64 cores. */
	__atomic_thread_fence(__ATOMIC_RELEASE);
	for (i = 1u; i < 16u; i++)
		__atomic_store_n(&dst_w[i], src_w[i], __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&dst_w[0], even_seq, __ATOMIC_RELEASE);
}

/* Lockless atomic seqlock read with bounded retry & full CRC32 verification */
static inline int dijun_als_cwb_read_seqlock(const struct dijun_als_cwb_roi_v1 *shm,
	struct dijun_als_cwb_roi_v1 *out)
{
	const uint32_t *src_w;
	uint32_t tmp_w[16];
	struct dijun_als_cwb_roi_v1 tmp;
	int attempt;
	int last_err = -EAGAIN;

	if (shm == NULL || out == NULL)
		return -EINVAL;
	src_w = (const uint32_t *)(const void *)shm;

	for (attempt = 0; attempt < 4; attempt++) {
		uint32_t s1 = __atomic_load_n(&src_w[0], __ATOMIC_ACQUIRE);
		uint32_t s2;
		size_t i;

		if (s1 == 0u || (s1 & 1u) != 0u) {
			last_err = -EAGAIN;
			continue;
		}
		tmp_w[0] = s1;
		for (i = 1u; i < 16u; i++)
			tmp_w[i] = __atomic_load_n(&src_w[i], __ATOMIC_RELAXED);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		s2 = __atomic_load_n(&src_w[0], __ATOMIC_ACQUIRE);
		if (s1 != s2) {
			last_err = -EAGAIN;
			continue;
		}
		memcpy(&tmp, tmp_w, sizeof(tmp));
		if (!dijun_als_cwb_record_struct_valid(&tmp)) {
			/* Retry transient torn/CRC mismatch within bounded budget */
			last_err = -EBADMSG;
			continue;
		}
		*out = tmp;
		return 0;
	}
	return last_err;
}

/* Pure-integer PowPara = 2.2 linearization LUT: round((v/255)^2.2 * 65536), v in [0..255] */
static inline uint32_t dijun_als_roi_gamma22_q16(uint8_t v)
{
	static const uint32_t k_lut[256] = {
		    0u,     0u,     2u,     4u,     7u,    11u,    17u,    24u,
		   32u,    42u,    53u,    65u,    79u,    94u,   111u,   129u,
		  148u,   169u,   192u,   216u,   242u,   270u,   299u,   330u,
		  362u,   396u,   432u,   469u,   508u,   549u,   591u,   635u,
		  681u,   729u,   779u,   830u,   883u,   938u,   995u,  1053u,
		 1113u,  1175u,  1239u,  1305u,  1373u,  1443u,  1514u,  1587u,
		 1663u,  1740u,  1819u,  1900u,  1983u,  2068u,  2155u,  2243u,
		 2334u,  2427u,  2521u,  2618u,  2717u,  2817u,  2920u,  3024u,
		 3131u,  3240u,  3350u,  3463u,  3578u,  3695u,  3813u,  3934u,
		 4057u,  4182u,  4309u,  4438u,  4570u,  4703u,  4838u,  4976u,
		 5116u,  5257u,  5401u,  5547u,  5695u,  5845u,  5998u,  6152u,
		 6309u,  6468u,  6629u,  6792u,  6957u,  7124u,  7294u,  7466u,
		 7640u,  7816u,  7994u,  8175u,  8358u,  8543u,  8730u,  8919u,
		 9111u,  9305u,  9501u,  9699u,  9900u, 10103u, 10308u, 10515u,
		10724u, 10936u, 11150u, 11367u, 11585u, 11806u, 12029u, 12254u,
		12482u, 12712u, 12944u, 13179u, 13416u, 13655u, 13897u, 14140u,
		14386u, 14635u, 14886u, 15139u, 15394u, 15652u, 15912u, 16174u,
		16439u, 16706u, 16976u, 17247u, 17522u, 17798u, 18077u, 18358u,
		18642u, 18928u, 19216u, 19507u, 19800u, 20096u, 20394u, 20694u,
		20997u, 21302u, 21609u, 21919u, 22231u, 22546u, 22863u, 23183u,
		23505u, 23829u, 24156u, 24485u, 24817u, 25151u, 25488u, 25827u,
		26168u, 26512u, 26858u, 27207u, 27558u, 27912u, 28268u, 28627u,
		28988u, 29352u, 29718u, 30086u, 30457u, 30831u, 31207u, 31585u,
		31966u, 32350u, 32736u, 33124u, 33515u, 33908u, 34304u, 34703u,
		35104u, 35507u, 35913u, 36322u, 36733u, 37146u, 37563u, 37981u,
		38402u, 38826u, 39252u, 39681u, 40112u, 40546u, 40983u, 41422u,
		41863u, 42307u, 42754u, 43203u, 43655u, 44109u, 44566u, 45025u,
		45487u, 45952u, 46419u, 46889u, 47361u, 47836u, 48313u, 48794u,
		49276u, 49761u, 50249u, 50740u, 51233u, 51728u, 52227u, 52728u,
		53231u, 53737u, 54246u, 54757u, 55271u, 55788u, 56307u, 56829u,
		57353u, 57880u, 58410u, 58942u, 59477u, 60015u, 60555u, 61098u,
		61643u, 62191u, 62742u, 63296u, 63852u, 64411u, 64972u, 65536u
	};
	return k_lut[v];
}

static inline int dijun_als_roi_unpack_linear_px(uint32_t drm_fmt, const uint8_t *px,
	uint8_t *out_r, uint8_t *out_g, uint8_t *out_b)
{
	uint32_t word;

	switch (drm_fmt) {
	case DRM_FORMAT_ABGR8888:
	case DRM_FORMAT_XBGR8888:
		*out_r = px[0];
		*out_g = px[1];
		*out_b = px[2];
		return 0;
	case DRM_FORMAT_ARGB8888:
	case DRM_FORMAT_XRGB8888:
		*out_b = px[0];
		*out_g = px[1];
		*out_r = px[2];
		return 0;
	case DRM_FORMAT_RGBA8888:
	case DRM_FORMAT_RGBX8888:
		*out_b = px[1];
		*out_g = px[2];
		*out_r = px[3];
		return 0;
	case DRM_FORMAT_BGRA8888:
	case DRM_FORMAT_BGRX8888:
		*out_r = px[1];
		*out_g = px[2];
		*out_b = px[3];
		return 0;
	case DRM_FORMAT_ABGR2101010:
	case DRM_FORMAT_XBGR2101010:
		memcpy(&word, px, sizeof(word));
		*out_r = (uint8_t)((word & 0x3FFu) >> 2);
		*out_g = (uint8_t)(((word >> 10) & 0x3FFu) >> 2);
		*out_b = (uint8_t)(((word >> 20) & 0x3FFu) >> 2);
		return 0;
	case DRM_FORMAT_ARGB2101010:
	case DRM_FORMAT_XRGB2101010:
		memcpy(&word, px, sizeof(word));
		*out_b = (uint8_t)((word & 0x3FFu) >> 2);
		*out_g = (uint8_t)(((word >> 10) & 0x3FFu) >> 2);
		*out_r = (uint8_t)(((word >> 20) & 0x3FFu) >> 2);
		return 0;
	default:
		return -ENOTSUP;
	}
}

static inline int dijun_als_roi_format_is_linear_rgb4(uint32_t drm_fmt)
{
	uint8_t r, g, b;
	const uint8_t z[4] = { 0u, 0u, 0u, 0u };
	return dijun_als_roi_unpack_linear_px(drm_fmt, z, &r, &g, &b) == 0 ? 1 : 0;
}

/* Sample circular ROI around (cx, cy) with radius_px from CPU-mapped linear 4-Bpp buffer.
 * map_base_row is the first row covered by map_ptr (allows bounded partial mmap of ROI band). */
static inline int dijun_als_roi_sample_linear_rgb(const uint8_t *map_ptr, size_t map_bytes,
	uint32_t map_base_row, uint32_t drm_fmt, uint32_t width, uint32_t height,
	uint32_t stride, uint32_t cx, uint32_t cy, uint32_t radius_px,
	struct dijun_als_roi_rgb_sample *out)
{
	uint32_t y0, y1, x0, x1;
	uint32_t y, x;
	uint32_t step;
	uint64_t r2;
	uint64_t sum_r = 0ULL;
	uint64_t sum_g = 0ULL;
	uint64_t sum_b = 0ULL;
	uint32_t cnt = 0u;

	if (map_ptr == NULL || out == NULL || width == 0u || height == 0u)
		return -EINVAL;
	if (!dijun_als_roi_format_is_linear_rgb4(drm_fmt))
		return -ENOTSUP;
	if (stride < width * 4u || stride > 65536u)
		return -EINVAL;
	if (radius_px < DIJUN_ALS_CWB_RADIUS_MIN)
		radius_px = DIJUN_ALS_CWB_RADIUS_MIN;
	if (radius_px > DIJUN_ALS_CWB_RADIUS_MAX)
		radius_px = DIJUN_ALS_CWB_RADIUS_MAX;
	if (cx >= width || cy >= height)
		return -ERANGE;

	x0 = (cx > radius_px) ? (cx - radius_px) : 0u;
	x1 = (cx + radius_px < width) ? (cx + radius_px) : (width - 1u);
	y0 = (cy > radius_px) ? (cy - radius_px) : 0u;
	y1 = (cy + radius_px < height) ? (cy + radius_px) : (height - 1u);
	if (y0 < map_base_row)
		return -ERANGE;
	{
		uint64_t need_bytes = (uint64_t)(y1 - map_base_row) * (uint64_t)stride +
			((uint64_t)x1 + 1ULL) * 4ULL;
		if (need_bytes > (uint64_t)map_bytes)
			return -ERANGE;
	}

	step = (radius_px >= 16u) ? 2u : 1u;
	r2 = (uint64_t)radius_px * (uint64_t)radius_px;

	for (y = y0; y <= y1; y += step) {
		const uint8_t *row = map_ptr + (size_t)(y - map_base_row) * (size_t)stride;
		int64_t dy = (int64_t)y - (int64_t)cy;
		uint64_t dy2 = (uint64_t)(dy * dy);

		for (x = x0; x <= x1; x += step) {
			int64_t dx = (int64_t)x - (int64_t)cx;
			uint8_t r8 = 0u, g8 = 0u, b8 = 0u;

			if ((uint64_t)(dx * dx) + dy2 > r2)
				continue;
			(void)dijun_als_roi_unpack_linear_px(drm_fmt, row + (size_t)x * 4u, &r8, &g8, &b8);
			sum_r += (uint64_t)dijun_als_roi_gamma22_q16(r8);
			sum_g += (uint64_t)dijun_als_roi_gamma22_q16(g8);
			sum_b += (uint64_t)dijun_als_roi_gamma22_q16(b8);
			cnt++;
		}
	}
	if (cnt == 0u)
		return -ENODATA;

	memset(out, 0, sizeof(*out));
	out->lin_r_q16 = (uint32_t)((sum_r + (cnt / 2u)) / cnt);
	out->lin_g_q16 = (uint32_t)((sum_g + (cnt / 2u)) / cnt);
	out->lin_b_q16 = (uint32_t)((sum_b + (cnt / 2u)) / cnt);
	if (out->lin_r_q16 > DIJUN_ALS_CWB_Q16_ONE)
		out->lin_r_q16 = DIJUN_ALS_CWB_Q16_ONE;
	if (out->lin_g_q16 > DIJUN_ALS_CWB_Q16_ONE)
		out->lin_g_q16 = DIJUN_ALS_CWB_Q16_ONE;
	if (out->lin_b_q16 > DIJUN_ALS_CWB_Q16_ONE)
		out->lin_b_q16 = DIJUN_ALS_CWB_Q16_ONE;
	out->sample_count = cnt;
	out->source_flag = DIJUN_ALS_CWB_FLAG_SRC_LINEAR;

	/* Optional coarse 16x16 full-frame APL estimate when full frame is mapped */
	if (map_base_row == 0u &&
	    (uint64_t)height * (uint64_t)stride <= (uint64_t)map_bytes) {
		uint64_t apl_sum = 0ULL;
		uint32_t apl_cnt = 0u;
		uint32_t gy, gx;

		for (gy = 0u; gy < 16u; gy++) {
			uint32_t sy = (uint32_t)(((uint64_t)gy * (uint64_t)height + (uint64_t)height / 2ULL) / 16ULL);
			const uint8_t *row;

			if (sy >= height)
				sy = height - 1u;
			row = map_ptr + (size_t)sy * (size_t)stride;
			for (gx = 0u; gx < 16u; gx++) {
				uint32_t sx = (uint32_t)(((uint64_t)gx * (uint64_t)width + (uint64_t)width / 2ULL) / 16ULL);
				uint8_t r8 = 0u, g8 = 0u, b8 = 0u;
				uint32_t lr, lg, lb;

				if (sx >= width)
					sx = width - 1u;
				(void)dijun_als_roi_unpack_linear_px(drm_fmt, row + (size_t)sx * 4u, &r8, &g8, &b8);
				lr = dijun_als_roi_gamma22_q16(r8);
				lg = dijun_als_roi_gamma22_q16(g8);
				lb = dijun_als_roi_gamma22_q16(b8);
				/* BT.709 luminance in integer weights (sum 10000): 2126*R + 7152*G + 722*B */
				apl_sum += ((uint64_t)lr * 2126ULL + (uint64_t)lg * 7152ULL +
					    (uint64_t)lb * 722ULL + 5000ULL) / 10000ULL;
				apl_cnt++;
			}
		}
		if (apl_cnt > 0u) {
			uint32_t apl = (uint32_t)((apl_sum + (apl_cnt / 2u)) / apl_cnt);
			out->apl_q16 = apl > DIJUN_ALS_CWB_Q16_ONE ? DIJUN_ALS_CWB_Q16_ONE : apl;
		}
	}
	return 0;
}

/* Bounded read-only mmap sampling of a linear RGB dmabuf/memfd (Fail-Closed on AFBC/unmappable) */
static inline int dijun_als_roi_sample_dmabuf_fd(int dmabuf_fd, uint64_t modifier,
	uint32_t drm_fmt, uint32_t width, uint32_t height, uint32_t stride,
	uint32_t cx, uint32_t cy, uint32_t radius_px,
	struct dijun_als_roi_rgb_sample *out)
{
	struct stat st;
	uint32_t y0, y1;
	uint64_t start_off;
	uint64_t aligned_off;
	uint64_t end_off;
	size_t map_len;
	void *mapped;
	uint64_t sync_flags;
	int synced = 0;
	int rc;

	if (dmabuf_fd < 0 || out == NULL || width == 0u || height == 0u)
		return -EINVAL;
	if (modifier != DRM_FORMAT_MOD_LINEAR)
		return -ENOTSUP; /* AFBC/compressed cannot be read on CPU; Fail-Closed */
	if (!dijun_als_roi_format_is_linear_rgb4(drm_fmt))
		return -ENOTSUP;
	if (stride < width * 4u || stride > 65536u)
		return -EINVAL;
	if (radius_px < DIJUN_ALS_CWB_RADIUS_MIN)
		radius_px = DIJUN_ALS_CWB_RADIUS_MIN;
	if (radius_px > DIJUN_ALS_CWB_RADIUS_MAX)
		radius_px = DIJUN_ALS_CWB_RADIUS_MAX;
	if (cx >= width || cy >= height)
		return -ERANGE;

	y0 = (cy > radius_px) ? (cy - radius_px) : 0u;
	y1 = (cy + radius_px < height) ? (cy + radius_px) : (height - 1u);
	start_off = (uint64_t)y0 * (uint64_t)stride;
	end_off = ((uint64_t)y1 + 1ULL) * (uint64_t)stride;
	aligned_off = start_off & ~(uint64_t)4095ULL;
	map_len = (size_t)(end_off - aligned_off);
	if (map_len == 0u || map_len > (64u * 1024u * 1024u))
		return -EINVAL;

	if (fstat(dmabuf_fd, &st) == 0 && st.st_size > 0 && (uint64_t)st.st_size < end_off)
		return -ERANGE;

	sync_flags = DIJUN_ALS_CWB_DMABUF_SYNC_START | DIJUN_ALS_CWB_DMABUF_SYNC_READ;
	if (ioctl(dmabuf_fd, DIJUN_ALS_CWB_DMABUF_SYNC_IOCTL, &sync_flags) == 0)
		synced = 1;

	mapped = mmap(NULL, map_len, PROT_READ, MAP_SHARED, dmabuf_fd, (off_t)aligned_off);
	if (mapped == MAP_FAILED) {
		if (synced) {
			sync_flags = DIJUN_ALS_CWB_DMABUF_SYNC_END | DIJUN_ALS_CWB_DMABUF_SYNC_READ;
			(void)ioctl(dmabuf_fd, DIJUN_ALS_CWB_DMABUF_SYNC_IOCTL, &sync_flags);
		}
		return -(errno != 0 ? errno : EIO);
	}

	{
		size_t delta = (size_t)(start_off - aligned_off);
		rc = dijun_als_roi_sample_linear_rgb(
			(const uint8_t *)mapped + delta, map_len - delta,
			y0, drm_fmt, width, height, stride, cx, cy, radius_px, out);
	}
	(void)munmap(mapped, map_len);

	if (synced) {
		sync_flags = DIJUN_ALS_CWB_DMABUF_SYNC_END | DIJUN_ALS_CWB_DMABUF_SYNC_READ;
		(void)ioctl(dmabuf_fd, DIJUN_ALS_CWB_DMABUF_SYNC_IOCTL, &sync_flags);
	}
	return rc;
}

static inline void dijun_als_roi_producer_init(struct dijun_als_roi_producer *p)
{
	if (p == NULL)
		return;
	memset(p, 0, sizeof(*p));
	p->center_x = DIJUN_ALS_CWB_CENTER_X_DEFAULT;
	p->center_y = DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
	p->radius_px = DIJUN_ALS_CWB_RADIUS_DEFAULT;
}

static inline const char *dijun_als_roi_resolve_shm_path(const struct dijun_als_roi_producer *p)
{
	const char *env;

	if (p != NULL && p->shm_path_override[0] == '/')
		return p->shm_path_override;
	env = getenv(DIJUN_ALS_CWB_ROI_ENV_PATH);
	if (env != NULL && env[0] == '/' && strstr(env, "..") == NULL)
		return env;
	return DIJUN_ALS_CWB_ROI_PATH;
}

static inline int dijun_als_roi_parse_conf_file(const char *path, uint8_t *out_enable,
	uint16_t *io_cx, uint16_t *io_cy, uint16_t *io_radius)
{
	char buf[512];
	struct stat st;
	ssize_t n;
	int fd;
	char *line;

	if (path == NULL || path[0] != '/')
		return -EINVAL;
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -(errno != 0 ? errno : ENOENT);
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 511) {
		(void)close(fd);
		return -EINVAL;
	}
	n = read(fd, buf, sizeof(buf) - 1u);
	(void)close(fd);
	if (n <= 0)
		return -EIO;
	buf[(size_t)n] = '\0';

	line = buf;
	while (*line != '\0') {
		char *eol = strchr(line, '\n');
		if (eol != NULL)
			*eol++ = '\0';
		while (*line == ' ' || *line == '\t' || *line == '\r')
			line++;
		if (*line != '\0' && *line != '#') {
			if (strncmp(line, "enable=", 7u) == 0 && out_enable != NULL) {
				*out_enable = (line[7] == '1') ? 1u : 0u;
			} else if (strncmp(line, "center_x=", 9u) == 0 && io_cx != NULL) {
				unsigned long v = strtoul(line + 9, NULL, 10);
				if (v > 0ul && v < 4096ul)
					*io_cx = (uint16_t)v;
			} else if (strncmp(line, "center_y=", 9u) == 0 && io_cy != NULL) {
				unsigned long v = strtoul(line + 9, NULL, 10);
				if (v > 0ul && v < 8192ul)
					*io_cy = (uint16_t)v;
			} else if (strncmp(line, "radius_px=", 10u) == 0 && io_radius != NULL) {
				unsigned long v = strtoul(line + 10, NULL, 10);
				if (v >= DIJUN_ALS_CWB_RADIUS_MIN && v <= DIJUN_ALS_CWB_RADIUS_MAX)
					*io_radius = (uint16_t)v;
			}
		}
		if (eol == NULL)
			break;
		line = eol;
	}
	return 0;
}

static inline int dijun_als_roi_is_enabled(struct dijun_als_roi_producer *p, uint64_t now_ns)
{
	const char *env;

	if (p == NULL)
		return 0;
	if (p->enabled_override_set)
		return p->enabled_override_val != 0u ? 1 : 0;
	env = getenv(DIJUN_ALS_CWB_ROI_ENV_ENABLE);
	if (env != NULL && env[0] != '\0')
		return (env[0] == '1' && env[1] == '\0') ? 1 : 0;
	if (p->last_conf_poll_ns == 0ULL ||
	    (now_ns >= p->last_conf_poll_ns &&
	     (now_ns - p->last_conf_poll_ns) >= DIJUN_ALS_CWB_RETRY_COOLDOWN_NS)) {
		uint8_t en = 0u;
		uint16_t cx = DIJUN_ALS_CWB_CENTER_X_DEFAULT;
		uint16_t cy = DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
		uint16_t rad = DIJUN_ALS_CWB_RADIUS_DEFAULT;

		p->last_conf_poll_ns = now_ns > 0ULL ? now_ns : 1ULL;
		if (p->conf_path_override[0] == '/') {
			(void)dijun_als_roi_parse_conf_file(p->conf_path_override, &en, &cx, &cy, &rad);
		} else if (dijun_als_roi_parse_conf_file(DIJUN_ALS_CWB_ROI_CONF_PATH, &en, &cx, &cy, &rad) != 0) {
			(void)dijun_als_roi_parse_conf_file(DIJUN_ALS_CWB_ROI_RO_CONF_PATH, &en, &cx, &cy, &rad);
		}
		p->conf_enabled = en;
		p->center_x = cx;
		p->center_y = cy;
		p->radius_px = rad;
	}
	return p->conf_enabled != 0u ? 1 : 0;
}

static inline struct dijun_als_cwb_roi_v1 *dijun_als_roi_ensure_mapped(
	struct dijun_als_roi_producer *p, uint64_t now_ns)
{
	const char *path;
	struct stat st;
	void *mapped;
	int fd;

	if (p == NULL)
		return NULL;
	if (p->shm_page != NULL)
		return p->shm_page;
	if (p->last_open_try_ns != 0ULL && now_ns >= p->last_open_try_ns &&
	    (now_ns - p->last_open_try_ns) < DIJUN_ALS_CWB_RETRY_COOLDOWN_NS)
		return NULL;
	p->last_open_try_ns = now_ns > 0ULL ? now_ns : 1ULL;

	path = dijun_als_roi_resolve_shm_path(p);
	if (path == NULL || path[0] != '/')
		return NULL;
	/* Zero chmod/fchmod: create with 0644 mode so Sidecar dijun_sensor_bridge can
	 * read/mmap PROT_READ across mount namespaces; strictly O_NOFOLLOW + S_ISREG. */
	fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) {
		p->open_error_count++;
		return NULL;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		(void)close(fd);
		p->open_error_count++;
		return NULL;
	}
	if ((uint64_t)st.st_size != (uint64_t)DIJUN_ALS_CWB_PAGE_BYTES) {
		if (ftruncate(fd, (off_t)DIJUN_ALS_CWB_PAGE_BYTES) != 0) {
			(void)close(fd);
			p->open_error_count++;
			return NULL;
		}
	}
	mapped = mmap(NULL, DIJUN_ALS_CWB_PAGE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	(void)close(fd);
	if (mapped == MAP_FAILED) {
		p->open_error_count++;
		return NULL;
	}
	p->shm_page = (struct dijun_als_cwb_roi_v1 *)mapped;
	return p->shm_page;
}

static inline void dijun_als_roi_invalidate(struct dijun_als_roi_producer *p, uint64_t now_ns)
{
	struct dijun_als_cwb_roi_v1 rec;

	if (p == NULL || p->shm_page == NULL) {
		if (p != NULL)
			p->last_valid = 0u;
		return;
	}
	memset(&rec, 0, sizeof(rec));
	rec.flags = 0u; /* Clear DIJUN_ALS_CWB_FLAG_VALID */
	rec.center_x = p->center_x ? p->center_x : DIJUN_ALS_CWB_CENTER_X_DEFAULT;
	rec.center_y = p->center_y ? p->center_y : DIJUN_ALS_CWB_CENTER_Y_DEFAULT;
	rec.radius_px = p->radius_px ? p->radius_px : DIJUN_ALS_CWB_RADIUS_DEFAULT;
	rec.mono_ts_ns = now_ns;
	dijun_als_cwb_write_seqlock(p->shm_page, &rec);
	p->last_valid = 0u;
	p->invalidate_count++;
}

static inline void dijun_als_roi_producer_fini(struct dijun_als_roi_producer *p, uint64_t now_ns)
{
	if (p == NULL)
		return;
	if (p->shm_page != NULL) {
		dijun_als_roi_invalidate(p, now_ns);
		(void)munmap(p->shm_page, DIJUN_ALS_CWB_PAGE_BYTES);
		p->shm_page = NULL;
	}
	p->last_valid = 0u;
	p->last_sample_ns = 0ULL;
	p->last_open_try_ns = 0ULL;
}

/* Rate-limited, non-blocking producer entry point called after commit succeeds */
static inline int dijun_als_roi_producer_on_frame(struct dijun_als_roi_producer *p,
	uint64_t now_ns, int screen_on_normal, int hdr_active, int high_load,
	uint32_t dbv_raw, int dmabuf_fd, uint64_t modifier, uint32_t drm_fmt,
	uint32_t width, uint32_t height, uint32_t stride)
{
	struct dijun_als_cwb_roi_v1 *page;
	struct dijun_als_roi_rgb_sample smp;
	struct dijun_als_cwb_roi_v1 rec;
	int rc;

	if (p == NULL)
		return -EINVAL;
	if (!dijun_als_roi_is_enabled(p, now_ns)) {
		if (p->last_valid)
			dijun_als_roi_invalidate(p, now_ns);
		return 0;
	}
	if (!screen_on_normal || hdr_active || high_load) {
		if (p->last_valid || p->shm_page != NULL)
			dijun_als_roi_invalidate(p, now_ns);
		return 0;
	}
	if (p->last_sample_ns != 0ULL && now_ns >= p->last_sample_ns &&
	    (now_ns - p->last_sample_ns) < DIJUN_ALS_CWB_MIN_INTERVAL_NS) {
		p->rate_skip_count++;
		return 0;
	}

	page = dijun_als_roi_ensure_mapped(p, now_ns);
	if (page == NULL)
		return -ENOENT;

	p->last_sample_ns = now_ns > 0ULL ? now_ns : 1ULL;
	memset(&smp, 0, sizeof(smp));
	rc = dijun_als_roi_sample_dmabuf_fd(dmabuf_fd, modifier, drm_fmt, width, height, stride,
		p->center_x, p->center_y, p->radius_px, &smp);
	if (rc != 0 && p->wb_cb != NULL) {
		rc = p->wb_cb(p->wb_user, p->center_x, p->center_y, p->radius_px, &smp);
		if (rc == 0) {
			smp.source_flag = DIJUN_ALS_CWB_FLAG_SRC_WB;
			p->wb_fallback_count++;
		}
	}
	if (rc != 0) {
		/* Fail-Closed: AFBC/unreadable frame clears VALID without blocking commit */
		p->afbc_failclosed_count++;
		dijun_als_roi_invalidate(p, now_ns);
		return rc;
	}

	memset(&rec, 0, sizeof(rec));
	rec.flags = (uint16_t)(DIJUN_ALS_CWB_FLAG_VALID | smp.source_flag);
	rec.center_x = p->center_x;
	rec.center_y = p->center_y;
	rec.radius_px = p->radius_px;
	rec.dbv_raw = (uint16_t)(dbv_raw > DIJUN_ALS_CWB_DBV_MAX ? DIJUN_ALS_CWB_DBV_MAX : dbv_raw);
	rec.mono_ts_ns = now_ns;
	rec.lin_r_q16 = smp.lin_r_q16;
	rec.lin_g_q16 = smp.lin_g_q16;
	rec.lin_b_q16 = smp.lin_b_q16;
	rec.apl_q16 = smp.apl_q16;
	dijun_als_cwb_write_seqlock(page, &rec);
	p->last_valid = 1u;
	p->publish_count++;
	return 0;
}

/* Standalone compilation unit anchor exported from dijun_als_roi.c */
const char *dijun_als_roi_module_tag(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_ALS_CWB_ROI_H */
