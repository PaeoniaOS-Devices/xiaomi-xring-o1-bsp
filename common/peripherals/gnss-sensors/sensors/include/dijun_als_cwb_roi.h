/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_als_cwb_roi.h - Consumer-side 64-byte seqlock ABI & leakage calculator
 * for (821, 230) under-display TCS3720 OLED self-leakage subtraction.
 *
 * Byte-identical wire contract with bsp/display-vdi/src/composer_vdi/dijun_als_cwb_roi.h:
 *   - Shared memory page: /data/vendor/dijun/als_cwb_roi.bin (dijun_sidecar_data_file, 0644)
 *   - 64-byte struct dijun_als_cwb_roi_v1, even/odd seqlock + IEEE 802.3 CRC32
 *   - Stale timeout: 500 ms -> Fail-Closed fallback to full-white als_dbv_floor_lut.conf
 *   - Anti-positive-feedback lower clamp: leak_c >= 0.15 * floor_white(dbv)
 */
#ifndef DIJUN_SENSORS_ALS_CWB_ROI_H
#define DIJUN_SENSORS_ALS_CWB_ROI_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_ALS_CWB_MAGIC            0x43574231u /* 'CWB1' */
#define DIJUN_ALS_CWB_VERSION          1u
#define DIJUN_ALS_CWB_FLAG_VALID       (1u << 0)
#define DIJUN_ALS_CWB_FLAG_SRC_LINEAR  (1u << 1)
#define DIJUN_ALS_CWB_FLAG_SRC_WB      (1u << 2)

#define DIJUN_ALS_CWB_ROI_PATH         "/data/vendor/dijun/als_cwb_roi.bin"
#define DIJUN_ALS_CWB_ROI_ENV_PATH     "DIJUN_ALS_CWB_ROI_PATH"
#define DIJUN_ALS_CWB_DBV_MAX          16383u
#define DIJUN_ALS_CWB_Q16_ONE          65536u
#define DIJUN_ALS_CWB_STALE_TIMEOUT_NS 500000000LL /* 500 ms */
#define DIJUN_ALS_CWB_MIN_LEAK_FRAC    0.15f

struct dijun_als_cwb_roi_v1 {
	uint32_t seq;          /* offset 0: even=stable, odd=writing */
	uint32_t magic;        /* offset 4: DIJUN_ALS_CWB_MAGIC */
	uint16_t version;      /* offset 8: DIJUN_ALS_CWB_VERSION (1) */
	uint16_t flags;        /* offset 10: bit0=VALID */
	uint16_t center_x;     /* offset 12: 821 */
	uint16_t center_y;     /* offset 14: 230 */
	uint16_t radius_px;    /* offset 16: 30 */
	uint16_t dbv_raw;      /* offset 18: 0..16383 */
	uint32_t crc32;        /* offset 20: IEEE 802.3 CRC32 (crc32 field zeroed) */
	uint64_t mono_ts_ns;   /* offset 24: CLOCK_MONOTONIC ns (8B aligned) */
	uint32_t lin_r_q16;    /* offset 32: [0..65536] */
	uint32_t lin_g_q16;    /* offset 36: [0..65536] */
	uint32_t lin_b_q16;    /* offset 40: [0..65536] */
	uint32_t apl_q16;      /* offset 44: [0..65536] (0=unknown) */
	uint32_t reserved[4];  /* offset 48..63: must be 0 */
};

#if defined(__cplusplus)
static_assert(sizeof(struct dijun_als_cwb_roi_v1) == 64u, "dijun_als_cwb_roi_v1 must be 64B");
static_assert(offsetof(struct dijun_als_cwb_roi_v1, mono_ts_ns) == 24u, "mono_ts_ns must be 8B aligned");
#else
_Static_assert(sizeof(struct dijun_als_cwb_roi_v1) == 64u, "dijun_als_cwb_roi_v1 must be 64B");
_Static_assert(offsetof(struct dijun_als_cwb_roi_v1, mono_ts_ns) == 24u, "mono_ts_ns must be 8B aligned");
#endif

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

/* Compute RGB-weighted OLED leakage fraction in [0.15, 1.0].
 * leak_c = r * data_r(dbv) + g * data_g(dbv) + b * data_b(dbv),
 * where data_r/g/b partition floor_white(dbv) with weights (0.2126, 0.7152, 0.0722).
 * Hard lower floor 0.15 * floor_white(dbv) prevents positive-feedback runaway. */
static inline float dijun_als_cwb_compute_leak_fraction(const struct dijun_als_cwb_roi_v1 *rec)
{
	float r;
	float g;
	float b;
	float frac;

	if (rec == NULL)
		return 1.0f;
	r = (float)rec->lin_r_q16 / 65536.0f;
	g = (float)rec->lin_g_q16 / 65536.0f;
	b = (float)rec->lin_b_q16 / 65536.0f;
	frac = r * 0.2126f + g * 0.7152f + b * 0.0722f;
	if (!(frac >= DIJUN_ALS_CWB_MIN_LEAK_FRAC))
		return DIJUN_ALS_CWB_MIN_LEAK_FRAC;
	if (frac > 1.0f)
		return 1.0f;
	return frac;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SENSORS_ALS_CWB_ROI_H */
