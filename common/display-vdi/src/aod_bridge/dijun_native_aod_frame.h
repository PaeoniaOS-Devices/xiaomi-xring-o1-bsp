/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P10-W3: Shared Native Huawei AOD (Route A) frame and live-status wire format
 * between libdijun_aod_bridge.z.so (inside aod_service) and composer_vdi.
 *
 * Invariants (immutable hardware redlines on dijun / XRING O1 / o2s LTPO):
 *   - Panel canvas: 1440 x 3200 XRGB8888 (stride = 5760 B, 18,432,000 B payload)
 *   - Goodix 3D ultrasonic fingerprint physical center: (720, 2502) (y = 782/1000)
 *   - Fingerprint radius: 92 px guide ring, radius 24 px center core forced 0x00000000
 *   - oled_hbm_spot == 0 (strictly zero optical HBM white spot)
 *   - Atomic publish via O_CREAT|O_EXCL|O_NOFOLLOW + fsync + rename (zero fchmod)
 */
#ifndef DIJUN_NATIVE_AOD_FRAME_H
#define DIJUN_NATIVE_AOD_FRAME_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NATIVE_AOD_MAGIC           0x444F414Eu /* 'NAOD' */
#define DIJUN_NATIVE_AOD_VERSION         1u
#define DIJUN_NATIVE_AOD_STATUS_MAGIC    0x534F414Eu /* 'NAOS' */
#define DIJUN_NATIVE_AOD_STATUS_VERSION  1u

#define DIJUN_NATIVE_AOD_WIDTH           1440u
#define DIJUN_NATIVE_AOD_HEIGHT          3200u
#define DIJUN_NATIVE_AOD_STRIDE_BYTES    (DIJUN_NATIVE_AOD_WIDTH * 4u)
#define DIJUN_NATIVE_AOD_PIXEL_COUNT     (DIJUN_NATIVE_AOD_WIDTH * DIJUN_NATIVE_AOD_HEIGHT)
#define DIJUN_NATIVE_AOD_PIXEL_BYTES     (DIJUN_NATIVE_AOD_PIXEL_COUNT * 4u)

#define DIJUN_NATIVE_AOD_FP_CX           720
#define DIJUN_NATIVE_AOD_FP_CY           2502
#define DIJUN_NATIVE_AOD_FP_Y_THOUSANDTH 782u
#define DIJUN_NATIVE_AOD_FP_RING_RADIUS  92
#define DIJUN_NATIVE_AOD_FP_CORE_RADIUS  24
#define DIJUN_NATIVE_AOD_OLED_HBM_SPOT   0u

/*
 * OLED OPR upper bounds (parts per million, luminance-weighted):
 *   - STRICT: 8000 ppm (0.8%, matches synthetic pure-black clock)
 *   - DEFAULT_MAX: 80000 ppm (8.0%, safe ceiling for full-color native Huawei AOD)
 *   - HARD_CEILING: 150000 ppm (15.0%, absolute panel safety cap)
 */
#define DIJUN_NATIVE_AOD_OPR_STRICT_PPM  8000u
#define DIJUN_NATIVE_AOD_OPR_MAX_PPM     80000u
#define DIJUN_NATIVE_AOD_OPR_HARD_PPM    150000u
/* Raw pre-dim OPR ceiling for safe full-screen wallpaper AOD auto-dimming (45.0%).
 * Frames in (max_opr, 450000] ppm (e.g. .130 themeType=4 full-screen AOD ~14.7%)
 * are proportionally dimmed down to <= max_opr before publish; frames > 450000 ppm
 * (e.g. malicious full-white screen) are strictly rejected with -E2BIG. */
#define DIJUN_NATIVE_AOD_OPR_AUTODIM_RAW_MAX_PPM 450000u

/* Default stale timeout for native_aod_frame.bin when monotonic clock is active (5 min) */
#define DIJUN_NATIVE_AOD_MAX_AGE_NS      (300ull * 1000000000ull)

#define DIJUN_NATIVE_AOD_FRAME_PATH      "/data/vendor/display/native_aod_frame.bin"
#define DIJUN_NATIVE_AOD_STATUS_PATH     "/data/vendor/display/native_aod_status.bin"
#define DIJUN_NATIVE_AOD_FRAME_ENV       "DIJUN_NATIVE_AOD_FRAME_PATH"
#define DIJUN_NATIVE_AOD_STATUS_ENV      "DIJUN_NATIVE_AOD_STATUS_PATH"
#define DIJUN_NATIVE_AOD_OPR_MAX_ENV     "DIJUN_NATIVE_AOD_MAX_OPR_PPM"
#define DIJUN_NATIVE_AOD_AUTODIM_ENV     "DIJUN_NATIVE_AOD_AUTO_DIM"

#define DIJUN_NATIVE_AOD_FLAG_PAUSED      (1u << 0)
#define DIJUN_NATIVE_AOD_FLAG_FP_CLAMPED  (1u << 1)
#define DIJUN_NATIVE_AOD_FLAG_RESUME      (1u << 2)
#define DIJUN_NATIVE_AOD_FLAG_INPLACE     (1u << 3)
#define DIJUN_NATIVE_AOD_FLAG_AUTO_DIMMED (1u << 4)

struct dijun_native_aod_file_hdr {
	uint32_t magic;             /* DIJUN_NATIVE_AOD_MAGIC */
	uint32_t version;           /* DIJUN_NATIVE_AOD_VERSION */
	uint32_t width;             /* 1440 */
	uint32_t height;            /* 3200 */
	uint32_t stride_bytes;      /* 5760 (width * 4) */
	uint32_t frame_seq;         /* Monotonic frame sequence */
	uint32_t pixel_crc32;       /* IEEE 802.3 CRC32 over pixel payload */
	uint32_t header_crc32;      /* IEEE 802.3 CRC32 over header with this field = 0 */
	uint64_t timestamp_ns;      /* CLOCK_MONOTONIC publish timestamp */
	uint32_t lit_pixels;        /* Count of non-zero RGB pixels */
	uint32_t opr_ppm;           /* Luminance-weighted OPR in ppm */
	uint32_t flags;             /* DIJUN_NATIVE_AOD_FLAG_* */
	uint32_t aod_type;          /* Last aod_type from Start/Resume/EndUpdate */
	uint32_t color_mode;        /* Last aodColorMode from SetDisplayParam */
	uint32_t fp_core_radius_px; /* Must be >= DIJUN_NATIVE_AOD_FP_CORE_RADIUS (24) */
};

struct dijun_native_aod_status_snap {
	uint32_t magic;             /* DIJUN_NATIVE_AOD_STATUS_MAGIC */
	uint32_t version;           /* DIJUN_NATIVE_AOD_STATUS_VERSION */
	uint32_t show_status;       /* 1 = DOZE / DOZE_SUSPEND active, 0 = inactive */
	uint32_t doze_bl_mode;      /* 0 = NORMAL, 1 = HBM, 2 = LBM */
	int32_t  clock_dx;          /* Even-aligned Lissajous X offset [-16..+16] */
	int32_t  clock_dy;          /* Even-aligned Lissajous Y offset [-16..+16] */
	uint32_t shift_step;        /* Current anti-burn-in step */
	uint32_t latched_seq;       /* Last latched native frame_seq */
	uint32_t opr_ppm;           /* Last latched OPR ppm */
	uint32_t power_mode;        /* DPU power mode enum */
	uint64_t timestamp_ns;      /* CLOCK_MONOTONIC update timestamp */
	uint32_t crc32;             /* IEEE 802.3 CRC32 over [0..47] + [52..63] with crc32=0 */
	uint32_t reserved[3];
};

#ifdef __cplusplus
#define DIJUN_NAOD_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define DIJUN_NAOD_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

DIJUN_NAOD_STATIC_ASSERT(sizeof(struct dijun_native_aod_file_hdr) == 64u,
	"dijun_native_aod_file_hdr must be 64 bytes");
DIJUN_NAOD_STATIC_ASSERT(sizeof(struct dijun_native_aod_status_snap) == 64u,
	"dijun_native_aod_status_snap must be 64 bytes");

#undef DIJUN_NAOD_STATIC_ASSERT

#define DIJUN_NATIVE_AOD_FILE_BYTES \
	((uint64_t)sizeof(struct dijun_native_aod_file_hdr) + (uint64_t)DIJUN_NATIVE_AOD_PIXEL_BYTES)

/*
 * Fast nibble-table IEEE 802.3 CRC32 (poly 0xEDB88320 reflected).
 * Zero global mutable state, header-only, identical on ARM64 and x86_64.
 */
static inline uint32_t dijun_native_aod_crc32_update(uint32_t crc, const void *data, size_t len)
{
	static const uint32_t k_tbl[16] = {
		0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu,
		0x76DC4190u, 0x6B6B51F4u, 0x4DB26158u, 0x5005713Cu,
		0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
		0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu
	};
	const uint8_t *p = (const uint8_t *)data;
	uint32_t c = crc ^ 0xFFFFFFFFu;
	size_t i;

	if (p == NULL)
		return crc;
	for (i = 0u; i < len; i++) {
		uint8_t b = p[i];
		c = k_tbl[(c ^ (uint32_t)b) & 0x0Fu] ^ (c >> 4);
		c = k_tbl[(c ^ ((uint32_t)b >> 4)) & 0x0Fu] ^ (c >> 4);
	}
	return c ^ 0xFFFFFFFFu;
}

static inline uint32_t dijun_native_aod_hdr_crc32(const struct dijun_native_aod_file_hdr *hdr)
{
	struct dijun_native_aod_file_hdr tmp;

	if (hdr == NULL)
		return 0u;
	tmp = *hdr;
	tmp.header_crc32 = 0u;
	return dijun_native_aod_crc32_update(0u, &tmp, sizeof(tmp));
}

static inline uint32_t dijun_native_aod_status_crc32(const struct dijun_native_aod_status_snap *st)
{
	struct dijun_native_aod_status_snap tmp;

	if (st == NULL)
		return 0u;
	tmp = *st;
	tmp.crc32 = 0u;
	return dijun_native_aod_crc32_update(0u, &tmp, sizeof(tmp));
}

/*
 * Check ultrasonic fingerprint center core (720, 2502) radius r_px is 100% pure black.
 * Returns 1 if strictly pure black, 0 if any non-zero pixel is detected.
 */
static inline int dijun_native_aod_verify_fp_core_black(const uint32_t *pixels,
	uint32_t width, uint32_t height, uint32_t stride_bytes,
	int32_t cx, int32_t cy, int32_t r_px)
{
	uint32_t row_elems;
	int32_t dy, dx;
	int32_t r2;

	if (pixels == NULL || width == 0u || height == 0u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u || r_px < 0)
		return 0;
	row_elems = stride_bytes / 4u;
	r2 = r_px * r_px;
	for (dy = -r_px; dy <= r_px; dy++) {
		int32_t y = cy + dy;
		const uint32_t *row;

		if (y < 0 || (uint32_t)y >= height)
			continue;
		row = pixels + (size_t)(uint32_t)y * row_elems;
		for (dx = -r_px; dx <= r_px; dx++) {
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

static inline void dijun_native_aod_clamp_fp_core_black(uint32_t *pixels,
	uint32_t width, uint32_t height, uint32_t stride_bytes,
	int32_t cx, int32_t cy, int32_t r_px)
{
	uint32_t row_elems;
	int32_t dy, dx;
	int32_t r2;

	if (pixels == NULL || width == 0u || height == 0u ||
	    stride_bytes < width * 4u || (stride_bytes & 3u) != 0u || r_px < 0)
		return;
	row_elems = stride_bytes / 4u;
	r2 = r_px * r_px;
	for (dy = -r_px; dy <= r_px; dy++) {
		int32_t y = cy + dy;
		uint32_t *row;

		if (y < 0 || (uint32_t)y >= height)
			continue;
		row = pixels + (size_t)(uint32_t)y * row_elems;
		for (dx = -r_px; dx <= r_px; dx++) {
			int32_t x = cx + dx;
			if (x < 0 || (uint32_t)x >= width)
				continue;
			if (dx * dx + dy * dy <= r2)
				row[(uint32_t)x] = 0x00000000u;
		}
	}
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NATIVE_AOD_FRAME_H */
