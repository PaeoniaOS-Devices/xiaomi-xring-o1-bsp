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
 *   - Atomic publish via O_CREAT|O_EXCL|O_NOFOLLOW + rename (volatile runtime frame, zero fsync/fchmod)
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
 * Fast IEEE 802.3 CRC32 (poly 0xEDB88320 reflected).
 * Uses ARMv8 hardware CRC32 instructions when available (__ARM_FEATURE_CRC32)
 * and a 256-entry 4-byte-unrolled table elsewhere. Zero global mutable state,
 * header-only, bit-for-bit identical on ARM64 and x86_64.
 */
static inline uint32_t dijun_native_aod_crc32_update(uint32_t crc, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t c = crc ^ 0xFFFFFFFFu;
	size_t i = 0u;

	if (p == NULL)
		return crc;

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
	while (i + 8u <= len) {
		uint64_t v;
		__builtin_memcpy(&v, p + i, sizeof(v));
		c = __builtin_arm_crc32d(c, v);
		i += 8u;
	}
	if (i + 4u <= len) {
		uint32_t v;
		__builtin_memcpy(&v, p + i, sizeof(v));
		c = __builtin_arm_crc32w(c, v);
		i += 4u;
	}
	while (i < len) {
		c = __builtin_arm_crc32b(c, p[i]);
		i++;
	}
#else
	static const uint32_t k_tbl[256] = {
		0x00000000u, 0x77073096u, 0xEE0E612Cu, 0x990951BAu, 0x076DC419u, 0x706AF48Fu, 0xE963A535u, 0x9E6495A3u,
		0x0EDB8832u, 0x79DCB8A4u, 0xE0D5E91Eu, 0x97D2D988u, 0x09B64C2Bu, 0x7EB17CBDu, 0xE7B82D07u, 0x90BF1D91u,
		0x1DB71064u, 0x6AB020F2u, 0xF3B97148u, 0x84BE41DEu, 0x1ADAD47Du, 0x6DDDE4EBu, 0xF4D4B551u, 0x83D385C7u,
		0x136C9856u, 0x646BA8C0u, 0xFD62F97Au, 0x8A65C9ECu, 0x14015C4Fu, 0x63066CD9u, 0xFA0F3D63u, 0x8D080DF5u,
		0x3B6E20C8u, 0x4C69105Eu, 0xD56041E4u, 0xA2677172u, 0x3C03E4D1u, 0x4B04D447u, 0xD20D85FDu, 0xA50AB56Bu,
		0x35B5A8FAu, 0x42B2986Cu, 0xDBBBC9D6u, 0xACBCF940u, 0x32D86CE3u, 0x45DF5C75u, 0xDCD60DCFu, 0xABD13D59u,
		0x26D930ACu, 0x51DE003Au, 0xC8D75180u, 0xBFD06116u, 0x21B4F4B5u, 0x56B3C423u, 0xCFBA9599u, 0xB8BDA50Fu,
		0x2802B89Eu, 0x5F058808u, 0xC60CD9B2u, 0xB10BE924u, 0x2F6F7C87u, 0x58684C11u, 0xC1611DABu, 0xB6662D3Du,
		0x76DC4190u, 0x01DB7106u, 0x98D220BCu, 0xEFD5102Au, 0x71B18589u, 0x06B6B51Fu, 0x9FBFE4A5u, 0xE8B8D433u,
		0x7807C9A2u, 0x0F00F934u, 0x9609A88Eu, 0xE10E9818u, 0x7F6A0DBBu, 0x086D3D2Du, 0x91646C97u, 0xE6635C01u,
		0x6B6B51F4u, 0x1C6C6162u, 0x856530D8u, 0xF262004Eu, 0x6C0695EDu, 0x1B01A57Bu, 0x8208F4C1u, 0xF50FC457u,
		0x65B0D9C6u, 0x12B7E950u, 0x8BBEB8EAu, 0xFCB9887Cu, 0x62DD1DDFu, 0x15DA2D49u, 0x8CD37CF3u, 0xFBD44C65u,
		0x4DB26158u, 0x3AB551CEu, 0xA3BC0074u, 0xD4BB30E2u, 0x4ADFA541u, 0x3DD895D7u, 0xA4D1C46Du, 0xD3D6F4FBu,
		0x4369E96Au, 0x346ED9FCu, 0xAD678846u, 0xDA60B8D0u, 0x44042D73u, 0x33031DE5u, 0xAA0A4C5Fu, 0xDD0D7CC9u,
		0x5005713Cu, 0x270241AAu, 0xBE0B1010u, 0xC90C2086u, 0x5768B525u, 0x206F85B3u, 0xB966D409u, 0xCE61E49Fu,
		0x5EDEF90Eu, 0x29D9C998u, 0xB0D09822u, 0xC7D7A8B4u, 0x59B33D17u, 0x2EB40D81u, 0xB7BD5C3Bu, 0xC0BA6CADu,
		0xEDB88320u, 0x9ABFB3B6u, 0x03B6E20Cu, 0x74B1D29Au, 0xEAD54739u, 0x9DD277AFu, 0x04DB2615u, 0x73DC1683u,
		0xE3630B12u, 0x94643B84u, 0x0D6D6A3Eu, 0x7A6A5AA8u, 0xE40ECF0Bu, 0x9309FF9Du, 0x0A00AE27u, 0x7D079EB1u,
		0xF00F9344u, 0x8708A3D2u, 0x1E01F268u, 0x6906C2FEu, 0xF762575Du, 0x806567CBu, 0x196C3671u, 0x6E6B06E7u,
		0xFED41B76u, 0x89D32BE0u, 0x10DA7A5Au, 0x67DD4ACCu, 0xF9B9DF6Fu, 0x8EBEEFF9u, 0x17B7BE43u, 0x60B08ED5u,
		0xD6D6A3E8u, 0xA1D1937Eu, 0x38D8C2C4u, 0x4FDFF252u, 0xD1BB67F1u, 0xA6BC5767u, 0x3FB506DDu, 0x48B2364Bu,
		0xD80D2BDAu, 0xAF0A1B4Cu, 0x36034AF6u, 0x41047A60u, 0xDF60EFC3u, 0xA867DF55u, 0x316E8EEFu, 0x4669BE79u,
		0xCB61B38Cu, 0xBC66831Au, 0x256FD2A0u, 0x5268E236u, 0xCC0C7795u, 0xBB0B4703u, 0x220216B9u, 0x5505262Fu,
		0xC5BA3BBEu, 0xB2BD0B28u, 0x2BB45A92u, 0x5CB36A04u, 0xC2D7FFA7u, 0xB5D0CF31u, 0x2CD99E8Bu, 0x5BDEAE1Du,
		0x9B64C2B0u, 0xEC63F226u, 0x756AA39Cu, 0x026D930Au, 0x9C0906A9u, 0xEB0E363Fu, 0x72076785u, 0x05005713u,
		0x95BF4A82u, 0xE2B87A14u, 0x7BB12BAEu, 0x0CB61B38u, 0x92D28E9Bu, 0xE5D5BE0Du, 0x7CDCEFB7u, 0x0BDBDF21u,
		0x86D3D2D4u, 0xF1D4E242u, 0x68DDB3F8u, 0x1FDA836Eu, 0x81BE16CDu, 0xF6B9265Bu, 0x6FB077E1u, 0x18B74777u,
		0x88085AE6u, 0xFF0F6A70u, 0x66063BCAu, 0x11010B5Cu, 0x8F659EFFu, 0xF862AE69u, 0x616BFFD3u, 0x166CCF45u,
		0xA00AE278u, 0xD70DD2EEu, 0x4E048354u, 0x3903B3C2u, 0xA7672661u, 0xD06016F7u, 0x4969474Du, 0x3E6E77DBu,
		0xAED16A4Au, 0xD9D65ADCu, 0x40DF0B66u, 0x37D83BF0u, 0xA9BCAE53u, 0xDEBB9EC5u, 0x47B2CF7Fu, 0x30B5FFE9u,
		0xBDBDF21Cu, 0xCABAC28Au, 0x53B39330u, 0x24B4A3A6u, 0xBAD03605u, 0xCDD70693u, 0x54DE5729u, 0x23D967BFu,
		0xB3667A2Eu, 0xC4614AB8u, 0x5D681B02u, 0x2A6F2B94u, 0xB40BBE37u, 0xC30C8EA1u, 0x5A05DF1Bu, 0x2D02EF8Du
	};
	while (i + 4u <= len) {
		c = k_tbl[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
		c = k_tbl[(c ^ p[i + 1u]) & 0xFFu] ^ (c >> 8);
		c = k_tbl[(c ^ p[i + 2u]) & 0xFFu] ^ (c >> 8);
		c = k_tbl[(c ^ p[i + 3u]) & 0xFFu] ^ (c >> 8);
		i += 4u;
	}
	while (i < len) {
		c = k_tbl[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
		i++;
	}
#endif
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
