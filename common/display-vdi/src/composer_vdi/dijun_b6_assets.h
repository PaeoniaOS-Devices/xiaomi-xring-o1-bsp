/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_b6_assets.h - Independent Wave H2 B-6 Modules 7 & 8:
 *   - Module 7 (OSS_PLUS_SEEDED_FALLBACK): Sunlight SRE histogram packer
 *     (exclude {0,246,251,254,255}, h[255]/total<=0.64 && mean<240, 2-frame
 *     debounce -> (avr<<24)|(h1<<16)|(h2<<8)|h3), ACAD CDF/5-weight fuzzy
 *     curve blending, log10(lux) 0.9x hysteresis, and 71-pt LTM EOTF/OETF.
 *   - Module 8 (OSS_PLUS_SEEDED_FALLBACK): SDR2HDR 4x385 binary seed loader &
 *     PrePQ 12-state HDR 3DLUT loader with Widevine L1 -EACCES gate.
 *
 * Reversible config switches (zero closed-source .so execution):
 *   - DIJUN_SRE_ACAD_ASSET_MODE = seeded_o2s | oss_analytic
 *   - DIJUN_HDR_LUT_ASSET_MODE  = seeded_o2s | oss_analytic
 *
 * Strict read-only asset loading defense:
 *   - realpath() strict prefix boundary check (<allowed_dir>/, blocks evil suffix)
 *   - O_RDONLY | O_NOFOLLOW | O_CLOEXEC + fstat(S_ISREG) + size cap + inode match
 *   - IEEE 802.3 CRC-32 + monotonicity / anti-blackout validation -> Fail-Closed
 *     instant downgrade to independent analytic fallback on any error, fd_delta == 0.
 */
#ifndef DIJUN_B6_ASSETS_H
#define DIJUN_B6_ASSETS_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dijun_cie2015_3dlut.h"
#include "dijun_dyn_hdr_3dlut.h"
#include "dijun_truetone_rhythm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_B6_ENV_SRE_ACAD_MODE   "DIJUN_SRE_ACAD_ASSET_MODE"
#define DIJUN_B6_ENV_HDR_LUT_MODE    "DIJUN_HDR_LUT_ASSET_MODE"
#define DIJUN_B6_ASSET_DIR_DEFAULT   "/vendor/etc/display/o2s_42_02_0a"
#define DIJUN_B6_ACAD_LTM_FILENAME   "seeded_acad_ltm.bin"
#define DIJUN_B6_SDR2HDR_FILENAME    "sdr2hdr_4x385.bin"

#define DIJUN_B6_ACAD_LTM_MAGIC      0x4441434Cu /* 'DACL' */
#define DIJUN_B6_SDR2HDR_MAGIC       0x44533248u /* 'DS2H' */
#define DIJUN_B6_ASSET_VERSION       1u

#define DIJUN_B6_ACAD_CURVES         4u
#define DIJUN_B6_ACAD_POINTS         65u
#define DIJUN_B6_LTM_POINTS          71u
#define DIJUN_B6_LTM_MAX_24B         16777215u
#define DIJUN_B6_SDR2HDR_COUNT       (4u * 385u)
#define DIJUN_B6_SDR2HDR_PAYLOAD_B   (DIJUN_B6_SDR2HDR_COUNT * sizeof(uint32_t)) /* 6160 B */

enum dijun_b6_asset_mode {
	DIJUN_B6_ASSET_MODE_OSS_ANALYTIC = 0,
	DIJUN_B6_ASSET_MODE_SEEDED_O2S   = 1,
};

struct dijun_b6_acad_ltm_data {
	uint16_t acad_curves[DIJUN_B6_ACAD_CURVES][DIJUN_B6_ACAD_POINTS];
	uint32_t ltm_eotf[DIJUN_B6_LTM_POINTS];
	uint32_t ltm_oetf[DIJUN_B6_LTM_POINTS];
	uint8_t  from_seeded;
	uint8_t  pad[3];
};

struct dijun_b6_acad_ltm_file_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t payload_bytes;
	uint32_t crc32;
};

struct dijun_b6_acad_ltm_payload {
	uint16_t acad_curves[DIJUN_B6_ACAD_CURVES][DIJUN_B6_ACAD_POINTS];
	uint32_t ltm_eotf[DIJUN_B6_LTM_POINTS];
	uint32_t ltm_oetf[DIJUN_B6_LTM_POINTS];
};

struct dijun_b6_sdr2hdr_file_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t payload_bytes;
	uint32_t crc32;
};

/* IEEE 802.3 CRC-32 */
static inline uint32_t dijun_b6_crc32(const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t crc = 0xFFFFFFFFu;
	size_t i;

	if (p == NULL && len > 0u)
		return 0u;
	for (i = 0u; i < len; i++) {
		uint32_t bit;
		crc ^= (uint32_t)p[i];
		for (bit = 0u; bit < 8u; bit++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

static inline enum dijun_b6_asset_mode dijun_b6_parse_asset_mode_str(const char *s)
{
	if (s != NULL && strcmp(s, "seeded_o2s") == 0)
		return DIJUN_B6_ASSET_MODE_SEEDED_O2S;
	return DIJUN_B6_ASSET_MODE_OSS_ANALYTIC;
}

static inline enum dijun_b6_asset_mode dijun_b6_resolve_asset_mode(const char *env_key,
	int override_mode)
{
	if (override_mode == (int)DIJUN_B6_ASSET_MODE_SEEDED_O2S)
		return DIJUN_B6_ASSET_MODE_SEEDED_O2S;
	if (override_mode == (int)DIJUN_B6_ASSET_MODE_OSS_ANALYTIC)
		return DIJUN_B6_ASSET_MODE_OSS_ANALYTIC;
	if (env_key != NULL) {
		const char *ev = getenv(env_key);
		if (ev != NULL && ev[0] != '\0')
			return dijun_b6_parse_asset_mode_str(ev);
	}
	/* SPEC default: safely probe read-only seeded_o2s, Fail-Closed to oss_analytic on miss/corrupt. */
	return DIJUN_B6_ASSET_MODE_SEEDED_O2S;
}

/* Hardened read-only regular-file loader with strict allowlist prefix check,
 * O_NOFOLLOW, fstat(S_ISREG), size ceiling, and inode match (fd_delta == 0). */
static inline int dijun_b6_read_asset_safe(const char *allow_dir, const char *filename,
	size_t max_bytes, uint8_t **out_buf, size_t *out_len)
{
	char real_dir[PATH_MAX];
	char cand[PATH_MAX];
	char real_file[PATH_MAX];
	struct stat lst;
	struct stat fst;
	size_t dir_len;
	size_t fsz;
	size_t got = 0u;
	uint8_t *buf = NULL;
	int fd;
	int n;

	if (out_buf == NULL || out_len == NULL || allow_dir == NULL || filename == NULL)
		return -EINVAL;
	*out_buf = NULL;
	*out_len = 0u;
	if (allow_dir[0] != '/' || filename[0] == '\0' || max_bytes == 0u)
		return -EINVAL;
	if (strchr(filename, '/') != NULL || strstr(filename, "..") != NULL)
		return -EINVAL;
	if (realpath(allow_dir, real_dir) == NULL)
		return -(errno != 0 ? errno : ENOENT);
	dir_len = strlen(real_dir);
	if (dir_len == 0u || dir_len + 2u >= sizeof(cand))
		return -ENAMETOOLONG;
	n = snprintf(cand, sizeof(cand), "%s/%s", real_dir, filename);
	if (n <= 0 || (size_t)n >= sizeof(cand))
		return -ENAMETOOLONG;
	if (lstat(cand, &lst) != 0)
		return -(errno != 0 ? errno : ENOENT);
	if (S_ISLNK(lst.st_mode))
		return -ELOOP;
	if (!S_ISREG(lst.st_mode))
		return -EPERM;
	if (realpath(cand, real_file) == NULL)
		return -(errno != 0 ? errno : ENOENT);
	/* Strict directory boundary check (blocks /vendor/etc/displayevil prefix bypass) */
	if (strncmp(real_file, real_dir, dir_len) != 0 ||
	    real_file[dir_len] != '/' ||
	    strchr(real_file + dir_len + 1u, '/') != NULL)
		return -EPERM;

	fd = open(real_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -(errno != 0 ? errno : ENOENT);
	if (fstat(fd, &fst) != 0) {
		(void)close(fd);
		return -EIO;
	}
	if (!S_ISREG(fst.st_mode) || fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino) {
		(void)close(fd);
		return -EPERM;
	}
	if (fst.st_size <= 0 || (size_t)fst.st_size > max_bytes ||
	    (size_t)fst.st_size >= (size_t)-1) {
		(void)close(fd);
		return -EFBIG;
	}
	fsz = (size_t)fst.st_size;
	buf = (uint8_t *)malloc(fsz + 1u);
	if (buf == NULL) {
		(void)close(fd);
		return -ENOMEM;
	}
	while (got < fsz) {
		ssize_t r = read(fd, buf + got, fsz - got);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			(void)close(fd);
			return -EIO;
		}
		if (r == 0)
			break;
		got += (size_t)r;
	}
	(void)close(fd);
	if (got != fsz) {
		free(buf);
		return -EIO;
	}
	buf[fsz] = '\0';
	*out_buf = buf;
	*out_len = fsz;
	return 0;
}

/* ---------- Module 7: Sunlight SRE Histogram Packer + ACAD/LTM ---------- */
struct dijun_b6_sre_hist_state {
	uint8_t  has_stable;
	uint8_t  debounce_streak;
	uint8_t  pad[2];
	uint32_t stable_packed;
	uint32_t cand_packed;
	uint32_t last_avr;
	uint32_t last_h1;
	uint32_t last_h2;
	uint32_t last_h3;
	uint64_t last_sre_use;
};

static inline int dijun_b6_compute_sre_histogram_ex(const uint32_t h[256],
	struct dijun_b6_sre_hist_state *st, int require_2frame_debounce,
	uint32_t *out_packed)
{
	uint64_t total = 0ULL;
	uint64_t full_weighted = 0ULL;
	uint64_t sre_use = 0ULL;
	uint64_t excl_weighted = 0ULL;
	uint64_t s1 = 0ULL;
	uint64_t s2 = 0ULL;
	uint64_t s3 = 0ULL;
	uint32_t i;
	uint32_t avr;
	uint32_t h1;
	uint32_t h2;
	uint32_t h3;
	uint32_t packed;

	if (h == NULL || out_packed == NULL)
		return -EINVAL;
	for (i = 0u; i < 256u; i++) {
		uint64_t c = (uint64_t)h[i];
		total += c;
		full_weighted += c * (uint64_t)i;
		if (i == 0u || i == 246u || i == 251u || i == 254u || i == 255u)
			continue;
		sre_use += c;
		excl_weighted += c * (uint64_t)i;
		if (i >= 1u && i <= 25u)
			s1 += c;
		else if (i >= 26u && i <= 50u)
			s2 += c;
		else if (i >= 51u && i <= 75u)
			s3 += c;
	}
	if (total == 0ULL || sre_use == 0ULL) {
		*out_packed = (st != NULL && st->has_stable) ? st->stable_packed : 0u;
		return 0;
	}
	/* SPEC-B6-REF.md §1.5: h[255]/total <= 0.64 && full_mean < 240 */
	if (((double)h[255] / (double)total) > 0.64 ||
	    ((double)full_weighted / (double)total) >= 240.0) {
		*out_packed = (st != NULL && st->has_stable) ? st->stable_packed : 0u;
		return 0;
	}

	avr = (uint32_t)(excl_weighted / sre_use);
	h1 = (uint32_t)((s1 * 100ULL) / sre_use);
	h2 = (uint32_t)((s2 * 100ULL) / sre_use);
	h3 = (uint32_t)((s3 * 100ULL) / sre_use);
	if (avr > 255u) avr = 255u;
	if (h1 > 100u) h1 = 100u;
	if (h2 > 100u) h2 = 100u;
	if (h3 > 100u) h3 = 100u;
	packed = (avr << 24) | (h1 << 16) | (h2 << 8) | h3;

	if (st != NULL) {
		st->last_avr = avr;
		st->last_h1 = h1;
		st->last_h2 = h2;
		st->last_h3 = h3;
		st->last_sre_use = sre_use;
		if (!require_2frame_debounce || !st->has_stable) {
			st->has_stable = 1u;
			st->stable_packed = packed;
			st->cand_packed = packed;
			st->debounce_streak = 2u;
			*out_packed = packed;
			return 1;
		}
		if (packed == st->stable_packed) {
			st->cand_packed = packed;
			st->debounce_streak = 0u;
			*out_packed = st->stable_packed;
			return 1;
		}
		if (packed == st->cand_packed && st->debounce_streak >= 1u) {
			st->stable_packed = packed;
			st->debounce_streak = 0u;
			*out_packed = packed;
			return 1;
		}
		st->cand_packed = packed;
		st->debounce_streak = 1u;
		*out_packed = st->stable_packed;
		return 1;
	}
	*out_packed = packed;
	return 1;
}

static inline int dijun_b6_compute_sre_histogram(const uint32_t h[256],
	struct dijun_b6_sre_hist_state *st, uint32_t *out_packed)
{
	return dijun_b6_compute_sre_histogram_ex(h, st, 1, out_packed);
}

static inline void dijun_b6_build_analytic_acad_ltm(struct dijun_b6_acad_ltm_data *out)
{
	static const double k_gammas[DIJUN_B6_ACAD_CURVES] = { 1.00, 0.90, 0.80, 0.72 };
	uint32_t c;
	uint32_t i;

	if (out == NULL)
		return;
	memset(out, 0, sizeof(*out));
	for (c = 0u; c < DIJUN_B6_ACAD_CURVES; c++) {
		uint16_t prev = 0u;
		for (i = 0u; i < DIJUN_B6_ACAD_POINTS; i++) {
			double x = (double)i / (double)(DIJUN_B6_ACAD_POINTS - 1u);
			double y = (i == 0u) ? 0.0 :
				((i + 1u == DIJUN_B6_ACAD_POINTS) ? 1.0 : pow(x, k_gammas[c]));
			uint16_t v = (uint16_t)round(y * 4095.0);
			if (v < prev) v = prev;
			if (v > 4095u) v = 4095u;
			out->acad_curves[c][i] = v;
			prev = v;
		}
	}
	{
		uint32_t prev_e = 0u;
		uint32_t prev_o = 0u;
		for (i = 0u; i < DIJUN_B6_LTM_POINTS; i++) {
			double x = (double)i / (double)(DIJUN_B6_LTM_POINTS - 1u);
			uint32_t ve = (uint32_t)round(pow(x, 2.2) * (double)DIJUN_B6_LTM_MAX_24B);
			uint32_t vo = (uint32_t)round(pow(x, 1.0 / 2.2) * (double)DIJUN_B6_LTM_MAX_24B);
			if (ve < prev_e) ve = prev_e;
			if (vo < prev_o) vo = prev_o;
			if (ve > DIJUN_B6_LTM_MAX_24B) ve = DIJUN_B6_LTM_MAX_24B;
			if (vo > DIJUN_B6_LTM_MAX_24B) vo = DIJUN_B6_LTM_MAX_24B;
			out->ltm_eotf[i] = ve;
			out->ltm_oetf[i] = vo;
			prev_e = ve;
			prev_o = vo;
		}
	}
	out->from_seeded = 0u;
}

static inline int dijun_b6_validate_acad_ltm_payload(const struct dijun_b6_acad_ltm_payload *p)
{
	uint32_t c;
	uint32_t i;

	if (p == NULL)
		return -EINVAL;
	for (c = 0u; c < DIJUN_B6_ACAD_CURVES; c++) {
		uint16_t prev = 0u;
		for (i = 0u; i < DIJUN_B6_ACAD_POINTS; i++) {
			uint16_t v = p->acad_curves[c][i];
			if (v > 4095u || v < prev)
				return -EBADMSG;
			prev = v;
		}
		if (p->acad_curves[c][DIJUN_B6_ACAD_POINTS - 1u] < 1024u)
			return -EBADMSG;
	}
	{
		uint32_t pe = 0u;
		uint32_t po = 0u;
		for (i = 0u; i < DIJUN_B6_LTM_POINTS; i++) {
			if (p->ltm_eotf[i] > DIJUN_B6_LTM_MAX_24B || p->ltm_eotf[i] < pe)
				return -EBADMSG;
			if (p->ltm_oetf[i] > DIJUN_B6_LTM_MAX_24B || p->ltm_oetf[i] < po)
				return -EBADMSG;
			pe = p->ltm_eotf[i];
			po = p->ltm_oetf[i];
		}
		if (p->ltm_eotf[DIJUN_B6_LTM_POINTS - 1u] < 1000000u ||
		    p->ltm_oetf[DIJUN_B6_LTM_POINTS - 1u] < 1000000u)
			return -EBADMSG;
	}
	return 0;
}

static inline int dijun_b6_load_acad_ltm_assets(int asset_mode_override,
	const char *allow_dir_override, struct dijun_b6_acad_ltm_data *out,
	int *out_used_seeded)
{
	enum dijun_b6_asset_mode mode = dijun_b6_resolve_asset_mode(
		DIJUN_B6_ENV_SRE_ACAD_MODE, asset_mode_override);
	const char *allow_dir = (allow_dir_override != NULL && allow_dir_override[0] == '/') ?
		allow_dir_override : DIJUN_B6_ASSET_DIR_DEFAULT;

	if (out == NULL)
		return -EINVAL;
	if (out_used_seeded != NULL)
		*out_used_seeded = 0;

	if (mode == DIJUN_B6_ASSET_MODE_SEEDED_O2S) {
		uint8_t *buf = NULL;
		size_t blen = 0u;
		const size_t want = sizeof(struct dijun_b6_acad_ltm_file_hdr) +
			sizeof(struct dijun_b6_acad_ltm_payload);
		if (dijun_b6_read_asset_safe(allow_dir, DIJUN_B6_ACAD_LTM_FILENAME,
		    want, &buf, &blen) == 0 && blen == want) {
			struct dijun_b6_acad_ltm_file_hdr hdr;
			struct dijun_b6_acad_ltm_payload pay;
			memcpy(&hdr, buf, sizeof(hdr));
			memcpy(&pay, buf + sizeof(hdr), sizeof(pay));
			free(buf);
			if (hdr.magic == DIJUN_B6_ACAD_LTM_MAGIC &&
			    hdr.version == DIJUN_B6_ASSET_VERSION &&
			    hdr.payload_bytes == (uint32_t)sizeof(pay) &&
			    hdr.crc32 == dijun_b6_crc32(&pay, sizeof(pay)) &&
			    dijun_b6_validate_acad_ltm_payload(&pay) == 0) {
				memcpy(out->acad_curves, pay.acad_curves, sizeof(out->acad_curves));
				memcpy(out->ltm_eotf, pay.ltm_eotf, sizeof(out->ltm_eotf));
				memcpy(out->ltm_oetf, pay.ltm_oetf, sizeof(out->ltm_oetf));
				out->from_seeded = 1u;
				if (out_used_seeded != NULL)
					*out_used_seeded = 1;
				return 0;
			}
		} else {
			free(buf);
		}
	}
	dijun_b6_build_analytic_acad_ltm(out);
	return 0;
}

/* ACAD CDF + 5-weight fuzzy membership blend & log10(lux) 0.9x hysteresis */
struct dijun_b6_acad_state {
	uint8_t  outdoor_active;
	uint8_t  pad[3];
	double   last_log_lux;
	uint16_t cur_curve[DIJUN_B6_ACAD_POINTS];
};

static inline int dijun_b6_acad_eval_and_dim(struct dijun_b6_acad_state *st,
	const struct dijun_b6_acad_ltm_data *tbl,
	const uint32_t hist_256[256],
	double lux, double outdoor_lux_thresh, uint32_t dim_frames,
	uint16_t out_curve[DIJUN_B6_ACAD_POINTS])
{
	uint64_t total = 0ULL;
	uint64_t cdf = 0ULL;
	double dark_w = 0.0, mid_w = 0.0, bright_w = 0.0;
	double w_c[DIJUN_B6_ACAD_CURVES];
	double w_sum;
	double log_lux;
	double log_thr;
	double boost;
	uint32_t i;

	if (st == NULL || tbl == NULL || hist_256 == NULL || out_curve == NULL)
		return -EINVAL;
	if (!dijun_b6_isfinite_d(lux) || lux < 0.0 ||
	    !dijun_b6_isfinite_d(outdoor_lux_thresh) || outdoor_lux_thresh <= 1.0)
		return -EINVAL;

	log_lux = log10(lux > 1.0 ? lux : 1.0);
	log_thr = log10(outdoor_lux_thresh);
	/* 0.9x log10(lux) hysteresis */
	if (st->outdoor_active) {
		if (log_lux < log_thr * 0.9)
			st->outdoor_active = 0u;
	} else {
		if (log_lux >= log_thr)
			st->outdoor_active = 1u;
	}
	st->last_log_lux = log_lux;

	for (i = 0u; i < 256u; i++)
		total += (uint64_t)hist_256[i];
	if (total > 0ULL) {
		double cdf_q[5] = { 0.0, 0.0, 0.0, 0.0, 0.0 };
		uint32_t bin_q[5] = { 32u, 64u, 128u, 192u, 224u };
		uint32_t q = 0u;
		for (i = 0u; i < 256u; i++) {
			cdf += (uint64_t)hist_256[i];
			while (q < 5u && i >= bin_q[q]) {
				cdf_q[q] = (double)cdf / (double)total;
				q++;
			}
		}
		dark_w = 0.6 * cdf_q[0] + 0.4 * cdf_q[1];
		mid_w = dijun_b6_clamp_d(cdf_q[3] - cdf_q[1], 0.0, 1.0);
		bright_w = dijun_b6_clamp_d(1.0 - 0.5 * cdf_q[3] - 0.5 * cdf_q[4], 0.0, 1.0);
	} else {
		mid_w = 1.0;
	}

	boost = st->outdoor_active ? 1.0 : 0.0;
	w_c[0] = bright_w + 0.1;
	w_c[1] = mid_w * (1.0 - 0.5 * boost) + 0.1;
	w_c[2] = dark_w + 0.5 * mid_w * boost;
	w_c[3] = boost * (0.3 + 0.7 * dark_w);
	w_sum = w_c[0] + w_c[1] + w_c[2] + w_c[3];
	if (w_sum <= 0.0)
		w_sum = 1.0;

	if (dim_frames == 0u)
		dim_frames = 1u;
	for (i = 0u; i < DIJUN_B6_ACAD_POINTS; i++) {
		double tgt = (w_c[0] * (double)tbl->acad_curves[0][i] +
			w_c[1] * (double)tbl->acad_curves[1][i] +
			w_c[2] * (double)tbl->acad_curves[2][i] +
			w_c[3] * (double)tbl->acad_curves[3][i]) / w_sum;
		double cur = (st->cur_curve[DIJUN_B6_ACAD_POINTS - 1u] == 0u) ?
			tgt : (double)st->cur_curve[i];
		double nxt = cur + (tgt - cur) / (double)dim_frames;
		int32_t v = (int32_t)round(nxt);
		if (v < 0) v = 0;
		else if (v > 4095) v = 4095;
		st->cur_curve[i] = (uint16_t)v;
		out_curve[i] = (uint16_t)v;
	}
	return 0;
}

/* ---------- Module 8: Seeded SDR2HDR 4x385 & PrePQ 12-state 3DLUT Loader ---------- */
static inline int dijun_b6_validate_sdr2hdr_4x385(const uint32_t presets[4][385])
{
	uint32_t p;
	uint32_t i;

	if (presets == NULL)
		return -EINVAL;
	for (p = 0u; p < 4u; p++) {
		uint32_t prev = 0u;
		for (i = 0u; i < 257u; i++) {
			uint32_t v = presets[p][i];
			if (v > 65535u || v < prev)
				return -EBADMSG;
			prev = v;
		}
		if (presets[p][256] < 32768u)
			return -EBADMSG;
		for (i = 257u; i < 385u; i++) {
			if (presets[p][i] > 4095u)
				return -EBADMSG;
		}
	}
	return 0;
}

static inline int dijun_b6_load_sdr2hdr_4x385_asset(int asset_mode_override,
	const char *allow_dir_override, uint32_t out_presets[4][385], int *out_used_seeded)
{
	enum dijun_b6_asset_mode mode = dijun_b6_resolve_asset_mode(
		DIJUN_B6_ENV_HDR_LUT_MODE, asset_mode_override);
	const char *allow_dir = (allow_dir_override != NULL && allow_dir_override[0] == '/') ?
		allow_dir_override : DIJUN_B6_ASSET_DIR_DEFAULT;

	if (out_presets == NULL)
		return -EINVAL;
	if (out_used_seeded != NULL)
		*out_used_seeded = 0;
	if (mode == DIJUN_B6_ASSET_MODE_SEEDED_O2S) {
		uint8_t *buf = NULL;
		size_t blen = 0u;
		const size_t want = sizeof(struct dijun_b6_sdr2hdr_file_hdr) + DIJUN_B6_SDR2HDR_PAYLOAD_B;
		if (dijun_b6_read_asset_safe(allow_dir, DIJUN_B6_SDR2HDR_FILENAME,
		    want, &buf, &blen) == 0 && blen == want) {
			struct dijun_b6_sdr2hdr_file_hdr hdr;
			uint32_t tmp[4][385];
			memcpy(&hdr, buf, sizeof(hdr));
			memcpy(tmp, buf + sizeof(hdr), sizeof(tmp));
			free(buf);
			if (hdr.magic == DIJUN_B6_SDR2HDR_MAGIC &&
			    hdr.version == DIJUN_B6_ASSET_VERSION &&
			    hdr.payload_bytes == (uint32_t)DIJUN_B6_SDR2HDR_PAYLOAD_B &&
			    hdr.crc32 == dijun_b6_crc32(tmp, sizeof(tmp)) &&
			    dijun_b6_validate_sdr2hdr_4x385(tmp) == 0) {
				memcpy(out_presets, tmp, sizeof(tmp));
				if (out_used_seeded != NULL)
					*out_used_seeded = 1;
				return 0;
			}
		} else {
			free(buf);
		}
	}
	return -ENOENT; /* Caller retains independent dijun_sdr2hdr_build_default_presets() */
}

/* PrePQ 12-state 3DLUT loader with mandatory Widevine L1 protection gate (-EACCES). */
static inline int dijun_b6_load_prepq_lut_asset(int asset_mode_override,
	const char *allow_dir_override, int lut_id, uint8_t is_protected_drm,
	struct dijun_dpu_lut_3d_cfg *out_hw, int *out_used_seeded)
{
	enum dijun_b6_asset_mode mode;
	const char *allow_dir;

	if (out_used_seeded != NULL)
		*out_used_seeded = 0;
	/* Wave A-W2 Widevine L1 hard redline: refuse protected layers immediately */
	if (is_protected_drm != 0u)
		return -EACCES;
	if (out_hw == NULL || lut_id < 0 || lut_id > 11)
		return -EINVAL;

	mode = dijun_b6_resolve_asset_mode(DIJUN_B6_ENV_HDR_LUT_MODE, asset_mode_override);
	allow_dir = (allow_dir_override != NULL && allow_dir_override[0] == '/') ?
		allow_dir_override : DIJUN_B6_ASSET_DIR_DEFAULT;

	if (mode == DIJUN_B6_ASSET_MODE_SEEDED_O2S) {
		char fname[32];
		uint8_t *buf = NULL;
		size_t blen = 0u;
		int n = snprintf(fname, sizeof(fname), "PrepqLut%d.txt", lut_id);
		if (n > 0 && (size_t)n < sizeof(fname) &&
		    dijun_b6_read_asset_safe(allow_dir, fname,
		        DIJUN_CIE2015_MAX_LUT_FILE_BYTES, &buf, &blen) == 0) {
			int rc = dijun_cie2015_parse_lut_text((const char *)buf, blen, out_hw, NULL);
			free(buf);
			if (rc == 0) {
				if (out_used_seeded != NULL)
					*out_used_seeded = 1;
				return 0;
			}
		} else {
			free(buf);
		}
	}

	/* Independent analytic fallback 17x17x17 3DLUT (monotonic mild HDR tone shaping) */
	{
		struct dijun_dyn_hdr_rpu_meta rpu;
		uint16_t *raw = (uint16_t *)calloc(DIJUN_DPU_LUT_3D_IN_COUNT, sizeof(uint16_t));
		int rc;
		if (raw == NULL)
			return -ENOMEM;
		memset(&rpu, 0, sizeof(rpu));
		rpu.profile = (lut_id >= 5 && lut_id <= 7) || lut_id >= 10 ?
			DIJUN_DYN_HDR_PROFILE_8_4 : DIJUN_DYN_HDR_PROFILE_8_1;
		rpu.l1_max_pq = (uint16_t)(2800 + (lut_id % 4) * 180);
		rpu.target_max_nits = 1700u;
		rc = dijun_dyn_hdr_generate_cb1_lut3d(&rpu, NULL, raw);
		if (rc == 0)
			rc = dijun_dyn_hdr_pack_lut3d_17_to_hw(raw, out_hw);
		free(raw);
		return rc;
	}
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_B6_ASSETS_H */
