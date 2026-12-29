/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure C11 libm-free color matrix mapping & atomic state publication for
 * libdisplay_engine_wrapper_service_1.1.z.so.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_color_math.h"
#include "../composer_vdi/dijun_aod_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

static void mat_set_identity(int32_t m[9], int32_t off[3])
{
	memset(m, 0, sizeof(int32_t) * 9u);
	m[0] = DIJUN_COLOR_Q12_ONE;
	m[4] = DIJUN_COLOR_Q12_ONE;
	m[8] = DIJUN_COLOR_Q12_ONE;
	if (off != NULL)
		memset(off, 0, sizeof(int32_t) * 3u);
}

static int mat_is_identity(const int32_t m[9], const int32_t off[3])
{
	return (m[0] == DIJUN_COLOR_Q12_ONE && m[1] == 0 && m[2] == 0 &&
		m[3] == 0 && m[4] == DIJUN_COLOR_Q12_ONE && m[5] == 0 &&
		m[6] == 0 && m[7] == 0 && m[8] == DIJUN_COLOR_Q12_ONE &&
		off[0] == 0 && off[1] == 0 && off[2] == 0) ? 1 : 0;
}

static int32_t clamp_i32_range(int64_t v, int32_t lo, int32_t hi)
{
	if (v < (int64_t)lo)
		return lo;
	if (v > (int64_t)hi)
		return hi;
	return (int32_t)v;
}

static int64_t round_div_q12(int64_t num)
{
	if (num >= 0ll)
		return (num + (int64_t)(DIJUN_COLOR_Q12_ONE / 2)) / (int64_t)DIJUN_COLOR_Q12_ONE;
	return -(((-num) + (int64_t)(DIJUN_COLOR_Q12_ONE / 2)) / (int64_t)DIJUN_COLOR_Q12_ONE);
}

static int32_t q15_to_q12(int32_t v)
{
	if (v >= 0)
		return (v + 4) / 8;
	return -(((-v) + 4) / 8);
}

static void mat_compose_q12(const int32_t a[9], const int32_t ao[3],
	const int32_t b[9], const int32_t bo[3],
	int32_t out[9], int32_t out_o[3])
{
	int r;
	int c;

	for (r = 0; r < 3; r++) {
		int64_t oacc =
			(int64_t)a[r * 3 + 0] * (int64_t)bo[0] +
			(int64_t)a[r * 3 + 1] * (int64_t)bo[1] +
			(int64_t)a[r * 3 + 2] * (int64_t)bo[2];
		for (c = 0; c < 3; c++) {
			int64_t acc =
				(int64_t)a[r * 3 + 0] * (int64_t)b[0 * 3 + c] +
				(int64_t)a[r * 3 + 1] * (int64_t)b[1 * 3 + c] +
				(int64_t)a[r * 3 + 2] * (int64_t)b[2 * 3 + c];
			out[r * 3 + c] = clamp_i32_range(round_div_q12(acc),
				DIJUN_COLOR_MAT_MIN, DIJUN_COLOR_MAT_MAX);
		}
		out_o[r] = clamp_i32_range(round_div_q12(oacc) + (int64_t)ao[r],
			DIJUN_COLOR_OFF_MIN, DIJUN_COLOR_OFF_MAX);
	}
}

/* Parse Huawei 48-byte XCC payload: 3 rows of [offset, c0, c1, c2] in Q15 (32768 = 1.0). */
static int parse_xcc_48b_q15(const uint8_t *payload, int32_t out_mat[9], int32_t out_off[3])
{
	int32_t w[12];
	int i;
	int r;

	memcpy(w, payload, sizeof(w));
	for (i = 0; i < 12; i++) {
		/* Reject out-of-range garbage (> +/-2.0 in Q15) */
		if (w[i] < -65536 || w[i] > 65536)
			return -EINVAL;
	}
	for (r = 0; r < 3; r++) {
		int32_t off_q12 = q15_to_q12(w[r * 4 + 0]);

		if (off_q12 < DIJUN_COLOR_OFF_MIN || off_q12 > DIJUN_COLOR_OFF_MAX)
			return -EINVAL;
		out_off[r] = off_q12;
		out_mat[r * 3 + 0] = q15_to_q12(w[r * 4 + 1]);
		out_mat[r * 3 + 1] = q15_to_q12(w[r * 4 + 2]);
		out_mat[r * 3 + 2] = q15_to_q12(w[r * 4 + 3]);
	}
	if (!dijun_color_matrix_is_safe(out_mat, out_off))
		return -EINVAL;
	return 0;
}

#define DIJUN_GMP_BIT_COLOR_ENHANCE (1u << 0)
#define DIJUN_GMP_BIT_NATURAL_TONE  (1u << 1)
#define DIJUN_GMP_BIT_EYE_PROTECT   (1u << 2)
#define DIJUN_GMP_BIT_EBOOK_COLOR   (1u << 3)
#define DIJUN_GMP_BIT_EBOOK_MONO    (1u << 4)

static void rebuild_gmp_matrix(struct dijun_color_pipeline *p)
{
	/* Neutral presets (kEbookMono, kEbookColor, kVivid) sum strictly to 4096 per row;
	 * kEyeProtect and kNaturalTone apply intentional warm channel scaling (G/B < 4096). */
	static const int32_t kZeroOff[3] = {0, 0, 0};
	static const int32_t kEbookMono[9] = {
		871, 2929, 296,
		871, 2929, 296,
		871, 2929, 296
	};
	static const int32_t kEbookColor[9] = {
		2645, 1318,  133,
		 392, 3571,  133,
		 392, 1318, 2386
	};
	static const int32_t kVivid[9] = {
		4580, -439,  -45,
		-131, 4272,  -45,
		-131, -439, 4666
	};
	static const int32_t kEyeProtect[9] = {
		4096,    0,    0,
		   0, 3686,    0,
		   0,    0, 2949
	};
	/*
	 * b000028 Track-3: Natural Color Temperature (0x400001 / 0x47) NO LONGER
	 * applies a static yellow matrix here. Instead, DIJUN_GMP_BIT_NATURAL_TONE
	 * signals DIJUN_COLOR_FLAG_NATURAL_TONE to composer_host so real-time
	 * ambient CCT adaptation (dijun_vdi_apply_truetone_ambient_cct) drives
	 * PostPQ when a valid sensor sample exists, and stays strictly identity
	 * when no sample is available.
	 */
	static const struct {
		uint32_t bit;
		const int32_t *mat;
	} kLayers[] = {
		{DIJUN_GMP_BIT_COLOR_ENHANCE, kVivid},
		{DIJUN_GMP_BIT_EYE_PROTECT,   kEyeProtect},
		{DIJUN_GMP_BIT_EBOOK_COLOR,   kEbookColor},
		{DIJUN_GMP_BIT_EBOOK_MONO,    kEbookMono},
	};
	int32_t acc[9];
	int32_t off[3];
	int has_any = 0;
	size_t i;

	mat_set_identity(acc, off);
	for (i = 0u; i < sizeof(kLayers) / sizeof(kLayers[0]); i++) {
		if ((p->gmp_active_mask & kLayers[i].bit) == 0u)
			continue;
		if (!has_any) {
			memcpy(acc, kLayers[i].mat, sizeof(acc));
			memset(off, 0, sizeof(off));
			has_any = 1;
		} else {
			int32_t tmp[9];
			int32_t tmp_o[3];

			mat_compose_q12(kLayers[i].mat, kZeroOff, acc, off, tmp, tmp_o);
			memcpy(acc, tmp, sizeof(acc));
			memcpy(off, tmp_o, sizeof(off));
		}
	}
	memcpy(p->gmp_mat, acc, sizeof(p->gmp_mat));
	memcpy(p->gmp_off, off, sizeof(p->gmp_off));
	p->gmp_active = (p->gmp_active_mask != 0u && !mat_is_identity(acc, off)) ? 1 : 0;
	p->ebook_active = ((p->gmp_active_mask &
		(DIJUN_GMP_BIT_EBOOK_MONO | DIJUN_GMP_BIT_EBOOK_COLOR)) != 0u) ? 1 : 0;
}

static int apply_gmp_mode(struct dijun_color_pipeline *p, int32_t eff_mode, int from_dimming)
{
	const uint32_t umode = (uint32_t)eff_mode;
	const uint32_t low_mode = umode & 0xffu;
	const uint32_t high = umode & ~0xffu;
	const uint32_t kHighReset = (uint32_t)(DIJUN_DE_MODE_DISPLAYP3 |
		DIJUN_DE_MODE_HDR | DIJUN_DE_MODE_HLG);
	const uint32_t prev_mask = p->gmp_active_mask;
	uint32_t high_bits = 0u;

	/*
	 * b000028 Track-3: Decouple DIJUN_DE_MODE_GMP_PLUS (0x00800000) from kVivid
	 * so Standard/multi-panel modes carrying bit 23 never stack oversaturation
	 * or turn off flat_mode / CIE 2015 3DLUT.
	 */
	if ((high & (uint32_t)DIJUN_DE_MODE_COLOR_ENHANCE) != 0u)
		high_bits |= DIJUN_GMP_BIT_COLOR_ENHANCE;
	if ((high & (uint32_t)DIJUN_DE_MODE_EYE_PROTECT) != 0u)
		high_bits |= DIJUN_GMP_BIT_EYE_PROTECT;
	if ((high & (uint32_t)DIJUN_DE_MODE_NATURAL_TONE) != 0u)
		high_bits |= DIJUN_GMP_BIT_NATURAL_TONE;

	/*
	 * Align with DisplayEngineImpl::SetGmp @ 0x2abc00 and
	 * libdisplay_engine_service.z.so @ 0x93424:
	 *  - Direct calls inspect low byte (eff_mode & 0xff) first so high bits never
	 *    override explicit *_DISABLE or direct 0x00200001/0x00100000 resets.
	 *  - 0xcd/0xce dimming packets carry real_mode where display_engine_service
	 *    ORs bit 0 (0x00000001) onto high-bit modes (e.g. Vivid = 0x00100001)
	 *    and DisplayEngineImpl::SetGmp forwards full real_mode to SetGmpParam.
	 */
	switch (low_mode) {
	case DIJUN_DE_MODE_DEFAULT:
		if (from_dimming && high_bits != 0u && (high & kHighReset) == 0u)
			p->gmp_active_mask = high_bits;
		else
			p->gmp_active_mask = 0u;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_HLG_LEGACY:
	case DIJUN_DE_MODE_DATA_HDR10:
		p->gmp_active_mask = 0u;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_DISABLE:
		if (from_dimming && high_bits != 0u && (high & kHighReset) == 0u)
			p->gmp_active_mask = high_bits;
		else
			p->gmp_active_mask = 0u;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_EBOOK_DISABLE:
		p->gmp_active_mask &= ~(DIJUN_GMP_BIT_EBOOK_MONO | DIJUN_GMP_BIT_EBOOK_COLOR);
		if (p->gmp_active_mask != prev_mask || p->gmp_active_mask == 0u)
			p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_EYE_PROTECT_DISABLE:
		p->gmp_active_mask &= ~DIJUN_GMP_BIT_EYE_PROTECT;
		if (p->gmp_active_mask != prev_mask || p->gmp_active_mask == 0u)
			p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_NATURAL_TONE_DISABLE:
		p->gmp_active_mask &= ~DIJUN_GMP_BIT_NATURAL_TONE;
		if (p->gmp_active_mask != prev_mask || p->gmp_active_mask == 0u)
			p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_EBOOK:
		p->gmp_active_mask &= ~DIJUN_GMP_BIT_EBOOK_COLOR;
		p->gmp_active_mask |= DIJUN_GMP_BIT_EBOOK_MONO;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_EBOOK_COLOR:
		p->gmp_active_mask &= ~DIJUN_GMP_BIT_EBOOK_MONO;
		p->gmp_active_mask |= DIJUN_GMP_BIT_EBOOK_COLOR;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_USER:
		p->gmp_active_mask |= DIJUN_GMP_BIT_COLOR_ENHANCE;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_EYE_PROTECT_ENABLE:
		p->gmp_active_mask |= DIJUN_GMP_BIT_EYE_PROTECT;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	case DIJUN_DE_MODE_NATURAL_TONE_ENABLE:
		p->gmp_active_mask |= DIJUN_GMP_BIT_NATURAL_TONE;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	default:
		break;
	}

	if (from_dimming && high_bits != 0u && (high & kHighReset) == 0u) {
		p->gmp_active_mask = high_bits;
		p->gmp_mode = eff_mode;
		rebuild_gmp_matrix(p);
		return 1;
	}
	return 0;
}

void dijun_color_pipeline_init(struct dijun_color_pipeline *p)
{
	if (p == NULL)
		return;
	memset(p, 0, sizeof(*p));
	mat_set_identity(p->xcc_mat, p->xcc_off);
	mat_set_identity(p->gmp_mat, p->gmp_off);
	p->last_state.magic = DIJUN_COLOR_STATE_MAGIC;
	p->last_state.version = DIJUN_COLOR_STATE_VERSION;
	mat_set_identity(p->last_state.matrix, p->last_state.offset);
	p->last_state.crc32 = dijun_color_state_crc32(&p->last_state);
	p->initialized = 1;
}

int dijun_color_pipeline_apply(struct dijun_color_pipeline *p,
	int32_t component, int32_t mode,
	const uint8_t *data, size_t data_len,
	struct dijun_color_effect_state *out_state,
	int *out_changed)
{
	struct dijun_color_pipeline snap;
	struct dijun_color_effect_state next_st;
	int32_t eff_mode = mode;
	uint32_t low_mode = 0u;
	size_t payload_len = data_len;
	int from_dimming = 0;
	int handled = 0;
	int changed = 0;

	if (out_changed != NULL)
		*out_changed = 0;
	if (p == NULL)
		return -EINVAL;
	if (!p->initialized)
		dijun_color_pipeline_init(p);

	if (component != DIJUN_DE_FEATURE_GMP && component != DIJUN_DE_FEATURE_XCC)
		return 0;
	if (data == NULL && data_len > 0u)
		return -EINVAL;

	/* Unwrap MODE_DIMMING (0xcd / 0xce) trailing 16B descriptor: {real_mode, cur, total, rsvd}. */
	if (mode == DIJUN_DE_MODE_DIMMING || mode == DIJUN_DE_MODE_DIMMING_EX) {
		uint32_t real_mode = 0u;

		if (data == NULL || data_len < 16u)
			return -EINVAL;
		memcpy(&real_mode, data + (data_len - 16u), sizeof(real_mode));
		eff_mode = (int32_t)real_mode;
		payload_len = data_len - 16u;
		from_dimming = 1;
	}
	if (eff_mode < 0)
		return 0;
	low_mode = (uint32_t)eff_mode & 0xffu;

	snap = *p;
	if (component == DIJUN_DE_FEATURE_XCC) {
		/*
		 * Direct calls align with SetXcc @ 0x20db84: low-byte DISABLE/DEFAULT resets
		 * even if a 48B all-zero buffer is attached.
		 * 0xcd/0xce dimming packets align with SetXccDimming @ 0x20e6d0: a non-zero
		 * 48B Q15 color-temp dimming payload is parsed and applied even when
		 * display_engine_service ORs bit 0 onto real_mode (low_mode == 0 or 1);
		 * 0B or 48B all-zero dimming payloads with low_mode in {0, 1} reset XCC.
		 */
		int dimming_is_reset = 0;

		if (from_dimming && (low_mode == DIJUN_DE_MODE_DISABLE ||
		    low_mode == DIJUN_DE_MODE_DEFAULT)) {
			if (data == NULL || payload_len == 0u) {
				dimming_is_reset = 1;
			} else if (payload_len == 48u) {
				size_t zi;

				dimming_is_reset = 1;
				for (zi = 0u; zi < 48u; zi++) {
					if (data[zi] != 0u) {
						dimming_is_reset = 0;
						break;
					}
				}
			}
		}

		if ((!from_dimming && (low_mode == DIJUN_DE_MODE_DISABLE ||
		     low_mode == DIJUN_DE_MODE_DEFAULT)) || dimming_is_reset) {
			mat_set_identity(p->xcc_mat, p->xcc_off);
			p->xcc_active = 0;
			p->xcc_mode = eff_mode;
			handled = 1;
		} else if (data != NULL && payload_len == 48u) {
			int32_t m[9];
			int32_t o[3];

			if (parse_xcc_48b_q15(data, m, o) != 0)
				return -EINVAL;
			if (mat_is_identity(m, o)) {
				mat_set_identity(p->xcc_mat, p->xcc_off);
				p->xcc_active = 0;
			} else {
				memcpy(p->xcc_mat, m, sizeof(m));
				memcpy(p->xcc_off, o, sizeof(o));
				p->xcc_active = 1;
			}
			p->xcc_mode = eff_mode;
			handled = 1;
		} else if (payload_len > 0u &&
		           (low_mode == DIJUN_DE_MODE_XCC_CHANGE ||
		            low_mode == DIJUN_DE_MODE_DATA_XCC ||
		            low_mode == DIJUN_DE_MODE_3D_COLORTMP ||
		            from_dimming)) {
			return -EINVAL;
		}
	} else if (component == DIJUN_DE_FEATURE_GMP) {
		handled = apply_gmp_mode(p, eff_mode, from_dimming);
	}

	if (!handled)
		return 0;

	memset(&next_st, 0, sizeof(next_st));
	next_st.magic = DIJUN_COLOR_STATE_MAGIC;
	next_st.version = DIJUN_COLOR_STATE_VERSION;
	next_st.color_mode = p->gmp_mode;
	next_st.xcc_mode = p->xcc_mode;
	if (p->xcc_active && p->gmp_active) {
		mat_compose_q12(p->xcc_mat, p->xcc_off, p->gmp_mat, p->gmp_off,
			next_st.matrix, next_st.offset);
	} else if (p->xcc_active) {
		memcpy(next_st.matrix, p->xcc_mat, sizeof(next_st.matrix));
		memcpy(next_st.offset, p->xcc_off, sizeof(next_st.offset));
	} else if (p->gmp_active) {
		memcpy(next_st.matrix, p->gmp_mat, sizeof(next_st.matrix));
		memcpy(next_st.offset, p->gmp_off, sizeof(next_st.offset));
	} else {
		mat_set_identity(next_st.matrix, next_st.offset);
	}

	if (!mat_is_identity(next_st.matrix, next_st.offset)) {
		if (!dijun_color_matrix_is_safe(next_st.matrix, next_st.offset)) {
			*p = snap;
			return -EINVAL;
		}
		next_st.flags |= DIJUN_COLOR_FLAG_ACTIVE;
	}
	if (p->xcc_active)
		next_st.flags |= DIJUN_COLOR_FLAG_HAS_XCC;
	if (p->gmp_active)
		next_st.flags |= DIJUN_COLOR_FLAG_HAS_GMP;
	if (p->ebook_active)
		next_st.flags |= DIJUN_COLOR_FLAG_EBOOK;
	if ((p->gmp_active_mask & DIJUN_GMP_BIT_NATURAL_TONE) != 0u)
		next_st.flags |= DIJUN_COLOR_FLAG_NATURAL_TONE;

	if (p->seq == 0u ||
	    next_st.flags != p->last_state.flags ||
	    next_st.color_mode != p->last_state.color_mode ||
	    next_st.xcc_mode != p->last_state.xcc_mode ||
	    memcmp(next_st.matrix, p->last_state.matrix, sizeof(next_st.matrix)) != 0 ||
	    memcmp(next_st.offset, p->last_state.offset, sizeof(next_st.offset)) != 0) {
		p->seq++;
		if (p->seq == 0u)
			p->seq = 1u;
		next_st.seq = p->seq;
		next_st.crc32 = dijun_color_state_crc32(&next_st);
		p->last_state = next_st;
		changed = 1;
	} else {
		next_st = p->last_state;
		changed = 0;
	}

	if (out_state != NULL)
		*out_state = next_st;
	if (out_changed != NULL)
		*out_changed = changed;
	return 1;
}

static uint64_t color_now_mono_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0ull;
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int send_color_ipc_one(const char *sock_path, uint32_t seq)
{
	struct sockaddr_un addr;
	struct dijun_aod_ipc_msg msg;
	size_t len;
	int sfd;
	ssize_t n;
	int rc = 0;

	if (sock_path == NULL || sock_path[0] != '/')
		return -EINVAL;
	len = strlen(sock_path);
	if (len >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;
	sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (sfd < 0)
		return -errno;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, sock_path, len + 1u);
	memset(&msg, 0, sizeof(msg));
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = (uint16_t)DIJUN_AOD_CMD_COLOR_UPDATE;
	msg.battery_pct = 0xFFu;
	msg.charging = 0xFFu;
	msg.shift_step = seq;
	msg.timestamp_ns = color_now_mono_ns();
	n = sendto(sfd, &msg, sizeof(msg), MSG_DONTWAIT | MSG_NOSIGNAL,
		(const struct sockaddr *)&addr,
		(socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1u));
	if (n != (ssize_t)sizeof(msg))
		rc = (n < 0) ? -errno : -EIO;
	(void)close(sfd);
	return rc;
}

int dijun_color_notify_ipc(uint32_t seq, const char *sock_path_override)
{
	int ipc_rc;

	if (sock_path_override != NULL && sock_path_override[0] == '/') {
		ipc_rc = send_color_ipc_one(sock_path_override, seq);
	} else {
		const char *env_sock = getenv(DIJUN_AOD_IPC_ENV_KEY);
		if (env_sock != NULL && env_sock[0] == '/' && strstr(env_sock, "..") == NULL) {
			ipc_rc = send_color_ipc_one(env_sock, seq);
		} else {
			ipc_rc = send_color_ipc_one(DIJUN_AOD_IPC_SOCK_DISPLAY, seq);
			if (ipc_rc != 0)
				ipc_rc = send_color_ipc_one(DIJUN_AOD_IPC_SOCK_VENDOR, seq);
		}
	}
	return ipc_rc;
}

int dijun_color_publish_state_and_notify(const struct dijun_color_effect_state *st,
	const char *state_path_override,
	const char *sock_path_override,
	int *out_ipc_rc)
{
	const char *dst_path;
	const char *env_path;
	const char *slash;
	char tmp_path[512];
	size_t dir_len;
	size_t off = 0u;
	int fd;
	int rc = 0;
	int ipc_rc = 0;

	if (out_ipc_rc != NULL)
		*out_ipc_rc = 0;
	if (!dijun_color_state_is_valid(st))
		return -EINVAL;
	if (state_path_override != NULL && state_path_override[0] == '/' &&
	    strstr(state_path_override, "..") == NULL) {
		dst_path = state_path_override;
	} else {
		env_path = getenv(DIJUN_COLOR_STATE_ENV_KEY);
		dst_path = (env_path != NULL && env_path[0] == '/' && strstr(env_path, "..") == NULL) ?
			env_path : DIJUN_COLOR_STATE_PATH;
	}
	slash = strrchr(dst_path, '/');
	if (slash == NULL || slash == dst_path)
		return -EINVAL;
	dir_len = (size_t)(slash - dst_path);
	if (snprintf(tmp_path, sizeof(tmp_path), "%.*s/.display_color.tmp.%ld.%u",
	    (int)dir_len, dst_path, (long)getpid(), (unsigned)st->seq) >= (int)sizeof(tmp_path))
		return -ENAMETOOLONG;

	(void)unlink(tmp_path);
	fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;
	while (off < sizeof(*st)) {
		ssize_t n = write(fd, (const uint8_t *)st + off, sizeof(*st) - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			rc = -errno;
			break;
		}
		if (n == 0) {
			rc = -EIO;
			break;
		}
		off += (size_t)n;
	}
	(void)close(fd);
	if (rc != 0 || rename(tmp_path, dst_path) != 0) {
		if (rc == 0)
			rc = -errno;
		(void)unlink(tmp_path);
		return rc;
	}

	ipc_rc = dijun_color_notify_ipc(st->seq, sock_path_override);
	if (out_ipc_rc != NULL)
		*out_ipc_rc = ipc_rc;
	return 0;
}

#define DIJUN_DE_POLICY_BIT_DC          (1u << 0)
#define DIJUN_DE_POLICY_BIT_DC_BL       (1u << 1)
#define DIJUN_DE_POLICY_BIT_GIR         (1u << 2)
#define DIJUN_DE_POLICY_BIT_DBI_EN      (1u << 3)
#define DIJUN_DE_POLICY_BIT_DBI_RAW     (1u << 4)
#define DIJUN_DE_POLICY_BIT_MULTI_COLOR (1u << 5)
#define DIJUN_DE_POLICY_BIT_PRESET      (1u << 6)
#define DIJUN_DE_POLICY_BIT_D75         (1u << 7)
#define DIJUN_DE_POLICY_BIT_TRUETONE    (1u << 8)

void dijun_de_mi_disp_policy_init(struct dijun_de_mi_disp_policy_cache *c)
{
	if (c == NULL)
		return;
	memset(c, 0, sizeof(*c));
	c->gir_policy = 2u;              /* AUTO_BL default */
	c->dbi_enable = 1u;              /* Auto shell-thermal DBI default */
	c->multi_screen_same_color = 1u; /* 小米屏幕多屏同色 default ON */
	c->initialized = 1;
}

int dijun_de_mi_disp_policy_apply(struct dijun_de_mi_disp_policy_cache *c,
	int32_t op, const uint8_t *data, size_t data_len, int *out_changed)
{
	uint32_t val = 0u;
	uint32_t *slot = NULL;
	uint32_t bit = 0u;

	if (out_changed != NULL)
		*out_changed = 0;
	if (c == NULL)
		return -EINVAL;
	if (!c->initialized)
		dijun_de_mi_disp_policy_init(c);
	if (data == NULL || data_len < sizeof(uint32_t))
		return -EINVAL;
	memcpy(&val, data, sizeof(val));

	switch (op) {
	case DIJUN_DE_MI_DISP_OP_DC:
		if (val > 1u)
			return -EINVAL;
		slot = &c->dc_enable;
		bit = DIJUN_DE_POLICY_BIT_DC;
		break;
	case DIJUN_DE_MI_DISP_OP_DC_BACKLIGHT:
		if (val > 16383u)
			return -EINVAL;
		slot = &c->dc_backlight;
		bit = DIJUN_DE_POLICY_BIT_DC_BL;
		break;
	case DIJUN_DE_MI_DISP_OP_GIR_POLICY:
		if (val > 2u)
			return -EINVAL;
		slot = &c->gir_policy;
		bit = DIJUN_DE_POLICY_BIT_GIR;
		break;
	case DIJUN_DE_MI_DISP_OP_DBI_ENABLE:
		if (val > 1u)
			return -EINVAL;
		if ((c->has_mask & DIJUN_DE_POLICY_BIT_DBI_EN) != 0u &&
		    c->dbi_enable == val && c->dbi_raw == 0u &&
		    (c->has_mask & DIJUN_DE_POLICY_BIT_DBI_RAW) == 0u) {
			c->dedup_skips++;
			return 1;
		}
		c->dbi_enable = val;
		c->dbi_raw = 0u;
		c->has_mask |= DIJUN_DE_POLICY_BIT_DBI_EN;
		c->has_mask &= ~DIJUN_DE_POLICY_BIT_DBI_RAW;
		c->seq++;
		if (c->seq == 0u)
			c->seq = 1u;
		if (out_changed != NULL)
			*out_changed = 1;
		return 1;
	case DIJUN_DE_MI_DISP_OP_DBI_RAW:
		if (val != 0u && (val < 20u || val > 52u))
			return -EINVAL;
		slot = &c->dbi_raw;
		bit = DIJUN_DE_POLICY_BIT_DBI_RAW;
		break;
	case DIJUN_DE_MI_DISP_OP_MULTI_SAME_COLOR:
		if (val > 1u)
			return -EINVAL;
		slot = &c->multi_screen_same_color;
		bit = DIJUN_DE_POLICY_BIT_MULTI_COLOR;
		break;
	case DIJUN_DE_MI_DISP_OP_TRUETONE_ENABLE:
		if (val > 1u)
			return -EINVAL;
		slot = &c->truetone_enable;
		bit = DIJUN_DE_POLICY_BIT_TRUETONE;
		break;
	case DIJUN_DE_MI_DISP_OP_CIE2015_D75:
		if (val > 1u)
			return -EINVAL;
		slot = &c->cie2015_d75;
		bit = DIJUN_DE_POLICY_BIT_D75;
		break;
	case DIJUN_DE_MI_DISP_OP_COLOR_MODE_PRESET:
		if (val > 3u)
			return -EINVAL;
		slot = &c->color_mode_preset;
		bit = DIJUN_DE_POLICY_BIT_PRESET;
		break;
	default:
		return 0;
	}

	if ((c->has_mask & bit) != 0u && *slot == val) {
		c->dedup_skips++;
		return 1;
	}
	*slot = val;
	c->has_mask |= bit;
	c->seq++;
	if (c->seq == 0u)
		c->seq = 1u;
	if (out_changed != NULL)
		*out_changed = 1;
	return 1;
}

int dijun_de_mi_disp_policy_publish_and_notify(const struct dijun_de_mi_disp_policy_cache *c,
	const char *policy_path_override,
	const char *sock_path_override,
	int *out_ipc_rc)
{
	const char *dst_path;
	const char *env_path;
	const char *slash;
	char tmp_path[512];
	char text[1024];
	int pos = 0;
	size_t dir_len;
	size_t off = 0u;
	int fd;
	int rc = 0;
	int ipc_rc = 0;

	if (out_ipc_rc != NULL)
		*out_ipc_rc = 0;
	if (c == NULL || !c->initialized)
		return -EINVAL;
	if (policy_path_override != NULL && policy_path_override[0] == '/' &&
	    strstr(policy_path_override, "..") == NULL) {
		dst_path = policy_path_override;
	} else {
		env_path = getenv("DIJUN_MI_DISP_POLICY_PATH");
		dst_path = (env_path != NULL && env_path[0] == '/' && strstr(env_path, "..") == NULL) ?
			env_path : "/data/vendor/display/mi_disp_policy.conf";
	}
	slash = strrchr(dst_path, '/');
	if (slash == NULL || slash == dst_path)
		return -EINVAL;
	dir_len = (size_t)(slash - dst_path);
	if (snprintf(tmp_path, sizeof(tmp_path), "%.*s/.mi_disp_policy.tmp.%ld.%u",
	    (int)dir_len, dst_path, (long)getpid(), (unsigned)c->seq) >= (int)sizeof(tmp_path))
		return -ENAMETOOLONG;

	pos = snprintf(text, sizeof(text),
		"# Shared Xiaomi 15S Pro (dijun) display policy contract\n");
	if (pos < 0 || (size_t)pos >= sizeof(text))
		return -ENOSPC;
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_D75) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "cie2015_d75=%u\n", c->cie2015_d75);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_PRESET) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "color_mode_preset=%u\n", c->color_mode_preset);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_DC_BL) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "dc_backlight=%u\n", c->dc_backlight);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_DC) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "dc_enable=%u\n", c->dc_enable);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_DBI_EN) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "dbi_enable=%u\n", c->dbi_enable);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_DBI_RAW) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "dbi_raw=%u\n", c->dbi_raw);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_GIR) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "gir_policy=%u\n", c->gir_policy);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_MULTI_COLOR) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "multi_screen_same_color=%u\n",
			c->multi_screen_same_color);
	if ((c->has_mask & DIJUN_DE_POLICY_BIT_TRUETONE) != 0u)
		pos += snprintf(text + pos, sizeof(text) - (size_t)pos, "truetone_enable=%u\n", c->truetone_enable);
	if (pos <= 0 || (size_t)pos >= sizeof(text))
		return -ENOSPC;

	(void)unlink(tmp_path);
	fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;
	while (off < (size_t)pos) {
		ssize_t n = write(fd, text + off, (size_t)pos - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			rc = -errno;
			break;
		}
		if (n == 0) {
			rc = -EIO;
			break;
		}
		off += (size_t)n;
	}
	(void)close(fd);
	if (rc != 0 || rename(tmp_path, dst_path) != 0) {
		if (rc == 0)
			rc = -errno;
		(void)unlink(tmp_path);
		return rc;
	}

	ipc_rc = dijun_color_notify_ipc(c->seq, sock_path_override);
	if (out_ipc_rc != NULL)
		*out_ipc_rc = ipc_rc;
	return 0;
}

static int send_ambient_cct_ipc_one(const char *sock_path, uint32_t cct_kelvin,
	uint32_t lux, uint64_t timestamp_ns)
{
	struct sockaddr_un addr;
	struct dijun_aod_ipc_msg msg;
	size_t len;
	int sfd;
	ssize_t n;
	int rc = 0;

	if (sock_path == NULL || sock_path[0] != '/')
		return -EINVAL;
	len = strlen(sock_path);
	if (len >= sizeof(addr.sun_path))
		return -ENAMETOOLONG;
	sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (sfd < 0)
		return -errno;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, sock_path, len + 1u);
	memset(&msg, 0, sizeof(msg));
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = (uint16_t)DIJUN_AOD_CMD_AMBIENT_CCT;
	msg.battery_pct = 0xFFu;
	msg.charging = 0xFFu;
	msg.ambient_lux = lux;
	msg.dwell_ms = cct_kelvin;
	msg.timestamp_ns = timestamp_ns != 0ull ? timestamp_ns : color_now_mono_ns();
	n = sendto(sfd, &msg, sizeof(msg), MSG_DONTWAIT | MSG_NOSIGNAL,
		(const struct sockaddr *)&addr,
		(socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1u));
	if (n != (ssize_t)sizeof(msg))
		rc = (n < 0) ? -errno : -EIO;
	(void)close(sfd);
	return rc;
}

int dijun_de_notify_ambient_cct_ipc(uint32_t cct_kelvin, uint32_t lux,
	uint64_t timestamp_ns, const char *sock_path_override)
{
	if (cct_kelvin < 2000u || cct_kelvin > 12000u || lux > 200000u)
		return -EINVAL;
	if (sock_path_override != NULL && sock_path_override[0] == '/')
		return send_ambient_cct_ipc_one(sock_path_override, cct_kelvin, lux, timestamp_ns);
	{
		const char *env_sock = getenv(DIJUN_AOD_IPC_ENV_KEY);
		int rc;

		if (env_sock != NULL && env_sock[0] == '/' && strstr(env_sock, "..") == NULL)
			return send_ambient_cct_ipc_one(env_sock, cct_kelvin, lux, timestamp_ns);
		rc = send_ambient_cct_ipc_one(DIJUN_AOD_IPC_SOCK_DISPLAY, cct_kelvin, lux, timestamp_ns);
		if (rc != 0)
			rc = send_ambient_cct_ipc_one(DIJUN_AOD_IPC_SOCK_VENDOR, cct_kelvin, lux, timestamp_ns);
		return rc;
	}
}
