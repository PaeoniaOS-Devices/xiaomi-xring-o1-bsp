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
	static const int32_t kNaturalTone[9] = {
		4096,    0,    0,
		   0, 3973,    0,
		   0,    0, 3686
	};
	static const struct {
		uint32_t bit;
		const int32_t *mat;
	} kLayers[] = {
		{DIJUN_GMP_BIT_COLOR_ENHANCE, kVivid},
		{DIJUN_GMP_BIT_NATURAL_TONE,  kNaturalTone},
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

	if ((high & (uint32_t)(DIJUN_DE_MODE_COLOR_ENHANCE | DIJUN_DE_MODE_GMP_PLUS)) != 0u)
		high_bits |= DIJUN_GMP_BIT_COLOR_ENHANCE;
	if ((high & (uint32_t)DIJUN_DE_MODE_EYE_PROTECT) != 0u)
		high_bits |= DIJUN_GMP_BIT_EYE_PROTECT;
	if ((high & (uint32_t)DIJUN_DE_MODE_NATURAL_TONE) != 0u)
		high_bits |= DIJUN_GMP_BIT_NATURAL_TONE;

	/*
	 * Align with DisplayEngineImpl::SetGmp @ 0x2abc00: inspect low byte (eff_mode & 0xff)
	 * first for disable/reset/toggle commands so high bits never override *_DISABLE
	 * (e.g. 0x0020004a or 0x00200001). Direct calls with low==0 hit IsDisableMode(0, 0);
	 * 0xcd dimming packets forward high enable flags via SetGmpParam(real_mode).
	 */
	switch (low_mode) {
	case DIJUN_DE_MODE_DEFAULT:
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

	/* Unwrap MODE_DIMMING (0xcd) trailing 16B descriptor: {real_mode, cur, total, rsvd}. */
	if (mode == DIJUN_DE_MODE_DIMMING) {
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
		/* Align with SetXcc @ 0x20db84: check low-byte DISABLE/DEFAULT before 48B payload. */
		if (low_mode == DIJUN_DE_MODE_DISABLE ||
		    low_mode == DIJUN_DE_MODE_DEFAULT) {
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
		            low_mode == DIJUN_DE_MODE_3D_COLORTMP)) {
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
