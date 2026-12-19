/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure C11 libm-free color pipeline for DisplayEngineWrapperService (HDI 1.1).
 * Translates FEATURE_GMP (3) and FEATURE_XCC (4, incl. 0xcd dimming packets)
 * into a safe Q12 3x4 PostPQ matrix, atomically publishes display_color.state,
 * and signals composer_vdi via DIJUN_AOD_CMD_COLOR_UPDATE over aod_ipc.sock.
 */
#ifndef DIJUN_COLOR_MATH_H
#define DIJUN_COLOR_MATH_H

#include <stddef.h>
#include <stdint.h>

#include "../composer_vdi/dijun_color_state.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_DE_FEATURE_GMP               3
#define DIJUN_DE_FEATURE_XCC               4

#define DIJUN_DE_MODE_INVALID              (-1)
#define DIJUN_DE_MODE_DISABLE              0
#define DIJUN_DE_MODE_DEFAULT              1
#define DIJUN_DE_MODE_USER                 2
#define DIJUN_DE_MODE_EBOOK                17
#define DIJUN_DE_MODE_EBOOK_DISABLE        18
#define DIJUN_DE_MODE_3D_COLORTMP          23
#define DIJUN_DE_MODE_XCC_CHANGE           0x2d
#define DIJUN_DE_MODE_NATURAL_TONE_ENABLE  0x47
#define DIJUN_DE_MODE_NATURAL_TONE_DISABLE 0x48
#define DIJUN_DE_MODE_EYE_PROTECT_ENABLE   0x49
#define DIJUN_DE_MODE_EYE_PROTECT_DISABLE  0x4a
#define DIJUN_DE_MODE_HLG_LEGACY           0x55
#define DIJUN_DE_MODE_COLOR_INVERSE        0x66
#define DIJUN_DE_MODE_EBOOK_COLOR          0xab
#define DIJUN_DE_MODE_DATA_HDR10           0xca
#define DIJUN_DE_MODE_DATA_XCC             0xcb
#define DIJUN_DE_MODE_DIMMING              0xcd
#define DIJUN_DE_MODE_DIMMING_EX           0xce

#define DIJUN_DE_MODE_DISPLAYP3            0x00002000
#define DIJUN_DE_MODE_HDR                  0x00060000
#define DIJUN_DE_MODE_HLG                  0x000a0000
#define DIJUN_DE_MODE_COLOR_ENHANCE        0x00100000
#define DIJUN_DE_MODE_EYE_PROTECT          0x00200000
#define DIJUN_DE_MODE_NATURAL_TONE         0x00400000
#define DIJUN_DE_MODE_GMP_PLUS             0x00800000

struct dijun_color_pipeline {
	int      initialized;
	int      xcc_active;
	int32_t  xcc_mat[9];
	int32_t  xcc_off[3];
	int32_t  xcc_mode;
	int      gmp_active;
	uint32_t gmp_active_mask;
	int32_t  gmp_mat[9];
	int32_t  gmp_off[3];
	int32_t  gmp_mode;
	int      ebook_active;
	int      pending_notify;
	uint32_t seq;
	struct dijun_color_effect_state last_state;
};

void dijun_color_pipeline_init(struct dijun_color_pipeline *p);

/*
 * Returns:
 *   1 if handled (out_changed indicates whether composed state differed from last_state)
 *   0 if ignored / unrelated component or mode
 *  -EINVAL if payload was malformed or violated anti-blackout/range guard (state preserved)
 */
int dijun_color_pipeline_apply(struct dijun_color_pipeline *p,
	int32_t component, int32_t mode,
	const uint8_t *data, size_t data_len,
	struct dijun_color_effect_state *out_state,
	int *out_changed);

/* Sends DIJUN_AOD_CMD_COLOR_UPDATE for seq to aod_ipc.sock (returns 0 or -errno). */
int dijun_color_notify_ipc(uint32_t seq, const char *sock_path_override);

/*
 * Atomically writes st to state_path_override (or env/default DIJUN_COLOR_STATE_PATH)
 * with O_CREAT|O_EXCL|O_NOFOLLOW (0644) + rename (zero fchmod, zero dir open),
 * then notifies composer_vdi via DIJUN_AOD_CMD_COLOR_UPDATE.
 * Returns 0 once the state file is atomically persisted; out_ipc_rc captures sendto status.
 */
int dijun_color_publish_state_and_notify(const struct dijun_color_effect_state *st,
	const char *state_path_override,
	const char *sock_path_override,
	int *out_ipc_rc);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_COLOR_MATH_H */
