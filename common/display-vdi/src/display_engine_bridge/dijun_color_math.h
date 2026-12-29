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
/* P2-1A: Production DisplayEngine bridge routes for Xiaomi mi_disp 5 setters + ALS True Tone */
#define DIJUN_DE_FEATURE_MI_DISP_CTRL      0x4D490001
#define DIJUN_DE_FEATURE_AMBIENT_CCT       0x4D490002

#define DIJUN_DE_MI_DISP_OP_DC                 8
#define DIJUN_DE_MI_DISP_OP_DC_BACKLIGHT       18
#define DIJUN_DE_MI_DISP_OP_GIR_POLICY         19
#define DIJUN_DE_MI_DISP_OP_DBI_ENABLE         20
#define DIJUN_DE_MI_DISP_OP_DBI_RAW            21
#define DIJUN_DE_MI_DISP_OP_MULTI_SAME_COLOR   22
#define DIJUN_DE_MI_DISP_OP_TRUETONE_ENABLE    23
#define DIJUN_DE_MI_DISP_OP_CIE2015_D75        24
#define DIJUN_DE_MI_DISP_OP_COLOR_MODE_PRESET  25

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

struct dijun_de_mi_disp_policy_cache {
	int      initialized;
	uint32_t seq;
	uint32_t dc_enable;
	uint32_t dc_backlight;
	uint32_t gir_policy;
	uint32_t dbi_enable;
	uint32_t dbi_raw;
	uint32_t multi_screen_same_color;
	uint32_t color_mode_preset;
	uint32_t cie2015_d75;
	uint32_t truetone_enable;
	uint32_t has_mask;
	uint32_t dedup_skips;
};

void dijun_de_mi_disp_policy_init(struct dijun_de_mi_disp_policy_cache *c);

/*
 * Applies a DIJUN_DE_MI_DISP_OP_* control command (4-byte uint32_t little-endian payload)
 * with strict parameter bounds and idempotent dedup.
 * Returns: 1 handled (out_changed set), 0 unknown op, -EINVAL out of bounds / bad payload.
 */
int dijun_de_mi_disp_policy_apply(struct dijun_de_mi_disp_policy_cache *c,
	int32_t op, const uint8_t *data, size_t data_len, int *out_changed);

/*
 * Atomically persists mi_disp_policy.conf (0644 O_CREAT|O_EXCL|O_NOFOLLOW + rename)
 * and wakes composer_vdi via DIJUN_AOD_CMD_COLOR_UPDATE over aod_ipc.sock.
 */
int dijun_de_mi_disp_policy_publish_and_notify(const struct dijun_de_mi_disp_policy_cache *c,
	const char *policy_path_override,
	const char *sock_path_override,
	int *out_ipc_rc);

/*
 * Validates and forwards an ambient CCT sample (cct_kelvin in [2000, 12000], lux <= 200000)
 * from DisplayEngineWrapperService to composer_vdi via DIJUN_AOD_CMD_AMBIENT_CCT.
 */
int dijun_de_notify_ambient_cct_ipc(uint32_t cct_kelvin, uint32_t lux,
	uint64_t timestamp_ns, const char *sock_path_override);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_COLOR_MATH_H */
