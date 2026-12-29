/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Track 1: Unified local AF_UNIX SOCK_DGRAM control protocol for
 * Xiaomi o2s 1Hz GRAM Hardware AOD & <2ms LTPO touch boost convergence.
 *
 * All backlight / mi_disp doze_brightness / DRM DOZE -> DOZE_SUSPEND transitions
 * are owned exclusively by composer_vdi. External guards (dijun_smart_aod_daemon
 * and dijun_touch_gesture_guard) never write panel0-backlight or doze_brightness
 * directly; they notify composer_vdi over this non-blocking datagram socket.
 */
#ifndef DIJUN_AOD_IPC_H
#define DIJUN_AOD_IPC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_AOD_IPC_MAGIC      0x44414F44u /* 'DAOD' */
#define DIJUN_AOD_IPC_VERSION    1u

#define DIJUN_AOD_IPC_SOCK_DISPLAY "/data/vendor/display/aod_ipc.sock"
#define DIJUN_AOD_IPC_SOCK_VENDOR  "/data/vendor/dijun/aod_ipc.sock"
#define DIJUN_AOD_IPC_ENV_KEY      "DIJUN_AOD_IPC_SOCK"
/*
 * #09 (WS-A) DAC contract: composer_host runs with primary gid=3036 (composer_host)
 * and supplementary gid=1003 (graphics). BindAodIpcSocketOne sets group=1003 and
 * mode=0660 via chown/chmod (no fchmod/fchmodat) so root/graphics guards can sendto
 * without CAP_DAC_OVERRIDE. Option A tp_host relay (/data/vendor/tp_host/tp_feature.state)
 * flows through dijun_touch_gesture_guard (single writer) using existing commands
 * (e.g. DIJUN_AOD_CMD_FORCE_OFF with force_off=0/1) with 100% wire ABI compatibility.
 */
#define DIJUN_AOD_IPC_GRAPHICS_GID 1003u
#define DIJUN_AOD_IPC_SOCK_MODE    0660u

enum dijun_aod_ipc_cmd {
	DIJUN_AOD_CMD_NOP          = 0u,
	DIJUN_AOD_CMD_MINUTE_TICK  = 1u, /* Refresh clock/battery + Lissajous shift -> DOZE -> DOZE_SUSPEND */
	DIJUN_AOD_CMD_ALS_PROX     = 2u, /* Update ambient_lux (LBM=2 / HBM=1) & proximity pocket state */
	DIJUN_AOD_CMD_POCKET       = 3u, /* Explicit pocket occlusion (prox_near=1 -> OFF, 0 -> resume AOD) */
	DIJUN_AOD_CMD_TAP_WAKE     = 4u, /* Single-tap KEY_GOTO=354 wake into 1Hz GRAM AOD window */
	DIJUN_AOD_CMD_DWELL_EXPIRE = 5u, /* Scheduled AOD dwell expired -> DPMS OFF + BRI=0 + doze=0 */
	DIJUN_AOD_CMD_FORCE_OFF    = 6u, /* Hard force_aod_off=1 override -> DPMS OFF + BRI=0 */
	DIJUN_AOD_CMD_TOUCH_BOOST  = 7u, /* Screen-ON touch boost -> immediate 120Hz LTPO ramp */
	DIJUN_AOD_CMD_FP_PRESS     = 8u, /* Off-screen / AOD / PRE_ON fingerprint press -> play res/black anim */
	DIJUN_AOD_CMD_FP_RELEASE   = 9u, /* Fingerprint release / auth done -> clear anim overlay immediately */
	DIJUN_AOD_CMD_NATIVE_FRAME = 10u, /* R4P10-W3: Native Huawei AOD frame published (preserves 8/9 FP ABI) */
	DIJUN_AOD_CMD_COLOR_UPDATE = 11u, /* R8-R7: Reload /data/vendor/display/display_color.state & mi_disp_policy.conf */
	DIJUN_AOD_CMD_AMBIENT_CCT  = 12u  /* b000028 T3: Real ambient CCT sample (ambient_lux=lux, dwell_ms=cct_k) */
};

struct dijun_aod_ipc_msg {
	uint32_t magic;        /* DIJUN_AOD_IPC_MAGIC */
	uint16_t version;      /* DIJUN_AOD_IPC_VERSION */
	uint16_t cmd;          /* enum dijun_aod_ipc_cmd */
	uint32_t ambient_lux;  /* ALS ambient lux (0..100000) */
	uint8_t  prox_near;    /* 1 = pocket/face occluded, 0 = clear */
	uint8_t  force_off;    /* 1 = force_aod_off active */
	uint8_t  battery_pct;  /* 0..100, or 0xFF if unspecified */
	uint8_t  charging;     /* 1 = charging, 0 = discharging, 0xFF = unspecified */
	uint32_t dwell_ms;     /* Optional target dwell window in ms (0 = keep current) */
	uint32_t shift_step;   /* Monotonic burn-in step hint */
	uint64_t timestamp_ns; /* Sender CLOCK_MONOTONIC timestamp */
};

#ifdef __cplusplus
#define DIJUN_AOD_IPC_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define DIJUN_AOD_IPC_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

DIJUN_AOD_IPC_STATIC_ASSERT(sizeof(struct dijun_aod_ipc_msg) == 32u,
	"dijun_aod_ipc_msg wire size must remain 32 bytes");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, magic) == 0u,
	"dijun_aod_ipc_msg.magic offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, version) == 4u,
	"dijun_aod_ipc_msg.version offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, cmd) == 6u,
	"dijun_aod_ipc_msg.cmd offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, ambient_lux) == 8u,
	"dijun_aod_ipc_msg.ambient_lux offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, prox_near) == 12u,
	"dijun_aod_ipc_msg.prox_near offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, force_off) == 13u,
	"dijun_aod_ipc_msg.force_off offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, battery_pct) == 14u,
	"dijun_aod_ipc_msg.battery_pct offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, charging) == 15u,
	"dijun_aod_ipc_msg.charging offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, dwell_ms) == 16u,
	"dijun_aod_ipc_msg.dwell_ms offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, shift_step) == 20u,
	"dijun_aod_ipc_msg.shift_step offset mismatch");
DIJUN_AOD_IPC_STATIC_ASSERT(offsetof(struct dijun_aod_ipc_msg, timestamp_ns) == 24u,
	"dijun_aod_ipc_msg.timestamp_ns offset mismatch");

#undef DIJUN_AOD_IPC_STATIC_ASSERT

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AOD_IPC_H */
