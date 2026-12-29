/* SPDX-License-Identifier: Apache-2.0 */
/*
 * socperf_hint_rx.h -- Modular event-driven SocPerf semantic receiver &
 * arbitration state machine for dijun_xring_perf_daemon.
 *
 * Isolates all R8-r10 Stage 3A SocPerf forwarding logic into dedicated files
 * to preserve zero merge conflict with Stage 1C perf-standby changes.
 */
#ifndef DIJUN_SOCPERF_HINT_RX_H
#define DIJUN_SOCPERF_HINT_RX_H

#include "dijun_socperf_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_SP_RX_MAX_SLOTS       48U
#define DIJUN_SP_RX_RCVBUF_BYTES    (64 * 1024)
#define DIJUN_SP_RX_MAX_DRAIN_PKTS  64U
#define DIJUN_SP_RX_SCENE_TTL_MS    30000ULL
#define DIJUN_SP_RX_UID_RESSCHED    1096U

typedef enum {
    DIJUN_SP_SCENE_NONE         = 0,
    DIJUN_SP_SCENE_TOUCH_RENDER = 1,
    DIJUN_SP_SCENE_FLING        = 2,
    DIJUN_SP_SCENE_APP_START    = 3,
    DIJUN_SP_SCENE_CAMERA       = 4,
    DIJUN_SP_SCENE_GAME         = 5,
} dijun_socperf_scene_t;

typedef struct {
    bool active;
    int32_t res_id;
    int64_t value;
    uint64_t ttl_orig_ms;
    uint64_t expire_mono_ms;
} dijun_socperf_vote_t;

typedef struct {
    bool active;
    dijun_socperf_scene_t scene;
    bool keep_interaction;
    uint64_t next_expire_ms;
    uint64_t cpu_min_khz[4];
    uint64_t gpu_min_hz;
    uint64_t ddr_min_hz;
    unsigned l3_min_pct;
    int top_uclamp_min;
    int fg_uclamp_min;
    bool therm_clamped;
} dijun_socperf_arb_target_t;

typedef struct {
    int fd;
    char sock_name[DIJUN_SOCPERF_SOCK_NAME_MAX];
    bool allow_self_uid;
    bool ignore_clock_skew_for_test;
    uid_t extra_allowed_uid[2];
    size_t extra_allowed_uid_count;

    dijun_socperf_vote_t votes[DIJUN_SP_RX_MAX_SLOTS];
    char scenario_str[DIJUN_SOCPERF_SCENE_STR_MAX];
    uint64_t scenario_expire_ms;
    uint64_t scenario_perf_expire_ms;
    uint64_t scenario_camera_expire_ms;
    uint64_t scenario_game_expire_ms;
    bool scenario_perf_mode;
    bool scenario_camera_mode;
    bool scenario_game_mode;

    dijun_socperf_scene_t last_scene;
    uint32_t last_seq;
    bool has_last_seq;
    bool last_therm_clamped;
    int last_therm_clamp_level;
    uint64_t last_clamped_rx_pkts;

    uint64_t rx_packets_ok;
    uint64_t rx_batches;
    uint64_t rx_scenarios;
    uint64_t rx_resets;
    uint64_t rx_rejected_malformed;
    uint64_t rx_rejected_uid;
    uint64_t rx_rejected_stale;
    uint64_t rx_flushed_screen_off;
    uint64_t rx_expired_votes;
    uint64_t rx_therm_clamps;
} dijun_socperf_rx_t;

const char *dijun_socperf_scene_name(dijun_socperf_scene_t scene);

bool dijun_socperf_arb_effect_equal(const dijun_socperf_arb_target_t *a,
                                    const dijun_socperf_arb_target_t *b);

int dijun_socperf_rx_open(dijun_socperf_rx_t *rx, const char *sock_name, bool allow_self_uid);
void dijun_socperf_rx_close(dijun_socperf_rx_t *rx);

/* Clear all active votes & scenario latches (called immediately on screen-off/AOD). */
bool dijun_socperf_rx_clear_active(dijun_socperf_rx_t *rx);

/* Non-blocking discard of any queued datagrams (used on screen-on resume from standby). */
uint32_t dijun_socperf_rx_flush_socket(dijun_socperf_rx_t *rx);

/* Deterministic packet ingestion (validates UID, framing, CRC32, clock freshness). */
bool dijun_socperf_rx_ingest_packet(dijun_socperf_rx_t *rx,
                                    const void *buf, size_t len,
                                    uid_t sender_uid, uint64_t now_ms,
                                    bool *out_changed);

/* Non-blocking recvmsg(SO_PASSCRED) drain up to max_packets. */
uint32_t dijun_socperf_rx_drain(dijun_socperf_rx_t *rx, uint64_t now_ms,
                                uint32_t max_packets, bool *out_changed);

/* Expire stale votes & arbitrate semantic target under thermal/power/screen constraints.
 * therm_level: 0=NORMAL, 1=WARN, 2=CRIT, 3=EMERG (matches perf_daemon therm_level_t).
 * perf_mode:   0=POWERSAVE, 1=BALANCE, 2=PERFORMANCE, 3=MONSTER. */
bool dijun_socperf_rx_arbitrate(dijun_socperf_rx_t *rx,
                                uint64_t now_ms,
                                int therm_level,
                                int perf_mode,
                                bool screen_on,
                                bool aod_doze_active,
                                dijun_socperf_arb_target_t *out);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SOCPERF_HINT_RX_H */
