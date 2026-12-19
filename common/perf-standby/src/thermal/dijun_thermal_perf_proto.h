/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_thermal_perf_proto.h -- DIJUN Thermal-Perf Coordination Protocol v1 (DTPC-v1)
 *
 * Shared lock-free, atomic-rename coordination contract between:
 *   - dijun_xring_thermd      (multi-domain CPU/GPU/NPU/DDR hysteresis thermal governor)
 *   - dijun_xring_perf_daemon (frame-aware scheduler / standby & interaction perf governor)
 *
 * Design invariants:
 *   1. Zero dual-daemon write races on scaling_max_freq / devfreq max_freq:
 *        effective_ceiling = min(perf_target_max, thermal_ceiling, hw_ceiling).
 *   2. Zero charger / Type-C / PD / battery current or voltage writes (exclusively
 *      owned by dijun_pd_jeita_guard).
 *   3. Atomic temp-file + rename() with umask(0022) (native 0644, zero fchmod()).
 */
#ifndef DIJUN_THERMAL_PERF_PROTO_H
#define DIJUN_THERMAL_PERF_PROTO_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_THERMD_BUILD_ID          "dijun-xring-thermd-w47-20261127"
#define DIJUN_THERMD_PROTO_VERSION     1U

#define DIJUN_THERMD_DEFAULT_LOG       "/data/vendor/thermal/thermd.log"
#define DIJUN_THERMD_DEFAULT_PID       "/data/vendor/thermal/thermd.pid"
#define DIJUN_THERMD_DEFAULT_STATUS    "/data/vendor/thermal/thermd.status"
#define DIJUN_THERMD_DEFAULT_CEILING   "/data/vendor/dijun/thermal_ceiling.conf"
#define DIJUN_THERMD_MIRROR_CEILING    "/data/vendor/thermal/thermal_ceiling.conf"
#define DIJUN_PERF_DEFAULT_STATUS      "/data/vendor/dijun/perf_daemon.status"

#define DIJUN_CPU_CLUSTER_COUNT        4
#define DIJUN_THERM_LEVEL_COUNT        5   /* L0..L4 */
#define DIJUN_NPU_OPP_COUNT            5   /* 177/355/538/855/1200 MHz */
#define DIJUN_DDR_OPP_COUNT            10  /* 836..9600 MHz live FDT */

#define DIJUN_P0_LIVE_MAX_KHZ          1795200ULL
#define DIJUN_P2_LIVE_MAX_KHZ          1891200ULL
#define DIJUN_P4_LIVE_MAX_KHZ          3398400ULL
#define DIJUN_P8_LIVE_MAX_KHZ          3897600ULL /* Hard live cap (4003200 excluded) */
#define DIJUN_GPU_LIVE_MAX_HZ          1392000000ULL
#define DIJUN_NPU_LIVE_MAX_HZ          1200000000ULL
#define DIJUN_DDR_LIVE_MAX_HZ          9600000000ULL

typedef enum {
    DIJUN_OWNER_FALLBACK_STANDALONE = 0,
    DIJUN_OWNER_STANDBY_YIELD       = 1,
    DIJUN_OWNER_COOP_SYNTH          = 2,
    DIJUN_OWNER_THERMAL_ACTIVE      = 3,
} dijun_thermd_owner_mode_t;

typedef enum {
    DIJUN_PERF_REMOTE_UNKNOWN       = 0,
    DIJUN_PERF_REMOTE_STANDBY       = 1,
    DIJUN_PERF_REMOTE_AOD_DOZE      = 2,
    DIJUN_PERF_REMOTE_IDLE          = 3,
    DIJUN_PERF_REMOTE_INTERACTION   = 4,
    DIJUN_PERF_REMOTE_THERMAL_GUARD = 5,
} dijun_perf_remote_state_t;

typedef struct {
    bool alive;
    bool screen_on;
    bool aod_doze_active;
    dijun_perf_remote_state_t state;
    char state_str[32];
    char perf_mode[32];
    uint64_t policy_min_khz[DIJUN_CPU_CLUSTER_COUNT];
    uint64_t policy_max_khz[DIJUN_CPU_CLUSTER_COUNT];
    uint64_t gpu_min_hz;
    uint64_t gpu_max_hz;
    uint64_t ddr_min_hz;
    uint64_t ddr_max_hz;
    uint64_t mtime_sec;
    /* Contract C monotonic watchdog & thermal zone validity telemetry */
    uint64_t perf_hb_mono_ms;
    uint32_t perf_hb_ttl_ms;
    uint64_t tz_valid_mask;
    bool has_perf_hb;
    bool has_tz_valid_mask;
} dijun_perf_snapshot_t;

typedef struct {
    uint32_t proto_version;
    bool thermd_alive;
    int32_t thermd_pid;
    uint64_t seq;
    uint64_t timestamp_ms;
    dijun_thermd_owner_mode_t owner_mode;
    int overall_level;
    int cpu_level;
    int gpu_level;
    int npu_level;
    int ddr_level;
    int skin_level;
    int batt_level;
    int32_t soc_temp_mc;
    int32_t gpu_temp_mc;
    int32_t npu_temp_mc;
    int32_t skin_temp_mc;
    int32_t batt_temp_mc;
    uint64_t cpu_ceiling_khz[DIJUN_CPU_CLUSTER_COUNT];
    uint64_t gpu_ceiling_hz;
    uint64_t npu_ceiling_hz;
    uint64_t ddr_ceiling_hz;
    uint64_t effective_cpu_max_khz[DIJUN_CPU_CLUSTER_COUNT];
    uint64_t effective_gpu_max_hz;
    uint64_t effective_npu_max_hz;
    uint64_t effective_ddr_max_hz;
} dijun_thermal_ceiling_t;

static inline uint64_t dijun_synthesize_ceiling_u64(
    uint64_t perf_target,
    uint64_t thermal_ceiling,
    uint64_t hw_ceiling)
{
    uint64_t eff = hw_ceiling;
    if (thermal_ceiling > 0ULL && (eff == 0ULL || thermal_ceiling < eff)) {
        eff = thermal_ceiling;
    }
    if (perf_target > 0ULL && (eff == 0ULL || perf_target < eff)) {
        eff = perf_target;
    }
    return eff;
}

/* Parse key=value ceiling payload produced by dijun_xring_thermd (usable by perf_daemon). */
bool dijun_parse_thermal_ceiling_text(const char *text, dijun_thermal_ceiling_t *out);

/* Parse perf_daemon.status snapshot produced by dijun_xring_perf_daemon. */
bool dijun_parse_perf_status_text(const char *text, dijun_perf_snapshot_t *out);

const char *dijun_owner_mode_name(dijun_thermd_owner_mode_t mode);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_THERMAL_PERF_PROTO_H */
