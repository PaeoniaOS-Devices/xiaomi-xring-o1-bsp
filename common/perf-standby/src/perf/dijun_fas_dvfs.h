/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_fas_dvfs.h -- Frame-Aware Cross-Subsystem DVFS Engine (fas-rs grade)
 * for XRING O1 (dijun) under single hardware write-authority (dijun_xring_perf_daemon)
 * with hard clamping under dijun_xring_thermd authoritative thermal ceilings.
 *
 * Key invariants:
 *   1. Default OFF (reversible via fas_dvfs.conf / DIJUN_PERF_FAS_DVFS / runtime API).
 *   2. Fuses frame timing (60/90/120Hz), Mali KINSTR_PRFCNT 8-counter profile, and
 *      dijun_xring_thermd ceilings (CPU 4-cluster, GPU 15 OPP, DDR 10 OPP, NPU 5 OPP).
 *   3. Classifies 5 distinct bottleneck regimes (Shader / DDR-BW / CPU-Frontend /
 *      Steady-Slack step-down / OOM-or-CacheFlush anomaly telemetry) without blind max-lock.
 *   4. Hard anti-fight clamping: target_freq <= thermd_ceiling_freq (down to 1 Hz),
 *      plus mandatory conservative fallback when thermd_alive == false or shell_frame
 *      / high-level thermal throttling is active.
 */
#ifndef DIJUN_FAS_DVFS_H
#define DIJUN_FAS_DVFS_H

#include "dijun_mali_prfcnt.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_FAS_DVFS_REV                 "p3-re-fas-rs-v492-dvfs-20261225"
#define DIJUN_FAS_DVFS_DEFAULT_CONF_PATH   "/data/vendor/dijun/fas_dvfs.conf"
#define DIJUN_FAS_DVFS_ENV_KEY             "DIJUN_PERF_FAS_DVFS"

#define DIJUN_FAS_CPU_CLUSTER_COUNT        4U
#define DIJUN_FAS_GPU_OPP_COUNT            15U
#define DIJUN_FAS_DDR_OPP_COUNT            10U
#define DIJUN_FAS_NPU_OPP_COUNT            5U

#define DIJUN_FAS_FRAME_HIST_LEN           16U
#define DIJUN_FAS_SLACK_DEBOUNCE_FRAMES    6U
#define DIJUN_FAS_STEP_DOWN_COOLDOWN_MS    120ULL
#define DIJUN_FAS_UP_COOLDOWN_MS           16ULL
#define DIJUN_FAS_COOLER_UP_COOLDOWN_MS    8ULL
#define DIJUN_FAS_UTIL_SAMPLE_MS           1000ULL
#define DIJUN_FAS_TEMP_SAMPLE_MS           1000ULL
#define DIJUN_FAS_VERIFY_FREQ_MS           3000ULL
#define DIJUN_FAS_OOM_HOLD_FRAMES          3U
#define DIJUN_FAS_CACHE_FLUSH_WARN_PERMILLE 150U
#define DIJUN_FAS_MAX_FPS_OFFSET_MILLI     3000
#define DIJUN_FAS_MAX_MARGIN_FPS_MILLI     10000U
#define DIJUN_FAS_MIN_CORE_TEMP_THRESH_MC  50000
#define DIJUN_FAS_MAX_CORE_TEMP_THRESH_MC  105000
#define DIJUN_FAS_CRIT_CLUSTER_P4_BIT      (1U << 2)
#define DIJUN_FAS_CRIT_CLUSTER_P8_BIT      (1U << 3)

typedef enum {
    DIJUN_FAS_BN_NONE               = 0,
    DIJUN_FAS_BN_GPU_SHADER         = 1,
    DIJUN_FAS_BN_DDR_BANDWIDTH      = 2,
    DIJUN_FAS_BN_CPU_FRONTEND       = 3,
    DIJUN_FAS_BN_STEADY_SLACK       = 4,
    DIJUN_FAS_BN_OOM_OR_CACHE_FLUSH = 5,
    DIJUN_FAS_BN_THERMAL_YIELD      = 6,
} dijun_fas_bottleneck_t;

typedef struct {
    bool     thermd_alive;
    int      overall_level;      /* 0..4 from dijun_xring_thermd */
    int      skin_level;         /* 0..4 from dijun_xring_thermd */
    int      cpu_level;          /* 0..4 */
    int      gpu_level;          /* 0..4 */
    int      ddr_level;          /* 0..4 */
    int      local_therm_level;  /* 0=NORMAL, 1=WARN, 2=CRIT, 3=EMERG */
    bool     shell_frame_active; /* true if shell_frame / high skin guard active */
    uint64_t cpu_ceiling_khz[DIJUN_FAS_CPU_CLUSTER_COUNT];
    uint64_t gpu_ceiling_hz;
    uint64_t ddr_ceiling_hz;
    uint64_t npu_ceiling_hz;
} dijun_fas_thermal_caps_t;

typedef struct {
    uint64_t now_ms;
    bool     screen_on;
    bool     aod_doze_active;
    bool     boot_guard_active;
    bool     frame_valid;
    uint64_t frame_time_ns;      /* Observed actual frame duration */
    uint32_t target_fps;         /* 60 / 90 / 120 (or 24..144) */
    uint32_t jank_streak;
    int      perf_mode;          /* 0=POWERSAVE, 1=BALANCE, 2=PERFORMANCE, 3=MONSTER */
    int      socperf_scene;      /* dijun_socperf_scene_t */
    dijun_mali_prfcnt_sample_t prfcnt;
    dijun_fas_thermal_caps_t   thermal;
    /* Optional fas-rs v4.9.2 compatible inputs (zero = unset, ABI backward compatible) */
    int32_t  core_temp_mc;       /* SoC/CPU max temp in mC (0 = not supplied) */
    uint32_t util_max_permille;  /* Critical thread max util 1..1000 (0 = not supplied) */
    bool     cooler_mode;        /* Runtime external semiconductor cooler hint */
} dijun_fas_dvfs_input_t;

typedef struct {
    bool                   active;
    dijun_fas_bottleneck_t bottleneck;
    bool                   clamped_by_thermd;
    bool                   fail_safe_active;
    bool                   thermal_yield_active;
    bool                   prfcnt_degraded;

    uint32_t target_fps;
    uint64_t frame_budget_ns;
    int32_t  frame_err_permille;

    /* Clamped cross-subsystem target bounds (guaranteed <= effective ceiling) */
    uint64_t cpu_min_khz[DIJUN_FAS_CPU_CLUSTER_COUNT];
    uint64_t cpu_max_khz[DIJUN_FAS_CPU_CLUSTER_COUNT];
    uint64_t gpu_min_hz;
    uint64_t gpu_max_hz;
    uint64_t ddr_min_hz;
    uint64_t ddr_max_hz;
    uint64_t npu_max_hz;

    /* Effective authoritative ceilings enforced on this tick */
    uint64_t eff_cpu_ceil_khz[DIJUN_FAS_CPU_CLUSTER_COUNT];
    uint64_t eff_gpu_ceil_hz;
    uint64_t eff_ddr_ceil_hz;
    uint64_t eff_npu_ceil_hz;

    /* fas-rs v4.9.2 telemetry & multi-cluster differential policy */
    bool     cooler_active;
    bool     cooler_revoked_by_thermal;
    uint32_t eff_margin_fps_milli;
    int32_t  fps_offset_milli;
    uint64_t eff_frame_limit_ns;
    uint32_t critical_cluster_mask;
    int32_t  util_fps_offset_milli;
    int32_t  temp_fps_offset_milli;
} dijun_fas_dvfs_decision_t;

typedef struct {
    bool                   enabled;
    uint32_t               override_target_fps;
    dijun_fas_bottleneck_t last_bottleneck;
    uint64_t               eval_count;
    uint64_t               shader_boost_events;
    uint64_t               ddr_boost_events;
    uint64_t               cpu_boost_events;
    uint64_t               slack_stepdown_events;
    uint64_t               oom_stall_events;
    uint64_t               cache_flush_spike_events;
    uint64_t               thermd_clamp_events;
    uint64_t               fail_safe_events;
    uint64_t               thermal_yield_events;
    uint64_t               total_oom_stall_cycles;
    uint64_t               total_cache_flush_cycles;
    uint32_t               max_cache_flush_permille;
    uint64_t               last_gpu_min_hz;
    uint64_t               last_gpu_max_hz;
    uint64_t               last_ddr_min_hz;
    uint64_t               last_ddr_max_hz;
    uint64_t               last_p4_min_khz;
    uint64_t               last_p8_min_khz;
    bool                   cooler_mode_configured;
    uint32_t               margin_fps_milli;
    int32_t                core_temp_thresh_mc;
    uint64_t               cooler_boost_events;
    uint64_t               cooler_thermd_revoke_events;
    uint64_t               core_temp_throttle_events;
    uint64_t               freq_verify_ok_events;
    uint64_t               freq_verify_mismatch_events;
    uint64_t               frame_ema_ns;
} dijun_fas_dvfs_telemetry_t;

typedef struct {
    pthread_mutex_t lock;
    bool            initialized;
    bool            enabled;             /* Strictly default FALSE (stock mode) */
    bool            prfcnt_enabled;      /* Enable KINSTR_PRFCNT when fas_dvfs is ON */
    uint32_t        override_target_fps; /* 0 = auto from frame telemetry */

    /* Internal OPP ladder indices */
    int      gpu_idx;
    int      ddr_idx;
    int      p4_idx;
    int      p8_idx;

    /* PID/Hysteresis state */
    int32_t  prev_err_permille;
    uint32_t steady_slack_streak;
    uint32_t oom_hold_remaining;
    uint64_t last_step_down_ms;
    uint64_t last_step_up_ms;

    /* fas-rs v4.9.2 configuration & dynamic window state */
    bool     cooler_mode;
    bool     margin_fps_explicit;
    uint32_t margin_fps_milli;
    int32_t  core_temp_thresh_mc;        /* 0 = defer solely to dijun_xring_thermd */
    uint64_t frame_hist_ns[DIJUN_FAS_FRAME_HIST_LEN];
    size_t   frame_hist_head;
    size_t   frame_hist_count;
    uint64_t frame_ema_ns;
    uint32_t last_target_fps;
    int32_t  fps_offset_milli;           /* composite clamp(util + temp, -3000, 0) */
    uint64_t last_util_sample_ms;
    uint64_t last_temp_sample_ms;
    uint64_t last_freq_verify_ms[DIJUN_FAS_CPU_CLUSTER_COUNT];
    int32_t  util_fps_offset_milli;      /* independent [-3000, 0] */
    int32_t  temp_fps_offset_milli;      /* independent [-3000, 0] */

    dijun_fas_dvfs_decision_t  last_decision;
    dijun_fas_dvfs_telemetry_t telem;
} dijun_fas_dvfs_t;

/* Lifecycle (default OFF) */
int  dijun_fas_dvfs_init(dijun_fas_dvfs_t *eng);
void dijun_fas_dvfs_destroy(dijun_fas_dvfs_t *eng);

/* Reversible runtime switch & config parser (thread-safe) */
void dijun_fas_dvfs_set_enabled(dijun_fas_dvfs_t *eng, bool enabled);
bool dijun_fas_dvfs_is_enabled(dijun_fas_dvfs_t *eng);
void dijun_fas_dvfs_set_target_fps(dijun_fas_dvfs_t *eng, uint32_t fps);
bool dijun_fas_dvfs_is_prfcnt_enabled(dijun_fas_dvfs_t *eng);
void dijun_fas_dvfs_set_cooler_mode(dijun_fas_dvfs_t *eng, bool enabled);
bool dijun_fas_dvfs_is_cooler_mode(dijun_fas_dvfs_t *eng);

/*
 * fas-rs v4.7.0+ closed-loop frequency effect verification (sampled every 3s).
 * Returns true if actual_khz falls within the legal OPP tolerance band of target_khz
 * (or when skipped due to sampling interval), false on verified mismatch.
 */
bool dijun_fas_dvfs_verify_freq_effect(dijun_fas_dvfs_t *eng,
                                       size_t cluster_idx,
                                       uint64_t target_khz,
                                       uint64_t actual_khz,
                                       uint64_t now_ms);

/*
 * Parse key=value fas_dvfs.conf text:
 *   mode=stock|fas_dvfs (or enable=0|1)
 *   prfcnt_enable=0|1
 *   target_fps=0|60|90|120
 *   cooler_mode=0|1 (external cooler full-throughput hint, still clamped by thermd)
 *   margin_fps_milli=0..10000 (overrides mode default 3000/1000/300/0)
 *   core_temp_thresh_mc=0|50000..105000 (optional soft fps_offset thermal guard)
 * Unknown or malformed config safely defaults to stock (OFF).
 */
bool dijun_fas_dvfs_apply_conf_text(dijun_fas_dvfs_t *eng, const char *text);

/* Parse DIJUN_PERF_FAS_DVFS environment variable ("1"/"fas_dvfs"/"on" vs "0"/"stock"/"off"). */
bool dijun_fas_dvfs_parse_env_value(const char *val, bool *out_enabled);

/* Evaluate one frame + prfcnt + thermd tick and emit strictly clamped DVFS decision. */
int dijun_fas_dvfs_evaluate(dijun_fas_dvfs_t *eng,
                            const dijun_fas_dvfs_input_t *in,
                            dijun_fas_dvfs_decision_t *out);

/* Thread-safe telemetry snapshot for status file / TSan concurrent readers. */
void dijun_fas_dvfs_get_telemetry(dijun_fas_dvfs_t *eng, dijun_fas_dvfs_telemetry_t *out);

/* Human-readable bottleneck name */
const char *dijun_fas_bottleneck_name(dijun_fas_bottleneck_t bn);

/* Strict write-path whitelist check (rejects thermal nodes, .. traversal, charger nodes). */
bool dijun_fas_dvfs_is_allowed_write_path(const char *sys_root, const char *path);

/* Legal XRING O1 OPP snapping helpers */
uint64_t dijun_fas_snap_gpu_opp_hz(uint64_t hz, bool floor_snap);
uint64_t dijun_fas_snap_ddr_opp_hz(uint64_t hz, bool floor_snap);
uint64_t dijun_fas_snap_cpu_opp_khz(size_t cluster_idx, uint64_t khz, bool floor_snap);
uint64_t dijun_fas_snap_npu_opp_hz(uint64_t hz, bool floor_snap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FAS_DVFS_H */
