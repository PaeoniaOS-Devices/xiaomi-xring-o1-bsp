/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_thermd_core.h -- XRING O1 Multi-Domain Hysteresis Thermal Governor Core API
 */
#ifndef DIJUN_THERMD_CORE_H
#define DIJUN_THERMD_CORE_H

#include "dijun_thermal_perf_proto.h"

#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_THERMD_MAX_ZONES        32
#define DIJUN_THERMD_MAX_OPPS         32
#define DIJUN_THERMD_LOG_MAX_BYTES    (256U * 1024U)
#define DIJUN_THERMD_DEFAULT_POLL_MS         1000
#define DIJUN_THERMD_DEFAULT_STANDBY_POLL_MS 30000
#define DIJUN_THERMD_BACKOFF_TEMP_GUARD_MC   42000
#define DIJUN_THERMD_STATUS_HB_MS            10000ULL
#define DIJUN_PERF_STATUS_STALE_SEC   120ULL

typedef enum {
    THERM_SENSOR_SOC      = 0,
    THERM_SENSOR_GPU      = 1,
    THERM_SENSOR_NPU      = 2,
    THERM_SENSOR_SKIN     = 3,
    THERM_SENSOR_PCB      = 4,
    THERM_SENSOR_BATT     = 5,
    THERM_SENSOR_DOM_CNT  = 6,
} dijun_sensor_domain_t;

typedef struct {
    char zone_name[48];
    char zone_type[64];
    char temp_path[PATH_MAX];
    dijun_sensor_domain_t domain;
} dijun_tz_binding_t;

typedef struct {
    int policy_id;
    const char *policy_name;
    char dir_path[PATH_MAX];
    char min_freq_path[PATH_MAX];
    char max_freq_path[PATH_MAX];
    char cpuinfo_min_path[PATH_MAX];
    char cpuinfo_max_path[PATH_MAX];
    uint64_t hw_min_khz;
    uint64_t hw_max_khz;
    uint64_t initial_min_khz;
    uint64_t initial_max_khz;
    uint64_t opp_khz[DIJUN_THERMD_MAX_OPPS];
    size_t opp_count;
    uint64_t last_written_max_khz;
    bool present;
    bool modified_by_us;
} dijun_cpu_domain_t;

typedef enum {
    DEVFREQ_DOM_GPU = 0,
    DEVFREQ_DOM_NPU = 1,
    DEVFREQ_DOM_DDR = 2,
    DEVFREQ_DOM_CNT = 3,
} dijun_devfreq_idx_t;

typedef struct {
    dijun_devfreq_idx_t idx;
    const char *role_name;
    char dev_name[64];
    char dir_path[PATH_MAX];
    char min_freq_path[PATH_MAX];
    char max_freq_path[PATH_MAX];
    uint64_t hw_min_hz;
    uint64_t hw_max_hz;
    uint64_t initial_min_hz;
    uint64_t initial_max_hz;
    uint64_t opp_hz[DIJUN_THERMD_MAX_OPPS];
    size_t opp_count;
    uint64_t last_written_max_hz;
    bool present;
    bool enabled;
    bool modified_by_us;
} dijun_devfreq_domain_t;

typedef struct {
    int current_level;
    int pending_level;
    uint32_t pending_ticks;
} dijun_hyst_state_t;

typedef struct {
    char sysfs_root[256];
    char log_path[PATH_MAX];
    char pid_path[PATH_MAX];
    char status_path[PATH_MAX];
    char ceiling_path[PATH_MAX];
    char ceiling_mirror_path[PATH_MAX];
    char perf_status_path[PATH_MAX];

    bool dry_run;
    bool once_mode;
    bool verbose;
    bool enable_gpu_cap;
    bool enable_npu_cap;
    bool enable_ddr_cap;
    int interval_ms;
    int standby_interval_ms;
    uint32_t rise_debounce_ticks;
    uint32_t clear_debounce_ticks;
    uint64_t perf_stale_sec;
} dijun_thermd_config_t;

typedef struct {
    dijun_thermd_config_t cfg;

    dijun_tz_binding_t zones[DIJUN_THERMD_MAX_ZONES];
    size_t zone_count;
    uint32_t ignored_emulated_zones;

    dijun_cpu_domain_t cpus[DIJUN_CPU_CLUSTER_COUNT];
    size_t present_cpu_clusters;

    dijun_devfreq_domain_t devfreqs[DEVFREQ_DOM_CNT];
    size_t present_devfreqs;

    dijun_hyst_state_t hyst[THERM_SENSOR_DOM_CNT];
    int32_t dom_temp_mc[THERM_SENSOR_DOM_CNT];

    dijun_perf_snapshot_t perf_snap;
    dijun_thermal_ceiling_t last_ceiling;
    dijun_thermd_owner_mode_t owner_mode;
    bool prev_cpu_throttled;
    bool prev_gpu_throttled;
    bool prev_ddr_throttled;
    bool prev_npu_throttled;

    uint64_t step_count;
    uint64_t seq;
    uint64_t transitions;
    uint64_t sysfs_writes;
    uint64_t sysfs_dedup_hits;
    uint64_t coop_clamp_enforcements;
    uint64_t standby_yield_ticks;
    uint64_t blocked_writes;
    uint64_t last_status_write_ms;

    uint32_t log_bytes;
    bool log_header_written;
    bool log_capped;
    bool initialized;

    pthread_mutex_t lock;
} dijun_thermd_ctx_t;

void dijun_thermd_config_defaults(dijun_thermd_config_t *cfg);
int dijun_thermd_init(dijun_thermd_ctx_t *ctx, const dijun_thermd_config_t *cfg);
void dijun_thermd_destroy(dijun_thermd_ctx_t *ctx);

/* Run one deterministic sampling + hysteresis + coordination + actuation cycle. */
int dijun_thermd_step(dijun_thermd_ctx_t *ctx, uint64_t now_ms);

/* Compute adaptive sleep interval: 30s in cool (<42 C) screen-off standby, base interval otherwise. */
int dijun_thermd_compute_sleep_ms(dijun_thermd_ctx_t *ctx);

/* Restore all modified CPU/GPU/NPU/DDR caps cleanly (respects live perf_daemon standby floor). */
void dijun_thermd_restore_baselines(dijun_thermd_ctx_t *ctx);

/* Thread-safe status formatter (for --status CLI and TSan concurrent reader tests). */
size_t dijun_thermd_format_status(dijun_thermd_ctx_t *ctx, char *buf, size_t cap);

/* Exposed write-gate check for security unit tests. */
bool dijun_thermd_is_whitelisted_write_path(const dijun_thermd_ctx_t *ctx, const char *path);

/* Direct safe write entrypoint (tested against unauthorized paths). */
int dijun_thermd_safe_write_freq(dijun_thermd_ctx_t *ctx, const char *path,
                                 uint64_t val, uint64_t hard_ceiling);

/* PID file helpers (0644 via umask(0022), zero fchmod). */
void dijun_thermd_write_pid_file(dijun_thermd_ctx_t *ctx);
void dijun_thermd_remove_pid_file(dijun_thermd_ctx_t *ctx);

/* Monotonic clock helper in ms. */
uint64_t dijun_thermd_monotonic_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_THERMD_CORE_H */
