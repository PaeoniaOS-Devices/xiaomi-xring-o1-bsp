/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_idle_maint.h - Wave H4 B-12 Idle Maintenance Window Controller ABI.
 *
 * Schedules UFS FBO/CLD refresh, read-only battery anti-aging modeling, and
 * bounded cold-start prefetch (iorap2 policy) strictly inside a 5-gate
 * screen-off charging idle window. Never writes CPU/GPU/DDR/thermal/charger
 * sysfs owned by dijun_xring_perf_daemon or dijun_xring_thermd.
 */

#ifndef DIJUN_IDLE_MAINT_H
#define DIJUN_IDLE_MAINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define DIJUN_IM_API __attribute__((visibility("default")))
#else
#define DIJUN_IM_API
#endif

#define DIJUN_IM_ABI_VERSION          1u
#define DIJUN_IM_PATH_MAX             240u
#define DIJUN_IM_SOCK_PATH_MAX        104u
#define DIJUN_IM_DIAG_MAX             256u
#define DIJUN_IM_MAX_PREFETCH_PATHS   16u
#define DIJUN_IM_MAX_CONFIG_LINE      512u
#define DIJUN_IM_MAX_CONFIG_BYTES     16384u
#define DIJUN_IM_UDS_MAX_REQ          512u
#define DIJUN_IM_UDS_MAX_RESP         1024u
#define DIJUN_IM_UDS_MAX_CLIENTS      16u

#define DIJUN_IM_DEFAULT_SOCK_PATH    "/data/vendor/dijun/idle_maintd.sock"
#define DIJUN_IM_DEFAULT_CFG_PATH     "/vendor/etc/idle_maint/idle_maint.para"
#define DIJUN_IM_DEFAULT_STATE_PATH   "/data/vendor/dijun/idle_maintd.state"

/* Default conservative 5-gate and throttling thresholds */
#define DIJUN_IM_DEF_MIN_SCREEN_OFF_SEC     600u
#define DIJUN_IM_DEF_MIN_BATTERY_PCT        50
#define DIJUN_IM_DEF_MAX_BATT_TEMP_TC       380   /* 38.0 C in 0.1 C */
#define DIJUN_IM_DEF_MAX_BOARD_TEMP_TC      420   /* 42.0 C in 0.1 C */
#define DIJUN_IM_DEF_MAX_LOAD_X100          150u  /* loadavg <= 1.50 */
#define DIJUN_IM_DEF_COOLDOWN_SEC           86400u /* 24h max once/day */
#define DIJUN_IM_DEF_ABORT_BACKOFF_SEC      300u   /* 5 min retry backoff */
#define DIJUN_IM_DEF_MAX_STAGE_RUN_SEC      120u
#define DIJUN_IM_DEF_FBO_MIN_FRAG_PCT       15u
#define DIJUN_IM_DEF_FBO_MAX_LIFE_USED_PCT  80u
#define DIJUN_IM_DEF_PREFETCH_MAX_BYTES     (64u * 1024u * 1024u)
#define DIJUN_IM_DEF_PREFETCH_FILE_BYTES    (8u * 1024u * 1024u)
#define DIJUN_IM_DEF_UDS_TIMEOUT_MS         2000u

/* Verified XRING O1 / OS4 sysfs & AIDL contracts (ufs-xring-fbo.c, allmods/xr_ufs.ko) */
#define DIJUN_IM_UFS_FBO_SUPPORT_PATH       "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_support"
#define DIJUN_IM_UFS_FBO_VERSION_PATH       "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_version"
#define DIJUN_IM_UFS_FBO_PROG_STATE_PATH    "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_prog_state"
#define DIJUN_IM_UFS_FBO_EXE_THRESH_PATH    "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_exe_threshold"
#define DIJUN_IM_UFS_FBO_OP_CTRL_PATH       "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_operation_control"
#define DIJUN_IM_UFS_FBO_LR_LIST_PATH       "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_send_lr_list"
#define DIJUN_IM_UFS_FBO_FRAG_PATH          "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_get_lr_frag_level"
#define DIJUN_IM_UFS_CLD_TRIGGER_PATH       "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufscld/cld_trigger"
#define DIJUN_IM_UFS_CLD_OP_STATUS_PATH     "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufscld/cld_operation_status"
#define DIJUN_IM_UFS_CLD_REQ_STAT_PATH      "/sys/devices/platform/soc/e1a40000.dwc_ufs/ufscld/cld_req_stat"
#define DIJUN_IM_ANTIAGING_AIDL_SVC         "vendor.xiaomi.hardware.batteryantiaging.IBatteryAntiAging/default"

#define DIJUN_IM_FBO_OP_STOP                0u
#define DIJUN_IM_FBO_OP_START               1u
#define DIJUN_IM_FBO_OP_MAX                 0x0Fu
#define DIJUN_IM_FBO_PROG_MAX_VALID         0x10u
#define DIJUN_IM_FBO_PROG_IDLE              0u
#define DIJUN_IM_FBO_PROG_ANALYSIS_DONE     2u
#define DIJUN_IM_FBO_PROG_OPT_DONE          4u
#define DIJUN_IM_FBO_PROG_DONE_ALT          0xFFu
/* MiuiCldService.java operation status codes */
#define DIJUN_IM_CLD_OPER_NOT_SUPPORTED     0u
#define DIJUN_IM_CLD_OPER_PROCESSING        1u
#define DIJUN_IM_CLD_OPER_DONE              2u
#define DIJUN_IM_CLD_OPER_ABORTED           3u
#define DIJUN_IM_CLD_OPER_FATAL_ERR         4u

/* 5-gate hard window bitmask (all 5 must be set to enter/continue) */
enum {
    DIJUN_IM_GATE_SCREEN_OFF    = (1u << 0),
    DIJUN_IM_GATE_CHARGING_SAFE = (1u << 1),
    DIJUN_IM_GATE_BATTERY_SOC   = (1u << 2),
    DIJUN_IM_GATE_THERMAL_SAFE  = (1u << 3),
    DIJUN_IM_GATE_SYSTEM_IDLE   = (1u << 4),
    DIJUN_IM_GATE_ALL           = 0x1Fu,
};

/* Detailed failure reason bits recorded on ABORTED / blocked transitions */
enum {
    DIJUN_IM_REASON_NONE             = 0u,
    DIJUN_IM_REASON_SCREEN_ON        = (1u << 0),
    DIJUN_IM_REASON_SCREEN_HOLD      = (1u << 1),
    DIJUN_IM_REASON_UNPLUGGED        = (1u << 2),
    DIJUN_IM_REASON_LPD_ALERT        = (1u << 3),
    DIJUN_IM_REASON_ANTIBURN_ALERT   = (1u << 4),
    DIJUN_IM_REASON_BATT_MISSING     = (1u << 5),
    DIJUN_IM_REASON_LOW_SOC          = (1u << 6),
    DIJUN_IM_REASON_BATT_HOT         = (1u << 7),
    DIJUN_IM_REASON_BOARD_HOT        = (1u << 8),
    DIJUN_IM_REASON_TEMP_UNKNOWN     = (1u << 9),
    DIJUN_IM_REASON_FOREGROUND       = (1u << 10),
    DIJUN_IM_REASON_HIGH_LOAD        = (1u << 11),
    DIJUN_IM_REASON_CANCELLED        = (1u << 12),
    DIJUN_IM_REASON_COOLDOWN         = (1u << 13),
    DIJUN_IM_REASON_CLOCK_ROLLBACK   = (1u << 14),
    DIJUN_IM_REASON_STAGE_ERROR      = (1u << 15),
    DIJUN_IM_REASON_UNVERIFIED_NODE  = (1u << 16),
};

typedef enum DijunImState {
    DIJUN_IM_STATE_IDLE              = 0,
    DIJUN_IM_STATE_ARMED             = 1,
    DIJUN_IM_STATE_RUNNING_FBO       = 2,
    DIJUN_IM_STATE_RUNNING_CLD       = 3,
    DIJUN_IM_STATE_RUNNING_ANTIAGING = 4,
    DIJUN_IM_STATE_RUNNING_PREFETCH  = 5,
    DIJUN_IM_STATE_COOLDOWN          = 6,
    DIJUN_IM_STATE_ABORTED           = 7,
} DijunImState;

typedef struct DijunImNodeSpec {
    char path[DIJUN_IM_PATH_MAX];
    bool verified_from_device;
} DijunImNodeSpec;

typedef struct DijunImConfig {
    uint32_t abi_version;
    uint32_t min_screen_off_sec;
    int32_t  min_battery_pct;
    int32_t  max_batt_temp_tenth_c;
    int32_t  max_board_temp_tenth_c;
    uint32_t max_load_x100;
    uint32_t cooldown_sec;
    uint32_t abort_backoff_sec;
    uint32_t max_stage_run_sec;
    uint32_t poll_interval_ms;

    uint32_t fbo_min_frag_pct;
    uint32_t fbo_max_life_used_pct;
    uint32_t prefetch_max_bytes;
    uint32_t prefetch_max_file_bytes;

    uint32_t privileged_uid;
    bool     allow_unprivileged_status;
    bool     enable_fbo;
    bool     enable_cld;
    bool     enable_antiaging_model;
    bool     enable_antiaging_hw_trigger;
    bool     enable_prefetch;

    char sysroot[DIJUN_IM_PATH_MAX];
    char socket_path[DIJUN_IM_SOCK_PATH_MAX];
    char state_path[DIJUN_IM_PATH_MAX];

    /* Read-only verified capability probe base (from dijun_soc_10s_bench.sh & ufs-xring-fbo.c) */
    DijunImNodeSpec fbo_support_node;
    DijunImNodeSpec fbo_version_node;

    /* Hardware trigger / health nodes with strict runtime existence & state guards */
    DijunImNodeSpec fbo_trigger_node;
    DijunImNodeSpec fbo_frag_node;
    DijunImNodeSpec fbo_life_node;
    DijunImNodeSpec cld_trigger_node;
    DijunImNodeSpec cld_status_node;
    DijunImNodeSpec antiaging_trigger_node;

    /* Additional verified XRING O1 / OS4 read-only status nodes */
    DijunImNodeSpec fbo_prog_node;
    DijunImNodeSpec fbo_exe_thresh_node;
    DijunImNodeSpec cld_req_stat_node;
    DijunImNodeSpec fbo_lr_list_node;
    bool            fbo_require_lr_list_ready;

    /* Strict allowlist for iorap2 cold-start prefetch */
    char prefetch_root[DIJUN_IM_PATH_MAX];
    uint32_t prefetch_path_count;
    char prefetch_paths[DIJUN_IM_MAX_PREFETCH_PATHS][DIJUN_IM_PATH_MAX];
} DijunImConfig;

typedef struct DijunImTelemetry {
    bool     screen_on;
    bool     screen_known;
    bool     charging;
    bool     battery_present;
    bool     typec_lpd_active;
    bool     typec_antiburn_active;
    int32_t  battery_pct;
    int32_t  batt_temp_tenth_c;
    bool     batt_temp_valid;
    int32_t  board_temp_tenth_c;
    bool     board_temp_valid;
    bool     foreground_active;
    uint32_t load_x100;

    /* Read-only battery modeling inputs */
    int32_t  cycle_count;
    bool     cycle_count_valid;
    int32_t  charge_full_mah;
    int32_t  charge_design_mah;
    int32_t  soh_pct;

    /* Read-only UFS capability & optional health metrics */
    bool     fbo_supported;
    char     fbo_version[16];
    uint32_t ufs_frag_pct;
    bool     ufs_frag_valid;
    uint32_t ufs_life_used_pct;
    bool     ufs_life_valid;
    uint32_t fbo_prog_state;
    bool     fbo_prog_valid;
    uint32_t cld_op_status;
    bool     cld_op_valid;
    int32_t  cld_req_stat;
    bool     cld_req_stat_valid;
    bool     fbo_lr_list_ready;
} DijunImTelemetry;

typedef struct DijunImAntiAgingModel {
    int32_t  soh_pct;
    int32_t  cycle_count;
    uint32_t high_temp_samples;
    uint32_t high_soc_samples;
    int32_t  recommended_charge_cap_pct; /* advisory only; never written to sysfs */
    bool     hw_trigger_attempted;
    int32_t  hw_trigger_rc;
} DijunImAntiAgingModel;

typedef struct DijunImStageStats {
    int32_t  last_rc;
    uint32_t runs;
    uint32_t skips;
    uint32_t notsup_blocks;
    uint32_t aborts;
    uint32_t rollbacks;
    uint64_t bytes_processed;
    char     last_diag[DIJUN_IM_DIAG_MAX];
} DijunImStageStats;

typedef struct DijunImStatus {
    uint32_t     abi_version;
    DijunImState state;
    uint32_t     gate_mask;
    uint32_t     last_reason_mask;
    uint32_t     min_screen_off_sec;
    uint64_t     mono_hwm_ms;
    uint64_t     screen_off_elapsed_ms;
    uint64_t     cooldown_until_ms;
    uint64_t     abort_backoff_until_ms;
    uint64_t     completed_cycles;
    uint64_t     aborted_cycles;
    uint64_t     clock_rollback_count;
    uint64_t     cancel_count;
    bool         manual_trigger_pending;
    int32_t      recommended_charge_cap_pct;
    int32_t      soh_pct;
    int32_t      cycle_count;
    int32_t      last_fbo_rc;
    int32_t      last_cld_rc;
    int32_t      last_antiaging_rc;
    int32_t      last_prefetch_rc;
    uint64_t     last_prefetch_bytes;
    char         last_diag[DIJUN_IM_DIAG_MAX];
} DijunImStatus;

/* Optional adapter override hooks (NULL selects built-in safe adapters) */
typedef struct DijunImOps {
    void *user;
    int (*run_fbo)(const DijunImConfig *cfg, const DijunImTelemetry *tel,
                   char *diag, size_t diag_cap, void *user);
    void (*rollback_fbo)(const DijunImConfig *cfg, void *user);
    int (*run_cld)(const DijunImConfig *cfg, const DijunImTelemetry *tel,
                   char *diag, size_t diag_cap, void *user);
    void (*rollback_cld)(const DijunImConfig *cfg, void *user);
    int (*run_antiaging)(const DijunImConfig *cfg, const DijunImTelemetry *tel,
                         DijunImAntiAgingModel *model,
                         char *diag, size_t diag_cap, void *user);
    void (*rollback_antiaging)(const DijunImConfig *cfg, void *user);
    int (*run_prefetch)(const DijunImConfig *cfg,
                        bool (*should_abort)(void *abort_ctx), void *abort_ctx,
                        uint64_t *out_bytes, char *diag, size_t diag_cap, void *user);
    void (*rollback_prefetch)(const DijunImConfig *cfg, void *user);
    int (*sample_telemetry)(const DijunImConfig *cfg, DijunImTelemetry *out,
                            char *diag, size_t diag_cap, void *user);
} DijunImOps;

typedef struct DijunImCtx DijunImCtx;
typedef struct DijunImUdsServer DijunImUdsServer;

/* Pure helpers & config */
DIJUN_IM_API uint32_t dijun_im_abi_version(void);
DIJUN_IM_API const char *dijun_im_state_name(DijunImState st);
DIJUN_IM_API void dijun_im_config_defaults(DijunImConfig *cfg);
DIJUN_IM_API int dijun_im_config_validate(const DijunImConfig *cfg, char *err, size_t err_cap);
DIJUN_IM_API int dijun_im_config_load_file(const char *path, DijunImConfig *cfg,
                                           char *err, size_t err_cap);
DIJUN_IM_API int dijun_im_config_parse_buf(const char *buf, size_t len,
                                           DijunImConfig *cfg, char *err, size_t err_cap);

/* Read-only telemetry sampler */
DIJUN_IM_API int dijun_im_sample_telemetry(const DijunImConfig *cfg,
                                           DijunImTelemetry *out,
                                           char *diag, size_t diag_cap);

/* Built-in hardware & policy adapters */
DIJUN_IM_API int dijun_im_adapter_run_fbo(const DijunImConfig *cfg,
                                          const DijunImTelemetry *tel,
                                          char *diag, size_t diag_cap);
DIJUN_IM_API void dijun_im_adapter_rollback_fbo(const DijunImConfig *cfg);
DIJUN_IM_API int dijun_im_adapter_run_cld(const DijunImConfig *cfg,
                                          const DijunImTelemetry *tel,
                                          char *diag, size_t diag_cap);
DIJUN_IM_API void dijun_im_adapter_rollback_cld(const DijunImConfig *cfg);
DIJUN_IM_API int dijun_im_adapter_run_antiaging(const DijunImConfig *cfg,
                                                const DijunImTelemetry *tel,
                                                DijunImAntiAgingModel *model,
                                                char *diag, size_t diag_cap);
DIJUN_IM_API int dijun_im_adapter_run_prefetch(const DijunImConfig *cfg,
                                               bool (*should_abort)(void *abort_ctx),
                                               void *abort_ctx,
                                               uint64_t *out_bytes,
                                               char *diag, size_t diag_cap);

/* State machine context (thread-safe across step / status / cancel / trigger) */
DIJUN_IM_API DijunImCtx *dijun_im_create(const DijunImConfig *cfg, const DijunImOps *ops);
DIJUN_IM_API void dijun_im_destroy(DijunImCtx *ctx);
DIJUN_IM_API uint32_t dijun_im_eval_gates(const DijunImConfig *cfg,
                                          const DijunImTelemetry *tel,
                                          uint32_t *out_reason_mask);
DIJUN_IM_API int dijun_im_step(DijunImCtx *ctx, const DijunImTelemetry *tel,
                               uint64_t raw_mono_ms);
DIJUN_IM_API void dijun_im_request_cancel(DijunImCtx *ctx);
DIJUN_IM_API int dijun_im_request_trigger(DijunImCtx *ctx);
DIJUN_IM_API void dijun_im_reset_cooldown(DijunImCtx *ctx);
DIJUN_IM_API int dijun_im_set_min_screen_off_sec(DijunImCtx *ctx, uint32_t sec);
DIJUN_IM_API void dijun_im_get_status(DijunImCtx *ctx, DijunImStatus *out);
DIJUN_IM_API int dijun_im_get_stage_stats(DijunImCtx *ctx, DijunImState stage,
                                          DijunImStageStats *out);

/* UDS control server (SO_PEERCRED gated, multiplexed non-blocking, pipe2 stop wakeup) */
DIJUN_IM_API DijunImUdsServer *dijun_im_uds_server_open(const char *sock_path,
                                                        DijunImCtx *ctx,
                                                        int *out_err);
DIJUN_IM_API void dijun_im_uds_server_close(DijunImUdsServer *srv);
DIJUN_IM_API int dijun_im_uds_server_fd(const DijunImUdsServer *srv);
DIJUN_IM_API int dijun_im_uds_server_stop_fd(const DijunImUdsServer *srv);
DIJUN_IM_API void dijun_im_uds_server_stop(DijunImUdsServer *srv);
DIJUN_IM_API int dijun_im_uds_server_serve_one(DijunImUdsServer *srv, int timeout_ms);
DIJUN_IM_API int dijun_im_uds_client_request(const char *sock_path,
                                             const char *cmd,
                                             uint32_t timeout_ms,
                                             char *resp_buf,
                                             size_t resp_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_IDLE_MAINT_H */
