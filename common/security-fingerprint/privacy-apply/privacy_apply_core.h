/* SPDX-License-Identifier: Apache-2.0
 * privacy_apply_core.h - Zero-resident IPv4 + IPv6 dual-stack privacy guard
 * oneshot executor for HarmonyOS NEXT 7.0 (.130 SP10) on dijun.
 *
 * Hard Fail-Closed Invariants (R4P10-W4 / Topic 5):
 *   1. ZERO resident daemon, ZERO null_sink_http thread, ZERO network sockets.
 *   2. Dual-stack atomic apply: /system/bin/iptables + /system/bin/ip6tables
 *      on chain DIJUN_PRIVACY_GUARD hooked at OUTPUT #1.
 *   3. STRICT REJECT ONLY: TCP uses --reject-with tcp-reset; UDP uses
 *      --reject-with icmp-port-unreachable (IPv4) / icmp6-port-unreachable (IPv6).
 *      Any occurrence of DROP in rules or generated commands aborts Fail-Closed (-EPERM).
 *   4. Hard-coded UID allowlist: NEVER block UID 0 (root), UID 1202 (faultloggerd),
 *      UID 3060 (installs), UID 7788 (security_privacy_server), UID 7995 (cccs),
 *      UID 7996 (cloud_develop_proxy), or UID 7997 (client_cloud_accelerate)
 *      from either static rules or dynamic package resolution.
 *   5. Hard-coded loopback/private CIDR protection: always exempt RFC1918, CGNAT,
 *      IPv4/IPv6 loopback, ULA, and link-local; reject any block rule targeting them.
 *   6. R4P9 Class-C contract key redline: refuse setting any const.* sysparam.
 *   7. Safe default baseline mask is 0x07 (hiview_telemetry without 7995,
 *      oaid_zero_lock, security_guard_cloud). High-risk toggles default OFF.
 */
#ifndef DIJUN_PRIVACY_APPLY_CORE_H
#define DIJUN_PRIVACY_APPLY_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PA_MAX_MODULES          6
#define PA_MAX_PARAMS_PER_MOD   6
#define PA_MAX_RULES            96
#define PA_MAX_DYN_PKGS         16
#define PA_MAX_CMDS             320
#define PA_MAX_ARGV             24
#define PA_CHAIN_NAME           "DIJUN_PRIVACY_GUARD"
#define PA_STAGE_CHAIN_NAME     "DIJUN_PRIVACY_GUARD_NEXT"
#define PA_BACKUP_CHAIN_NAME    "DIJUN_PRIVACY_GUARD_BAK"

#define PA_EXIT_OK              0
#define PA_EXIT_ERROR           1
#define PA_EXIT_DEGRADED        2
#define PA_EXIT_ROLLBACK_FAILED 3

typedef enum {
    PA_ROLLBACK_NONE           = 0,
    PA_ROLLBACK_FULL_OK        = 1,
    PA_ROLLBACK_PARTIAL_FAILED = 2,
    PA_ROLLBACK_FAILED         = 3
} pa_rollback_status_t;

#define PA_DEFAULT_SAFE_MASK             0x07U
#define PA_ALL_MODULES_MASK              0x3FU

#define PA_UID_ROOT                      0U
#define PA_UID_FAULTLOGGERD              1202U
#define PA_UID_INSTALLS                  3060U
#define PA_UID_SECURITY_PRIVACY_SERVER   7788U
#define PA_UID_CCCS                      7995U
#define PA_UID_CLOUD_DEVELOP_PROXY       7996U
#define PA_UID_CLIENT_CLOUD_ACCELERATE   7997U
#define PA_UID_SAFE_BROWSING_SERVICE     7032U

typedef enum {
    PA_STAGE_PREP_V4    = 0,
    PA_STAGE_PREP_V6    = 1,
    PA_STAGE_COMMIT_V4  = 2,
    PA_STAGE_COMMIT_V6  = 3,
    PA_STAGE_CLEANUP    = 4,
    PA_STAGE_PARAM      = 5,
    PA_STAGE_RESET      = 6
} pa_cmd_stage_t;

typedef enum {
    PA_MOD_HIVIEW_TELEMETRY     = 0,
    PA_MOD_OAID_ZERO_LOCK       = 1,
    PA_MOD_SECURITY_GUARD_CLOUD = 2,
    PA_MOD_INSTALL_CLOUD_SCAN   = 3,
    PA_MOD_BROWSER_URL_CHECK    = 4,
    PA_MOD_AD_BIDDING_SINK      = 5
} pa_module_id_t;

typedef struct {
    char key[96];
    char on_val[64];
    char off_val[64];
} pa_sysparam_t;

typedef struct {
    char          name[40];
    int           default_enabled;
    int           enabled;
    pa_sysparam_t params[PA_MAX_PARAMS_PER_MOD];
    size_t        param_count;
} pa_module_t;

typedef struct {
    int      module_idx;
    char     proto[8];         /* "tcp" or "udp" */
    int      is_dynamic_pkg;   /* 1 = resolve package_name via packages.list */
    uint32_t uid_owner;        /* static UID when is_dynamic_pkg == 0 */
    char     package_name[96]; /* bundle name when is_dynamic_pkg == 1 */
    int      has_resolved_uid; /* populated when dynamic package found */
    uint32_t resolved_uid;
    char     dst_cidr_v4[40];  /* e.g. "0.0.0.0/0" */
    char     dst_cidr_v6[64];  /* e.g. "::/0" */
    int      has_dport;
    uint16_t dport;
    char     reject_v4[32];    /* "tcp-reset" or "icmp-port-unreachable" */
    char     reject_v6[32];    /* "tcp-reset" or "icmp6-port-unreachable" */
    char     tag[48];
} pa_rule_t;

typedef struct {
    char     rules_path[256];
    char     state_path[256];
    char     packages_list_path[256]; /* Optional explicit UID map (--uid-map / --packages-list) */
    char     bms_manifest_path[256];  /* Authoritative .130 BMS JSON/KV map */
    char     ohos_app_el2_dir[256];   /* Authoritative user 100 app base dir (/data/app/el2/100/base) */
    char     lock_path[256];          /* Cross-process flock path */
    char     iptables_bin[256];
    char     ip6tables_bin[256];
    char     param_bin[256];
    uint32_t cmd_timeout_ms;          /* Per-subprocess hard timeout (default 5000 ms) */
    uint32_t lock_timeout_ms;         /* flock wait timeout (default 5000 ms) */
    uint32_t rollback_budget_ms;      /* Dedicated bounded budget for transactional rollback (default 5000 ms) */
    int      dry_run;
    int      skip_params;
} pa_config_t;

typedef struct {
    pa_config_t          cfg;
    pa_module_t          modules[PA_MAX_MODULES];
    pa_rule_t            rules[PA_MAX_RULES];
    size_t               rule_count;
    size_t               dynamic_rules_enabled;
    size_t               dynamic_rules_resolved;
    size_t               dynamic_rules_unresolved;
    size_t               dynamic_probe_skipped_eacces;
    int                  legacy_state_detected;
    int                  legacy_state_migrated;
    char                 unresolved_pkgs[256];
    int                  last_rolled_back;
    int                  last_rollback_failed;
    pa_rollback_status_t last_rollback_status;
    int                  last_v4_rollback_rc;
    int                  last_v6_rollback_rc;
    char                 last_error[256];
} pa_context_t;

typedef struct {
    char           argv_storage[PA_MAX_ARGV][160];
    int            argc;
    int            ignore_rc; /* 1 for best-effort cleanup (-D/-F/-X) or probe (-N) */
    pa_cmd_stage_t stage;
} pa_cmd_t;

typedef struct {
    pa_cmd_t cmds[PA_MAX_CMDS];
    size_t   count;
    size_t   v4_reject_rules;
    size_t   v6_reject_rules;
    size_t   v4_exempt_rules;
    size_t   v6_exempt_rules;
    size_t   param_cmds;
    size_t   dynamic_enabled;
    size_t   dynamic_resolved;
    size_t   dynamic_unresolved;
    int      degraded;
    int      any_enabled;
} pa_plan_t;

void pa_config_defaults(pa_config_t *cfg);
int  pa_find_module(const char *name);
int  pa_is_protected_uid(uint32_t uid);
int  pa_is_private_or_loopback_v4(const char *cidr);
int  pa_is_private_or_loopback_v6(const char *cidr);
int  pa_validate_v4_cidr(const char *cidr);
int  pa_validate_v6_cidr(const char *cidr);

/* Initialize context with config and built-in .130 defaults. */
int  pa_init(pa_context_t *ctx, const pa_config_t *cfg);

/* Load rules from text buffer or file with strict Fail-Closed validation.
 * Rejects DROP (-EPERM), protected UIDs 0/1202/3060/7788/7995/7996/7997 (-EACCES),
 * private CIDR block (-EACCES), const.* sysparam (-EACCES), and invalid reject-with (-EINVAL).
 * Syncs each module's enabled flag to its parsed default_enabled value. */
int  pa_load_rules_text(pa_context_t *ctx, const char *text);
int  pa_load_rules_file(pa_context_t *ctx, const char *path);

/* Exact fingerprint + SHA-256 check for the untouched legacy 298B all-ON (0x3F)
 * factory template. Returns 1 only on exact normalized byte + digest match; 0 otherwise. */
int  pa_is_legacy_w48_factory_state(const char *text);

/* Atomically migrate an untouched legacy 298B factory state file to canonical
 * safe 0x07 (preserving a single backup_path copy before rename). Never touches user files.
 * Caller holding pa_lock_acquire() should call pa_migrate_legacy_state_file_locked(). */
int  pa_migrate_legacy_state_file_locked(pa_context_t *ctx, const char *state_path,
                                         const char *backup_path, int *migrated_out);
int  pa_migrate_legacy_state_file(pa_context_t *ctx, const char *state_path,
                                  const char *backup_path, int *migrated_out);

/* Cross-process flock helpers so load -> migrate -> resolve -> build -> execute share 1 lock. */
int  pa_lock_acquire(const pa_config_t *cfg, int *out_fd);
void pa_lock_release(int lfd);

/* Load 6-module toggle state from privacy_state.conf (O_NOFOLLOW + S_ISREG, rejects NUL).
 * Automatically falls back to rule defaults (0x07) in memory if the file matches the
 * exact untouched legacy 298B factory template. */
int  pa_load_state_file(pa_context_t *ctx, const char *path);

/* Set module bitmask directly (bits 0..5). */
void pa_set_module_mask(pa_context_t *ctx, uint32_t mask6);
uint32_t pa_get_module_mask(const pa_context_t *ctx);

/* Resolve dynamic package UIDs from authoritative .130 sources:
 *   1. Explicit --uid-map / --packages-list file (supports "pkg uid", "pkg=uid", BMS JSON)
 *   2. Authoritative BMS JSON/KV manifest (cfg.bms_manifest_path)
 *   3. Authoritative OHOS user 100 app directory owner st_uid (cfg.ohos_app_el2_dir/<bundle>)
 * Fails Closed (-EACCES) if any dynamic package resolves to protected UID
 * 0/1202/3060/7788/7995/7996/7997! */
int  pa_resolve_dynamic_uids_text(pa_context_t *ctx, const char *text);
int  pa_resolve_dynamic_uids_file(pa_context_t *ctx, const char *path);
int  pa_resolve_dynamic_uids_authoritative(pa_context_t *ctx);

/* Build complete dual-stack command plan AND run mandatory self-audit. */
int  pa_build_and_audit_plan(pa_context_t *ctx, pa_plan_t *plan);

/* Standalone auditor on an already-constructed plan (used for negative tests). */
int  pa_audit_plan(const pa_plan_t *plan, char *err_out, size_t err_cap);

/* Format plan as human-readable lines for --dry-run / --plan / testing. */
int  pa_format_plan_text(const pa_plan_t *plan, char *out, size_t cap);

/* Execute audited plan via direct fork()+execv() (zero shell, zero system/popen).
 * In dry_run mode, validates and returns 0 without spawning binaries. */
int  pa_execute_plan(pa_context_t *ctx, const pa_plan_t *plan);
int  pa_execute_plan_locked(pa_context_t *ctx, const pa_plan_t *plan);

/* Convenience one-shot flow: load rules + state + dynamic UIDs + build + audit + execute. */
int  pa_run_oneshot(pa_context_t *ctx, int reset_all, pa_plan_t *plan_out);

/* Built-in offline self-test (verifies dual-stack + negative guards with 0 external side effects). */
int  pa_run_builtin_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_PRIVACY_APPLY_CORE_H */
