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
 *      or UID 3060 (installs) from either static rules or dynamic package resolution.
 *   5. Hard-coded loopback/private CIDR protection: always exempt RFC1918, CGNAT,
 *      IPv4/IPv6 loopback, ULA, and link-local; reject any block rule targeting them.
 *   6. R4P9 Class-C contract key redline: refuse setting any const.* sysparam.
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

#define PA_UID_ROOT             0U
#define PA_UID_FAULTLOGGERD     1202U
#define PA_UID_INSTALLS         3060U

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
 * Rejects DROP (-EPERM), UID 0/1202/3060 (-EACCES), private CIDR block (-EACCES),
 * const.* sysparam (-EACCES), and invalid reject-with (-EINVAL). */
int  pa_load_rules_text(pa_context_t *ctx, const char *text);
int  pa_load_rules_file(pa_context_t *ctx, const char *path);

/* Load 6-module toggle state from privacy_state.conf (O_NOFOLLOW + S_ISREG). */
int  pa_load_state_file(pa_context_t *ctx, const char *path);

/* Set module bitmask directly (bits 0..5). */
void pa_set_module_mask(pa_context_t *ctx, uint32_t mask6);
uint32_t pa_get_module_mask(const pa_context_t *ctx);

/* Resolve dynamic package UIDs from authoritative .130 sources:
 *   1. Explicit --uid-map / --packages-list file (supports "pkg uid", "pkg=uid", BMS JSON)
 *   2. Authoritative BMS JSON/KV manifest (cfg.bms_manifest_path)
 *   3. Authoritative OHOS user 100 app directory owner st_uid (cfg.ohos_app_el2_dir/<bundle>)
 * Fails Closed (-EACCES) if any dynamic package resolves to UID 0/1202/3060! */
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

/* Convenience one-shot flow: load rules + state + dynamic UIDs + build + audit + execute. */
int  pa_run_oneshot(pa_context_t *ctx, int reset_all, pa_plan_t *plan_out);

/* Built-in offline self-test (verifies dual-stack + negative guards with 0 external side effects). */
int  pa_run_builtin_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_PRIVACY_APPLY_CORE_H */
