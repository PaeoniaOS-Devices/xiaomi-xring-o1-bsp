/* SPDX-License-Identifier: Apache-2.0
 * dijun_privacy_apply_main.c - Oneshot IPv4 + IPv6 dual-stack privacy guard CLI.
 * Zero resident memory footprint; exits immediately after atomic apply or audit.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "privacy_apply_core.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((used))
static const char kPrivacyApplyAnchor[] = "r4p10-s2-dijun-privacy-apply-dualstack-v2-20261214";

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --apply                  Apply IPv4+IPv6 rules & params (default)\n"
            "  --dry-run | --plan       Build, self-audit, and print dual-stack plan\n"
            "  --audit-only             Validate rules & plan only (exit 0 on PASS)\n"
            "  --reset                  Remove DIJUN_PRIVACY_GUARD from IPv4 & IPv6\n"
            "  --self-test              Run built-in dual-stack & Fail-Closed self-test\n"
            "  --rules <path>           Rules file (default /vendor/etc/dijun/privacy_rules_130.conf)\n"
            "  --state <path>           State file (default /data/vendor/dijun_privacy/privacy_state.conf)\n"
            "  --uid-map <path>         Explicit dynamic UID map (alias --packages-list)\n"
            "  --bms-manifest <path>    Authoritative .130 BMS JSON/KV manifest path\n"
            "  --ohos-app-dir <path>    Authoritative OHOS user 100 app base dir\n"
            "  --lock-file <path>       Cross-process flock file path\n"
            "  --cmd-timeout-ms <ms>    Per-subprocess timeout in ms (default 5000)\n"
            "  --iptables <path>        IPv4 iptables path\n"
            "  --ip6tables <path>       IPv6 ip6tables path\n"
            "  --param-bin <path>       OHOS param binary path\n"
            "  --mask <0..63>           Override 6-bit module enable mask\n"
            "  --no-params              Skip param set commands\n",
            prog);
}

int main(int argc, char **argv) {
    pa_config_t cfg;
    pa_config_defaults(&cfg);

    int show_plan = 0;
    int audit_only = 0;
    int reset_all = 0;
    int self_test = 0;
    int has_mask_override = 0;
    uint32_t mask_override = PA_DEFAULT_SAFE_MASK;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--apply") == 0) {
            cfg.dry_run = 0;
        } else if (strcmp(argv[i], "--dry-run") == 0 || strcmp(argv[i], "--plan") == 0) {
            cfg.dry_run = 1;
            show_plan = 1;
        } else if (strcmp(argv[i], "--audit-only") == 0) {
            cfg.dry_run = 1;
            audit_only = 1;
        } else if (strcmp(argv[i], "--reset") == 0) {
            reset_all = 1;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--no-params") == 0) {
            cfg.skip_params = 1;
        } else if (strcmp(argv[i], "--rules") == 0 && i + 1 < argc) {
            snprintf(cfg.rules_path, sizeof(cfg.rules_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--state") == 0 && i + 1 < argc) {
            snprintf(cfg.state_path, sizeof(cfg.state_path), "%s", argv[++i]);
        } else if ((strcmp(argv[i], "--packages-list") == 0 || strcmp(argv[i], "--uid-map") == 0) &&
                   i + 1 < argc) {
            snprintf(cfg.packages_list_path, sizeof(cfg.packages_list_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--bms-manifest") == 0 && i + 1 < argc) {
            snprintf(cfg.bms_manifest_path, sizeof(cfg.bms_manifest_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--ohos-app-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.ohos_app_el2_dir, sizeof(cfg.ohos_app_el2_dir), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--lock-file") == 0 && i + 1 < argc) {
            snprintf(cfg.lock_path, sizeof(cfg.lock_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cmd-timeout-ms") == 0 && i + 1 < argc) {
            unsigned long tv = strtoul(argv[++i], NULL, 10);
            if (tv >= 50UL && tv <= 60000UL) cfg.cmd_timeout_ms = (uint32_t)tv;
        } else if (strcmp(argv[i], "--iptables") == 0 && i + 1 < argc) {
            snprintf(cfg.iptables_bin, sizeof(cfg.iptables_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--ip6tables") == 0 && i + 1 < argc) {
            snprintf(cfg.ip6tables_bin, sizeof(cfg.ip6tables_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--param-bin") == 0 && i + 1 < argc) {
            snprintf(cfg.param_bin, sizeof(cfg.param_bin), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--mask") == 0 && i + 1 < argc) {
            char *ep = NULL;
            unsigned long mv = strtoul(argv[++i], &ep, 0);
            if (!ep || *ep != '\0' || mv > 0x3FUL) {
                fprintf(stderr, "dijun_privacy_apply: invalid --mask value\n");
                return 2;
            }
            has_mask_override = 1;
            mask_override = (uint32_t)mv;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "dijun_privacy_apply: unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (self_test) {
        int st = pa_run_builtin_selftest();
        if (st != 0) {
            fprintf(stderr, "SELFTEST_FAIL rc=%d\n", st);
            return 1;
        }
        printf("SELFTEST_OK dualstack=v4+v6 drop_blocked=1 uid1202_3060_protected=1 protected_uids=7 safe_mask=0x07 const_param_protected=1 heap_plan=1\n");
        return 0;
    }

    /* P2-03: Heap-allocate pa_context_t & pa_plan_t (approx 1 MB) to prevent stack overflow */
    pa_context_t *ctx = (pa_context_t *)calloc(1U, sizeof(*ctx));
    pa_plan_t *plan = (pa_plan_t *)calloc(1U, sizeof(*plan));
    if (!ctx || !plan) {
        fprintf(stderr, "dijun_privacy_apply: out of memory allocating plan\n");
        free(plan);
        free(ctx);
        return 1;
    }
    int exit_code = 0;
    int held_lfd = -1;
    int lock_held = 0;

    if (pa_init(ctx, &cfg) != 0) {
        fprintf(stderr, "dijun_privacy_apply: init failed: %s\n", ctx->last_error);
        exit_code = 1;
        goto cleanup;
    }
    if (cfg.rules_path[0]) {
        int rrc = pa_load_rules_file(ctx, cfg.rules_path);
        if (rrc != 0 && rrc != -ENOENT) {
            fprintf(stderr, "dijun_privacy_apply: rules rejected (rc=%d): %s\n", rrc, ctx->last_error);
            exit_code = 1;
            goto cleanup;
        }
    }
    if (!cfg.dry_run) {
        int lrc = pa_lock_acquire(&cfg, &held_lfd);
        if (lrc != 0) {
            fprintf(stderr, "dijun_privacy_apply: lock acquire failed (rc=%d)\n", lrc);
            exit_code = 1;
            goto cleanup;
        }
        lock_held = 1;
    }
    if (reset_all) {
        pa_set_module_mask(ctx, 0U);
    } else if (has_mask_override) {
        pa_set_module_mask(ctx, mask_override);
    } else if (cfg.state_path[0]) {
        int src = pa_load_state_file(ctx, cfg.state_path);
        if (src != 0) {
            fprintf(stderr, "dijun_privacy_apply: state load failed (rc=%d): %s\n", src, ctx->last_error);
            exit_code = 1;
            goto cleanup;
        }
        if (!cfg.dry_run && ctx->legacy_state_detected) {
            char bak_path[320];
            int migrated = 0;
            int bn = snprintf(bak_path, sizeof(bak_path), "%s.pre_mig.bak", cfg.state_path);
            if (bn <= 0 || (size_t)bn >= sizeof(bak_path)) {
                fprintf(stderr, "dijun_privacy_apply: backup path overflow\n");
                exit_code = 1;
                goto cleanup;
            }
            int mrc = pa_migrate_legacy_state_file_locked(ctx, cfg.state_path, bak_path, &migrated);
            if (mrc != 0) {
                fprintf(stderr, "dijun_privacy_apply: legacy migration failed (rc=%d): %s\n",
                        mrc, ctx->last_error);
                exit_code = 1;
                goto cleanup;
            }
        }
    }
    {
        int drc = pa_resolve_dynamic_uids_authoritative(ctx);
        if (drc != 0) {
            fprintf(stderr, "dijun_privacy_apply: dynamic UID check rejected (rc=%d): %s\n",
                    drc, ctx->last_error);
            exit_code = 1;
            goto cleanup;
        }
    }

    {
        int brc = pa_build_and_audit_plan(ctx, plan);
        if (brc != 0) {
            fprintf(stderr, "dijun_privacy_apply: plan audit failed (rc=%d): %s\n", brc, ctx->last_error);
            exit_code = 1;
            goto cleanup;
        }
    }

    if (show_plan) {
        char *txt = (char *)malloc(65536U);
        if (!txt) {
            exit_code = 1;
            goto cleanup;
        }
        if (pa_format_plan_text(plan, txt, 65536U) == 0) {
            fputs(txt, stdout);
        }
        free(txt);
    }

    if (audit_only) {
        printf("AUDIT_OK cmds=%zu v4_reject=%zu v6_reject=%zu v4_exempt=%zu v6_exempt=%zu "
               "params=%zu mask=0x%02x degraded=%d unresolved_dynamic=%zu\n",
               plan->count, plan->v4_reject_rules, plan->v6_reject_rules,
               plan->v4_exempt_rules, plan->v6_exempt_rules, plan->param_cmds,
               pa_get_module_mask(ctx), plan->degraded, plan->dynamic_unresolved);
        exit_code = 0;
        goto cleanup;
    }

    {
        int erc = lock_held ? pa_execute_plan_locked(ctx, plan) : pa_execute_plan(ctx, plan);
        if (erc != 0) {
            fprintf(stderr,
                    "dijun_privacy_apply: execute failed (rc=%d, rolled_back=%d, rollback_failed=%d, "
                    "rollback_status=%d, v4_rb_rc=%d, v6_rb_rc=%d): %s\n",
                    erc, ctx->last_rolled_back, ctx->last_rollback_failed,
                    (int)ctx->last_rollback_status, ctx->last_v4_rollback_rc,
                    ctx->last_v6_rollback_rc, ctx->last_error);
            exit_code = ctx->last_rollback_failed ? PA_EXIT_ROLLBACK_FAILED : PA_EXIT_ERROR;
            goto cleanup;
        }
    }
    if (!show_plan) {
        if (plan->degraded) {
            printf("APPLY_DEGRADED cmds=%zu v4_reject=%zu v6_reject=%zu mask=0x%02x "
                   "degraded=1 unresolved_dynamic=%zu unresolved_pkgs=%s dry_run=%d\n",
                   plan->count, plan->v4_reject_rules, plan->v6_reject_rules,
                   pa_get_module_mask(ctx), plan->dynamic_unresolved,
                   ctx->unresolved_pkgs[0] ? ctx->unresolved_pkgs : "none", cfg.dry_run);
            exit_code = PA_EXIT_DEGRADED;
        } else {
            printf("APPLY_OK cmds=%zu v4_reject=%zu v6_reject=%zu mask=0x%02x degraded=0 dry_run=%d\n",
                   plan->count, plan->v4_reject_rules, plan->v6_reject_rules,
                   pa_get_module_mask(ctx), cfg.dry_run);
            exit_code = PA_EXIT_OK;
        }
    } else if (plan->degraded) {
        exit_code = PA_EXIT_DEGRADED;
    }

cleanup:
    if (lock_held) pa_lock_release(held_lfd);
    free(plan);
    free(ctx);
    return exit_code;
}
