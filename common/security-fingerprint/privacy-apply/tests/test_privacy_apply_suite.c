/* SPDX-License-Identifier: Apache-2.0
 * test_privacy_apply_suite.c - 5-Mode Host Regression & Negative-Injection Suite
 * for zero-resident IPv4/IPv6 dual-stack dijun_privacy_apply (R4P10-W4 / Topic 5).
 */
#define _GNU_SOURCE
#include "../privacy_apply_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[PRIVACY_TEST_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    while (readdir(d) != NULL) cnt++;
    closedir(d);
    return cnt - 3;
}

static int mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int write_text(const char *path, const char *s, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int read_text(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static void test_builtin_and_130_rules(const char *rules_file) {
    CHECK(pa_run_builtin_selftest() == 0, "A1 builtin selftest passes");

    pa_config_t cfg;
    pa_config_defaults(&cfg);
    cfg.dry_run = 1;
    snprintf(cfg.rules_path, sizeof(cfg.rules_path), "%s", rules_file);

    pa_context_t *ctx = (pa_context_t *)calloc(1U, sizeof(*ctx));
    pa_plan_t *plan = (pa_plan_t *)calloc(1U, sizeof(*plan));
    CHECK(ctx != NULL && plan != NULL, "A2 heap alloc ctx & plan (P2-03)");
    if (!ctx || !plan) { free(ctx); free(plan); return; }

    CHECK(pa_init(ctx, &cfg) == 0, "A2 pa_init ok");
    CHECK(pa_load_rules_file(ctx, rules_file) == 0, "A2 load privacy_rules_130.conf ok");

    /* Seed dynamic packages.list (valid OHOS app UIDs matching privacy_rules_130.conf) */
    const char *pkg_txt =
        "com.huawei.hms.appverify 20010076 0 /data/app\n"
        "com.huawei.hms.adsservice 20010077 0 /data/app\n"
        "com.huawei.hms.analyticsservice 20010078 0 /data/app\n";
    CHECK(pa_resolve_dynamic_uids_text(ctx, pkg_txt) == 0, "A2 resolve dynamic packages ok");

    CHECK(pa_build_and_audit_plan(ctx, plan) == 0, "A2 build & audit full .130 dual-stack plan ok");
    CHECK(plan->v4_exempt_rules == 5U, "A2 exact 5 IPv4 private/loopback exemptions");
    CHECK(plan->v6_exempt_rules == 3U, "A2 exact 3 IPv6 loopback/ULA/link-local exemptions");
    CHECK(plan->v4_reject_rules == 30U, "A2 exact 30 IPv4 REJECT rules (incl. 7508, 7995, 3 dyn pkgs)");
    CHECK(plan->v6_reject_rules == 30U, "A2 exact 30 IPv6 REJECT rules matching IPv4 1:1");
    CHECK(plan->param_cmds >= 10U, "A2 writable non-const sysparams generated");
    CHECK(plan->degraded == 0 && plan->dynamic_unresolved == 0U,
          "A2 all dynamic packages resolved -> non-degraded");

    char *plan_txt = (char *)calloc(1U, 65536U);
    CHECK(plan_txt != NULL && pa_format_plan_text(plan, plan_txt, 65536U) == 0 && strlen(plan_txt) > 0U,
          "A2 format plan text ok");
    if (plan_txt) {
        CHECK(strstr(plan_txt, "iptables") != NULL && strstr(plan_txt, "ip6tables") != NULL,
              "A2 both iptables and ip6tables present");
        CHECK(strstr(plan_txt, "DIJUN_PRIVACY_GUARD_NEXT") != NULL,
              "A2 two-phase staging chain DIJUN_PRIVACY_GUARD_NEXT present");
        CHECK(strstr(plan_txt, "7508") != NULL && strstr(plan_txt, "7995") != NULL,
              "A2 .130 real UIDs 7508 (hianalytics) & 7995 (cccs) present");
        CHECK(strstr(plan_txt, "3111") == NULL && strstr(plan_txt, "6104") == NULL,
              "A2 obsolete UIDs 3111 & 6104 completely absent");
        CHECK(strstr(plan_txt, "1202") == NULL && strstr(plan_txt, "3060") == NULL,
              "A2 protected UIDs 1202 (faultloggerd) & 3060 (installs) absent from blocks");
        CHECK(strstr(plan_txt, "DROP") == NULL, "A2 ZERO DROP anywhere in generated plan");
        CHECK(strstr(plan_txt, "tcp-reset") != NULL &&
              strstr(plan_txt, "icmp-port-unreachable") != NULL &&
              strstr(plan_txt, "icmp6-port-unreachable") != NULL,
              "A2 TCP tcp-reset + IPv4/IPv6 UDP unreachable exact match");
        free(plan_txt);
    }
    free(plan);
    free(ctx);
}

static void test_negative_injections(void) {
    pa_config_t cfg;
    pa_config_defaults(&cfg);
    cfg.dry_run = 1;
    pa_context_t *ctx = (pa_context_t *)calloc(1U, sizeof(*ctx));
    pa_plan_t *bad = (pa_plan_t *)calloc(1U, sizeof(*bad));
    CHECK(ctx != NULL && bad != NULL, "B0 heap alloc ctx & bad plan (P2-03)");
    if (!ctx || !bad) { free(ctx); free(bad); return; }

    /* B1: Fake DROP in rules config -> -EPERM */
    CHECK(pa_init(ctx, &cfg) == 0, "B1 init");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1201 0.0.0.0/0 ::/0 443 DROP bad_drop\n") == -EPERM,
          "B1 fake DROP action rejected -EPERM");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1201 0.0.0.0/0 ::/0 443 drop bad_drop2\n") == -EPERM,
          "B1 lowercase drop action rejected -EPERM");

    /* B2: Static block UID 1202 (faultloggerd), 3060 (installs), 0 (root) -> -EACCES */
    CHECK(pa_init(ctx, &cfg) == 0, "B2 init");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1202 0.0.0.0/0 ::/0 443 tcp-reset bad_fault\n") == -EACCES,
          "B2 block UID 1202 (faultloggerd) rejected -EACCES");
    CHECK(pa_load_rules_text(ctx,
          "RULE install_cloud_scan tcp 3060 0.0.0.0/0 ::/0 443 tcp-reset bad_inst\n") == -EACCES,
          "B2 block UID 3060 (installs) rejected -EACCES");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 0 0.0.0.0/0 ::/0 443 tcp-reset bad_root\n") == -EACCES,
          "B2 block UID 0 (root) rejected -EACCES");

    /* B3: Dynamic packages.list spoofing UID 1202 / 3060 -> -EACCES */
    CHECK(pa_init(ctx, &cfg) == 0, "B3 init");
    CHECK(pa_load_rules_text(ctx,
          "RULE ad_bidding_sink tcp dynamic:com.huawei.hms.adsservice 0.0.0.0/0 ::/0 443 tcp-reset dyn_ad\n") == 0,
          "B3 load dynamic pkg rule");
    CHECK(pa_resolve_dynamic_uids_text(ctx, "com.huawei.hms.adsservice 1202 0 /data\n") == -EACCES,
          "B3 dynamic package resolving to UID 1202 rejected -EACCES");
    CHECK(pa_resolve_dynamic_uids_text(ctx, "com.huawei.hms.adsservice 3060 0 /data\n") == -EACCES,
          "B3 dynamic package resolving to UID 3060 rejected -EACCES");

    /* B4: Blocking private/loopback IPv4 or IPv6 CIDR -> -EACCES */
    CHECK(pa_init(ctx, &cfg) == 0, "B4 init");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1201 127.0.0.1/32 ::/0 443 tcp-reset bad_lo4\n") == -EACCES,
          "B4 blocking 127.0.0.1/32 rejected -EACCES");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1201 192.168.1.0/24 ::/0 443 tcp-reset bad_lan4\n") == -EACCES,
          "B4 blocking RFC1918 192.168.1.0/24 rejected -EACCES");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1201 0.0.0.0/0 ::1/128 443 tcp-reset bad_lo6\n") == -EACCES,
          "B4 blocking IPv6 ::1/128 rejected -EACCES");
    CHECK(pa_load_rules_text(ctx,
          "RULE hiview_telemetry tcp 1201 0.0.0.0/0 fe80::/10 443 tcp-reset bad_ll6\n") == -EACCES,
          "B4 blocking IPv6 link-local fe80::/10 rejected -EACCES");

    /* B5: R4P9 Class-C const.* sysparam redline -> -EACCES */
    CHECK(pa_init(ctx, &cfg) == 0, "B5 init");
    CHECK(pa_load_rules_text(ctx,
          "MODULE hiview_telemetry 1 const.ohos.privacy.fake=0\n") == -EACCES,
          "B5 modifying const.* sysparam rejected -EACCES");

    /* B6: Direct tampered pa_plan_t self-audit catches DROP, UID 1202/3060, and bad UDP reject-with */
    char err[192] = "";
    memset(bad, 0, sizeof(*bad));
    bad->count = 1U;
    bad->cmds[0].argc = 7;
    snprintf(bad->cmds[0].argv_storage[0], 96, "/system/bin/iptables");
    snprintf(bad->cmds[0].argv_storage[1], 96, "-A");
    snprintf(bad->cmds[0].argv_storage[2], 96, "DIJUN_PRIVACY_GUARD_NEXT");
    snprintf(bad->cmds[0].argv_storage[3], 96, "-p");
    snprintf(bad->cmds[0].argv_storage[4], 96, "tcp");
    snprintf(bad->cmds[0].argv_storage[5], 96, "-j");
    snprintf(bad->cmds[0].argv_storage[6], 96, "DROP");
    CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EPERM, "B6 direct plan -j DROP rejected -EPERM");

    snprintf(bad->cmds[0].argv_storage[6], 96, "REJECT");
    bad->cmds[0].argc = 11;
    snprintf(bad->cmds[0].argv_storage[7], 96, "-m");
    snprintf(bad->cmds[0].argv_storage[8], 96, "owner");
    snprintf(bad->cmds[0].argv_storage[9], 96, "--uid-owner");
    snprintf(bad->cmds[0].argv_storage[10], 96, "1202");
    CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EACCES, "B6 direct plan --uid-owner 1202 rejected -EACCES");

    snprintf(bad->cmds[0].argv_storage[10], 96, "3060");
    CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EACCES, "B6 direct plan --uid-owner 3060 rejected -EACCES");

    snprintf(bad->cmds[0].argv_storage[4], 96, "udp");
    snprintf(bad->cmds[0].argv_storage[10], 96, "7508");
    bad->cmds[0].argc = 13;
    snprintf(bad->cmds[0].argv_storage[11], 96, "--reject-with");
    snprintf(bad->cmds[0].argv_storage[12], 96, "tcp-reset");
    CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EINVAL, "B6 direct plan UDP tcp-reset rejected -EINVAL");

    free(bad);
    free(ctx);
}

static void test_mock_exec_apply_rollback_timeout_and_uids(const char *tmp_dir, const char *rules_file) {
    char bin_dir[160], log_file[180], state_file[180], lock_file[180], bms_file[180], el2_dir[180];
    snprintf(bin_dir, sizeof(bin_dir), "%s/mb", tmp_dir);
    snprintf(log_file, sizeof(log_file), "%s/trace.log", tmp_dir);
    snprintf(state_file, sizeof(state_file), "%s/state.conf", tmp_dir);
    snprintf(lock_file, sizeof(lock_file), "%s/privacy.lock", tmp_dir);
    snprintf(bms_file, sizeof(bms_file), "%s/bms_user100.json", tmp_dir);
    snprintf(el2_dir, sizeof(el2_dir), "%s/el2_100_base", tmp_dir);
    (void)mkdir_p(bin_dir);
    (void)mkdir_p(el2_dir);
    (void)unlink(log_file);

    char mock_ipt4[200], mock_ipt6[200], mock_param[200];
    snprintf(mock_ipt4, sizeof(mock_ipt4), "%s/iptables", bin_dir);
    snprintf(mock_ipt6, sizeof(mock_ipt6), "%s/ip6tables", bin_dir);
    snprintf(mock_param, sizeof(mock_param), "%s/param", bin_dir);

    char script_body[512];
    snprintf(script_body, sizeof(script_body),
             "#!/bin/sh\necho \"$0 $*\" >> '%s'\nexit 0\n", log_file);
    CHECK(write_text(mock_ipt4, script_body, 0755) == 0, "C1 write mock iptables");
    CHECK(write_text(mock_ipt6, script_body, 0755) == 0, "C1 write mock ip6tables");
    CHECK(write_text(mock_param, script_body, 0755) == 0, "C1 write mock param");
    CHECK(write_text(state_file,
          "hiview_telemetry=1\noaid_zero_lock=1\nsecurity_guard_cloud=0\n"
          "install_cloud_scan=1\nbrowser_url_check=0\nad_bidding_sink=1\n", 0644) == 0,
          "C1 write privacy_state.conf");

    /* P1-19: Test authoritative .130 BMS JSON (user 100 + shared UID dedup + missing package degrade) */
    /* Shared UID 20010077 between adsservice & analyticsservice; appverify resolved via user100 el2 dir stat */
    char appverify_dir[256];
    snprintf(appverify_dir, sizeof(appverify_dir), "%s/com.huawei.hms.appverify", el2_dir);
    (void)mkdir_p(appverify_dir);
    const char *bms_json =
        "[\n"
        "  {\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":100,\"uid\":20010077},\n"
        "  {\"bundleName\":\"com.huawei.hms.analyticsservice\",\"userId\":100,\"uid\":20010077},\n"
        "  {\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":101,\"uid\":20210099}\n"
        "]\n";
    CHECK(write_text(bms_file, bms_json, 0644) == 0, "C1 write authoritative .130 BMS JSON");

    pa_config_t cfg;
    pa_config_defaults(&cfg);
    cfg.dry_run = 0;
    cfg.cmd_timeout_ms = 2000U;
    snprintf(cfg.rules_path, sizeof(cfg.rules_path), "%s", rules_file);
    snprintf(cfg.state_path, sizeof(cfg.state_path), "%s", state_file);
    snprintf(cfg.lock_path, sizeof(cfg.lock_path), "%s", lock_file);
    snprintf(cfg.ohos_app_el2_dir, sizeof(cfg.ohos_app_el2_dir), "%s", el2_dir);
    snprintf(cfg.bms_manifest_path, sizeof(cfg.bms_manifest_path), "%s", bms_file);
    snprintf(cfg.packages_list_path, sizeof(cfg.packages_list_path), "%s/nonexistent_packages.list", tmp_dir);
    snprintf(cfg.iptables_bin, sizeof(cfg.iptables_bin), "%s", mock_ipt4);
    snprintf(cfg.ip6tables_bin, sizeof(cfg.ip6tables_bin), "%s", mock_ipt6);
    snprintf(cfg.param_bin, sizeof(cfg.param_bin), "%s", mock_param);

    pa_context_t *ctx = (pa_context_t *)calloc(1U, sizeof(*ctx));
    pa_plan_t *plan = (pa_plan_t *)calloc(1U, sizeof(*plan));
    CHECK(ctx != NULL && plan != NULL, "C2 heap alloc ctx & plan");
    if (!ctx || !plan) { free(ctx); free(plan); return; }

    CHECK(pa_init(ctx, &cfg) == 0, "C2 init exec ctx");
    CHECK(pa_run_oneshot(ctx, 0, plan) == 0, "C2 pa_run_oneshot apply ok");
    CHECK(pa_get_module_mask(ctx) == 0x2BU, "C2 selective mask 0x2B applied");
    CHECK(plan->v4_reject_rules > 0U && plan->v4_reject_rules == plan->v6_reject_rules,
          "C2 dual-stack v4/v6 parity executed");
    /* If host UID != protected, appverify is resolved via el2 dir stat, and ads+analytics dedup shared UID */
    if (!pa_is_protected_uid((uint32_t)geteuid())) {
        CHECK(plan->degraded == 0 && plan->dynamic_unresolved == 0U,
              "C2 all enabled dynamic pkgs resolved via el2 stat + BMS JSON -> degraded==0");
    }

    char *trace = (char *)calloc(1U, 65536U);
    CHECK(trace != NULL, "C2 alloc trace");
    int trlen = trace ? read_text(log_file, trace, 65536U) : -1;
    CHECK(trlen > 0, "C2 trace non-empty");
    if (trace && trlen > 0) {
        CHECK(strstr(trace, "iptables -N DIJUN_PRIVACY_GUARD_NEXT") != NULL,
              "C2 IPv4 two-phase staging chain created");
        CHECK(strstr(trace, "ip6tables -N DIJUN_PRIVACY_GUARD_NEXT") != NULL,
              "C2 IPv6 two-phase staging chain created");
        CHECK(strstr(trace, "iptables -E DIJUN_PRIVACY_GUARD_NEXT DIJUN_PRIVACY_GUARD") != NULL,
              "C2 IPv4 atomic swap executed");
        CHECK(strstr(trace, "ip6tables -E DIJUN_PRIVACY_GUARD_NEXT DIJUN_PRIVACY_GUARD") != NULL,
              "C2 IPv6 atomic swap executed");
        CHECK(strstr(trace, "DROP") == NULL, "C2 zero DROP executed");
        CHECK(strstr(trace, "20010077") != NULL, "C2 user 100 BMS UID 20010077 executed");
        CHECK(strstr(trace, "20210099") == NULL, "C2 wrong userId=101 entry ignored");
        /* Shared UID dedup check: 20010077 should appear only ONCE per proto+family (2 v4 + 2 v6 = 4) */
        int hit77 = 0;
        for (const char *p = trace; (p = strstr(p, "--uid-owner 20010077")) != NULL; p += 20) hit77++;
        CHECK(hit77 == 4, "C2 shared UID 20010077 deduplicated across adsservice+analyticsservice (exact 4 rules)");
    }

    /* C3 (P1-19): Reinstall UID change (20010077 -> 20010088) + missing package reports degraded=1! */
    (void)rmdir(appverify_dir);
    CHECK(write_text(bms_file,
          "[{\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":100,\"uid\":20010088}]\n", 0644) == 0,
          "C3 update BMS JSON with reinstalled UID 20010088 and missing appverify/analytics");
    (void)unlink(log_file);
    CHECK(pa_run_oneshot(ctx, 0, plan) == 0, "C3 pa_run_oneshot completes with degraded status");
    CHECK(plan->degraded == 1 && plan->dynamic_unresolved >= 2U &&
          strstr(ctx->unresolved_pkgs, "com.huawei.hms.appverify") != NULL,
          "C3 missing dynamic package reported as degraded=1 (NOT silent full success)");
    trlen = trace ? read_text(log_file, trace, 65536U) : -1;
    CHECK(trlen > 0 && strstr(trace, "20010088") != NULL && strstr(trace, "20010077") == NULL,
          "C3 reinstalled UID 20010088 replaces old 20010077");

    /* C4 (P1-18): Mid-transaction IPv6 failure MUST rollback both v4 & v6 cleanly! */
    char fail_ipt6[512];
    snprintf(fail_ipt6, sizeof(fail_ipt6),
             "#!/bin/sh\necho \"$0 $*\" >> '%s'\n"
             "case \"$*\" in\n"
             "  *\"-E DIJUN_PRIVACY_GUARD_NEXT DIJUN_PRIVACY_GUARD\"*) exit 1 ;;\n"
             "esac\nexit 0\n", log_file);
    CHECK(write_text(mock_ipt6, fail_ipt6, 0755) == 0, "C4 install failing mock ip6tables");
    (void)unlink(log_file);
    int rrc = pa_run_oneshot(ctx, 0, plan);
    CHECK(rrc < 0 && ctx->last_rolled_back == 1, "C4 mid-commit IPv6 failure returns error & sets last_rolled_back=1");
    trlen = trace ? read_text(log_file, trace, 65536U) : -1;
    CHECK(trlen > 0 &&
          strstr(trace, "iptables -E DIJUN_PRIVACY_GUARD_BAK DIJUN_PRIVACY_GUARD") != NULL &&
          strstr(trace, "ip6tables -X DIJUN_PRIVACY_GUARD_NEXT") != NULL,
          "C4 rollback restored IPv4 from _BAK and cleaned staging _NEXT");

    /* C5 (P1-18): Hung subprocess killed cleanly on timeout (-ETIMEDOUT) */
    char hang_ipt4[256];
    snprintf(hang_ipt4, sizeof(hang_ipt4), "#!/bin/sh\nsleep 5\nexit 0\n");
    CHECK(write_text(mock_ipt4, hang_ipt4, 0755) == 0, "C5 install hanging mock iptables");
    cfg.cmd_timeout_ms = 150U;
    CHECK(pa_init(ctx, &cfg) == 0, "C5 re-init with 150ms timeout");
    int trc = pa_run_oneshot(ctx, 0, plan);
    CHECK(trc == -ETIMEDOUT, "C5 hung iptables killed & returned -ETIMEDOUT");

    /* C6: Restore working mocks & test clean --reset */
    CHECK(write_text(mock_ipt4, script_body, 0755) == 0, "C6 restore mock iptables");
    CHECK(write_text(mock_ipt6, script_body, 0755) == 0, "C6 restore mock ip6tables");
    cfg.cmd_timeout_ms = 2000U;
    CHECK(pa_init(ctx, &cfg) == 0, "C6 re-init for reset");
    (void)unlink(log_file);
    CHECK(pa_run_oneshot(ctx, 1, plan) == 0, "C6 pa_run_oneshot --reset ok");
    CHECK(plan->v4_reject_rules == 0U && plan->v6_reject_rules == 0U, "C6 reset has 0 reject rules");
    trlen = trace ? read_text(log_file, trace, 65536U) : -1;
    CHECK(trlen > 0 && strstr(trace, "iptables -X DIJUN_PRIVACY_GUARD") != NULL &&
          strstr(trace, "ip6tables -X DIJUN_PRIVACY_GUARD") != NULL,
          "C6 reset tears down both v4 and v6 chains");

    /* C7 (R4P10-r2 P1-18): Rollback failure MUST NEVER falsely report full rollback! */
    char fail_rb4[512];
    snprintf(fail_rb4, sizeof(fail_rb4),
             "#!/bin/sh\necho \"$0 $*\" >> '%s'\n"
             "case \"$*\" in\n"
             "  *\"-E DIJUN_PRIVACY_GUARD_BAK DIJUN_PRIVACY_GUARD\"*) exit 1 ;;\n"
             "esac\nexit 0\n", log_file);
    CHECK(write_text(mock_ipt4, fail_rb4, 0755) == 0, "C7 install mock iptables failing rollback restore");
    CHECK(write_text(mock_ipt6, fail_ipt6, 0755) == 0, "C7 install mock ip6tables failing commit");
    cfg.cmd_timeout_ms = 2000U;
    CHECK(pa_init(ctx, &cfg) == 0, "C7 re-init for rollback-failure honesty test");
    (void)unlink(log_file);
    int rb_err = pa_run_oneshot(ctx, 0, plan);
    CHECK(rb_err < 0 &&
          ctx->last_rolled_back == 0 &&
          ctx->last_rollback_failed == 1 &&
          ctx->last_rollback_status != PA_ROLLBACK_FULL_OK &&
          ctx->last_v4_rollback_rc != 0 &&
          strstr(ctx->last_error, "已完整回滚") == NULL,
          "C7 R4P10-r2 P1-18: rollback failure sets last_rollback_failed=1, last_rolled_back=0, never claims full rollback");

    free(trace);
    free(plan);
    free(ctx);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <nvme_tmp_dir> <privacy_rules_130.conf>\n", argv[0]);
        return 2;
    }
    const int fd_start = count_open_fds();
    (void)mkdir_p(argv[1]);

    test_builtin_and_130_rules(argv[2]);
    test_negative_injections();
    test_mock_exec_apply_rollback_timeout_and_uids(argv[1], argv[2]);

    const int fd_end = count_open_fds();
    CHECK(fd_start >= 0 && fd_end == fd_start, "Zero FD leaks (fd_delta == 0)");
    printf("PRIVACY_APPLY_SUITE PASS=%d FAIL=%d fd_delta=%d\n",
           g_pass, g_fail, fd_end - fd_start);
    return (g_fail == 0) ? 0 : 1;
}
