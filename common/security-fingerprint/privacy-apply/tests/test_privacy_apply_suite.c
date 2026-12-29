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
    CHECK(pa_get_module_mask(ctx) == PA_DEFAULT_SAFE_MASK,
          "A2 safe default mask strictly 0x07 after loading privacy_rules_130.conf");

    /* A2: Default 0x07 baseline with ZERO dynamic UID maps -> 16 v4 + 16 v6, 12 params, degraded=0 */
    CHECK(pa_build_and_audit_plan(ctx, plan) == 0, "A2 build & audit safe 0x07 plan ok");
    CHECK(plan->v4_exempt_rules == 5U, "A2 exact 5 IPv4 private/loopback exemptions");
    CHECK(plan->v6_exempt_rules == 3U, "A2 exact 3 IPv6 loopback/ULA/link-local exemptions");
    CHECK(plan->v4_reject_rules == 16U, "A2 exact 16 IPv4 REJECT rules at safe 0x07");
    CHECK(plan->v6_reject_rules == 16U, "A2 exact 16 IPv6 REJECT rules matching IPv4 1:1");
    CHECK(plan->param_cmds == 12U, "A2 exact 12 writable non-const, non-bms sysparams");
    CHECK(plan->degraded == 0 && plan->dynamic_unresolved == 0U,
          "A2 safe 0x07 requires 0 dynamic packages -> non-degraded");

    char *plan_txt = (char *)calloc(1U, 65536U);
    CHECK(plan_txt != NULL && pa_format_plan_text(plan, plan_txt, 65536U) == 0 && strlen(plan_txt) > 0U,
          "A2 format 0x07 plan text ok");
    if (plan_txt) {
        CHECK(strstr(plan_txt, "iptables") != NULL && strstr(plan_txt, "ip6tables") != NULL,
              "A2 both iptables and ip6tables present");
        CHECK(strstr(plan_txt, "DIJUN_PRIVACY_GUARD_NEXT") != NULL,
              "A2 two-phase staging chain DIJUN_PRIVACY_GUARD_NEXT present");
        CHECK(strstr(plan_txt, "7508") != NULL, "A2 .130 real UID 7508 (hianalytics) present");
        CHECK(strstr(plan_txt, "7995") == NULL && strstr(plan_txt, "7996") == NULL &&
              strstr(plan_txt, "7997") == NULL && strstr(plan_txt, "7788") == NULL,
              "A2 protected UIDs 7995/7996/7997/7788 completely absent from 0x07 plan");
        CHECK(strstr(plan_txt, "3111") == NULL && strstr(plan_txt, "6104") == NULL,
              "A2 obsolete UIDs 3111 & 6104 completely absent");
        CHECK(strstr(plan_txt, "1202") == NULL && strstr(plan_txt, "3060") == NULL,
              "A2 protected UIDs 1202 (faultloggerd) & 3060 (installs) absent from blocks");
        CHECK(strstr(plan_txt, "persist.bms.cloud.verify") == NULL,
              "A2 bms_param DENY key persist.bms.cloud.verify completely removed");
        CHECK(strstr(plan_txt, "persist.hiviewdfx.hiview.ue.enable false") != NULL &&
              strstr(plan_txt, "persist.hiviewdfx.logservice.remotelog.on false") != NULL,
              "A2 real .130 hiviewdfx keys emitted");
        CHECK(strstr(plan_txt, "DROP") == NULL, "A2 ZERO DROP anywhere in generated plan");
        CHECK(strstr(plan_txt, "tcp-reset") != NULL &&
              strstr(plan_txt, "icmp-port-unreachable") != NULL &&
              strstr(plan_txt, "icmp6-port-unreachable") != NULL,
              "A2 TCP tcp-reset + IPv4/IPv6 UDP unreachable exact match");

        /* A3: install_cloud_scan (0x0F) is param-only, zero appverify, degraded=0 */
        pa_set_module_mask(ctx, 0x0FU);
        CHECK(pa_build_and_audit_plan(ctx, plan) == 0 &&
              plan->v4_reject_rules == 16U && plan->v6_reject_rules == 16U &&
              plan->degraded == 0 && plan->dynamic_unresolved == 0U,
              "A3 0x0F (+install_cloud_scan) stays 16/16 and degraded=0");

        /* A4: browser_url_check (0x17) maps to real .130 safe_browsing_service (7032), zero 7788 */
        pa_set_module_mask(ctx, 0x17U);
        CHECK(pa_build_and_audit_plan(ctx, plan) == 0 &&
              plan->v4_reject_rules == 18U && plan->v6_reject_rules == 18U &&
              plan->degraded == 0 && plan->dynamic_unresolved == 0U,
              "A4 0x17 (+browser_url_check) produces 18/18 rules and degraded=0");
        CHECK(pa_format_plan_text(plan, plan_txt, 65536U) == 0 &&
              strstr(plan_txt, "--uid-owner 7032") != NULL &&
              strstr(plan_txt, "7788") == NULL,
              "A4 browser_url_check targets UID 7032 and never 7788");

        /* A5: Full 0x3F with real dynamic packages resolved -> 22 v4 + 22 v6, degraded=0 */
        pa_set_module_mask(ctx, PA_ALL_MODULES_MASK);
        const char *pkg_txt =
            "com.huawei.hms.adsservice 20010077 0 /data/app\n"
            "com.huawei.hms.analyticsservice 20010078 0 /data/app\n";
        CHECK(pa_resolve_dynamic_uids_text(ctx, pkg_txt) == 0, "A5 resolve real .130 dynamic packages ok");
        CHECK(pa_build_and_audit_plan(ctx, plan) == 0 &&
              plan->v4_reject_rules == 22U && plan->v6_reject_rules == 22U &&
              plan->degraded == 0 && plan->dynamic_unresolved == 0U,
              "A5 full 0x3F produces exact 22/22 REJECT rules and degraded=0");
        CHECK(pa_format_plan_text(plan, plan_txt, 65536U) == 0 &&
              strstr(plan_txt, "7995") == NULL && strstr(plan_txt, "7996") == NULL &&
              strstr(plan_txt, "7997") == NULL && strstr(plan_txt, "7788") == NULL &&
              strstr(plan_txt, "appverify") == NULL &&
              strstr(plan_txt, "7032") != NULL,
              "A5 full 0x3F excludes 7995/7996/7997/7788/appverify and keeps 7032");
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

    /* B2: Static block for ALL 7 protected UIDs -> -EACCES */
    CHECK(pa_init(ctx, &cfg) == 0, "B2 init");
    {
        static const uint32_t kProtUids[] = { 0U, 1202U, 3060U, 7788U, 7995U, 7996U, 7997U };
        for (size_t i = 0U; i < sizeof(kProtUids) / sizeof(kProtUids[0]); ++i) {
            char line[128], msg[128];
            snprintf(line, sizeof(line),
                     "RULE hiview_telemetry tcp %u 0.0.0.0/0 ::/0 443 tcp-reset bad_prot\n",
                     kProtUids[i]);
            snprintf(msg, sizeof(msg), "B2 block protected UID %u rejected -EACCES", kProtUids[i]);
            CHECK(pa_is_protected_uid(kProtUids[i]) == 1, msg);
            CHECK(pa_load_rules_text(ctx, line) == -EACCES, msg);
        }
        CHECK(pa_is_protected_uid(7032U) == 0, "B2 real safe_browsing_service UID 7032 allowed");
        CHECK(pa_is_protected_uid(7508U) == 0, "B2 real hianalytics UID 7508 allowed");
    }

    /* B3: Dynamic packages.list spoofing ANY protected UID -> -EACCES */
    CHECK(pa_init(ctx, &cfg) == 0, "B3 init");
    CHECK(pa_load_rules_text(ctx,
          "RULE ad_bidding_sink tcp dynamic:com.huawei.hms.adsservice 0.0.0.0/0 ::/0 443 tcp-reset dyn_ad\n") == 0,
          "B3 load dynamic pkg rule");
    {
        static const uint32_t kSpoofUids[] = { 0U, 1202U, 3060U, 7788U, 7995U, 7996U, 7997U };
        for (size_t i = 0U; i < sizeof(kSpoofUids) / sizeof(kSpoofUids[0]); ++i) {
            char map_line[128], msg[128];
            snprintf(map_line, sizeof(map_line), "com.huawei.hms.adsservice %u 0 /data\n", kSpoofUids[i]);
            snprintf(msg, sizeof(msg), "B3 dynamic pkg resolving to protected UID %u rejected -EACCES", kSpoofUids[i]);
            CHECK(pa_resolve_dynamic_uids_text(ctx, map_line) == -EACCES, msg);
        }
        /* B3b: Strict JSON parsing rejects trailing garbage / bad userId / catches protected UID */
        CHECK(pa_resolve_dynamic_uids_text(ctx,
              "[{\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":100,\"uid\":20010077abc}]\n") == 0 &&
              ctx->rules[0].has_resolved_uid == 0,
              "B3b JSON uid trailing garbage ignored");
        CHECK(pa_resolve_dynamic_uids_text(ctx,
              "[{\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":\"100x\",\"uid\":20010077}]\n") == 0 &&
              ctx->rules[0].has_resolved_uid == 0,
              "B3b JSON malformed userId failed closed (not treated as 100)");
        CHECK(pa_resolve_dynamic_uids_text(ctx,
              "[{\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":100,\"uid\":7995.5}]\n") == 0 &&
              ctx->rules[0].has_resolved_uid == 0,
              "B3b JSON fractional uid rejected cleanly");
        CHECK(pa_resolve_dynamic_uids_text(ctx,
              "[{\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":100,\"uid\":7995}]\n") == -EACCES,
              "B3b JSON protected UID 7995 rejected -EACCES");
    }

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
    {
        static const char *const kBadUids[] = {
            "0", "1202", "3060", "7788", "7995", "7996", "7997",
            "-1", "4294967296", "7995abc", " 7995", "+7508"
        };
        for (size_t i = 0U; i < sizeof(kBadUids) / sizeof(kBadUids[0]); ++i) {
            char msg[128];
            snprintf(bad->cmds[0].argv_storage[10], 96, "%s", kBadUids[i]);
            snprintf(msg, sizeof(msg), "B6 direct plan --uid-owner %s rejected -EACCES", kBadUids[i]);
            CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EACCES, msg);
        }
        /* Merged --uid-owner=<v> bypass forms */
        bad->cmds[0].argc = 10;
        static const char *const kMergedBad[] = {
            "--uid-owner=7995", "--uid-owner=7788", "--uid-owner=-1", "--uid-owner=4294967296",
            "--uid-owner=7995abc", "--uid-owner= 7508"
        };
        for (size_t i = 0U; i < sizeof(kMergedBad) / sizeof(kMergedBad[0]); ++i) {
            char msg[128];
            snprintf(bad->cmds[0].argv_storage[9], 96, "%s", kMergedBad[i]);
            snprintf(msg, sizeof(msg), "B6 merged %s rejected -EACCES", kMergedBad[i]);
            CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EACCES, msg);
        }
        /* Dangling trailing --uid-owner */
        snprintf(bad->cmds[0].argv_storage[9], 96, "--uid-owner");
        CHECK(pa_audit_plan(bad, err, sizeof(err)) == -EINVAL,
              "B6 dangling trailing --uid-owner rejected -EINVAL");
        bad->cmds[0].argc = 11;
        snprintf(bad->cmds[0].argv_storage[9], 96, "--uid-owner");
    }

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
    /* Shared UID 20010077 between adsservice & analyticsservice */
    char analytics_dir[256];
    snprintf(analytics_dir, sizeof(analytics_dir), "%s/com.huawei.hms.analyticsservice", el2_dir);
    (void)mkdir_p(analytics_dir);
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

    /* C3 (P1-19): Reinstall UID change (20010077 -> 20010088) + missing analyticsservice reports degraded=1! */
    (void)rmdir(analytics_dir);
    CHECK(write_text(bms_file,
          "[{\"bundleName\":\"com.huawei.hms.adsservice\",\"userId\":100,\"uid\":20010088}]\n", 0644) == 0,
          "C3 update BMS JSON with reinstalled UID 20010088 and missing analyticsservice");
    (void)unlink(log_file);
    CHECK(pa_run_oneshot(ctx, 0, plan) == 0, "C3 pa_run_oneshot completes with degraded status (never exit 1)");
    CHECK(plan->degraded == 1 && plan->dynamic_unresolved >= 2U &&
          strstr(ctx->unresolved_pkgs, "com.huawei.hms.analyticsservice") != NULL,
          "C3 missing analyticsservice reported as degraded=1 (NOT silent full success)");
    trlen = trace ? read_text(log_file, trace, 65536U) : -1;
    CHECK(trlen > 0 && strstr(trace, "20010088") != NULL && strstr(trace, "20010077") == NULL,
          "C3 reinstalled UID 20010088 replaces old 20010077");

    /* C3b: Unreadable optional BMS manifest (EACCES) MUST NOT fail whole apply with -EACCES/exit 1 */
    if (geteuid() != 0) {
        char lock_bms[200];
        snprintf(lock_bms, sizeof(lock_bms), "%s/locked_bms.json", tmp_dir);
        CHECK(write_text(lock_bms, "[]\n", 0000) == 0, "C3b create chmod 0000 optional BMS file");
        snprintf(cfg.bms_manifest_path, sizeof(cfg.bms_manifest_path), "%s", lock_bms);
        CHECK(pa_init(ctx, &cfg) == 0, "C3b re-init");
        CHECK(pa_run_oneshot(ctx, 0, plan) == 0 &&
              ctx->dynamic_probe_skipped_eacces >= 1U &&
              plan->degraded == 1,
              "C3b EACCES on optional BMS manifest tolerated cleanly as degraded=1 (never exit 1)");
        snprintf(cfg.bms_manifest_path, sizeof(cfg.bms_manifest_path), "%s", bms_file);
        (void)chmod(lock_bms, 0644);
        (void)unlink(lock_bms);
    }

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

    /* C8 (b000029 T5 P0-1): 6-module all-OFF reset MUST NEVER silently swallow EPERM/EACCES! */
    {
        char eperm_ipt_rc3[384];
        snprintf(eperm_ipt_rc3, sizeof(eperm_ipt_rc3),
                 "#!/bin/sh\necho \"iptables v1.8.9: can't initialize iptables table 'filter': Permission denied (you must be root)\" >&2\nexit 3\n");
        CHECK(write_text(mock_ipt4, eperm_ipt_rc3, 0755) == 0, "C8a install EPERM exit-3 mock iptables");
        CHECK(write_text(mock_ipt6, eperm_ipt_rc3, 0755) == 0, "C8a install EPERM exit-3 mock ip6tables");
        cfg.cmd_timeout_ms = 2000U;
        CHECK(pa_init(ctx, &cfg) == 0, "C8a re-init");
        int rc8a = pa_run_oneshot(ctx, 1, plan);
        CHECK(rc8a == -EPERM && strstr(ctx->last_error, "CAP_NET_ADMIN") != NULL,
              "C8a all-OFF reset with iptables exit 3 / Permission denied returns -EPERM (never 0)");

        /* Also verify exit 1 + stderr 'Operation not permitted' is caught as -EPERM */
        char eperm_ipt_rc1[384];
        snprintf(eperm_ipt_rc1, sizeof(eperm_ipt_rc1),
                 "#!/bin/sh\necho \"ip6tables: Operation not permitted\" >&2\nexit 1\n");
        CHECK(write_text(mock_ipt4, eperm_ipt_rc1, 0755) == 0, "C8b install EPERM exit-1 stderr mock iptables");
        CHECK(pa_init(ctx, &cfg) == 0, "C8b re-init");
        int rc8b = pa_run_oneshot(ctx, 1, plan);
        CHECK(rc8b == -EPERM, "C8b all-OFF reset with exit 1 + Operation not permitted returns -EPERM");

        /* Also verify exit 126 (EACCES) is caught as -EACCES */
        CHECK(write_text(mock_ipt4, "#!/bin/sh\nexit 126\n", 0755) == 0, "C8c install exit-126 mock iptables");
        CHECK(pa_init(ctx, &cfg) == 0, "C8c re-init");
        int rc8c = pa_run_oneshot(ctx, 1, plan);
        CHECK(rc8c == -EACCES, "C8c all-OFF reset with exit 126 returns -EACCES");

        /* C8d: Benign exit 1 ('No chain/target/match by that name') during idempotent reset MUST still succeed */
        char benign_nochain[384];
        snprintf(benign_nochain, sizeof(benign_nochain),
                 "#!/bin/sh\necho \"iptables: No chain/target/match by that name.\" >&2\nexit 1\n");
        CHECK(write_text(mock_ipt4, benign_nochain, 0755) == 0, "C8d install benign no-chain mock iptables");
        CHECK(write_text(mock_ipt6, benign_nochain, 0755) == 0, "C8d install benign no-chain mock ip6tables");
        CHECK(pa_init(ctx, &cfg) == 0, "C8d re-init");
        int rc8d = pa_run_oneshot(ctx, 1, plan);
        CHECK(rc8d == 0, "C8d idempotent all-OFF reset ignores benign No-chain exit 1 and returns 0");
        printf("[C8_DETAIL] C8a_exit3_eperm=%d C8b_exit1_stderr_eperm=%d C8c_exit126_eacces=%d C8d_benign_nochain=%d\n",
               rc8a, rc8b, rc8c, rc8d);
    }

    free(trace);
    free(plan);
    free(ctx);
}

static void test_defaults_and_dirty_upgrade_migration(const char *tmp_dir, const char *rules_file) {
    char ddir[200];
    snprintf(ddir, sizeof(ddir), "%s/mig", tmp_dir);
    (void)mkdir_p(ddir);

    const char *legacy_w48 =
        "# Default-All-ON Privacy & Zero-Ad Purification State\n"
        "# Target path: /data/vendor/dijun/privacy_state.conf (seeded from /vendor/etc/dijun/privacy_state.conf.default)\n"
        "hiview_telemetry=1\n"
        "oaid_zero_lock=1\n"
        "security_guard_cloud=1\n"
        "install_cloud_scan=1\n"
        "browser_url_check=1\n"
        "ad_bidding_sink=1\n";
    const char *legacy_w48_bom_crlf =
        "\xEF\xBB\xBF# Default-All-ON Privacy & Zero-Ad Purification State\r\n"
        "# Target path: /data/vendor/dijun/privacy_state.conf (seeded from /vendor/etc/dijun/privacy_state.conf.default)\r\n"
        "hiview_telemetry=1\r\n"
        "oaid_zero_lock=1\r\n"
        "security_guard_cloud=1\r\n"
        "install_cloud_scan=1\r\n"
        "browser_url_check=1\r\n"
        "ad_bidding_sink=1\r\n";
    const char *user_all_on =
        "hiview_telemetry=1\n"
        "oaid_zero_lock=1\n"
        "security_guard_cloud=1\n"
        "install_cloud_scan=1\n"
        "browser_url_check=1\n"
        "ad_bidding_sink=1\n";
    const char *user_comment_spoof =
        "# Default-All-ON Privacy & Zero-Ad Purification State\n"
        "# User explicitly re-enabled all 6 switches\n"
        "hiview_telemetry=1\n"
        "oaid_zero_lock=1\n"
        "security_guard_cloud=1\n"
        "install_cloud_scan=1\n"
        "browser_url_check=1\n"
        "ad_bidding_sink=1\n";
    const char *user_custom_0x21 =
        "hiview_telemetry=1\n"
        "oaid_zero_lock=0\n"
        "security_guard_cloud=0\n"
        "install_cloud_scan=0\n"
        "browser_url_check=0\n"
        "ad_bidding_sink=1\n";

    /* D1: MODULE <name> <default_enabled> syncs enabled & partial state preserves 0x07 defaults */
    pa_config_t cfg;
    pa_config_defaults(&cfg);
    cfg.dry_run = 1;
    pa_context_t *ctx = (pa_context_t *)calloc(1U, sizeof(*ctx));
    CHECK(ctx != NULL, "D1 alloc ctx");
    if (!ctx) return;

    CHECK(pa_init(ctx, &cfg) == 0, "D1 init");
    CHECK(pa_load_rules_text(ctx,
          "MODULE hiview_telemetry 0 -\n"
          "MODULE oaid_zero_lock 1 -\n"
          "MODULE security_guard_cloud 0 -\n"
          "MODULE install_cloud_scan 0 -\n"
          "MODULE browser_url_check 1 -\n"
          "MODULE ad_bidding_sink 0 -\n") == 0, "D1 load custom MODULE defaults");
    CHECK(pa_get_module_mask(ctx) == 0x12U,
          "D1 pa_load_rules_text syncs MODULE default_enabled directly into enabled (0x12)");

    char partial_p[240];
    snprintf(partial_p, sizeof(partial_p), "%s/partial.conf", ddir);
    CHECK(write_text(partial_p, "oaid_zero_lock=0\n", 0644) == 0, "D1 write partial state");
    CHECK(pa_load_rules_file(ctx, rules_file) == 0, "D1 reload .130 rules -> 0x07");
    CHECK(pa_get_module_mask(ctx) == 0x07U, "D1 reloaded mask == 0x07");
    CHECK(pa_load_state_file(ctx, partial_p) == 0 && pa_get_module_mask(ctx) == 0x05U,
          "D1 partial state file overrides only present key and retains safe 0x07 defaults (0x05)");

    /* D2: Legacy W4.8 298B template detection (positive LF & BOM+CRLF, negative user variants) */
    CHECK(pa_is_legacy_w48_factory_state(legacy_w48) == 1, "D2 exact 298B W4.8 LF template detected");
    CHECK(pa_is_legacy_w48_factory_state(legacy_w48_bom_crlf) == 1, "D2 BOM+CRLF W4.8 template detected");
    CHECK(pa_is_legacy_w48_factory_state(user_all_on) == 0, "D2 UI-saved 0x3F NOT mistaken for legacy factory");
    CHECK(pa_is_legacy_w48_factory_state(user_comment_spoof) == 0, "D2 comment-edited 0x3F NOT mistaken for legacy factory");
    CHECK(pa_is_legacy_w48_factory_state(user_custom_0x21) == 0, "D2 custom 0x21 NOT mistaken for legacy factory");

    /* D3: Positive dirty-upgrade: pa_load_state_file maps legacy 298B to 0x07 & pa_migrate writes disk + .pre_mig.bak */
    char leg_p[240], bak_p[260], rb[1024];
    snprintf(leg_p, sizeof(leg_p), "%s/legacy_w48.conf", ddir);
    snprintf(bak_p, sizeof(bak_p), "%s/legacy_w48.conf.pre_mig.bak", ddir);
    (void)unlink(bak_p);
    CHECK(write_text(leg_p, legacy_w48, 0644) == 0, "D3 plant untouched 298B legacy file");
    CHECK(pa_load_state_file(ctx, leg_p) == 0 &&
          ctx->legacy_state_detected == 1 &&
          pa_get_module_mask(ctx) == PA_DEFAULT_SAFE_MASK,
          "D3 legacy 298B file resolves to 0x07 in memory");
    int mig = 0;
    CHECK(pa_migrate_legacy_state_file(ctx, leg_p, bak_p, &mig) == 0 && mig == 1 &&
          ctx->legacy_state_migrated == 1, "D3 atomic on-disk migration succeeded");
    CHECK(read_text(bak_p, rb, sizeof(rb)) > 0 && strcmp(rb, legacy_w48) == 0,
          "D3 .pre_mig.bak preserved untouched 298B original byte-exact");
    CHECK(read_text(leg_p, rb, sizeof(rb)) > 0 &&
          pa_is_legacy_w48_factory_state(rb) == 0 &&
          pa_load_state_file(ctx, leg_p) == 0 &&
          ctx->legacy_state_detected == 0 &&
          pa_get_module_mask(ctx) == PA_DEFAULT_SAFE_MASK,
          "D3 migrated file reads back strictly as 0x07 and is idempotent");

    /* D4: Negative preservation: user-saved 0x3F, comment-spoofed 0x3F, custom 0x21 NEVER overwritten */
    const struct { const char *name; const char *body; uint32_t mask; } cases[] = {
        { "user_all_on.conf", user_all_on, 0x3FU },
        { "user_spoof.conf", user_comment_spoof, 0x3FU },
        { "user_custom.conf", user_custom_0x21, 0x21U },
    };
    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char up[240], ub[260];
        snprintf(up, sizeof(up), "%s/%s", ddir, cases[i].name);
        snprintf(ub, sizeof(ub), "%s/%s.pre_mig.bak", ddir, cases[i].name);
        (void)unlink(ub);
        CHECK(write_text(up, cases[i].body, 0644) == 0, "D4 plant user config");
        CHECK(pa_load_state_file(ctx, up) == 0 &&
              ctx->legacy_state_detected == 0 &&
              pa_get_module_mask(ctx) == cases[i].mask,
              "D4 user config honored verbatim in memory");
        int umig = -1;
        CHECK(pa_migrate_legacy_state_file(ctx, up, ub, &umig) == 0 && umig == 0,
              "D4 migrate refuses to overwrite user config");
        CHECK(access(ub, F_OK) != 0, "D4 no backup created for untouched user config");
        CHECK(read_text(up, rb, sizeof(rb)) > 0 && strcmp(rb, cases[i].body) == 0,
              "D4 user config preserved byte-exact on disk");
    }

    /* D5: P0-2 Negative security hardening checks (embedded NUL, symlinks, EEXIST symlink backup, read-only dir) */
    {
        char nul_p[240];
        snprintf(nul_p, sizeof(nul_p), "%s/nul_state.conf", ddir);
        const char nul_body[] = "hiview_telemetry=1\0ad_bidding_sink=1\n";
        int nfd = open(nul_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHECK(nfd >= 0 && write(nfd, nul_body, sizeof(nul_body) - 1U) == (ssize_t)(sizeof(nul_body) - 1U),
              "D5 write embedded-NUL state file");
        if (nfd >= 0) close(nfd);
        CHECK(pa_load_state_file(ctx, nul_p) == -EINVAL, "D5 embedded NUL state file rejected -EINVAL");
        CHECK(pa_migrate_legacy_state_file(ctx, nul_p, NULL, &mig) == -EINVAL,
              "D5 migrate rejects embedded NUL file -EINVAL");

        /* Symlink state file rejected -ELOOP */
        char sym_src[240], sym_target[240];
        snprintf(sym_target, sizeof(sym_target), "%s/sym_tgt.conf", ddir);
        snprintf(sym_src, sizeof(sym_src), "%s/sym_state.conf", ddir);
        CHECK(write_text(sym_target, legacy_w48, 0644) == 0, "D5 write symlink target");
        (void)unlink(sym_src);
        CHECK(symlink(sym_target, sym_src) == 0, "D5 create symlink state path");
        CHECK(pa_load_state_file(ctx, sym_src) == -ELOOP, "D5 load rejects symlink state file -ELOOP");
        CHECK(pa_migrate_legacy_state_file(ctx, sym_src, NULL, &mig) == -ELOOP,
              "D5 migrate rejects symlink state file -ELOOP");

        /* Pre-existing symlink .pre_mig.bak (EEXIST branch) rejected -ELOOP */
        char sleg_p[240], sbak_p[260];
        snprintf(sleg_p, sizeof(sleg_p), "%s/sleg.conf", ddir);
        snprintf(sbak_p, sizeof(sbak_p), "%s/sleg.conf.pre_mig.bak", ddir);
        CHECK(write_text(sleg_p, legacy_w48, 0644) == 0, "D5 write legacy file for symlink backup test");
        (void)unlink(sbak_p);
        CHECK(symlink(sym_target, sbak_p) == 0, "D5 create pre-existing symlink backup");
        CHECK(pa_migrate_legacy_state_file(ctx, sleg_p, sbak_p, &mig) == -ELOOP,
              "D5 migrate EEXIST symlink backup rejected -ELOOP");
        CHECK(read_text(sleg_p, rb, sizeof(rb)) > 0 && strcmp(rb, legacy_w48) == 0,
              "D5 source untouched when backup is symlink");

        /* Symlink parent dir rejected -ELOOP */
        char real_sub[220], link_sub[220], link_state[260];
        snprintf(real_sub, sizeof(real_sub), "%s/real_sub", ddir);
        snprintf(link_sub, sizeof(link_sub), "%s/link_sub", ddir);
        snprintf(link_state, sizeof(link_state), "%s/privacy_state.conf", link_sub);
        (void)mkdir_p(real_sub);
        (void)unlink(link_sub);
        CHECK(symlink(real_sub, link_sub) == 0, "D5 create symlink parent dir");
        CHECK(write_text(sym_target, legacy_w48, 0644) == 0, "D5 reseed target");
        char rs_file[260];
        snprintf(rs_file, sizeof(rs_file), "%s/privacy_state.conf", real_sub);
        CHECK(write_text(rs_file, legacy_w48, 0644) == 0, "D5 write legacy under real_sub");
        CHECK(pa_migrate_legacy_state_file(ctx, link_state, NULL, &mig) == -ELOOP,
              "D5 migrate rejects symlink parent dir -ELOOP");

        /* Read-only dir migration failure MUST propagate (never swallowed by pa_run_oneshot) */
        if (geteuid() != 0) {
            char ro_dir[220], ro_state[256], ro_lock[256], mock_ok[256];
            snprintf(ro_dir, sizeof(ro_dir), "%s/ro_mig_dir", ddir);
            snprintf(ro_state, sizeof(ro_state), "%s/privacy_state.conf", ro_dir);
            snprintf(ro_lock, sizeof(ro_lock), "%s/ro.lock", ddir);
            snprintf(mock_ok, sizeof(mock_ok), "%s/mock_ok.sh", ddir);
            (void)mkdir_p(ro_dir);
            CHECK(write_text(mock_ok, "#!/bin/sh\nexit 0\n", 0755) == 0, "D5 write mock_ok");
            CHECK(write_text(ro_state, legacy_w48, 0644) == 0, "D5 write legacy in ro_dir");
            CHECK(chmod(ro_dir, 0555) == 0, "D5 chmod 0555 ro_dir");
            pa_config_t ro_cfg;
            pa_config_defaults(&ro_cfg);
            ro_cfg.dry_run = 0;
            snprintf(ro_cfg.rules_path, sizeof(ro_cfg.rules_path), "%s", rules_file);
            snprintf(ro_cfg.state_path, sizeof(ro_cfg.state_path), "%s", ro_state);
            snprintf(ro_cfg.lock_path, sizeof(ro_cfg.lock_path), "%s", ro_lock);
            snprintf(ro_cfg.iptables_bin, sizeof(ro_cfg.iptables_bin), "%s", mock_ok);
            snprintf(ro_cfg.ip6tables_bin, sizeof(ro_cfg.ip6tables_bin), "%s", mock_ok);
            snprintf(ro_cfg.param_bin, sizeof(ro_cfg.param_bin), "%s", mock_ok);
            ro_cfg.bms_manifest_path[0] = '\0';
            ro_cfg.packages_list_path[0] = '\0';
            ro_cfg.ohos_app_el2_dir[0] = '\0';
            CHECK(pa_init(ctx, &ro_cfg) == 0, "D5 init ro_cfg");
            int rorc = pa_run_oneshot(ctx, 0, NULL);
            CHECK(rorc == -EACCES || rorc == -EROFS,
                  "D5 pa_run_oneshot propagates read-only dir migration error (never swallows)");
            (void)chmod(ro_dir, 0755);

            /* D6: Writable dir pa_run_oneshot migrates legacy 298B atomically under flock */
            CHECK(pa_init(ctx, &ro_cfg) == 0, "D6 init writable ro_cfg");
            CHECK(pa_run_oneshot(ctx, 0, NULL) == 0 && ctx->legacy_state_migrated == 1,
                  "D6 pa_run_oneshot migrates legacy 298B under flock and sets legacy_state_migrated=1");
            CHECK(read_text(ro_state, rb, sizeof(rb)) > 0 &&
                  pa_is_legacy_w48_factory_state(rb) == 0 &&
                  pa_load_state_file(ctx, ro_state) == 0 &&
                  pa_get_module_mask(ctx) == 0x07U,
                  "D6 migrated state file persisted strictly as 0x07");
        }
    }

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
    test_defaults_and_dirty_upgrade_migration(argv[1], argv[2]);

    const int fd_end = count_open_fds();
    CHECK(fd_start >= 0 && fd_end == fd_start, "Zero FD leaks (fd_delta == 0)");
    printf("PRIVACY_APPLY_SUITE PASS=%d FAIL=%d fd_delta=%d\n",
           g_pass, g_fail, fd_end - fd_start);
    return (g_fail == 0) ? 0 : 1;
}
