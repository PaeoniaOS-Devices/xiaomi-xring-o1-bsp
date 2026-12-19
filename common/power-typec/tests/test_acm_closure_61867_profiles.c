/* SPDX-License-Identifier: Apache-2.0
 * test_acm_closure_61867_profiles.c - 3-mode host unit & adversarial test suite
 * (O2+FORTIFY3 / ASan+UBSan+LSan / TSan, strict fd_delta == 0) validating dual
 * frozen ACM+WDT closure profiles (4040/6.18.32-4k and 6.18.67-4k LTS), coherent
 * fail-closed rejection of mixed profiles and 1-bit dependency tampers,
 * concurrent storage_stage overlap accounting, and 6.18.67-4k emergency WDT
 * fallback path resolution for xr-pmic-spmi.ko.
 */
#define _GNU_SOURCE
#define DIJUN_INIT_NO_MAIN 1
#define CLEAN_ROOT_00C 1
#define OLED_BLANK 0
#define HDC_FIRST_CONTACT_GUARD 1

#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>

#include "../src/vb/vb_src/dijun_init.c"

static int g_c_checks = 0;
static int g_c_fails = 0;
static pthread_mutex_t g_c_mu = PTHREAD_MUTEX_INITIALIZER;

#define C_CHECK(cond, msg) do { \
    pthread_mutex_lock(&g_c_mu); \
    g_c_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_c_fails++; \
    } \
    pthread_mutex_unlock(&g_c_mu); \
} while (0)

static int c_count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int c_write_all(const char *path, const void *buf, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

/* Realistic file relpaths matching 6.18.67-4k vendor_boot layout (with '-' variants). */
static const char *const k_rel_61867[29] = {
    "extra/xring-modules/secure/securelib/securelib.ko",
    "extra/xring-modules/drivers/timestamp/xr_timestamp.ko",
    "extra/xring-modules/drivers/xr_arm_ffa/xr_ffa-module.ko",
    "extra/xring-modules/drivers/xsp/xsp1/xrsp_driver.ko",
    "extra/xring-modules/drivers/vote_mng/xr_vote_mng.ko",
    "extra/xring-modules/drivers/reset/xr_ip_reset.ko",
    "extra/xring-modules/drivers/dma/xring_axi_dmac.ko",
    "extra/xring-modules/drivers/pinctrl_618/pinctrl-xr.ko",
    "extra/xring-modules/drivers/hwspinlock/xr_hwspinlock.ko",
    "extra/xring-modules/drivers/i2c/xring_i2c.ko",
    "extra/xring-modules/drivers/pm_comm/xr_pm_comm.ko",
    "extra/xring-modules/drivers/perf/flowctrl/flowctrl.ko",
    "extra/xring-modules/mca/mca_hardware_ic/redriver/redriver.ko",
    "extra/xring-modules/drivers/doze/xr_doze.ko",
    "extra/xring-modules/drivers/spmi/xr-spmi-controller.ko",
    "extra/xring-modules/drivers/pmic/xr-pmic-spmi.ko",
    "extra/xring-modules/drivers/clk/xr-clk.ko",
    "extra/xring-modules/drivers/usb/xring_usb_reset.ko",
    "extra/xring-modules/drivers/usb/xring_usb_repeater.ko",
    "extra/xring-modules/drivers/usb/xring_usb_phy.ko",
    "extra/xring-modules/drivers/usb/xring-dwc3.ko",
    "extra/xring-modules/drivers/usb/xring_usb.ko",
    "extra/xring-modules/drivers/usb/xring_usb_adsp_stub.ko",
    "extra/xring-modules/drivers/dfx/xr_dfx.ko",
    "extra/xring-modules/drivers/dmd/dmd.ko",
    "extra/xring-modules/drivers/pmic/xr_pmic.ko",
    "extra/xring-modules/drivers/rtc/dw_apb_rtc.ko",
    "extra/xring-modules/drivers/dfx_bootup/xr_bootup_stage1.ko",
    "extra/xring-modules/drivers/wdt/dw_wdt.ko",
};

static int emit_synthetic_modroot(const char *dir,
                                  const uint64_t hard_masks[29],
                                  const uint64_t pre_masks[29],
                                  const uint64_t post_masks[29],
                                  const char *extra_dep_line,
                                  int materialize_kos)
{
    static char dep_buf[32768];
    static char soft_buf[8192];
    size_t dp = 0, sp = 0;
    char p[768];

    if (mkdirs(dir) != 0) return -1;

    for (unsigned a = 0; a < 29U; a++) {
        int n = snprintf(dep_buf + dp, sizeof(dep_buf) - dp, "%s:", k_rel_61867[a]);
        if (n < 0 || (size_t)n >= sizeof(dep_buf) - dp) return -1;
        dp += (size_t)n;
        for (unsigned b = 0; b < 29U; b++) {
            if (hard_masks[a] & (UINT64_C(1) << b)) {
                n = snprintf(dep_buf + dp, sizeof(dep_buf) - dp, " %s", k_rel_61867[b]);
                if (n < 0 || (size_t)n >= sizeof(dep_buf) - dp) return -1;
                dp += (size_t)n;
            }
        }
        if (dp + 2U >= sizeof(dep_buf)) return -1;
        dep_buf[dp++] = '\n';
        dep_buf[dp] = '\0';

        if (pre_masks[a] != 0 || post_masks[a] != 0) {
            n = snprintf(soft_buf + sp, sizeof(soft_buf) - sp, "softdep %s", dijun_wdt_decls[a].name);
            if (n < 0 || (size_t)n >= sizeof(soft_buf) - sp) return -1;
            sp += (size_t)n;
            if (pre_masks[a] != 0) {
                n = snprintf(soft_buf + sp, sizeof(soft_buf) - sp, " pre:");
                if (n < 0 || (size_t)n >= sizeof(soft_buf) - sp) return -1;
                sp += (size_t)n;
                for (unsigned b = 0; b < 29U; b++) {
                    if (pre_masks[a] & (UINT64_C(1) << b)) {
                        n = snprintf(soft_buf + sp, sizeof(soft_buf) - sp, " %s", dijun_wdt_decls[b].name);
                        if (n < 0 || (size_t)n >= sizeof(soft_buf) - sp) return -1;
                        sp += (size_t)n;
                    }
                }
            }
            if (post_masks[a] != 0) {
                n = snprintf(soft_buf + sp, sizeof(soft_buf) - sp, " post:");
                if (n < 0 || (size_t)n >= sizeof(soft_buf) - sp) return -1;
                sp += (size_t)n;
                for (unsigned b = 0; b < 29U; b++) {
                    if (post_masks[a] & (UINT64_C(1) << b)) {
                        n = snprintf(soft_buf + sp, sizeof(soft_buf) - sp, " %s", dijun_wdt_decls[b].name);
                        if (n < 0 || (size_t)n >= sizeof(soft_buf) - sp) return -1;
                        sp += (size_t)n;
                    }
                }
            }
            if (sp + 2U >= sizeof(soft_buf)) return -1;
            soft_buf[sp++] = '\n';
            soft_buf[sp] = '\0';
        }

        if (materialize_kos) {
            char ko_p[768], ko_d[768];
            snprintf(ko_p, sizeof(ko_p), "%s/%s", dir, k_rel_61867[a]);
            snprintf(ko_d, sizeof(ko_d), "%s", ko_p);
            char *sl = strrchr(ko_d, '/');
            if (sl) { *sl = '\0'; (void)mkdirs(ko_d); }
            if (c_write_all(ko_p, "FAKEKO", 6U) != 0) return -1;
        }
    }

    if (extra_dep_line && extra_dep_line[0]) {
        int n = snprintf(dep_buf + dp, sizeof(dep_buf) - dp, "%s\n", extra_dep_line);
        if (n < 0 || (size_t)n >= sizeof(dep_buf) - dp) return -1;
        dp += (size_t)n;
    }

    snprintf(p, sizeof(p), "%s/modules.dep", dir);
    if (c_write_all(p, dep_buf, dp) != 0) return -1;
    snprintf(p, sizeof(p), "%s/modules.softdep", dir);
    if (c_write_all(p, soft_buf, sp) != 0) return -1;
    return 0;
}

static void fill_profile_masks(int is_61867,
                               uint64_t hard[29],
                               uint64_t pre[29],
                               uint64_t post[29])
{
    for (unsigned i = 0; i < 29U; i++) {
        hard[i] = is_61867 ? dijun_wdt_hard_61867[i] : dijun_wdt_decls[i].hard;
        pre[i]  = dijun_wdt_decls[i].pre;
        post[i] = dijun_wdt_decls[i].post;
    }
}

static void test_dual_profiles_and_adversarial(const char *wd)
{
    uint64_t hard[29], pre[29], post[29];
    char dir[512], root[512], p[768], why[64];

    g_offline = 1;
    g_acml_no_load = 1;

    /* 1) Exact 6.18.67-4k LTS profile PASS + full concurrent storage overlap + early WDT + maintenance */
    fill_profile_masks(1, hard, pre, post);
    snprintf(dir, sizeof(dir), "%s/prof_61867_ok", wd);
    snprintf(root, sizeof(root), "%s/root_61867_ok", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 1) == 0, "emit 6.18.67-4k modroot");
    C_CHECK(mkdirs(root) == 0, "mkdir root_61867_ok");

    g_acml_modroot = dir;
    g_acml_root = root;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == 0 && g_acm_nnode == 29U &&
            strcmp(g_wdt_decl_profile, "6.18.67-4k") == 0,
            "6.18.67-4k profile passes acml_prepare_modules with nodes=29 and profile=6.18.67-4k");
    for (unsigned k = 0; k < 29U; k++) {
        C_CHECK(acm_norm_eq(g_acm[g_acm_ord[k]].name, dijun_wdt_decls[k].name),
                "6.18.67-4k topological rank matches frozen 29 order");
    }

    /* Seed the 10 storage-overlapping base modules + xr_dfx as live, verify acml_load_all + WDT */
    static const char *const k_overlap_10[] = {
        "securelib", "xr_timestamp", "xr_ffa_module", "xrsp_driver",
        "xr_vote_mng", "xr_pm_comm", "xr_doze", "xr_spmi_controller",
        "xr_pmic_spmi", "xr_clk"
    };
    for (size_t i = 0; i < sizeof(k_overlap_10) / sizeof(k_overlap_10[0]); i++) {
        snprintf(p, sizeof(p), "%s/sys/module/%s", root, k_overlap_10[i]);
        C_CHECK(mkdirs(p) == 0, "mkdir overlap sysfs");
        snprintf(p, sizeof(p), "%s/sys/module/%s/initstate", root, k_overlap_10[i]);
        C_CHECK(c_write_all(p, "live\n", 5U) == 0, "seed overlap live");
    }
    snprintf(p, sizeof(p), "%s/sys/module/xr_dfx", root);
    C_CHECK(mkdirs(p) == 0, "mkdir xr_dfx sysfs");
    snprintf(p, sizeof(p), "%s/sys/module/xr_dfx/initstate", root);
    C_CHECK(c_write_all(p, "live\n", 5U) == 0, "seed xr_dfx live");

    g_acml_bh8_defer_test = 1;
    g_acml_allow_concurrent_eexist = 1;
    g_wdt_load_started = 0;
    g_wdt_hold = 0;
    g_wdt_attempted = 0;
    g_wdt_observer_started = 0;
    g_wdt_maintenance_pid = -1;
    g_wdt_ready_fd = -1;
    g_wdt_exit_recorded = 0;
    g_acml_wdt_early_done = 0;
    g_acml_wdt_emerg_done = 0;
    acml_load_all();
    C_CHECK(g_acml_loaded == 13 && g_acml_eexist == 10 && g_wdt_hold == 0,
            "6.18.67-4k concurrent overlap loads 13 USB/base modules + 10 eexist with hold=0");
    acml_ensure_wdt_early();
    C_CHECK(g_acml_wdt_early_done == 1 && g_early_loaded == 2 && g_early_failed == 0 &&
            strcmp(acml_module_initstate(root, "dw_wdt"), "live") == 0,
            "6.18.67-4k early WDT loads xr_bootup_stage1 + dw_wdt live");
    dijun_wdt_start_maintenance();
    C_CHECK(g_wdt_hold == 0 && g_wdt_maintenance_pid > 0 && g_wdt_ready_fd >= 0,
            "6.18.67-4k WDT maintenance starts cleanly without base-not-ready hold");
    if (g_wdt_ready_fd >= 0) { close(g_wdt_ready_fd); g_wdt_ready_fd = -1; }
    if (g_wdt_maintenance_pid > 0) {
        (void)kill(g_wdt_maintenance_pid, SIGKILL);
        int wst = 0;
        (void)waitpid(g_wdt_maintenance_pid, &wst, 0);
        g_wdt_maintenance_pid = -1;
    }

    /* 2) Exact 4040 / 6.18.32-4k legacy profile backward compatibility PASS */
    fill_profile_masks(0, hard, pre, post);
    snprintf(dir, sizeof(dir), "%s/prof_4040_ok", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit 4040 modroot");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == 0 && g_acm_nnode == 29U &&
            strcmp(g_wdt_decl_profile, "4040") == 0,
            "4040/6.18.32-4k legacy profile passes with nodes=29 and profile=4040");

    /* 3) Adversarial mixed profiles MUST fail closed with declaration-mismatch */
    fill_profile_masks(1, hard, pre, post);
    hard[7] = dijun_wdt_decls[7].hard; /* pinctrl_xr reverted to 4040 while others stay 6.18.67 */
    snprintf(dir, sizeof(dir), "%s/neg_mixed_pinctrl", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit mixed pinctrl");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "declaration-mismatch") == 0 &&
            strcmp(g_wdt_decl_profile, "-") == 0,
            "Mixed profile (6.18.67 + 4040 pinctrl_xr) rejected with declaration-mismatch");

    fill_profile_masks(0, hard, pre, post);
    hard[4] = dijun_wdt_hard_61867[4]; /* xr_vote_mng shifted to 6.18.67 while others stay 4040 */
    snprintf(dir, sizeof(dir), "%s/neg_mixed_vote", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit mixed vote_mng");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "declaration-mismatch") == 0,
            "Mixed profile (4040 + 6.18.67 xr_vote_mng) rejected with declaration-mismatch");

    fill_profile_masks(1, hard, pre, post);
    hard[26] = dijun_wdt_decls[26].hard; /* dw_apb_rtc reverted to 4040 */
    snprintf(dir, sizeof(dir), "%s/neg_mixed_rtc", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit mixed rtc");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "declaration-mismatch") == 0,
            "Mixed profile (6.18.67 + 4040 dw_apb_rtc) rejected with declaration-mismatch");

    /* 4) Adversarial 1-bit hard/pre/post tampers on 6.18.67-4k MUST fail closed */
    fill_profile_masks(1, hard, pre, post);
    hard[16] ^= UINT64_C(1) << 11; /* add flowctrl bit to xr_clk */
    snprintf(dir, sizeof(dir), "%s/neg_1bit_hard", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit 1-bit hard tamper");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "declaration-mismatch") == 0,
            "1-bit hard dependency tamper on xr_clk rejected");

    fill_profile_masks(1, hard, pre, post);
    pre[16] ^= UINT64_C(1) << 1; /* flip softdep pre bit on xr_clk */
    snprintf(dir, sizeof(dir), "%s/neg_1bit_pre", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit 1-bit pre tamper");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "declaration-mismatch") == 0,
            "1-bit softdep pre tamper on xr_clk rejected");

    fill_profile_masks(1, hard, pre, post);
    post[17] = 0; /* drop post: xring_usb on xring_usb_reset */
    snprintf(dir, sizeof(dir), "%s/neg_1bit_post", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, NULL, 0) == 0, "emit 1-bit post tamper");
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "declaration-mismatch") == 0,
            "1-bit softdep post tamper on xring_usb_reset rejected");

    /* 5) Adversarial unexpected 30th member dragged into hard closure */
    fill_profile_masks(1, hard, pre, post);
    snprintf(dir, sizeof(dir), "%s/neg_30th_member", wd);
    C_CHECK(emit_synthetic_modroot(dir, hard, pre, post, "extra/rogue.ko:", 0) == 0, "emit rogue base");
    /* Rewrite xring_usb_reset line to hard-depend on extra/rogue.ko */
    {
        static char d2[32768];
        snprintf(p, sizeof(p), "%s/modules.dep", dir);
        long nd = acm_read_all(p, d2, sizeof(d2));
        C_CHECK(nd > 0, "read modules.dep for rogue injection");
        char *hit = strstr(d2, "xring_usb_reset.ko:\n");
        C_CHECK(hit != NULL, "locate xring_usb_reset.ko line");
        if (hit) {
            static char d3[32768];
            size_t pre_len = (size_t)(hit - d2) + strlen("xring_usb_reset.ko:");
            snprintf(d3, sizeof(d3), "%.*s extra/rogue.ko%s", (int)pre_len, d2, hit + strlen("xring_usb_reset.ko:"));
            C_CHECK(c_write_all(p, d3, strlen(d3)) == 0, "write rogue-injected modules.dep");
        }
    }
    g_acml_modroot = dir;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == -1 &&
            strcmp(why, "unexpected-member") == 0,
            "Unexpected 30th member rejected with unexpected-member");

    /* 6) Emergency WDT fallback alt-path resolution for 6.18.67-4k drivers/pmic/xr-pmic-spmi.ko
     *    when modules.dep was NOT parsed (g_acm_nmod == 0) */
    {
        char em_mr[512], em_root[512];
        static const char *const k_em_61867[] = {
            "extra/xring-modules/secure/securelib/securelib.ko",
            "extra/xring-modules/drivers/xr_arm_ffa/xr_ffa-module.ko",
            "extra/xring-modules/drivers/xsp/xsp1/xrsp_driver.ko",
            "extra/xring-modules/drivers/spmi/xr-spmi-controller.ko",
            "extra/xring-modules/drivers/pmic/xr-pmic-spmi.ko",
            "extra/xring-modules/drivers/dfx/xr_dfx.ko",
            "extra/xring-modules/drivers/dfx_bootup/xr_bootup_stage1.ko",
            "extra/xring-modules/drivers/wdt/dw_wdt.ko",
        };
        snprintf(em_mr, sizeof(em_mr), "%s/em_61867_mr", wd);
        snprintf(em_root, sizeof(em_root), "%s/em_61867_root", wd);
        C_CHECK(mkdirs(em_mr) == 0 && mkdirs(em_root) == 0, "mkdir emergency fallback fixture");
        for (size_t i = 0; i < sizeof(k_em_61867) / sizeof(k_em_61867[0]); i++) {
            char kp[768], kd[768];
            snprintf(kp, sizeof(kp), "%s/%s", em_mr, k_em_61867[i]);
            snprintf(kd, sizeof(kd), "%s", kp);
            char *sl = strrchr(kd, '/');
            if (sl) { *sl = '\0'; (void)mkdirs(kd); }
            C_CHECK(c_write_all(kp, "FAKEKO", 6U) == 0, "create emergency .ko");
        }
        g_acm_nmod = 0;
        snprintf(g_acm_mr, sizeof(g_acm_mr), "%s", em_mr);
        g_acml_root = em_root;
        g_acml_wdt_emerg_done = 0;
        g_acml_emerg_loaded = 0;
        g_acml_bh8_defer_test = 1;
        g_acml_no_load = 1;
        acml_wdt_emergency_fallback();
        C_CHECK(g_acml_emerg_loaded == 8 &&
                strcmp(acml_module_initstate(em_root, "xr_pmic_spmi"), "live") == 0 &&
                strcmp(acml_module_initstate(em_root, "dw_wdt"), "live") == 0,
                "Emergency WDT fallback locates 6.18.67-4k drivers/pmic/xr-pmic-spmi.ko and loads 8/8 live");
    }

    g_acml_allow_concurrent_eexist = 0;
    g_acml_bh8_defer_test = 0;
    g_acml_root = NULL;
    g_acml_modroot = NULL;
}

static void test_real_61867_modroot(const char *real_61867_modroot)
{
    char why[64];
    g_offline = 1;
    g_acml_no_load = 1;
    g_acml_modroot = real_61867_modroot;
    C_CHECK(acml_prepare_modules(why, sizeof(why)) == 0 && g_acm_nnode == 29U &&
            strcmp(g_wdt_decl_profile, "6.18.67-4k") == 0,
            "Real 6.18.67-4k vendor_boot modroot passes acml_prepare_modules (nodes=29, profile=6.18.67-4k)");

    C_CHECK(storage_plan(real_61867_modroot) == 0 && st_count == 21U && st_conflicts == 1U,
            "Real 6.18.67-4k vendor_boot modroot passes storage_plan (nodes=21, soft_conflicts=1)");
    int idx_clk = -1, idx_ufs = -1, idx_s1 = -1, idx_wdt = -1;
    for (unsigned k = 0; k < st_count; k++) {
        const char *nm = g_acm[st_order[k]].name;
        if (acm_norm_eq(nm, "xr_clk")) idx_clk = (int)k;
        if (acm_norm_eq(nm, "xr_ufs")) idx_ufs = (int)k;
        if (acm_norm_eq(nm, "xr_bootup_stage1")) idx_s1 = (int)k;
        if (acm_norm_eq(nm, "dw_wdt")) idx_wdt = (int)k;
    }
    C_CHECK(idx_clk >= 0 && idx_ufs >= 0 && idx_clk < idx_ufs &&
            idx_s1 >= 0 && idx_wdt >= 0 && idx_s1 < idx_wdt,
            "Real 6.18.67-4k storage_plan enforces xr-clk < xr_ufs and xr_bootup_stage1 < dw_wdt");
    g_acml_modroot = NULL;
}

static void *tsan_pure_worker(void *arg)
{
    (void)arg;
    char reason[64];
    for (unsigned i = 0; i < 400U; i++) {
        for (unsigned k = 0; k < 29U; k++) {
            uint64_t h32 = dijun_wdt_decls[k].hard;
            uint64_t h67 = dijun_wdt_hard_61867[k];
            if (k == 4 && (h32 != 1U || h67 != 3U)) return (void *)1;
            if (k == 7 && (h32 != 15U || h67 != 12U)) return (void *)2;
            if (k == 10 && (h32 != 17U || h67 != 19U)) return (void *)3;
            if (k == 25 && (h32 != 25198621U || h67 != 25198623U)) return (void *)4;
            if (k == 26 && (h32 != 58753053U || h67 != 58753055U)) return (void *)5;
        }
        if (recpiv_decide_boot_action(0, RECPIV_ACT_NONE, 0, 0, 1, 1, 0, 0, 1, 0, 1,
                                      reason, sizeof(reason)) != RECPIV_ACT_UI) {
            return (void *)6;
        }
        if (recpiv_decide_boot_action(0, RECPIV_ACT_NONE, 0, 0, 0, 1, 1, 0, 1, 0, 1,
                                      reason, sizeof(reason)) != RECPIV_ACT_NONE) {
            return (void *)7;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: %s <work_dir> [real_61867_modroot]\n", argv[0]);
        return 2;
    }
    char wd_base[4096], wd_tmpl[4096], wd[4096];
    if (mkdirs(argv[1]) != 0 || !realpath(argv[1], wd_base)) {
        fprintf(stderr, "mkdirs/realpath(%s) failed: %d\n", argv[1], errno);
        return 2;
    }
    if (snprintf(wd_tmpl, sizeof(wd_tmpl), "%s/run_XXXXXX", wd_base) >= (int)sizeof(wd_tmpl) ||
        !mkdtemp(wd_tmpl) || !realpath(wd_tmpl, wd)) {
        fprintf(stderr, "mkdtemp(%s) failed: %d\n", wd_base, errno);
        return 2;
    }

    int fd_before = c_count_open_fds();

    {
        char *vargv[] = { (char *)"hmos-probe", (char *)"--version", NULL };
        C_CHECK(dijun_init_main_entry(2, vargv) == 0, "in-process --version succeeds");
    }

    test_dual_profiles_and_adversarial(wd);
    if (argc == 3) {
        char real_mr[4096];
        if (!realpath(argv[2], real_mr)) {
            fprintf(stderr, "realpath(%s) failed: %d\n", argv[2], errno);
            return 2;
        }
        test_real_61867_modroot(real_mr);
    }

    /* Multi-threaded TSan stress on read-only tables & pure routing helpers */
    {
        pthread_t th[8];
        for (unsigned t = 0; t < 8U; t++) {
            C_CHECK(pthread_create(&th[t], NULL, tsan_pure_worker, NULL) == 0, "TSan spawn worker");
        }
        for (unsigned t = 0; t < 8U; t++) {
            void *rv = NULL;
            pthread_join(th[t], &rv);
            C_CHECK(rv == NULL, "TSan worker exited cleanly");
        }
    }

    int fd_after = c_count_open_fds();
    int fd_delta = fd_after - fd_before;
    C_CHECK(fd_delta == 0, "Strict fd_delta == 0");

    if (g_c_fails != 0) {
        fprintf(stderr, "ACM_CLOSURE_61867_FAIL checks=%d fails=%d fd_delta=%d\n",
                g_c_checks, g_c_fails, fd_delta);
        return 1;
    }
    printf("ACM_CLOSURE_61867_PASS checks=%d fail=0 fd_delta=%d race=0\n",
           g_c_checks, fd_delta);
    return 0;
}
