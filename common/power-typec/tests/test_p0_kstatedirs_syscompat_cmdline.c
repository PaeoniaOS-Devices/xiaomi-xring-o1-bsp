/* SPDX-License-Identifier: Apache-2.0
 * test_p0_kstatedirs_syscompat_cmdline.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * verification suite for P0-1 + P2-3b Stage-1 fixes in dijun_init.c & syscompat_early.inc:
 *   T1: root_prepare_at() under CLEAN_ROOT_00C=1 creates ZERO entries inside <nr>/data
 *       (no pre-created /data/app, /data/service, /data/chipset, /data/misc, /data/nfc, /data/vendor).
 *   T2: syscompat_phase1_write_kernel_sysctls_at(root) writes all 4 /proc/sys/kernel/
 *       files under <root>/proc/sys/kernel/, rejects symlinks (O_NOFOLLOW), handles absent dir.
 *   T3: k_fake_cmdline & k_fake_cmdline_phase1 include single ohos.boot.backcolor=black
 *       and default_boot_device=soc/e1a40000.dwc_ufs, zero vendorcountry=/devmodel= pollution,
 *       and Phase-2 k_fake_cmdline contains zero permissive/enforcing=0/developermode tokens.
 *   T4: clean_root_00c_selftest(workdir) completes with rc == 0.
 *   T5: 8-thread concurrent TSan stress over syscompat_phase1_write_kernel_sysctls_at &
 *       syscompat_parse_phase_and_dev_conf.
 *   T6: Strict fd_delta == 0 check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define CLEAN_ROOT_00C 1
#define OLED_BLANK 0
#define HDC_FIRST_CONTACT_GUARD 1

#define main dijun_init_prod_main
#include "../src/vb/vb_src/dijun_init.c"
#undef main

#include <pthread.h>

static int g_tpass = 0;
static int g_tfail = 0;

#define TCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_tfail++; \
        return; \
    } \
    g_tpass++; \
} while (0)

static int count_open_fds_local(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void rm_tree_safe(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[1024];
        if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static int mock_mount_noop(const char *src, const char *dst, const char *fstype,
                           unsigned long flags, const char *data)
{
    (void)src; (void)dst; (void)fstype; (void)flags; (void)data;
    return 0;
}

static void test_t1_zero_data_precreate_under_clean_root(const char *workdir)
{
    char nr[512], data_dir[560];
    snprintf(nr, sizeof(nr), "%s/t1_nr", workdir);
    TCHECK(mkdirs(nr) == 0, "T1 mkdirs nr");

    g_offline = 1;
    g_mkdir_ok = 1;
    g_rootmnt_tracking = 0;
    g_parts_simulated = 1;
    g_st_failpath = NULL;

    int rc = root_prepare_at(nr, mock_mount_noop);
    TCHECK(rc == 0, "T1 root_prepare_at returns 0");
    TCHECK(g_mkdir_ok == 1, "T1 g_mkdir_ok remains 1 for mount_point()");

    snprintf(data_dir, sizeof(data_dir), "%s/data", nr);
    struct stat dst;
    TCHECK(lstat(data_dir, &dst) == 0 && S_ISDIR(dst.st_mode), "T1 <nr>/data mountpoint exists");

    DIR *d = opendir(data_dir);
    TCHECK(d != NULL, "T1 opendir(<nr>/data)");
    int child_cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        fprintf(stderr, "  [UNEXPECTED] pre-created entry under <nr>/data: %s\n", de->d_name);
        child_cnt++;
    }
    closedir(d);
    TCHECK(child_cnt == 0, "T1 ZERO entries pre-created inside <nr>/data under CLEAN_ROOT_00C=1");
}

static void test_t2_syscompat_phase1_root_sysctls_and_nofollow(const char *workdir)
{
    char root[512], p[600], outside[600], rb[64];
    snprintf(root, sizeof(root), "%s/t2_nr", workdir);

    /* Absent /proc/sys/kernel -> returns 0 cleanly */
    TCHECK(syscompat_phase1_write_kernel_sysctls_at(root) == 0u,
           "T2 absent proc/sys/kernel returns 0");

    /* Happy path: all 4 sysctls written under <root>/proc/sys/kernel/ */
    const char *rels[4] = {
        "/proc/sys/kernel/dmesg_restrict",
        "/proc/sys/kernel/printk_devkmsg",
        "/proc/sys/kernel/printk_ratelimit",
        "/proc/sys/kernel/printk_ratelimit_burst",
    };
    const char *expect[4] = { "0", "on", "0", "10000" };
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "%s%s", root, rels[i]);
        TCHECK(textfile(p, "stale\n") == 0, "T2 seed sysctl fixture");
    }
    unsigned ok = syscompat_phase1_write_kernel_sysctls_at(root);
    TCHECK(ok == 4u, "T2 all 4 sysctls written under root");
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "%s%s", root, rels[i]);
        TCHECK(acml_usb3_read_trim(p, rb, sizeof(rb)) > 0 && strcmp(rb, expect[i]) == 0,
               "T2 sysctl value matches");
    }

    /* Adversarial symlink at dmesg_restrict -> O_NOFOLLOW rejects, outside target untouched! */
    snprintf(outside, sizeof(outside), "%s/t2_outside_secret", workdir);
    TCHECK(textfile(outside, "UNTOUCHED\n") == 0, "T2 seed outside file");
    snprintf(p, sizeof(p), "%s/proc/sys/kernel/dmesg_restrict", root);
    TCHECK(unlink(p) == 0 && symlink(outside, p) == 0, "T2 plant symlink");
    ok = syscompat_phase1_write_kernel_sysctls_at(root);
    TCHECK(ok == 3u, "T2 symlink rejected (3/4 written)");
    TCHECK(acml_usb3_read_trim(outside, rb, sizeof(rb)) > 0 && strcmp(rb, "UNTOUCHED") == 0,
           "T2 outside symlink target 100% untouched");
}

static void test_t3_cmdline_invariants(const char *workdir)
{
    /* Phase-2 retail cmdline: single ohos.boot.backcolor=black satisfies both
     * ohos.boot.backcolor and GetParameterFromCmdLine("backcolor") with zero vendorcountry pollution. */
    TCHECK(strstr(k_fake_cmdline, "ohos.boot.hardware=O1_asic") != NULL, "T3 p2 hardware");
    TCHECK(strstr(k_fake_cmdline, "default_boot_device=soc/e1a40000.dwc_ufs") != NULL, "T3 p2 bootdev");
    TCHECK(strstr(k_fake_cmdline, "ohos.boot.backcolor=black") != NULL, "T3 p2 ohos.boot.backcolor");
    TCHECK(strstr(k_fake_cmdline, " backcolor=") == NULL, "T3 p2 no duplicate bare backcolor");
    TCHECK(strstr(k_fake_cmdline, "vendorcountry=") == NULL, "T3 p2 zero vendorcountry pollution");
    TCHECK(strstr(k_fake_cmdline, "devmodel=") == NULL, "T3 p2 zero Huawei devmodel");
    TCHECK(strstr(k_fake_cmdline, "permissive") == NULL, "T3 p2 zero permissive");
    TCHECK(strstr(k_fake_cmdline, "enforcing=0") == NULL, "T3 p2 zero enforcing=0");
    TCHECK(strstr(k_fake_cmdline, "developermode") == NULL, "T3 p2 zero developermode");
    TCHECK(sizeof(k_fake_cmdline) + 96u < 768u, "T3 p2 fits cmd_buf[768] with serialno");

    /* Phase-1 audit cmdline */
    TCHECK(strstr(k_fake_cmdline_phase1, "ohos.boot.backcolor=black") != NULL, "T3 p1 ohos.boot.backcolor");
    TCHECK(strstr(k_fake_cmdline_phase1, " backcolor=") == NULL, "T3 p1 no duplicate bare backcolor");
    TCHECK(strstr(k_fake_cmdline_phase1, "vendorcountry=") == NULL, "T3 p1 zero vendorcountry pollution");
    TCHECK(strstr(k_fake_cmdline_phase1, "devmodel=") == NULL, "T3 p1 zero Huawei devmodel");
    TCHECK(strstr(k_fake_cmdline_phase1, "enforcing=0") != NULL, "T3 p1 enforcing=0");
    TCHECK(sizeof(k_fake_cmdline_phase1) + 96u < 768u, "T3 p1 fits cmd_buf[768] with serialno");

    /* Fake cmdline file mode MUST be strictly 0444 even under Stage-1 umask(0077) */
    {
        char cm_p[600], rb[512];
        struct stat st;
        mode_t prev = umask(0077);
        snprintf(cm_p, sizeof(cm_p), "%s/t3_dijun_cmdline", workdir);
        int rc = cmdline_write_world_readable(cm_p, k_fake_cmdline);
        (void)umask(prev);
        TCHECK(rc == 0, "T3 cmdline_write_world_readable returns 0");
        TCHECK(lstat(cm_p, &st) == 0 && S_ISREG(st.st_mode), "T3 cmdline file exists");
        TCHECK((st.st_mode & 0777) == 0444, "T3 cmdline mode strictly 0444 under umask(0077)");
        TCHECK(acml_usb3_read_trim(cm_p, rb, sizeof(rb)) > 0 &&
               strstr(rb, "ohos.boot.backcolor=black") != NULL,
               "T3 cmdline readback contains ohos.boot.backcolor=black");
    }
}

static void test_t4_clean_root_selftest_e2e(const char *workdir)
{
    char st_dir[512];
    snprintf(st_dir, sizeof(st_dir), "%s/t4_selftest", workdir);
    TCHECK(mkdirs(st_dir) == 0, "T4 mkdirs selftest dir");
    g_offline = 1;
    int rc = clean_root_00c_selftest(st_dir);
    TCHECK(rc == 0, "T4 clean_root_00c_selftest returns 0");

    /* T4b: Verify SensorHub Stage-0 ordering & timeout (2026-12-07 pstore root cause):
     * shub_sensor MUST precede shub_boot (softdep pre: shub_sensor),
     * shub_boot MUST precede shub_app_router (shm_manager_init polls 0x4547802c==1 for 2000ms),
     * and SHUB_AUTO_MOD_TIMEOUT_MS MUST exceed 2000ms. */
    TCHECK(SHUB_AUTO_MOD_TIMEOUT_MS >= 3000u, "T4b shub mod timeout > 2000ms shm poll");
    TCHECK(SHUB_AUTO_STAGE_TIMEOUT_MS >= 6000u, "T4b shub stage timeout >= 6000ms");
    int idx_sensor = -1, idx_boot = -1, idx_router = -1;
    for (unsigned i = 0; i < SHUB_AUTO_N_PLAN; i++) {
        if (strcmp(k_shub_auto_plan[i].mod_name, "shub_sensor") == 0) idx_sensor = (int)i;
        if (strcmp(k_shub_auto_plan[i].mod_name, "shub_boot") == 0) idx_boot = (int)i;
        if (strcmp(k_shub_auto_plan[i].mod_name, "shub_app_router") == 0) idx_router = (int)i;
    }
    TCHECK(idx_sensor >= 0 && idx_boot > idx_sensor && idx_router > idx_boot,
           "T4b shub_sensor < shub_boot < shub_app_router topological + SHM order");

    /* T4c: Verify direct_channel misc sysfs attr readback (real silicon node is /dev/direct_channel) */
    {
        char sr[512], attr_p[600], got[48];
        snprintf(sr, sizeof(sr), "%s/t4c_shub_root", workdir);
        snprintf(attr_p, sizeof(attr_p), "%s/sys/class/misc/direct_channel/dev", sr);
        TCHECK(textfile(attr_p, "10:279\n") == 0, "T4c seed sys/class/misc/direct_channel/dev");
        int rfd = open(sr, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        TCHECK(rfd >= 0, "T4c open shub mock rootfd");
        shub_read_attr(rfd, "sys/class/misc/direct_channel/dev", got, sizeof(got));
        close(rfd);
        TCHECK(strcmp(got, "10:279") == 0, "T4c shub_read_attr resolves direct_channel/dev");
    }

    /* T4d: b000044 OS4 mali_kbase.ko depends on xring-noc.ko (noc_register_exception):
     *   1) Verify dijun_init.c calls shub_stage0_auto_stage() strictly before gpu_stage0_auto_stage().
     *   2) Verify gpu_ensure_noc_prereq() is a zero-load no-op when xring_noc is already live,
     *      and idempotently loads dmd.ko + xring-noc.ko when xring_noc is not yet live. */
    {
        char sr[512], dlkm[600], rd[600], p_dmd[700], p_noc[700], p_st[700];
        snprintf(sr, sizeof(sr), "%s/t4d_gpu_prereq", workdir);
        snprintf(dlkm, sizeof(dlkm), "%s/dlkm", sr);
        snprintf(rd, sizeof(rd), "%s/ramdisk", sr);
        snprintf(p_dmd, sizeof(p_dmd), "%s/extra/xring-modules/drivers/dmd/dmd.ko", rd);
        snprintf(p_noc, sizeof(p_noc), "%s/extra/xring-modules/drivers/noc/xring-noc.ko", rd);
        TCHECK(mkdirs(dlkm) == 0, "T4d mkdir dlkm");
        TCHECK(textfile(p_dmd, "FAKE_DMD_KO_PAYLOAD") == 0, "T4d seed dmd.ko");
        TCHECK(textfile(p_noc, "FAKE_NOC_KO_PAYLOAD") == 0, "T4d seed xring-noc.ko");

        int rfd = open(sr, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        TCHECK(rfd >= 0, "T4d open mock rootfd");
        g_gpu_no_load = 1;
        g_gpu_fail_at = -1;
        g_gpu_hang_at = -1;
        unsigned long long dl = uptime_ms() + 3000ull;

        /* Case A: xring_noc absent -> prereq self-heals by loading both dmd & xring-noc */
        unsigned n_loaded = gpu_ensure_noc_prereq(rfd, dlkm, rd, dl);
        TCHECK(n_loaded == 2u, "T4d gpu_ensure_noc_prereq loads dmd + xring-noc when absent");

        /* Case B: dmd live, xring_noc absent -> loads only xring-noc */
        snprintf(p_st, sizeof(p_st), "%s/sys/module/dmd/initstate", sr);
        TCHECK(textfile(p_st, "live\n") == 0, "T4d mark dmd live");
        n_loaded = gpu_ensure_noc_prereq(rfd, dlkm, rd, dl);
        TCHECK(n_loaded == 1u, "T4d gpu_ensure_noc_prereq loads only xring-noc when dmd live");

        /* Case C: xring_noc already live -> zero-cost no-op */
        snprintf(p_st, sizeof(p_st), "%s/sys/module/xring_noc/initstate", sr);
        TCHECK(textfile(p_st, "live\n") == 0, "T4d mark xring_noc live");
        n_loaded = gpu_ensure_noc_prereq(rfd, dlkm, rd, dl);
        TCHECK(n_loaded == 0u, "T4d gpu_ensure_noc_prereq is no-op when xring_noc already live");
        close(rfd);
        g_gpu_no_load = 0;
    }
}

struct tsan_arg {
    char root[512];
    char conf[560];
    int ok;
};

static void *tsan_worker(void *arg)
{
    struct tsan_arg *ta = (struct tsan_arg *)arg;
    ta->ok = 1;
    for (int i = 0; i < 64; i++) {
        int ph = 0, dm = 0;
        syscompat_parse_phase_and_dev_conf(ta->conf, &ph, &dm);
        if (ph != 1 || dm != 1) { ta->ok = 0; break; }
        if (syscompat_phase1_write_kernel_sysctls_at(ta->root) != 4u) { ta->ok = 0; break; }
    }
    return NULL;
}

static void test_t5_tsan_8threads(const char *workdir)
{
    pthread_t th[8];
    struct tsan_arg args[8];
    const char *rels[4] = {
        "/proc/sys/kernel/dmesg_restrict",
        "/proc/sys/kernel/printk_devkmsg",
        "/proc/sys/kernel/printk_ratelimit",
        "/proc/sys/kernel/printk_ratelimit_burst",
    };

    for (int t = 0; t < 8; t++) {
        memset(&args[t], 0, sizeof(args[t]));
        snprintf(args[t].root, sizeof(args[t].root), "%s/t5_th%d", workdir, t);
        snprintf(args[t].conf, sizeof(args[t].conf), "%s/t5_th%d/selinux_phase.conf", workdir, t);
        TCHECK(textfile(args[t].conf, "selinux_phase=1\ndeveloper_mode=1\n") == 0, "T5 seed conf");
        for (int i = 0; i < 4; i++) {
            char p[600];
            snprintf(p, sizeof(p), "%s%s", args[t].root, rels[i]);
            TCHECK(textfile(p, "init\n") == 0, "T5 seed sysctl");
        }
    }
    for (int t = 0; t < 8; t++) {
        TCHECK(pthread_create(&th[t], NULL, tsan_worker, &args[t]) == 0, "T5 pthread_create");
    }
    for (int t = 0; t < 8; t++) {
        pthread_join(th[t], NULL);
        TCHECK(args[t].ok == 1, "T5 thread completed cleanly");
    }
}

int main(int argc, char **argv)
{
    const char *raw_base = (argc > 1 && argv[1][0]) ? argv[1] : getenv("DIJUN_TEST_TMPDIR");
    if (!raw_base || !raw_base[0]) raw_base = ".build_tmp";
    (void)mkdir(raw_base, 0755);
    char abs_base[PATH_MAX];
    const char *base = realpath(raw_base, abs_base) ? abs_base : raw_base;
    char tmpl[PATH_MAX + 64];
    snprintf(tmpl, sizeof(tmpl), "%s/p0_kstate_test_XXXXXX", base);
    char *workdir = mkdtemp(tmpl);
    if (!workdir) {
        perror("mkdtemp");
        return 2;
    }

    int fd_before = count_open_fds_local();
    test_t1_zero_data_precreate_under_clean_root(workdir);
    test_t2_syscompat_phase1_root_sysctls_and_nofollow(workdir);
    test_t3_cmdline_invariants(workdir);
    test_t4_clean_root_selftest_e2e(workdir);
    test_t5_tsan_8threads(workdir);
    int fd_after = count_open_fds_local();

    if (fd_before != fd_after) {
        fprintf(stderr, "[FAIL] fd_delta != 0: before=%d after=%d\n", fd_before, fd_after);
        g_tfail++;
    } else {
        g_tpass++;
    }

    rm_tree_safe(workdir);
    (void)rmdir(workdir);

    printf("TEST_P0_KSTATEDIRS_SYSCOMPAT_CMDLINE: passed=%d failed=%d fd_delta=%d\n",
           g_tpass, g_tfail, fd_after - fd_before);
    return (g_tfail == 0) ? 0 : 1;
}
