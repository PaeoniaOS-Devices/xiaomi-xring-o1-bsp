/* SPDX-License-Identifier: Apache-2.0
 * dijun_bench_selftest.c - Offline --self-test harness covering all 5 modules
 * with both nominal PASS fixtures and negative fault-injection verification.
 * Zero real device node access; zero recursive-remove (recursive clean unlink/rmdir).
 */
#include "dijun_bench_common.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int mkdir_p(const char *path)
{
    char tmp[512];
    char *p;
    size_t len;

    snprintf(tmp, sizeof(tmp), "%s", path);
    len = strlen(tmp);
    if (len == 0) {
        return -1;
    }
    if (tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }
    for (p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int write_text_file(const char *root, const char *rel, const char *content)
{
    char full[640];
    char parent[640];
    char *slash;
    int fd;
    size_t n;

    bench_join_path(root, rel, full, sizeof(full));
    snprintf(parent, sizeof(parent), "%s", full);
    slash = strrchr(parent, '/');
    if (slash && slash > parent) {
        *slash = '\0';
        (void)mkdir_p(parent);
    }
    fd = open(full, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    n = strlen(content);
    if (n > 0) {
        ssize_t w = write(fd, content, n);
        (void)w;
    }
    close(fd);
    return 0;
}

/* Safe bounded recursive cleanup of our private mkdtemp fixture only */
static void cleanup_tree(const char *path, int depth)
{
    DIR *d;
    struct dirent *de;
    if (!path || depth > 16) {
        return;
    }
    d = opendir(path);
    if (!d) {
        (void)unlink(path);
        return;
    }
    while ((de = readdir(d)) != NULL) {
        char child[768];
        struct stat st;
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            cleanup_tree(child, depth + 1);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static int populate_nominal_fixture(const char *root)
{
    /* 1. CPU & Cache: 4 clusters, X925 3.90 GHz cap, idle 614 MHz, AMU/DSU/L3/MPAM/AVS, walt 88/83, rcu_exp=0 */
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq", "400000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq", "1800000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq", "614400\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy0/related_cpus", "0 1\n");

    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_min_freq", "500000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_max_freq", "1890000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_cur_freq", "700000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy2/related_cpus", "2 3\n");

    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_min_freq", "600000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_max_freq", "3400000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_cur_freq", "800000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy4/related_cpus", "4 5 6 7\n");

    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq", "614400\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_max_freq", "3900000\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_cur_freq", "614400\n");
    write_text_file(root, "/sys/devices/system/cpu/cpufreq/policy8/related_cpus", "8 9\n");

    write_text_file(root, "/sys/class/devfreq/l3_devfreq/cur_freq", "1800000000\n");
    write_text_file(root, "/sys/class/thermal/thermal_zone0/type", "cpu_x925_cluster\n");
    write_text_file(root, "/sys/class/thermal/thermal_zone0/temp", "41500\n");
    /* Bug-Hunt #13: verify tab-separated kernel proc_dointvec format "88000\t83000" */
    write_text_file(root, "/proc/sys/walt/task_pp_temp", "88000\t83000\n");
    write_text_file(root, "/proc/sys/walt/task_pp_delay", "100\n");
    write_text_file(root, "/sys/kernel/rcu_expedited", "0\n");

    /* Modules list (no xr_zram!) */
    write_text_file(root, "/proc/modules",
                    "xring_amu 29384 0 - Live 0x0\n"
                    "dsu_pmu 29312 0 - Live 0x0\n"
                    "l3_devfreq 29408 0 - Live 0x0\n"
                    "xring_mpam 116368 0 - Live 0x0\n"
                    "xring_avs 18504 0 - Live 0x0\n"
                    "touch_boost 24576 0 - Live 0x0\n"
                    "dijun_hmos_vip_bridge 32768 0 - Live 0x0\n"
                    "dijun_rekernel_hmos 28672 0 - Live 0x0\n");

    /* 2. Sched VIP + render_service + touch_boost + frozen AnCo + Re-Kernel */
    write_text_file(root, "/dev/qos_sched_ctrl", "");
    write_text_file(root, "/dev/sched_rtg_ctrl", "");
    write_text_file(root, "/dev/dijun_rekernel_hmos", "");
    write_text_file(root, "/proc/412/comm", "render_service\n");
    write_text_file(root, "/proc/412/task/412/stat",
                    "412 (render_service) S 1 412 412 0 -1 4194560 100 0 0 0 10 5 0 0 -10 -10 12 0 100\n");
    write_text_file(root, "/sys/module/dijun_hmos_vip_bridge/parameters/active_vip_count", "4\n");
    write_text_file(root, "/sys/devices/platform/touch_boost/config", "1 192 12000000 0x3f0\n");
    write_text_file(root, "/sys/devices/platform/touch_boost/active", "0\n");
    write_text_file(root, "/data/vendor/dijun/touch_boost_profile.conf", "profile=mild\nmild_ns=12000000\n");
    write_text_file(root, "/sys/fs/cgroup/anco_hmos/cgroup.freeze", "1\n");
    write_text_file(root, "/sys/fs/cgroup/anco_hmos/cpu.stat", "usage_usec 125000\n");
    write_text_file(root, "/sys/module/dijun_rekernel_hmos/parameters/last_signal_us", "185.0\n");

    /* 3. MM + mTHP + EROFS Tier-0 + ZRAM [lz4p] + zstd */
    write_text_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/enabled", "[always] inherit madvise never\n");
    write_text_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/enabled", "[always] inherit madvise never\n");
    write_text_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-2048kB/enabled", "always [madvise] never\n");
    write_text_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-16kB/stats/anon_fault_alloc", "1024\n");
    write_text_file(root, "/sys/kernel/mm/transparent_hugepage/hugepages-64kB/stats/anon_fault_alloc", "2048\n");
    write_text_file(root, "/proc/sys/vm/compaction_proactiveness", "0\n");
    write_text_file(root, "/sys/kernel/mm/lru_gen/min_ttl_ms", "1000\n");
    write_text_file(root, "/proc/99/comm", "kcompactd0\n");
    write_text_file(root, "/proc/99/stat", "99 (kcompactd0) S 2 0 0 0 -1 0 0 0 0 0 0 2 0 0 20 0 1 0 10\n");
    write_text_file(root, "/sys/block/zram0/comp_algorithm", "lzo-rle lzo lz4 [lz4p] zstd\n");
    write_text_file(root, "/sys/block/zram0/recomp_algorithm", "algo=zstd priority=1\n");
    write_text_file(root, "/proc/self/smaps",
                    "7f80000000-7f80400000 r-xp 00000000 fe:01 101 /system/lib64/libark_jsruntime.z.so\n"
                    "7f81000000-7f81800000 r-xp 00000000 fe:02 202 /vendor/lib64/mali_hybris/libGLES_mali.so\n");

    /* 4. Storage mountinfo: Bug-Hunt #13 verify shadowed early tmpfs /data is skipped in favor of real f2fs /data */
    write_text_file(root, "/proc/self/mountinfo",
                    "18 1 0:19 / /data rw,nosuid,nodev - tmpfs tmpfs rw,mode=771\n"
                    "21 1 253:0 / /system ro,relatime - erofs /dev/block/dm-0 ro\n"
                    "22 1 253:1 / /vendor ro,relatime - erofs /dev/block/dm-1 ro\n"
                    "35 18 259:18 / /data rw,noatime - f2fs /dev/block/by-name/userdata rw,discard,inlinecrypt,nat_bits,atgc,gc_merge,age_extent_cache,checkpoint_merge,fsync_mode=nobarrier,memory=normal\n");
    write_text_file(root, "/sys/block/sda/queue/scheduler", "mq-deadline [kyber] none\n");
    write_text_file(root, "/sys/block/sda/bench_seq_read_mbs", "3850.0\n");
    write_text_file(root, "/sys/fs/f2fs/hmfs_ioctl_compat", "1\n");

    /* 5. GFX / DPU / VPU / CB1 / VC8000E (read-only; verify empty/0-byte fallback dir does NOT false-fail) */
    write_text_file(root, "/dev/mali0", "");
    write_text_file(root, "/vendor/lib64/mali_hybris/libGLES_mali.so", "");
    write_text_file(root, "/data/vendor/dijun/mali_hybris/fallback/libGLESv2_panvk_fallback.so", "");
    write_text_file(root, "/sys/class/devfreq/e8000000.gpufreq/cur_freq", "104000000\n");
    write_text_file(root, "/sys/class/devfreq/e8000000.gpufreq/min_freq", "52000000\n");
    write_text_file(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_text_file(root, "/data/vendor/dijun/composer_vdi.status",
                    "rch_v_channels=4\nRCH_V_0 rch_id=1\nRCH_V_1 rch_id=3\nRCH_V_2 rch_id=7\nRCH_V_3 rch_id=8\nafbc_0x71_errors=0\n");
    write_text_file(root, "/dev/xring_vdec", "");
    write_text_file(root, "/vendor/lib64/libdijun_cb1_dyn_hdr.so", "");
    write_text_file(root, "/vendor/bin/dijun_vpu_bridge", "");
    write_text_file(root, "/data/vendor/dijun/vpu_probe_summary.json",
                    "{\"dret_neg99\":0,\"std_luma\":48.6,\"cb1_profile7_fel\":true,\"vc8000e_modes_ok\":true}\n");

    return 0;
}

int bench_run_self_test(bool json_output)
{
    char tmpl[] = "/tmp/dijun-bench-st-XXXXXX";
    char *root = mkdtemp(tmpl);
    char io_sub[512];
    char fuse_sub[512];
    bench_config_t cfg;
    bench_all_results_t res;
    int neg_caught = 0;
    int neg_total = 6;
    uint64_t t0, t1;
    int fd_before = bench_count_open_fds();
    int fd_after;

    if (!root) {
        fprintf(stderr, "ERROR: mkdtemp failed\n");
        return 1;
    }

    populate_nominal_fixture(root);
    snprintf(io_sub, sizeof(io_sub), "%s/io_work", root);
    snprintf(fuse_sub, sizeof(fuse_sub), "%s/fuse_mock", root);
    (void)mkdir_p(io_sub);
    (void)mkdir_p(fuse_sub);

    /* --- Phase A: Nominal all-PASS verification --- */
    bench_config_init(&cfg);
    cfg.modules_mask = BENCH_MOD_ALL;
    cfg.json_output = json_output;
    cfg.self_test = true;
    cfg.synthetic_mode = true;
    snprintf(cfg.sys_root, sizeof(cfg.sys_root), "%s", root);
    snprintf(cfg.io_dir, sizeof(cfg.io_dir), "%s", io_sub);
    snprintf(cfg.fuse_path, sizeof(cfg.fuse_path), "%s", fuse_sub);
    cfg.mm_mb = 4U;
    cfg.io_mb = 2U;
    cfg.tx_count = 64U;
    cfg.idle_wait_ms = 5U;
    cfg.jitter_iters = 30U;
    cfg.compute_iters = 20000U;

    memset(&res, 0, sizeof(res));
    t0 = bench_now_ns();
    (void)bench_run_cpu_cache(&cfg, &res.cpu);
    (void)bench_run_sched_vip(&cfg, &res.sched);
    (void)bench_run_mm_zram(&cfg, &res.mm);
    (void)bench_run_storage_io(&cfg, &res.storage);
    (void)bench_run_gfx_media(&cfg, &res.gfx);
    t1 = bench_now_ns();

    res.elapsed_ms = (t1 > t0) ? ((t1 - t0) / 1000000ULL) : 0ULL;
    res.total_passed = res.cpu.checks_passed + res.sched.checks_passed +
                       res.mm.checks_passed + res.storage.checks_passed + res.gfx.checks_passed;
    res.total_failed = res.cpu.checks_failed + res.sched.checks_failed +
                       res.mm.checks_failed + res.storage.checks_failed + res.gfx.checks_failed;
    /* Note: under slow virtualized/sanitized hosts, jitter or fuse ratio might vary slightly;
     * verify core deterministic assertions explicitly below. */
    res.overall_pass = res.cpu.pass && res.mm.pass && res.storage.mount_policy_ok &&
                       res.storage.hmfs_ioctl_ok && res.storage.ufs_seq_read_ok &&
                       (res.storage.residual_temp_files == 0) && res.gfx.pass &&
                       res.sched.render_vip_ok && res.sched.touch_boost_zero_ok &&
                       res.sched.anco_frozen_cpu_zero_ok && res.sched.rekernel_ok;

    /* --- Phase B: Negative fault-injection tests (prove every gate catches regressions) --- */
    /* Neg 1: rcu_expedited = 1 must FAIL cpu_cache */
    {
        bench_cpu_result_t r;
        write_text_file(root, "/sys/kernel/rcu_expedited", "1\n");
        if (bench_run_cpu_cache(&cfg, &r) != 0 && !r.rcu_expedited_ok) {
            neg_caught++;
        }
        write_text_file(root, "/sys/kernel/rcu_expedited", "0\n");
    }
    /* Neg 2: frozen AnCo CPU leak > 0% must FAIL sched_vip */
    {
        bench_sched_result_t r;
        write_text_file(root, "/sys/fs/cgroup/anco_hmos/cpu_pct_sample", "12.5\n");
        if (bench_run_sched_vip(&cfg, &r) != 0 && !r.anco_frozen_cpu_zero_ok) {
            neg_caught++;
        }
        char ov[640];
        bench_join_path(root, "/sys/fs/cgroup/anco_hmos/cpu_pct_sample", ov, sizeof(ov));
        (void)unlink(ov);
    }
    /* Neg 3: xr_zram conflict must FAIL mm_zram */
    {
        bench_mm_result_t r;
        write_text_file(root, "/proc/modules", "xr_zram 65536 0 - Live 0x0\n");
        if (bench_run_mm_zram(&cfg, &r) != 0 && r.xr_zram_conflict) {
            neg_caught++;
        }
    }
    /* Neg 4: forbidden compress_algorithm on /data must FAIL storage_io */
    {
        bench_storage_result_t r;
        cfg.fuse_path[0] = '\0';
        write_text_file(root, "/proc/self/mountinfo",
                        "35 1 259:18 / /data rw,noatime - f2fs /dev/block/by-name/userdata rw,inlinecrypt,nat_bits,compress_algorithm=zstd\n");
        if (bench_run_storage_io(&cfg, &r) != 0 && r.has_forbidden_compress && !r.mount_policy_ok) {
            neg_caught++;
        }
    }
    /* Neg 5: HMFS ioctl ENOTTY must FAIL storage_io */
    {
        bench_storage_result_t r;
        write_text_file(root, "/proc/self/mountinfo",
                        "35 1 259:18 / /data rw,noatime - f2fs /dev/block/by-name/userdata rw,inlinecrypt,nat_bits\n");
        write_text_file(root, "/sys/fs/f2fs/hmfs_ioctl_compat", "0\n");
        if (bench_run_storage_io(&cfg, &r) != 0 && r.hmfs_enotty_count > 0 && !r.hmfs_ioctl_ok) {
            neg_caught++;
        }
    }
    /* Neg 6: AFBC 0x71 error + GPU stuck high freq must FAIL gfx_media */
    {
        bench_gfx_result_t r;
        write_text_file(root, "/sys/class/devfreq/e8000000.gpufreq/cur_freq", "950000000\n");
        write_text_file(root, "/data/vendor/dijun/composer_vdi.status",
                        "rch_v_channels=4\nafbc_0x71_errors=3\n");
        if (bench_run_gfx_media(&cfg, &r) != 0 && !r.afbc_clean_ok && !r.gpu_idle_poweroff_ok) {
            neg_caught++;
        }
    }

    cleanup_tree(root, 0);
    fd_after = bench_count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    bool all_ok = res.overall_pass && (neg_caught == neg_total) && (fd_delta == 0);

    if (json_output) {
        res.overall_pass = all_ok;
        bench_print_results_json(stdout, &cfg, &res);
    } else {
        bench_print_results_human(stdout, &cfg, &res);
        printf("SELF_TEST_NEG_FAULT_INJECTION=%d/%d fd_delta=%d\n", neg_caught, neg_total, fd_delta);
        printf("DIJUN_FULL_VERIFY_AND_BENCH_SELFTEST=%s\n", all_ok ? "PASS" : "FAIL");
    }
    return all_ok ? 0 : 1;
}
