/* SPDX-License-Identifier: Apache-2.0
 * test_wave_r3_perf_cgroup_proc_scan.c -- Wave R3 (P1-12) Anti-Regression Suite
 * for dijun_xring_perf_daemon cgroup-targeted /proc traversal:
 *   1. Targeted cgroup discovery reads top-app/foreground/vip cgroup.procs and resolves
 *      render_service, composer_host, ohos.sceneboard, and active foreground app while
 *      touching ZERO other-domain /proc/<pid> directories (omnisu_root, cameradaemon,
 *      accesstoken_service, deviceauth_service, netmanager, wallpaper_service, etc.).
 *   2. Steady-state 45s rescans keep proc_full_scan_count == 0 and opendir(/proc) == 0.
 *   3. Denied foreground HAP in top-app/cgroup.procs (e.g. settings_hap / findservice_hap)
 *      is probed at most once, negative-cached across subsequent targeted scans, and pruned
 *      immediately once it exits top-app so a reused PID is discovered cleanly.
 *   4. Strict st_ino verification in proc_eacces_cache: d_ino=0 NEVER wildcard-matches a
 *      non-zero cached 1h EACCES entry; PID reuse with a new st_ino immediately invalidates
 *      the stale 1h entry and discovers the reused foreground app without waiting 1h.
 *   5. Early-boot & core daemon respawn zero-fallback guarantee: whenever foreground
 *      cgroup.procs files are readable (cg_procs_readable > 0), NEVER fall back to blind
 *      opendir("/proc") even before all 3 core UI daemons start (true strict_max=0).
 *      Legacy cgroup-less roots (cg_procs_readable == 0) retain full-scan compatibility.
 *   6. Steady-state targeted scan prunes cg_cache[128] on every scan so 160+ transient
 *      foreground PIDs never saturate MAX_CGROUP_BIND_CACHE or disable sysfs dedup.
 *   7. status snapshot remains strictly under 2900 bytes, and fd_delta == 0 across all tests.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_PERF_DAEMON_TEST 1

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static _Atomic int g_track_on = 0;
static char g_track_proc_prefix[PATH_MAX];
static int g_proc_opendir_calls = 0;
static int g_pid_comm_opens[32768];
static int g_other_domain_opens = 0;
static const int k_other_domain_pids[] = {
    1635, /* deviceauth_service */
    1664, /* omnisu_root */
    1845, /* cameradaemon */
    1863, /* accesstoken_service */
    1887, /* netmanager */
    1900, /* wallpaper_service */
    1955, /* file_monitor_service */
    1996, /* msdp_sa */
    1999, /* push_manager_service */
    2057, /* time_service */
    2078, /* consumerir_host */
};

static bool is_other_domain_pid(long pid)
{
    for (size_t i = 0; i < sizeof(k_other_domain_pids) / sizeof(k_other_domain_pids[0]); i++) {
        if ((long)k_other_domain_pids[i] == pid) {
            return true;
        }
    }
    return false;
}

static DIR *r3_opendir_wrapper(const char *path)
{
    if (atomic_load(&g_track_on) != 0 && g_track_proc_prefix[0] != '\0' &&
        strcmp(path, g_track_proc_prefix) == 0) {
        g_proc_opendir_calls++;
    }
    return opendir(path);
}

static int r3_open_wrapper(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (atomic_load(&g_track_on) != 0 && g_track_proc_prefix[0] != '\0') {
        size_t plen = strlen(g_track_proc_prefix);
        if (strncmp(path, g_track_proc_prefix, plen) == 0 && path[plen] == '/') {
            const char *rest = path + plen + 1;
            char *endp = NULL;
            long pid = strtol(rest, &endp, 10);
            if (endp && strcmp(endp, "/comm") == 0 && pid > 0) {
                if (pid < (long)(sizeof(g_pid_comm_opens) / sizeof(g_pid_comm_opens[0]))) {
                    g_pid_comm_opens[pid]++;
                }
                if (is_other_domain_pid(pid)) {
                    g_other_domain_opens++;
                }
            }
        }
    }
    if (flags & O_CREAT) {
        return open(path, flags, mode);
    }
    return open(path, flags);
}

#define opendir r3_opendir_wrapper
#define open r3_open_wrapper
#include "../src/perf/dijun_xring_perf_daemon.c"
#undef open
#undef opendir

#include <assert.h>

static void mkdirs(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_node(const char *root, const char *rel, const char *val)
{
    char full[PATH_MAX], dir[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *slash = strrchr(dir, '/');
    assert(slash != NULL);
    *slash = '\0';
    mkdirs(dir);
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t len = strlen(val);
    if (len > 0) {
        assert(write(fd, val, len) == (ssize_t)len);
    }
    close(fd);
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void clean_tree(const char *dir_path)
{
    (void)chmod(dir_path, 0755);
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            clean_tree(child);
        } else {
            unlink(child);
        }
    }
    closedir(d);
    rmdir(dir_path);
}

static void create_mock_proc(const char *root, int pid, const char *comm,
                             const char *cmdline, uint32_t uid, uint64_t ticks)
{
    char rel[128], buf[256];
    snprintf(rel, sizeof(rel), "/proc/%d/comm", pid);
    snprintf(buf, sizeof(buf), "%s\n", comm);
    write_node(root, rel, buf);
    snprintf(rel, sizeof(rel), "/proc/%d/cmdline", pid);
    write_node(root, rel, cmdline);
    snprintf(rel, sizeof(rel), "/proc/%d/status", pid);
    snprintf(buf, sizeof(buf), "Name:\t%s\nUid:\t%u\t%u\t%u\t%u\n", comm, uid, uid, uid, uid);
    write_node(root, rel, buf);
    snprintf(rel, sizeof(rel), "/proc/%d/stat", pid);
    snprintf(buf, sizeof(buf),
             "%d (%s) S 1 %d %d 0 -1 4194560 0 0 0 0 %llu %llu 0 0 20 0 1 0 100 0 0\n",
             pid, comm, pid, pid, (unsigned long long)ticks, (unsigned long long)ticks);
    write_node(root, rel, buf);
}

static void setup_mock_sysroot(const char *root)
{
    const int pols[4] = {0, 2, 4, 8};
    const char *cpus[4] = {"0 1\n", "2 3\n", "4 5 6 7\n", "8 9\n"};
    const char *mins[4] = {"334230\n", "417790\n", "691200\n", "1891200\n"};
    const char *maxs[4] = {"1795200\n", "1891200\n", "3398400\n", "3897600\n"};
    char p[PATH_MAX];
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/related_cpus", pols[i]);
        write_node(root, p, cpus[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", pols[i]);
        write_node(root, p, mins[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", pols[i]);
        write_node(root, p, maxs[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", pols[i]);
        write_node(root, p, "334230 1036800 1795200\n");
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", pols[i]);
        write_node(root, p, mins[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", pols[i]);
        write_node(root, p, maxs[i]);
    }
    write_node(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "800\n");
    write_node(root, "/sys/class/backlight/panel0-backlight/brightness", "800\n");
    write_node(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_node(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_node(root, "/sys/class/thermal/thermal_zone0/type", "quiet_therm\n");
    write_node(root, "/sys/class/thermal/thermal_zone0/temp", "32000\n");
    write_node(root, "/sys/class/thermal/thermal_zone1/type", "battery\n");
    write_node(root, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    write_node(root, "/sys/class/thermal/thermal_zone2/type", "soc-thermal\n");
    write_node(root, "/sys/class/thermal/thermal_zone2/temp", "42000\n");
    write_node(root, "/sys/class/thermal/thermal_zone3/type", "cpu_therm\n");
    write_node(root, "/sys/class/thermal/thermal_zone3/temp", "36000\n");
    write_node(root, "/proc/uptime", "120.00 240.00\n");
    write_node(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");

    write_node(root, "/dev/cpuset/cpus", "0-9\n");
    write_node(root, "/dev/cpuset/mems", "0\n");
    write_node(root, "/dev/cpuset/top-app/cpus", "0-9\n");
    write_node(root, "/dev/cpuset/foreground/cpus", "0-7\n");
    write_node(root, "/dev/cpuset/vip/cpus", "4-9\n");
    write_node(root, "/dev/cpuset/background/cpus", "0-3\n");
    write_node(root, "/dev/cpuset/system-background/cpus", "0-3\n");
    write_node(root, "/dev/cpuctl/top-app/cpu.uclamp.min", "0\n");
    write_node(root, "/dev/cpuctl/top-app/cpu.uclamp.max", "100\n");
    write_node(root, "/dev/cpuctl/foreground/cpu.uclamp.min", "0\n");
    write_node(root, "/dev/cpuctl/background/cpu.uclamp.max", "100\n");

    /* Core UI daemons (same roles as R6 live) */
    create_mock_proc(root, 2393, "render_service", "/system/bin/render_service", 1003, 120);
    write_node(root, "/proc/2393/task/2393/comm", "render_service\n");
    write_node(root, "/proc/2393/task/2394/comm", "RSMainThread\n");
    create_mock_proc(root, 2196, "composer_host", "/vendor/bin/composer_host", 3036, 90);
    write_node(root, "/proc/2196/task/2196/comm", "composer_host\n");
    create_mock_proc(root, 4605, "ohos.sceneboard", "com.ohos.sceneboard", 20010001, 60);
    create_mock_proc(root, 5189, "demo_fg_app", "com.example.demo", 20020055, 200);

    /* Populate cgroups exactly as OHOS ressched does */
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n5189\n");
    write_node(root, "/dev/cpuctl/foreground/cgroup.procs", "4605\n");
    write_node(root, "/dev/cpuctl/vip/cgroup.procs", "2393\n");
    write_node(root, "/dev/cpuset/top-app/cgroup.procs", "2393\n2196\n4605\n5189\n");

    /* Place all 11 other-domain denied PIDs from R6 dmesg_post.txt in /proc (NOT in top-app/fg/vip) */
    for (size_t i = 0; i < sizeof(k_other_domain_pids) / sizeof(k_other_domain_pids[0]); i++) {
        int pid = k_other_domain_pids[i];
        create_mock_proc(root, pid, "denied_sys", "/system/bin/denied_sys", 0, 1);
        char dp[PATH_MAX];
        snprintf(dp, sizeof(dp), "%s/proc/%d", root, pid);
        assert(chmod(dp, 0000) == 0);
    }
}

int main(void)
{
    int fd_base = count_open_fds();
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *base_tmp = (env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp";
    mkdirs(base_tmp);
    char tpl[PATH_MAX];
    snprintf(tpl, sizeof(tpl), "%s/wave_r3_perf_cg_XXXXXX", base_tmp);
    char *root = mkdtemp(tpl);
    assert(root != NULL);

    setup_mock_sysroot(root);

    snprintf(g_track_proc_prefix, sizeof(g_track_proc_prefix), "%s/proc", root);
    g_proc_opendir_calls = 0;
    g_other_domain_opens = 0;
    memset(g_pid_comm_opens, 0, sizeof(g_pid_comm_opens));
    atomic_store(&g_track_on, 1);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx != NULL);
    assert(dijun_perf_daemon_init(ctx, root) == 0);

    /* T1: Initial scan & 4 steady-state 45s rescans MUST touch ZERO other-domain /proc dirs */
    uint64_t t0 = 100000ULL;
    for (int r = 0; r < 5; r++) {
        uint64_t now = t0 + (uint64_t)r * PROC_RESCAN_INTERVAL_MS;
        create_mock_proc(root, 5189, "demo_fg_app", "com.example.demo", 20020055,
                         200ULL + (uint64_t)r * 50ULL);
        assert(dijun_perf_daemon_step(ctx, now, false) == PERF_STATE_IDLE ||
               ctx->state == PERF_STATE_INTERACTION);
        assert(ctx->cached_rs_pid == 2393);
        assert(ctx->cached_composer_pid == 2196);
        assert(ctx->cached_sceneboard_pid == 4605);
        assert(ctx->cached_focus_app_pid == 5189);
    }
    assert(g_proc_opendir_calls == 0);
    assert(g_other_domain_opens == 0);
    assert(ctx->proc_full_scan_count == 0ULL);
    assert(ctx->proc_targeted_scan_count >= 5ULL);
    assert(ctx->proc_eacces_misses == 0ULL);

    /* T2: Denied HAP entering top-app/cgroup.procs (settings_hap=17316, findservice_hap=18367)
     *     is probed at most ONCE, cached across subsequent targeted scans, and pruned on exit. */
    create_mock_proc(root, 17316, "settings_hap", "com.huawei.hmos.settings", 20010010, 5);
    create_mock_proc(root, 18367, "findservice_hap", "com.huawei.hmos.findservice", 20010011, 5);
    char dp17[PATH_MAX], dp18[PATH_MAX];
    snprintf(dp17, sizeof(dp17), "%s/proc/17316", root);
    snprintf(dp18, sizeof(dp18), "%s/proc/18367", root);
    assert(chmod(dp17, 0000) == 0);
    assert(chmod(dp18, 0000) == 0);
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n5189\n17316\n18367\n");

    uint64_t t_hap = t0 + 6ULL * PROC_RESCAN_INTERVAL_MS;
    scan_and_bind_processes_at(ctx, t_hap);
    assert(g_pid_comm_opens[17316] == 1);
    assert(g_pid_comm_opens[18367] == 1);
    assert(ctx->proc_eacces_count == 2U);
    assert(g_proc_opendir_calls == 0);

    scan_and_bind_processes_at(ctx, t_hap + PROC_RESCAN_INTERVAL_MS);
    assert(g_pid_comm_opens[17316] == 1); /* cached hit on targeted scan! */
    assert(g_pid_comm_opens[18367] == 1);
    assert(ctx->proc_eacces_hits >= 2ULL);
    assert(g_proc_opendir_calls == 0);

    /* settings_hap exits top-app -> targeted-origin EACCES entry pruned on next scan */
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n5189\n");
    scan_and_bind_processes_at(ctx, t_hap + 2ULL * PROC_RESCAN_INTERVAL_MS);
    assert(ctx->proc_eacces_count == 0U);
    assert(g_proc_opendir_calls == 0);

    /* PID 17316 reused by a normal foreground app -> discovered immediately */
    assert(chmod(dp17, 0755) == 0);
    create_mock_proc(root, 17316, "reused_app", "com.example.reused", 20020099, 900);
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n17316\n");
    scan_and_bind_processes_at(ctx, t_hap + 3ULL * PROC_RESCAN_INTERVAL_MS);
    create_mock_proc(root, 17316, "reused_app", "com.example.reused", 20020099, 1500);
    scan_and_bind_processes_at(ctx, t_hap + 4ULL * PROC_RESCAN_INTERVAL_MS);
    assert(ctx->cached_focus_app_pid == 17316);
    assert(g_proc_opendir_calls == 0);

    /* T3 (P1-2 #2): Strict st_ino check prevents d_ino=0 wildcard bypass of 1h stale EACCES
     *     entry and immediately discovers a reused PID with a distinct st_ino. */
    struct stat st18_old;
    assert(lstat(dp18, &st18_old) == 0 && st18_old.st_ino != 0);
    proc_eacces_cache_record(ctx, 18367, (uint64_t)st18_old.st_ino,
                             t_hap + 4ULL * PROC_RESCAN_INTERVAL_MS, ctx->proc_scan_count);
    /* Direct call with d_ino == 0 MUST NOT match a non-zero cached inode! */
    assert(!proc_eacces_cache_hit(ctx, 18367, 0ULL,
                                  t_hap + 4ULL * PROC_RESCAN_INTERVAL_MS + 1000ULL,
                                  ctx->proc_scan_count + 1ULL));
    assert(ctx->proc_eacces_count == 0U);

    /* Re-record with true st_old.st_ino: same inode hits in targeted scan (0 extra opens)
     * and non-targeted entry survives when 18367 exits top-app. */
    proc_eacces_cache_record(ctx, 18367, (uint64_t)st18_old.st_ino,
                             t_hap + 4ULL * PROC_RESCAN_INTERVAL_MS, ctx->proc_scan_count);
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n17316\n18367\n");
    int opens_before = g_pid_comm_opens[18367];
    scan_and_bind_processes_at(ctx, t_hap + 5ULL * PROC_RESCAN_INTERVAL_MS);
    assert(g_pid_comm_opens[18367] == opens_before); /* true st_ino match hit */
    assert(ctx->proc_eacces_count == 1U);
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n17316\n");
    scan_and_bind_processes_at(ctx, t_hap + 6ULL * PROC_RESCAN_INTERVAL_MS);
    assert(ctx->proc_eacces_count == 1U); /* full-scan 1h entry preserved while absent */

    /* Now PID 18367 is REUSED within the 1h TTL by a normal foreground app (distinct st_ino)! */
    char dp18_kept[PATH_MAX];
    snprintf(dp18_kept, sizeof(dp18_kept), "%s/kept_old_18367", root);
    assert(chmod(dp18, 0755) == 0);
    assert(rename(dp18, dp18_kept) == 0);
    create_mock_proc(root, 18367, "reused_game", "com.example.reused_game", 20020188, 2200);
    struct stat st18_new;
    assert(lstat(dp18, &st18_new) == 0 && st18_new.st_ino != st18_old.st_ino);
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n4605\n18367\n");
    write_node(root, "/dev/cpuset/top-app/cgroup.procs", "2393\n2196\n4605\n18367\n");
    scan_and_bind_processes_at(ctx, t_hap + 7ULL * PROC_RESCAN_INTERVAL_MS);
    create_mock_proc(root, 18367, "reused_game", "com.example.reused_game", 20020188, 3000);
    scan_and_bind_processes_at(ctx, t_hap + 8ULL * PROC_RESCAN_INTERVAL_MS);
    assert(ctx->proc_eacces_count == 0U);            /* stale 1h entry invalidated via st_ino! */
    assert(ctx->cached_focus_app_pid == 18367);      /* reused foreground app immediately discovered! */
    assert(g_proc_opendir_calls == 0);
    clean_tree(dp18_kept);

    /* T4 (P1-2 #3): Early-boot with missing core UI daemon (ohos.sceneboard not yet started)
     *     MUST NEVER fall back to blind opendir("/proc") when foreground cgroups are readable,
     *     achieving true strict_max=0 other-domain AVCs across boot and respawn. */
    char dp_sb_old[PATH_MAX];
    snprintf(dp_sb_old, sizeof(dp_sb_old), "%s/proc/4605", root);
    clean_tree(dp_sb_old);
    write_node(root, "/dev/cpuctl/top-app/cgroup.procs", "2393\n2196\n18367\n");
    write_node(root, "/dev/cpuset/top-app/cgroup.procs", "2393\n2196\n18367\n");
    write_node(root, "/dev/cpuctl/foreground/cgroup.procs", "");

    perf_ctx_t *ctx_boot = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx_boot != NULL);
    assert(dijun_perf_daemon_init(ctx_boot, root) == 0);
    for (int r = 0; r < 3; r++) {
        scan_and_bind_processes_at(ctx_boot, 10000ULL + (uint64_t)r * PROC_WARMUP_RETRY_MS);
        assert(ctx_boot->cached_rs_pid == 2393);
        assert(ctx_boot->cached_composer_pid == 2196);
        assert(ctx_boot->cached_sceneboard_pid == 0);
        assert(ctx_boot->proc_full_scan_count == 0ULL);
        assert(g_proc_opendir_calls == 0);
        assert(g_other_domain_opens == 0);
    }
    /* Late-starting ohos.sceneboard enters foreground/cgroup.procs -> discovered with 0 blind scans */
    create_mock_proc(root, 9100, "ohos.sceneboard", "com.ohos.sceneboard", 20010001, 30);
    write_node(root, "/dev/cpuctl/foreground/cgroup.procs", "9100\n");
    scan_and_bind_processes_at(ctx_boot, 70000ULL);
    assert(ctx_boot->cached_sceneboard_pid == 9100);
    assert(ctx_boot->proc_full_scan_count == 0ULL);
    assert(g_proc_opendir_calls == 0);
    assert(g_other_domain_opens == 0);
    dijun_perf_daemon_destroy(ctx_boot);
    free(ctx_boot);

    /* T5 (P1-2 #1): Steady-state targeted scan MUST prune cg_cache[128] on every scan so
     *     160+ transient foreground PIDs never saturate MAX_CGROUP_BIND_CACHE or break dedup. */
    for (int p = 0; p < 160; p++) {
        int tpid = 20001 + p;
        create_mock_proc(root, tpid, "transient_app", "com.example.transient", 20020200 + (uint32_t)p, 500ULL);
        char cg_buf[128];
        snprintf(cg_buf, sizeof(cg_buf), "2393\n2196\n9100\n%d\n", tpid);
        write_node(root, "/dev/cpuctl/top-app/cgroup.procs", cg_buf);
        write_node(root, "/dev/cpuset/top-app/cgroup.procs", cg_buf);
        scan_and_bind_processes_at(ctx, t_hap + (uint64_t)(10 + p) * PROC_RESCAN_INTERVAL_MS);
        assert(ctx->cg_cache_count < MAX_CGROUP_BIND_CACHE);
        assert(ctx->proc_full_scan_count == 0ULL);
        assert(g_proc_opendir_calls == 0);
        /* Clean previous transient proc dir to keep temp tree small */
        if (p > 0) {
            char old_dp[PATH_MAX];
            snprintf(old_dp, sizeof(old_dp), "%s/proc/%d", root, tpid - 1);
            clean_tree(old_dp);
        }
    }
    /* Final active transient PID (20160) stays cached and achieves sysfs dedup hits on repeat scan */
    assert(ctx->cg_cache_count < 32U);
    uint64_t dedup_before = ctx->sysfs_dedup_hits;
    create_mock_proc(root, 20160, "transient_app", "com.example.transient", 20020359U, 900ULL);
    scan_and_bind_processes_at(ctx, t_hap + 180ULL * PROC_RESCAN_INTERVAL_MS);
    assert(ctx->sysfs_dedup_hits > dedup_before);
    assert(ctx->proc_full_scan_count == 0ULL);
    assert(g_proc_opendir_calls == 0);
    assert(g_other_domain_opens == 0);

    /* T6: Legacy cgroup-less mock root (cg_procs_readable == 0) retains full-scan compatibility */
    char leg_tpl[PATH_MAX];
    snprintf(leg_tpl, sizeof(leg_tpl), "%s/wave_r3_perf_legacy_XXXXXX", base_tmp);
    char *leg_root = mkdtemp(leg_tpl);
    assert(leg_root != NULL);
    write_node(leg_root, "/sys/class/backlight/panel0-backlight/actual_brightness", "800\n");
    write_node(leg_root, "/dev/cpuset/cpus", "0-9\n");
    write_node(leg_root, "/dev/cpuset/mems", "0\n");
    write_node(leg_root, "/dev/cpuset/background/cgroup.procs", "");
    create_mock_proc(leg_root, 777, "render_service", "/system/bin/render_service", 1003, 50);
    perf_ctx_t *ctx_leg = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx_leg != NULL);
    assert(dijun_perf_daemon_init(ctx_leg, leg_root) == 0);
    scan_and_bind_processes_at(ctx_leg, 1000ULL);
    assert(ctx_leg->cached_rs_pid == 777);
    assert(ctx_leg->proc_full_scan_count == 1ULL);
    dijun_perf_daemon_destroy(ctx_leg);
    free(ctx_leg);
    clean_tree(leg_root);

    /* T7: perf_daemon.status output remains strictly under 2900B budget */
    write_status_snapshot_path(ctx, ctx->status_path);
    char sbuf[4096];
    int sfd = open(ctx->status_path, O_RDONLY | O_CLOEXEC);
    assert(sfd >= 0);
    ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1U);
    close(sfd);
    assert(sn > 100 && sn < 2900);

    atomic_store(&g_track_on, 0);
    dijun_perf_daemon_destroy(ctx);
    free(ctx);

    for (size_t i = 0; i < sizeof(k_other_domain_pids) / sizeof(k_other_domain_pids[0]); i++) {
        char dp[PATH_MAX];
        snprintf(dp, sizeof(dp), "%s/proc/%d", root, k_other_domain_pids[i]);
        (void)chmod(dp, 0755);
    }
    clean_tree(root);

    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_wave_r3_perf_cgroup_proc_scan (zero_other_domain=OK, st_ino_reuse=OK, early_boot_zero_fallback=OK, cg_cache_prune_160=OK, legacy_fallback=OK, status_bytes=%zd<2900, fd_delta=0)\n", sn);
    return 0;
}
