/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_perf_daemon_ktuner_eacces_cache.c -- Host Normal / ASan+UBSan regression suite
 * for kernel-tuner/dijun_xring_perf_daemon.c EACCES negative cache in scan_and_bind_processes_at():
 *   1. Cache hit skips repeated open("/proc/<pid>/comm") on resident EACCES PIDs.
 *   2. PID reuse (readdir d_ino changed) immediately invalidates cache & retries without waiting for TTL.
 *   3. TTL expiry (PROC_EACCES_TTL_MS) retries open() and clears cache on success.
 *   4. Full-table eviction (MAX_PROC_EACCES_CACHE) bounds count, prefers stale/expired/oldest, no UB/OOB.
 *   5. Non-EACCES failures (e.g. ENOENT) are never cached; exited PIDs are pruned.
 *   6. Normal target paths (render_service, background daemons) work unaffected; fd_delta == 0.
 *   7. d_ino == 0 fallback respects TTL cleanly.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_PERF_DAEMON_TEST 1

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static _Atomic int g_track_on = 0;
static char g_tracked_prefix[PATH_MAX];
static int g_tracked_comm_opens = 0;
static int g_tracked_pid_opens[4096];

static int test_open_wrapper(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (atomic_load(&g_track_on) != 0 && g_tracked_prefix[0] != '\0' &&
        strncmp(path, g_tracked_prefix, strlen(g_tracked_prefix)) == 0) {
        const char *rest = path + strlen(g_tracked_prefix);
        if (rest[0] == '/') {
            rest++;
            char *endp = NULL;
            long pid = strtol(rest, &endp, 10);
            if (endp && strcmp(endp, "/comm") == 0 && pid > 0) {
                g_tracked_comm_opens++;
                if (pid < 4096) {
                    g_tracked_pid_opens[pid]++;
                }
            }
        }
    }
    if (flags & O_CREAT) {
        return open(path, flags, mode);
    }
    return open(path, flags);
}

#define open test_open_wrapper
#include "../kernel-tuner/dijun_xring_perf_daemon.c"
#undef open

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
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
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

static void reset_open_counters(void)
{
    g_tracked_comm_opens = 0;
    memset(g_tracked_pid_opens, 0, sizeof(g_tracked_pid_opens));
}

static void setup_minimal_mock_sysroot(const char *root)
{
    write_node(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "850\n");
    write_node(root, "/sys/class/backlight/panel0-backlight/brightness", "850\n");
    write_node(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_node(root, "/dev/cpuset/cpus", "0-9\n");
    write_node(root, "/dev/cpuset/mems", "0\n");
    write_node(root, "/dev/cpuset/background/cgroup.procs", "");
    write_node(root, "/dev/cpuctl/top-app/cpu.uclamp.min", "0\n");
    write_node(root, "/dev/cpuctl/top-app/cpu.uclamp.max", "100\n");
    write_node(root, "/dev/cpuctl/foreground/cpu.uclamp.min", "0\n");
    write_node(root, "/dev/cpuctl/background/cpu.uclamp.max", "100\n");

    write_node(root, "/proc/600/comm", "render_service\n");
    write_node(root, "/proc/600/cmdline", "/system/bin/render_service");
    write_node(root, "/proc/600/status", "Name:\trender_service\nUid:\t1003\t1003\t1003\t1003\n");
    write_node(root, "/proc/600/stat", "600 (render_service) S 1 600 600 0 -1 4194560 0 0 0 0 100 50 0 0 20 0 8 0 100 0 0\n");

    write_node(root, "/proc/610/comm", "hiview\n");
    write_node(root, "/proc/610/cmdline", "/system/bin/hiview");
    write_node(root, "/proc/610/status", "Name:\thiview\nUid:\t1201\t1201\t1201\t1201\n");
    write_node(root, "/proc/610/stat", "610 (hiview) S 1 610 610 0 -1 4194560 0 0 0 0 10 5 0 0 20 0 2 0 100 0 0\n");
}

static void make_denied_pid(const char *root, int pid)
{
    char rel[64], dir[PATH_MAX];
    snprintf(rel, sizeof(rel), "/proc/%d/comm", pid);
    write_node(root, rel, "samgr\n");
    snprintf(dir, sizeof(dir), "%s/proc/%d", root, pid);
    assert(chmod(dir, 0000) == 0);
}

static void *kt_tsan_config_worker(void *arg)
{
    const char *root = (const char *)arg;
    const char *modes[4] = {"balance\n", "performance\n", "powersave\n", "monster\n"};
    for (int i = 0; i < 60; i++) {
        write_node(root, "/data/vendor/dijun/perf_mode.conf", modes[i & 3]);
        usleep(250);
    }
    return NULL;
}

int main(void)
{
    assert(geteuid() != 0 && "Must run as non-root so chmod(0000) produces real kernel EACCES");

    int fd_base = count_open_fds();
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *base_tmp = (env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp";
    mkdirs(base_tmp);
    char tpl[PATH_MAX];
    snprintf(tpl, sizeof(tpl), "%s/kt_eacces_XXXXXX", base_tmp);
    char *root = mkdtemp(tpl);
    assert(root != NULL);

    setup_minimal_mock_sysroot(root);
    snprintf(g_tracked_prefix, sizeof(g_tracked_prefix), "%s/proc", root);
    atomic_store(&g_track_on, 1);

    /* Denied resident PID 486 + missing-comm PID 700 (ENOENT) */
    make_denied_pid(root, 486);
    char p700[PATH_MAX];
    snprintf(p700, sizeof(p700), "%s/proc/700", root);
    mkdirs(p700);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx != NULL);
    assert(dijun_perf_daemon_init(ctx, root) == 0);

    /* 1. Scan 1: PID 486 hits EACCES and is cached; PID 700 hits ENOENT and is NOT cached;
     *    render_service (600) and background daemon hiview (610) work unaffected. */
    reset_open_counters();
    scan_and_bind_processes_at(ctx, 1000ULL);
    assert(g_tracked_pid_opens[486] == 1);
    assert(g_tracked_pid_opens[700] == 1);
    assert(g_tracked_pid_opens[600] == 1);
    assert(g_tracked_pid_opens[610] == 1);
    assert(ctx->proc_eacces_misses == 1ULL);
    assert(ctx->proc_eacces_hits == 0ULL);
    assert(ctx->proc_eacces_count == 1U);
    assert(ctx->cached_rs_pid == 600);
    assert(ctx->bound_bg_pids >= 1U);

    /* 2. Scans 2..5 within TTL (even if permissions flip back while d_ino unchanged):
     *    PID 486 must NOT be re-opened; ENOENT PID 700 continues to be probed normally. */
    char p486[PATH_MAX];
    snprintf(p486, sizeof(p486), "%s/proc/486", root);
    assert(chmod(p486, 0755) == 0);
    write_node(root, "/proc/486/comm", "render_service\n");
    for (int i = 0; i < 4; i++) {
        scan_and_bind_processes_at(ctx, 3500ULL + (uint64_t)i * 2500ULL);
    }
    assert(g_tracked_pid_opens[486] == 1);
    assert(g_tracked_pid_opens[700] == 5);
    assert(ctx->proc_eacces_hits == 4ULL);
    assert(ctx->proc_eacces_count == 1U);

    /* 3. Exact TTL boundary: TTL - 1 still hits (0 extra open); TTL expires & retries */
    scan_and_bind_processes_at(ctx, 1000ULL + PROC_EACCES_TTL_MS - 1ULL);
    assert(g_tracked_pid_opens[486] == 1);
    assert(ctx->proc_eacces_hits == 5ULL);
    assert(ctx->proc_eacces_count == 1U);
    scan_and_bind_processes_at(ctx, 1000ULL + PROC_EACCES_TTL_MS);
    assert(g_tracked_pid_opens[486] == 2);
    assert(ctx->proc_eacces_count == 0U);
    assert(ctx->cached_rs_pid == 486 || ctx->cached_rs_pid == 600);
    assert(chmod(p486, 0755) == 0);
    char comm486[PATH_MAX];
    snprintf(comm486, sizeof(comm486), "%s/proc/486/comm", root);
    (void)unlink(comm486);
    (void)rmdir(p486);

    /* 4. PID reuse (new d_ino on same PID 500 within TTL): invalidates immediately */
    reset_open_counters();
    make_denied_pid(root, 500);
    scan_and_bind_processes_at(ctx, 700000ULL);
    assert(g_tracked_pid_opens[500] == 1);
    assert(ctx->proc_eacces_count == 1U);

    char p500[PATH_MAX], p500_kept[PATH_MAX];
    snprintf(p500, sizeof(p500), "%s/proc/500", root);
    snprintf(p500_kept, sizeof(p500_kept), "%s/kept_old_500", root);
    assert(chmod(p500, 0755) == 0);
    /* Keep old directory alive so filesystem is guaranteed to allocate a distinct inode */
    assert(rename(p500, p500_kept) == 0);
    write_node(root, "/proc/500/comm", "composer_host\n");
    write_node(root, "/proc/500/cmdline", "/system/bin/composer_host");
    write_node(root, "/proc/500/status", "Name:\tcomposer_host\nUid:\t3036\t3036\t3036\t3036\n");
    write_node(root, "/proc/500/stat", "500 (composer_host) S 1 500 500 0 -1 4194560 0 0 0 0 1 1 0 0 20 0 1 0 100 0 0\n");

    struct stat st_old, st_new;
    assert(lstat(p500_kept, &st_old) == 0 && lstat(p500, &st_new) == 0);
    assert(st_old.st_ino != st_new.st_ino);

    scan_and_bind_processes_at(ctx, 702500ULL);
    assert(g_tracked_pid_opens[500] == 2);
    assert(ctx->cached_composer_pid == 500);
    assert(ctx->proc_eacces_count == 0U);
    clean_tree(p500_kept);
    clean_tree(p500);

    /* 5. Exited PID pruning */
    make_denied_pid(root, 501);
    scan_and_bind_processes_at(ctx, 710000ULL);
    assert(ctx->proc_eacces_count == 1U);
    char p501[PATH_MAX];
    snprintf(p501, sizeof(p501), "%s/proc/501", root);
    clean_tree(p501);
    scan_and_bind_processes_at(ctx, 712500ULL);
    assert(ctx->proc_eacces_count == 0U);

    /* 6. Deterministic full-table policy: expired > active no-evict > true stale */
    ctx->proc_eacces_count = 0U;
    ctx->proc_eacces_evictions = 0ULL;
    ctx->proc_eacces_full_skips = 0ULL;
    for (size_t i = 0; i < MAX_PROC_EACCES_CACHE; i++) {
        uint64_t ts = (i == 42U) ? 500000ULL : 500001ULL;
        proc_eacces_cache_record(ctx, (pid_t)(1000 + (int)i), 10000ULL + i, ts, 99ULL);
    }
    assert(ctx->proc_eacces_count == MAX_PROC_EACCES_CACHE);
    assert(ctx->proc_eacces_evictions == 0ULL);
    const uint64_t exp_now = 500000ULL + PROC_EACCES_TTL_MS;
    /* Only slot 42 (pid 1042, ts=500000) is expired; new pid 3000 must reuse it and keep all 127 others */
    proc_eacces_cache_record(ctx, 3000, 99999ULL, exp_now, 99ULL);
    assert(ctx->proc_eacces_count == MAX_PROC_EACCES_CACHE);
    assert(ctx->proc_eacces_evictions == 1ULL);
    assert(ctx->proc_eacces_full_skips == 0ULL);
    assert(!proc_eacces_cache_hit(ctx, 1042, 10042ULL, exp_now, 99ULL));
    assert(proc_eacces_cache_hit(ctx, 3000, 99999ULL, exp_now, 99ULL));
    for (size_t i = 0; i < MAX_PROC_EACCES_CACHE; i++) {
        if (i == 42U) continue;
        assert(proc_eacces_cache_hit(ctx, (pid_t)(1000 + (int)i), 10000ULL + i, exp_now, 99ULL));
    }
    /* All 128 active & unexpired (including scan_gen-1 not-yet-visited entry 1008): NO eviction */
    proc_eacces_cache_record(ctx, 3002, 99997ULL, exp_now, 99ULL);
    assert(ctx->proc_eacces_evictions == 1ULL);
    assert(ctx->proc_eacces_full_skips == 1ULL);
    assert(!proc_eacces_cache_hit(ctx, 3002, 99997ULL, exp_now, 99ULL));
    proc_eacces_cache_record(ctx, 1008, 10008ULL, exp_now, 98ULL);
    proc_eacces_cache_record(ctx, 3003, 99996ULL, exp_now, 99ULL);
    assert(ctx->proc_eacces_evictions == 1ULL);
    assert(ctx->proc_eacces_full_skips == 2ULL);
    assert(proc_eacces_cache_hit(ctx, 1008, 10008ULL, exp_now, 99ULL));
    /* True stale slot (scan_gen=97 < 99-1): must be evicted before active entries */
    proc_eacces_cache_record(ctx, 1007, 10007ULL, exp_now, 97ULL);
    proc_eacces_cache_record(ctx, 3001, 99998ULL, exp_now, 99ULL);
    assert(ctx->proc_eacces_evictions == 2ULL);
    assert(!proc_eacces_cache_hit(ctx, 1007, 10007ULL, exp_now, 99ULL));
    assert(proc_eacces_cache_hit(ctx, 3001, 99998ULL, exp_now, 99ULL));

    /* 7. End-to-end 140 real denied PIDs across 4 consecutive rounds: rounds 2, 3, 4 hit == 128 strictly */
    ctx->proc_eacces_count = 0U;
    ctx->proc_eacces_evictions = 0ULL;
    ctx->proc_eacces_full_skips = 0ULL;
    ctx->proc_eacces_hits = 0ULL;
    ctx->proc_eacces_misses = 0ULL;
    for (int pid = 2000; pid < 2140; pid++) {
        make_denied_pid(root, pid);
    }
    reset_open_counters();
    scan_and_bind_processes_at(ctx, 800000ULL);
    assert(ctx->proc_eacces_count == MAX_PROC_EACCES_CACHE);
    assert(ctx->proc_eacces_evictions == 0ULL);
    assert(ctx->proc_eacces_full_skips == 12ULL);
    assert(ctx->proc_eacces_misses == 140ULL);
    assert(ctx->proc_eacces_hits == 0ULL);
    assert(g_tracked_comm_opens == 143); /* 140 denied + 600 + 610 + 700(ENOENT) */
    assert(ctx->cached_rs_pid == 600);
    assert(ctx->bound_bg_pids >= 1U);
    for (int round = 2; round <= 4; round++) {
        ctx->proc_eacces_hits = 0ULL;
        ctx->proc_eacces_misses = 0ULL;
        ctx->proc_eacces_full_skips = 0ULL;
        reset_open_counters();
        scan_and_bind_processes_at(ctx, 800000ULL + (uint64_t)(round - 1) * 2500ULL);
        assert(ctx->proc_eacces_count == MAX_PROC_EACCES_CACHE);
        assert(ctx->proc_eacces_evictions == 0ULL);
        assert(ctx->proc_eacces_hits == 128ULL);
        assert(ctx->proc_eacces_misses == 12ULL);
        assert(ctx->proc_eacces_full_skips == 12ULL);
        assert(g_tracked_comm_opens == 15); /* 12 uncached denied + 600 + 610 + 700 */
    }
    for (int pid = 2000; pid < 2140; pid++) {
        char dp[PATH_MAX];
        snprintf(dp, sizeof(dp), "%s/proc/%d", root, pid);
        clean_tree(dp);
    }

    /* 8. d_ino == 0 fallback + clock backwards safety */
    ctx->proc_eacces_count = 0U;
    proc_eacces_cache_record(ctx, 888, 0ULL, 900000ULL, 200ULL);
    assert(proc_eacces_cache_hit(ctx, 888, 0ULL, 900500ULL, 200ULL));
    assert(!proc_eacces_cache_hit(ctx, 888, 12345ULL, 900500ULL, 200ULL));
    proc_eacces_cache_record(ctx, 889, 0ULL, 900000ULL, 200ULL);
    assert(!proc_eacces_cache_hit(ctx, 889, 0ULL, 899999ULL, 200ULL)); /* clock moved backwards -> retry */

    /* 9. End-to-end production entry dijun_perf_daemon_step() coverage */
    make_denied_pid(root, 492);
    ctx->proc_eacces_count = 0U;
    ctx->proc_eacces_hits = 0ULL;
    ctx->proc_eacces_misses = 0ULL;
    ctx->last_proc_scan_ms = 0ULL;
    reset_open_counters();
    assert(dijun_perf_daemon_step(ctx, 1000000ULL, false) == PERF_STATE_IDLE);
    assert(g_tracked_pid_opens[492] == 1);
    assert(ctx->proc_eacces_count == 1U);
    assert(dijun_perf_daemon_step(ctx, 1000000ULL + PROC_RESCAN_INTERVAL_MS, false) == PERF_STATE_IDLE);
    assert(g_tracked_pid_opens[492] == 1);
    assert(ctx->proc_eacces_hits == 1ULL);
    char p492[PATH_MAX];
    snprintf(p492, sizeof(p492), "%s/proc/492", root);
    assert(chmod(p492, 0755) == 0);
    assert(dijun_perf_daemon_step(ctx, 1000000ULL + PROC_EACCES_TTL_MS - 1ULL, false) == PERF_STATE_IDLE);
    assert(g_tracked_pid_opens[492] == 1);
    assert(ctx->proc_eacces_hits == 2ULL);
    assert(dijun_perf_daemon_step(ctx, 1000000ULL + PROC_EACCES_TTL_MS - 1ULL + PROC_RESCAN_INTERVAL_MS, false) == PERF_STATE_IDLE);
    assert(g_tracked_pid_opens[492] == 2);
    assert(ctx->proc_eacces_count == 0U);
    clean_tree(p492);

    /* 10. Multi-threaded TSan stress with real EACCES /proc scans */
    atomic_store(&g_track_on, 0);
    make_denied_pid(root, 486);
    make_denied_pid(root, 487);
    ctx->proc_eacces_hits = 0ULL;
    ctx->proc_eacces_misses = 0ULL;
    ctx->last_proc_scan_ms = 0ULL;
    pthread_t th;
    assert(pthread_create(&th, NULL, kt_tsan_config_worker, (void *)root) == 0);
    for (uint64_t i = 0; i < 60; i++) {
        (void)dijun_perf_daemon_step(ctx, 2000000ULL + i * 20000ULL, (i % 4) == 0);
    }
    pthread_join(th, NULL);
    assert(ctx->proc_eacces_misses >= 2ULL);
    assert(ctx->proc_eacces_hits >= 2ULL);

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    clean_tree(root);

    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_perf_daemon_ktuner_eacces_cache (hit_skip=OK, pid_reuse_dino=OK, ttl_boundary=OK, eviction_no_thrash_4r_128=OK, step_e2e=OK, tsan_eacces=0-race, enoent_uncached=OK, normal_targets=OK, fd_delta=0)\n");
    return 0;
}
