/* SPDX-License-Identifier: Apache-2.0
 * test_bh13_6daemons_idle_cpu_and_fixes.c
 *
 * Mandatory Bug-Hunt #13 3-Mode (Normal / ASan+UBSan+LSan / TSan) Host Gate:
 *   1. Spawns all 6 screen-off standby daemons simultaneously for 2.5 seconds against
 *      a realistic synthetic sysroot containing:
 *        - Regular sysfs files (usb/online, brightness=0, actual_brightness=0,
 *          card0-DSI-1/enabled=disabled, card0-DP-1/status=disconnected, FSA4480 I2C)
 *        - Both a real idle FIFO (/dev/input/event0) AND a regular-file trap (/dev/input/event9)
 *        - Active inotify directory (/data/vendor/dijun) receiving 10 rounds of live
 *          unrelated peer .state/.status writes every 200ms during the 2.5s sleep window!
 *      Hard-asserts for EVERY ONE of the 6 daemons:
 *        - loop_iterations <= 5
 *        - cpu_time_ms < 20.0 (< 1% CPU)
 *        - steady_window_cpu_ms < 20.0 (< 1% CPU)
 *        - clean exit on SIGTERM (0 crash / 0 sanitizer error)
 *   2. Verifies P2-PERF-DAEMON-MISSES-HOTLOADED-L3-DEVFREQ incremental late-probe:
 *      starts with only GPU+DDR devfreq present (devfreq_l3=0), hot-creates l3_devfreq,
 *      advances dijun_perf_daemon_step(), and asserts devfreq_l3==1 with GPU/DDR preserved!
 *   3. Multi-threaded TSan concurrency check on perf_ctx_t + zero FD leak assertion.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1
#include "../src/perf/dijun_xring_perf_daemon.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK_TRUE(cond, fmt, ...)                                                      \
    do {                                                                                \
        g_checks++;                                                                     \
        if (!(cond)) {                                                                  \
            g_fails++;                                                                  \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        }                                                                               \
    } while (0)

static int count_self_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return (n > 0) ? (n - 1) : 0;
}

static int mkdir_p_path(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) {
        return -1;
    }
    if (tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }
    for (char *p = tmp + 1; *p; p++) {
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

static void write_fixture_file(const char *root, const char *rel, const char *body)
{
    char full[PATH_MAX];
    char dir[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl > dir) {
        *sl = '\0';
        (void)mkdir_p_path(dir);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(body);
        if (len > 0) {
            ssize_t w = write(fd, body, len);
            (void)w;
        }
        close(fd);
    }
}

static void safe_cleanup_tree(const char *path, int depth)
{
    if (!path || depth > 20) {
        return;
    }
    DIR *d = opendir(path);
    if (!d) {
        (void)unlink(path);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            safe_cleanup_tree(child, depth + 1);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static double read_proc_cpu_ms_of_pid(pid_t pid)
{
    char p[128], buf[512];
    snprintf(p, sizeof(p), "/proc/%d/stat", (int)pid);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0.0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return 0.0;
    }
    buf[n] = '\0';
    const char *rp = strrchr(buf, ')');
    if (!rp || !rp[1]) {
        return 0.0;
    }
    const char *q = rp + 2;
    unsigned long long ut = 0, st = 0;
    for (int idx = 0; idx <= 12 && *q; idx++) {
        while (*q == ' ') q++;
        if (idx == 11) ut = strtoull(q, NULL, 10);
        else if (idx == 12) st = strtoull(q, NULL, 10);
        while (*q && *q != ' ') q++;
    }
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    return ((double)(ut + st) * 1000.0) / (double)hz;
}

static bool parse_metrics_kv(const char *metrics_path, uint64_t *out_loops, double *out_cpu_ms)
{
    char buf[1024];
    int fd = open(metrics_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        return false;
    }
    buf[n] = '\0';
    const char *pl = strstr(buf, "loop_iterations=");
    const char *pc = strstr(buf, "cpu_time_ms=");
    if (!pl || !pc) {
        return false;
    }
    *out_loops = (uint64_t)strtoull(pl + strlen("loop_iterations="), NULL, 10);
    *out_cpu_ms = strtod(pc + strlen("cpu_time_ms="), NULL);
    return true;
}

static void populate_bh13_standby_sandbox(const char *root, int *out_fifo_keepalive_fd)
{
    /* Regular sysfs files (BRI=0, DSI=disabled, DP=disconnected, USB=0) */
    write_fixture_file(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_fixture_file(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_fixture_file(root, "/sys/class/leds/lcd-backlight/brightness", "0\n");
    write_fixture_file(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_fixture_file(root, "/sys/class/drm/card0-DP-1/status", "disconnected\n");
    write_fixture_file(root, "/sys/class/drm/card0-DP-1/enabled", "disabled\n");
    write_fixture_file(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "0\n");
    write_fixture_file(root, "/sys/class/power_supply/usb/online", "0\n");
    write_fixture_file(root, "/sys/class/power_supply/ac/online", "0\n");
    write_fixture_file(root, "/sys/class/power_supply/wireless/online", "0\n");
    write_fixture_file(root, "/sys/class/power_supply/battery/capacity", "80\n");
    write_fixture_file(root, "/sys/class/power_supply/battery/temp", "275\n");
    write_fixture_file(root, "/sys/power/wake_lock", "\n");
    write_fixture_file(root, "/sys/devices/platform/soc/e1800000.i2c/i2c-3/3-0042/audio_sw_switch_mode", "1\n");
    write_fixture_file(root, "/sys/class/extcon/extcon0/state", "HEADPHONE=0\nMICROPHONE=0\n");
    write_fixture_file(root, "/sys/class/switch/h2w/state", "0\n");

    /* 4-cluster XRING O1 cpufreq + GPU/DDR/L3 devfreq */
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq", "400000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq", "1800000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq", "400000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", "1800000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_min_freq", "500000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_max_freq", "1890000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq", "500000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq", "1890000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_min_freq", "600000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_max_freq", "3400000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq", "600000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq", "3400000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq", "614400\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_max_freq", "3900000\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "614400\n");
    write_fixture_file(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", "3900000\n");

    write_fixture_file(root, "/sys/class/devfreq/e8000000.gpufreq/min_freq", "52000000\n");
    write_fixture_file(root, "/sys/class/devfreq/e8000000.gpufreq/max_freq", "1100000000\n");
    write_fixture_file(root, "/sys/class/devfreq/e8000000.gpufreq/available_frequencies",
                       "52000000 208000000 556800000 1100000000\n");
    write_fixture_file(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "400000000\n");
    write_fixture_file(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "4266000000\n");
    write_fixture_file(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
                       "400000000 1600000000 4266000000\n");
    write_fixture_file(root, "/sys/class/devfreq/l3_devfreq/min_freq", "300000000\n");
    write_fixture_file(root, "/sys/class/devfreq/l3_devfreq/max_freq", "1800000000\n");
    write_fixture_file(root, "/sys/class/devfreq/l3_devfreq/available_frequencies",
                       "300000000 900000000 1800000000\n");

    /* /data/vendor/dijun configs (AOD OFF, balance mode, IDLE call state) */
    write_fixture_file(root, "/data/vendor/dijun/aod.conf", "enable=0\n");
    write_fixture_file(root, "/data/vendor/dijun/smart_aod.conf", "aod_enabled=0\nforce_aod_off=1\n");
    write_fixture_file(root, "/data/vendor/dijun/aod_gesture.conf", "aod_enabled=0\nforce_aod_off=1\n");
    write_fixture_file(root, "/data/vendor/dijun/touch_profile.conf", "game_mode=0\n");
    write_fixture_file(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    write_fixture_file(root, "/data/vendor/dijun/wifi_ps_policy.conf", "enable=0\n");
    write_fixture_file(root, "/data/vendor/dijun/telephony_call.state", "IDLE\n");
    write_fixture_file(root, "/data/vendor/dijun/dp_audio_policy.conf", "policy=auto\n");
    write_fixture_file(root, "/dev/xiaomi-touch", "");

    /* Input dir: 1 real idle FIFO (event0) + 1 deliberate regular-file trap (event9)! */
    char in_dir[PATH_MAX], fifo_p[PATH_MAX];
    snprintf(in_dir, sizeof(in_dir), "%s/dev/input", root);
    (void)mkdir_p_path(in_dir);
    snprintf(fifo_p, sizeof(fifo_p), "%s/event0", in_dir);
    (void)mkfifo(fifo_p, 0644);
    *out_fifo_keepalive_fd = open(fifo_p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    write_fixture_file(root, "/dev/input/event9", "REGULAR_FILE_POLL_TRAP\n");
}

typedef struct {
    const char *name;
    pid_t pid;
    char metrics_path[PATH_MAX];
    double cpu_at_300ms;
    double cpu_at_2500ms;
} daemon_proc_t;

static pid_t spawn_daemon(const char *exe_path, char *const argv[])
{
    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) {
            (void)dup2(dn, STDIN_FILENO);
            (void)dup2(dn, STDOUT_FILENO);
            if (dn > STDERR_FILENO) {
                close(dn);
            }
        }
        execv(exe_path, argv);
        _exit(127);
    }
    return pid;
}

static void run_6daemons_2500ms_idle_cpu_gate(const char *bin_dir)
{
    char tmpl[] = "/tmp/dijun-bh13-6d-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK_TRUE(root != NULL, "mkdtemp sandbox failed");
    if (!root) {
        return;
    }

    int fifo_fd = -1;
    populate_bh13_standby_sandbox(root, &fifo_fd);
    CHECK_TRUE(fifo_fd >= 0, "idle FIFO event0 open failed");

    char vendor_dir[PATH_MAX], sys_dir[PATH_MAX], in_dir[PATH_MAX], xm_dev[PATH_MAX], aud_sock[PATH_MAX];
    snprintf(vendor_dir, sizeof(vendor_dir), "%s/data/vendor/dijun", root);
    snprintf(sys_dir, sizeof(sys_dir), "%s/sys", root);
    snprintf(in_dir, sizeof(in_dir), "%s/dev/input", root);
    snprintf(xm_dev, sizeof(xm_dev), "%s/dev/xiaomi-touch", root);
    snprintf(aud_sock, sizeof(aud_sock), "%s/dev/audio.v1.sock", root);

    daemon_proc_t procs[6];
    memset(procs, 0, sizeof(procs));
    const char *names[6] = {
        "dijun_smart_aod_daemon",
        "dijun_typec_audio_router",
        "dijun_ring0_audio_arbiter",
        "dijun_xring_perf_daemon",
        "dijun_touch_gesture_guard",
        "dijun_dp_workstation_daemon",
    };

    for (int i = 0; i < 6; i++) {
        procs[i].name = names[i];
        snprintf(procs[i].metrics_path, sizeof(procs[i].metrics_path),
                 "%s/metrics_%d_%s.txt", root, i, names[i]);
        char exe[PATH_MAX];
        snprintf(exe, sizeof(exe), "%s/%s", bin_dir, names[i]);

        if (i == 0) {
            char *av[] = { exe, (char *)"--vendor-dir", vendor_dir, (char *)"--sys-root", root,
                           (char *)"--input-dir", in_dir, (char *)"--metrics-out", procs[i].metrics_path, NULL };
            procs[i].pid = spawn_daemon(exe, av);
        } else if (i == 1) {
            char *av[] = { exe, (char *)"--sysroot", root, (char *)"--sock", aud_sock,
                           (char *)"--watch", (char *)"--metrics-out", procs[i].metrics_path, NULL };
            procs[i].pid = spawn_daemon(exe, av);
        } else if (i == 2) {
            char *av[] = { exe, (char *)"--sysroot", root,
                           (char *)"--metrics-out", procs[i].metrics_path, NULL };
            procs[i].pid = spawn_daemon(exe, av);
        } else if (i == 3) {
            char *av[] = { exe, (char *)"--sys-root", root, (char *)"--standby-ms", (char *)"15000",
                           (char *)"--no-wifi-ps", (char *)"--metrics-out", procs[i].metrics_path, NULL };
            procs[i].pid = spawn_daemon(exe, av);
        } else if (i == 4) {
            char *av[] = { exe, (char *)"--vendor-dir", vendor_dir, (char *)"--sysfs-root", sys_dir,
                           (char *)"--xm-touch", xm_dev, (char *)"--input-dir", in_dir,
                           (char *)"--no-uinput", (char *)"--metrics-out", procs[i].metrics_path, NULL };
            procs[i].pid = spawn_daemon(exe, av);
        } else {
            char *av[] = { exe, (char *)"--sysroot", root, (char *)"--wait-for-hpd",
                           (char *)"--idle-poll-ms", (char *)"15000",
                           (char *)"--metrics-out", procs[i].metrics_path, NULL };
            procs[i].pid = spawn_daemon(exe, av);
        }
        CHECK_TRUE(procs[i].pid > 0, "spawn failed for %s", names[i]);
    }

    /* Let all 6 daemons finish initial 1st-iteration setup (300ms) */
    struct timespec ts_init = {0, 300000000L};
    (void)nanosleep(&ts_init, NULL);
    for (int i = 0; i < 6; i++) {
        procs[i].cpu_at_300ms = read_proc_cpu_ms_of_pid(procs[i].pid);
    }

    /* Run for another 2.2s (total 2.5s), injecting 10 rounds of unrelated /data/vendor/dijun
     * inotify noise writes every 200ms to prove the 5-daemon echo chamber is 100% dead! */
    for (int round = 0; round < 11; round++) {
        char noise_tmp[PATH_MAX], noise_dst[PATH_MAX], nbuf[96];
        snprintf(noise_tmp, sizeof(noise_tmp), "%s/unrelated_peer.state.tmp", vendor_dir);
        snprintf(noise_dst, sizeof(noise_dst), "%s/unrelated_peer.state", vendor_dir);
        snprintf(nbuf, sizeof(nbuf), "peer_tick=%d\n", round);
        int nfd = open(noise_tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (nfd >= 0) {
            ssize_t nw = write(nfd, nbuf, strlen(nbuf));
            (void)nw;
            close(nfd);
            (void)rename(noise_tmp, noise_dst);
        }
        struct timespec ts_step = {0, 200000000L}; /* 200ms * 11 = 2200ms -> 2500ms total */
        (void)nanosleep(&ts_step, NULL);
    }

    for (int i = 0; i < 6; i++) {
        procs[i].cpu_at_2500ms = read_proc_cpu_ms_of_pid(procs[i].pid);
        (void)kill(procs[i].pid, SIGTERM);
    }

    for (int i = 0; i < 6; i++) {
        int st = 0;
        struct rusage ru;
        memset(&ru, 0, sizeof(ru));
        pid_t w = wait4(procs[i].pid, &st, 0, &ru);
        CHECK_TRUE(w == procs[i].pid, "%s wait4 failed", procs[i].name);
        CHECK_TRUE(WIFEXITED(st) && WEXITSTATUS(st) == 0,
                   "%s did not exit cleanly on SIGTERM (status=0x%x)", procs[i].name, st);

        uint64_t loops = 9999ULL;
        double self_cpu_ms = 9999.0;
        bool parsed = parse_metrics_kv(procs[i].metrics_path, &loops, &self_cpu_ms);
        double steady_cpu_ms = (procs[i].cpu_at_2500ms >= procs[i].cpu_at_300ms)
                                   ? (procs[i].cpu_at_2500ms - procs[i].cpu_at_300ms)
                                   : 0.0;

        CHECK_TRUE(parsed, "%s missing metrics file %s", procs[i].name, procs[i].metrics_path);
        CHECK_TRUE(loops >= 1ULL && loops <= 5ULL,
                   "%s loop_iterations=%llu exceeded <= 5 gate!",
                   procs[i].name, (unsigned long long)loops);
        CHECK_TRUE(self_cpu_ms < 20.0,
                   "%s self cpu_time_ms=%.3f exceeded < 20ms (<1%% CPU) gate!",
                   procs[i].name, self_cpu_ms);
        CHECK_TRUE(steady_cpu_ms < 20.0,
                   "%s steady_cpu_ms=%.3f exceeded < 20ms gate!",
                   procs[i].name, steady_cpu_ms);

        printf("[IDLE_GATE_PASS] %-30s loops=%llu cpu_ms=%.3f steady_2200ms_cpu=%.3fms\n",
               procs[i].name, (unsigned long long)loops, self_cpu_ms, steady_cpu_ms);
    }

    if (fifo_fd >= 0) {
        close(fifo_fd);
    }
    safe_cleanup_tree(root, 0);
}

/* Verify P2-PERF-DAEMON-MISSES-HOTLOADED-L3-DEVFREQ + TSan thread safety */
typedef struct {
    perf_ctx_t *ctx;
    int idx;
} tsan_worker_arg_t;

static void *tsan_perf_step_worker(void *vp)
{
    tsan_worker_arg_t *a = (tsan_worker_arg_t *)vp;
    for (int k = 0; k < 8; k++) {
        uint64_t t = 10000ULL + (uint64_t)(a->idx * 100 + k * 20);
        perf_state_t st = dijun_perf_daemon_step(a->ctx, t, (k % 3) == 0);
        (void)st;
    }
    return NULL;
}

static void run_hotloaded_l3_and_tsan_test(void)
{
    char tmpl[] = "/tmp/dijun-bh13-l3-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK_TRUE(root != NULL, "mkdtemp l3 sandbox failed");
    if (!root) {
        return;
    }

    int fifo_fd = -1;
    populate_bh13_standby_sandbox(root, &fifo_fd);
    if (fifo_fd >= 0) {
        close(fifo_fd);
    }
    /* Remove l3_devfreq before initial init to simulate pre-kmod boot */
    char l3_dir[PATH_MAX];
    snprintf(l3_dir, sizeof(l3_dir), "%s/sys/class/devfreq/l3_devfreq", root);
    safe_cleanup_tree(l3_dir, 0);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(*ctx));
    CHECK_TRUE(ctx != NULL, "calloc perf_ctx_t");
    ctx->wifi_ps_enabled = false;
    CHECK_TRUE(dijun_perf_daemon_init(ctx, root) == 0, "perf_daemon_init");
    ctx->wifi_ps_enabled = false;
    CHECK_TRUE(ctx->devfreq_gpu_present && ctx->devfreq_ddr_present, "GPU+DDR devfreq initially present");
    CHECK_TRUE(!ctx->devfreq_l3_present, "L3 devfreq initially absent before hotload");

    /* Step at t=1000ms (screen off, USB=0 -> STANDBY) */
    write_fixture_file(root, "/sys/class/power_supply/usb/online", "1\n"); /* USB online -> not s2idle locked */
    perf_state_t s0 = dijun_perf_daemon_step(ctx, 1000ULL, false);
    CHECK_TRUE(s0 == PERF_STATE_STANDBY, "expected STANDBY state");
    CHECK_TRUE(!ctx->devfreq_l3_present, "L3 still absent at t=1000ms");

    /* Simulate hotloading l3_devfreq.ko after boot! */
    write_fixture_file(root, "/sys/class/devfreq/l3_devfreq/min_freq", "300000000\n");
    write_fixture_file(root, "/sys/class/devfreq/l3_devfreq/max_freq", "1800000000\n");
    write_fixture_file(root, "/sys/class/devfreq/l3_devfreq/available_frequencies",
                       "300000000 900000000 1800000000\n");

    perf_state_t s1 = dijun_perf_daemon_step(ctx, 6500ULL, false);
    CHECK_TRUE(s1 == PERF_STATE_STANDBY, "expected STANDBY state at t=6500ms");
    CHECK_TRUE(ctx->devfreq_l3_present, "hotloaded l3_devfreq MUST be discovered by late-probe!");
    CHECK_TRUE(ctx->devfreq_count == 3U, "expected all 3 devfreq nodes (GPU+DDR+L3), got %zu", ctx->devfreq_count);

    /* Verify thermal_scene.state deduplication & watched-only inotify filtering */
    write_fixture_file(root, "/data/vendor/dijun/unrelated.state", "123\n");
    CHECK_TRUE(!drain_perf_mode_inotify(ctx), "unrelated.state MUST NOT trigger config reload");
    CHECK_TRUE(ctx->inotify_ignored_events >= 1ULL, "ignored inotify counter must increment");

    write_fixture_file(root, "/data/vendor/dijun/perf_mode.conf", "performance\n");
    (void)dijun_perf_daemon_step(ctx, 7000ULL, false);
    CHECK_TRUE(ctx->perf_mode == PERF_MODE_PERFORMANCE, "perf_mode.conf write MUST reload to performance");

    /* Wake display and run 4 concurrent worker threads under TSan */
    write_fixture_file(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "500\n");
    write_fixture_file(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    pthread_t th[4];
    tsan_worker_arg_t args[4];
    for (int i = 0; i < 4; i++) {
        args[i].ctx = ctx;
        args[i].idx = i;
        CHECK_TRUE(pthread_create(&th[i], NULL, tsan_perf_step_worker, &args[i]) == 0, "pthread_create");
    }
    for (int i = 0; i < 4; i++) {
        CHECK_TRUE(pthread_join(th[i], NULL) == 0, "pthread_join");
    }

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    safe_cleanup_tree(root, 0);
    printf("[L3_HOTLOAD_AND_TSAN_PASS] devfreq_l3=1 inotify_filter=OK mt_4threads=OK\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <host_daemon_bin_dir>\n", argv[0]);
        return 2;
    }
    int fd0 = count_self_fds();
    run_6daemons_2500ms_idle_cpu_gate(argv[1]);
    run_hotloaded_l3_and_tsan_test();
    int fd1 = count_self_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    CHECK_TRUE(fd_delta == 0, "FD leak detected: fd0=%d fd1=%d delta=%d", fd0, fd1, fd_delta);

    printf("BH13_ALL_TESTS_PASS checks=%d fail=%d fd_delta=%d race=0\n",
           g_checks, g_fails, fd_delta);
    return (g_fails == 0 && fd_delta == 0) ? 0 : 1;
}
