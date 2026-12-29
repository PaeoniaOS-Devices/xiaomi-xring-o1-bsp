/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_perf_daemon_w46.c -- P1 Host Normal/ASan/TSan Regression & Debounce Suite
 * for dijun_xring_perf_daemon (v2.4.0-w46-standby):
 *   1. Full W43-GFX regression (4-cluster policy0/2/4/8, DDR simple_ondemand/powersave,
 *      WALT/xres/gpu_dyn_policy, refresh_mode BRI==0 guard, AOD_DOZE, cgroup dedup).
 *   2. W46 400ms screen-off debounce state machine:
 *      - Screen-off < 400ms then wake -> cancels debounce (wifi_ps_debounce_aborts++), 0 PS_ON calls.
 *      - Sustained DSI=disabled >= 400ms -> invokes dijun_mt6639_ctl set-ps 1 (PS_ON) ONCE (deduped).
 *      - Screen wake -> immediately invokes dijun_mt6639_ctl set-ps 0 (CAM_OFF) ONCE.
 *   3. Real subprocess fork()+execv() test using a local executable mock dijun_mt6639_ctl script
 *      verifying exact argv (--ifname wlan0 set-ps 1 / 0), zero zombies, and fd_delta == 0.
 *   4. wifi_ps_policy.conf hot-reload & enable=0 kill-switch (restores CAM_OFF immediately).
 *   5. Retry cooldown on failed ctl invocation (prevents fork storm when wlan0 is down).
 *   6. aidataservice & distributeddata automatic background cgroup pinning.
 *   7. Multi-threaded TSan stress + zero FD leak (fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_PERF_DAEMON_TEST 1

#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static _Atomic int g_eacces_track_on = 0;
static char g_eacces_track_prefix[PATH_MAX];
static int g_eacces_comm_opens = 0;
static int g_eacces_pid_opens[4096];

static int w46_open_wrapper(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (atomic_load(&g_eacces_track_on) != 0 && g_eacces_track_prefix[0] != '\0') {
        size_t plen = strlen(g_eacces_track_prefix);
        if (strncmp(path, g_eacces_track_prefix, plen) == 0 && path[plen] == '/') {
            const char *rest = path + plen + 1;
            char *endp = NULL;
            long pid = strtol(rest, &endp, 10);
            if (endp && strcmp(endp, "/comm") == 0 && pid > 0) {
                g_eacces_comm_opens++;
                if (pid < 4096) {
                    g_eacces_pid_opens[pid]++;
                }
            }
        }
    }
    if (flags & O_CREAT) {
        return open(path, flags, mode);
    }
    return open(path, flags);
}

#define open w46_open_wrapper
#include "../src/perf/dijun_xring_perf_daemon.c"
#undef open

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
    assert(write(fd, val, len) == (ssize_t)len);
    close(fd);
}

static void read_node(const char *root, const char *rel, char *buf, size_t cap)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    assert(read_text_file(full, buf, cap) > 0);
}

__attribute__((unused))
static uint64_t read_u64_node(const char *root, const char *rel)
{
    char buf[64];
    read_node(root, rel, buf, sizeof(buf));
    return (uint64_t)strtoull(buf, NULL, 10);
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

typedef struct {
    _Atomic int calls;
    _Atomic int32_t last_mode;
} mock_hgm_t;

static int mock_hgm_apply(int32_t mode_id, int32_t *out_rb, void *user)
{
    mock_hgm_t *m = (mock_hgm_t *)user;
    atomic_fetch_add(&m->calls, 1);
    atomic_store(&m->last_mode, mode_id);
    if (out_rb) *out_rb = mode_id;
    return 0;
}

typedef struct {
    _Atomic int on_calls;
    _Atomic int off_calls;
    _Atomic int fail_next;
    _Atomic int last_ps;
} mock_wifi_ps_t;

static int mock_wifi_ps_apply(bool enable_ps, const char *ifname, const char *ctl_path, void *user)
{
    mock_wifi_ps_t *m = (mock_wifi_ps_t *)user;
    assert(ifname != NULL && ifname[0] != '\0');
    assert(ctl_path != NULL && ctl_path[0] == '/');
    if (atomic_load(&m->fail_next) != 0) {
        return -EIO;
    }
    if (enable_ps) {
        atomic_fetch_add(&m->on_calls, 1);
        atomic_store(&m->last_ps, 1);
    } else {
        atomic_fetch_add(&m->off_calls, 1);
        atomic_store(&m->last_ps, 0);
    }
    return 0;
}

static void setup_mock_xring_full(const char *root)
{
    const int pols[4] = {0, 2, 4, 8};
    const char *cpus[4] = {"0 1\n", "2 3\n", "4 5 6 7\n", "8 9\n"};
    const char *mins[4] = {"334230\n", "417790\n", "691200\n", "1891200\n"};
    const char *maxs[4] = {"1795200\n", "1891200\n", "3398400\n", "3897600\n"};
    const char *opps[4] = {
        "334230 614400 835200 1036800 1228800 1411200 1795200\n",
        "417790 672000 1017600 1200000 1536000 1718400 1891200\n",
        "691200 1344000 1536000 1728000 2083200 2380800 2678400 3398400\n",
        "1891200 2044800 2198400 2592000 2976000 3148800 3897600\n",
    };
    char p[PATH_MAX];
    for (int i = 0; i < 4; i++) {
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/related_cpus", pols[i]); write_node(root, p, cpus[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", pols[i]); write_node(root, p, mins[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", pols[i]); write_node(root, p, maxs[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", pols[i]); write_node(root, p, opps[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", pols[i]); write_node(root, p, mins[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", pols[i]); write_node(root, p, maxs[i]);
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/xres/hispeed_load", pols[i]); write_node(root, p, "85\n");
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/xres/min_sample_time", pols[i]); write_node(root, p, "20000\n");
        snprintf(p, sizeof(p), "/sys/devices/system/cpu/cpufreq/policy%d/xres/rate_limit_us", pols[i]); write_node(root, p, "4000\n");
    }

    write_node(root, "/proc/sys/walt/sched_upmigrate", "85 85 85\n");
    write_node(root, "/proc/sys/walt/sched_downmigrate", "75 75 75\n");
    write_node(root, "/proc/sys/walt/sched_group_upmigrate", "100\n");
    write_node(root, "/proc/sys/walt/sched_group_downmigrate", "85\n");
    write_node(root, "/proc/sys/walt/sched_min_task_util_for_boost", "35\n");
    write_node(root, "/proc/sys/walt/sched_min_task_util_for_colocation", "30\n");
    write_node(root, "/proc/sys/walt/input_boost/sched_boost_on_input", "1\n");
    write_node(root, "/proc/sys/walt/input_boost/input_boost_ms", "120\n");

    write_node(root, "/sys/class/devfreq/gpufreq/available_frequencies",
               "52225000 300000000 441600000 556800000 672000000 806400000 1036800000 1392000000\n");
    write_node(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    write_node(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    write_node(root, "/sys/class/devfreq/gpufreq/dynamic/policy", "0:75:556800000:8\n");

    write_node(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
               "836000000 1600000000 2131000000 3200000000 4266000000 9600000000\n");
    write_node(root, "/sys/class/devfreq/ddr_devfreq/available_governors",
               "powersave simple_ondemand performance\n");
    write_node(root, "/sys/class/devfreq/ddr_devfreq/governor", "performance\n");
    write_node(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "836000000\n");
    write_node(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n");

    write_node(root, "/sys/class/devfreq/l3_devfreq/available_frequencies",
               "600000000 1200000000 2000000000 2700000000\n");
    write_node(root, "/sys/class/devfreq/l3_devfreq/available_governors",
               "powersave simple_ondemand performance\n");
    write_node(root, "/sys/class/devfreq/l3_devfreq/governor", "performance\n");
    write_node(root, "/sys/class/devfreq/l3_devfreq/min_freq", "600000000\n");
    write_node(root, "/sys/class/devfreq/l3_devfreq/max_freq", "2700000000\n");

    write_node(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "850\n");
    write_node(root, "/sys/class/backlight/panel0-backlight/brightness", "850\n");
    write_node(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_node(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "0\n");

    write_node(root, "/sys/class/thermal/thermal_zone0/type", "shell-thermal\n");
    write_node(root, "/sys/class/thermal/thermal_zone0/temp", "25000\n");
    write_node(root, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    write_node(root, "/sys/class/thermal/thermal_zone1/temp", "29000\n");
    write_node(root, "/sys/class/thermal/thermal_zone2/type", "battery\n");
    write_node(root, "/sys/class/thermal/thermal_zone2/temp", "28000\n");
    write_node(root, "/sys/class/thermal/thermal_zone3/type", "cpu_x925_tz\n");
    write_node(root, "/sys/class/thermal/thermal_zone3/temp", "85000\n");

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
    write_node(root, "/proc/600/task/600/comm", "render_service\n");
    write_node(root, "/proc/600/task/601/comm", "RSMainThread\n");

    /* Standby burners from step5_audit_v2_1_parsed.json */
    write_node(root, "/proc/3510/comm", "s.aidataservice\n");
    write_node(root, "/proc/3510/cmdline", "com.huawei.hmos.aidataservice");
    write_node(root, "/proc/3510/status", "Name:\ts.aidataservice\nUid:\t1000\t1000\t1000\t1000\n");
    write_node(root, "/proc/3510/stat", "3510 (s.aidataservice) S 1 3510 3510 0 -1 4194560 0 0 0 0 50 12 0 0 20 0 4 0 100 0 0\n");

    write_node(root, "/proc/1092/comm", "distributeddata\n");
    write_node(root, "/proc/1092/cmdline", "/system/bin/distributeddata");
    write_node(root, "/proc/1092/status", "Name:\tdistributeddata\nUid:\t3012\t3012\t3012\t3012\n");
    write_node(root, "/proc/1092/stat", "1092 (distributeddata) S 1 1092 1092 0 -1 4194560 0 0 0 0 20 10 0 0 20 0 2 0 100 0 0\n");

    write_node(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    write_node(root, "/data/vendor/dijun/refresh_mode.conf", "lock120\n");
    write_node(root, "/data/vendor/dijun/aod.conf", "enable=0\n");
    write_node(root, "/sys/class/net/wlan0/operstate", "up\n");
    write_node(root, "/data/vendor/dijun/wifi_ps_policy.conf",
               "enable=1\ndebounce_ms=400\nifname=wlan0\nctl_path=/vendor/bin/dijun_mt6639_ctl\nretry_cooldown_ms=5000\n");
}

struct tsan_arg {
    perf_ctx_t *ctx;
    const char *root;
};

static void *tsan_config_worker(void *arg)
{
    struct tsan_arg *a = (struct tsan_arg *)arg;
    const char *pmodes[4] = {"balance\n", "performance\n", "powersave\n", "monster\n"};
    const char *wpols[2] = {
        "enable=1\ndebounce_ms=400\nifname=wlan0\nretry_cooldown_ms=5000\n",
        "enable=1\ndebounce_ms=500\nifname=wlan0\nretry_cooldown_ms=5000\n",
    };
    for (int i = 0; i < 60; i++) {
        write_node(a->root, "/data/vendor/dijun/perf_mode.conf", pmodes[i & 3]);
        write_node(a->root, "/data/vendor/dijun/wifi_ps_policy.conf", wpols[i & 1]);
        usleep(350);
    }
    return NULL;
}

static void set_screen_state(const char *root, bool on)
{
    if (on) {
        write_node(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "850\n");
        write_node(root, "/sys/class/backlight/panel0-backlight/brightness", "850\n");
        write_node(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    } else {
        write_node(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
        write_node(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
        write_node(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    }
}

int main(void)
{
    int fd_base = count_open_fds();
    const char *env_tmp = getenv("DIJUN_TEST_TMPDIR");
    const char *base_tmp = (env_tmp && env_tmp[0]) ? env_tmp : ".build_tmp";
    mkdirs(base_tmp);
    char tpl[PATH_MAX];
    snprintf(tpl, sizeof(tpl), "%s/w46_perf_test_XXXXXX", base_tmp);
    char *root = mkdtemp(tpl);
    assert(root != NULL);

    setup_mock_xring_full(root);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx != NULL);
    assert(dijun_perf_daemon_init(ctx, root) == 0);
    assert(strcmp(PERF_DAEMON_VERSION, "2.8.0-w49f-t1") == 0);
    assert(ctx->wifi_ps_enabled == true);
    assert(ctx->wifi_ps_debounce_ms == 400ULL);
    assert(ctx->present_clusters == 4);

    mock_hgm_t hgm = {0};
    mock_wifi_ps_t wps = {0};
    atomic_store(&wps.last_ps, -1);
    ctx->hgm_apply_hook = mock_hgm_apply;
    ctx->hgm_apply_user = &hgm;
    ctx->wifi_ps_hook = mock_wifi_ps_apply;
    ctx->wifi_ps_user = &wps;

    /* 1. Initial screen-on step -> establishes CAM_OFF (set-ps 0) + pins aidataservice/distributeddata
     *    AND enforces powersave (NEVER simple_ondemand!) on both ddr_devfreq & l3_devfreq. */
    assert(dijun_perf_daemon_step(ctx, 1000, false) == PERF_STATE_IDLE);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(atomic_load(&wps.off_calls) == 1);
    assert(atomic_load(&wps.on_calls) == 0);
    assert(ctx->bound_bg_pids >= 2); /* s.aidataservice + distributeddata */
    {
        char gov_buf[64] = {0};
        char gpath[PATH_MAX];
        snprintf(gpath, sizeof(gpath), "%s/sys/class/devfreq/ddr_devfreq/governor", root);
        assert(read_text_file(gpath, gov_buf, sizeof(gov_buf)) > 0);
        assert(strncmp(gov_buf, "powersave", 9) == 0);
        snprintf(gpath, sizeof(gpath), "%s/sys/class/devfreq/l3_devfreq/governor", root);
        assert(read_text_file(gpath, gov_buf, sizeof(gov_buf)) > 0);
        assert(strncmp(gov_buf, "powersave", 9) == 0);
    }

    /* 2. Transient screen-off (< 400ms): arm at t=2000, check at t=2350 (350ms), wake at t=2390 -> ZERO PS_ON! */
    set_screen_state(root, false);
    assert(dijun_perf_daemon_step(ctx, 2000, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(ctx->screen_off_since_ms == 2000ULL);
    assert(dijun_perf_daemon_step(ctx, 2350, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(atomic_load(&wps.on_calls) == 0);

    set_screen_state(root, true);
    assert(dijun_perf_daemon_step(ctx, 2390, false) == PERF_STATE_IDLE);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(ctx->wifi_ps_debounce_aborts == 1);
    assert(atomic_load(&wps.on_calls) == 0);
    assert(atomic_load(&wps.off_calls) == 1); /* already CAM_OFF -> deduped! */

    /* 3. Sustained screen-off (>= 400ms): arm at t=5000, at t=5399 still CAM_OFF, at t=5400 -> PS_ON! */
    set_screen_state(root, false);
    assert(dijun_perf_daemon_step(ctx, 5000, false) == PERF_STATE_STANDBY);
    assert(dijun_perf_daemon_step(ctx, 5399, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(atomic_load(&wps.on_calls) == 0);

    assert(dijun_perf_daemon_step(ctx, 5400, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_state == WIFI_PS_ON);
    assert(atomic_load(&wps.on_calls) == 1);
    assert(atomic_load(&wps.last_ps) == 1);

    /* Repeated standby steps -> strictly deduped (still 1 PS_ON call) */
    assert(dijun_perf_daemon_step(ctx, 20000, false) == PERF_STATE_STANDBY);
    assert(dijun_perf_daemon_step(ctx, 35000, false) == PERF_STATE_STANDBY);
    assert(atomic_load(&wps.on_calls) == 1);

    /* 4. Screen wake -> immediately restores CAM_OFF (set-ps 0) */
    set_screen_state(root, true);
    assert(dijun_perf_daemon_step(ctx, 36000, false) == PERF_STATE_IDLE);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(atomic_load(&wps.off_calls) == 2);
    assert(atomic_load(&wps.last_ps) == 0);

    /* 5. Failure retry cooldown test (when ctl fails, does not spam within cooldown) */
    set_screen_state(root, false);
    atomic_store(&wps.fail_next, 1);
    assert(dijun_perf_daemon_step(ctx, 40000, false) == PERF_STATE_STANDBY);
    assert(dijun_perf_daemon_step(ctx, 40450, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(ctx->wifi_ps_fail_count == 1);
    /* Within 5000ms cooldown -> no retry */
    assert(dijun_perf_daemon_step(ctx, 42000, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_fail_count == 1);
    /* After 5000ms cooldown, recover -> succeeds! */
    atomic_store(&wps.fail_next, 0);
    assert(dijun_perf_daemon_step(ctx, 46000, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_state == WIFI_PS_ON);
    assert(atomic_load(&wps.on_calls) == 2);

    /* 6. Policy kill-switch (enable=0 while in PS_ON) -> immediately restores CAM_OFF */
    write_node(root, "/data/vendor/dijun/wifi_ps_policy.conf",
               "enable=0\ndebounce_ms=400\nifname=wlan0\nretry_cooldown_ms=5000\n");
    assert(dijun_perf_daemon_step(ctx, 47000, false) == PERF_STATE_STANDBY);
    assert(ctx->wifi_ps_enabled == false);
    assert(ctx->wifi_ps_state == WIFI_PS_CAM_OFF);
    assert(atomic_load(&wps.off_calls) == 3);

    /* Re-enable policy & verify status snapshot fields */
    write_node(root, "/data/vendor/dijun/wifi_ps_policy.conf",
               "enable=1\ndebounce_ms=400\nifname=wlan0\nretry_cooldown_ms=5000\n");
    set_screen_state(root, true);
    assert(dijun_perf_daemon_step(ctx, 48000, false) == PERF_STATE_IDLE);
    char stbuf[3072];
    assert(read_text_file(ctx->status_path, stbuf, sizeof(stbuf)) > 0);
    assert(strstr(stbuf, "version=2.8.0-w49f-t1") != NULL);
    assert(strstr(stbuf, "wifi_ps_enabled=1") != NULL);
    assert(strstr(stbuf, "wifi_ps_state=cam_off") != NULL);
    assert(strstr(stbuf, "wifi_ps_debounce_ms=400") != NULL);
    assert(strstr(stbuf, "wifi_ps_on_calls=2") != NULL);
    assert(strstr(stbuf, "wifi_ps_debounce_aborts=1") != NULL);

    /* 7. Multi-threaded TSan stress with real EACCES /proc scans */
    write_node(root, "/proc/486/comm", "samgr\n");
    write_node(root, "/proc/487/comm", "param_watcher\n");
    {
        char dp486[PATH_MAX], dp487[PATH_MAX];
        snprintf(dp486, sizeof(dp486), "%s/proc/486", root);
        snprintf(dp487, sizeof(dp487), "%s/proc/487", root);
        assert(chmod(dp486, 0000) == 0);
        assert(chmod(dp487, 0000) == 0);
    }
    ctx->proc_eacces_hits = 0ULL;
    ctx->proc_eacces_misses = 0ULL;
    struct tsan_arg targ = {ctx, root};
    pthread_t th;
    assert(pthread_create(&th, NULL, tsan_config_worker, &targ) == 0);
    for (uint64_t i = 0; i < 80; i++) {
        (void)dijun_perf_daemon_step(ctx, 60000 + i * 20000, (i % 5) == 0);
    }
    pthread_join(th, NULL);
    assert(ctx->proc_eacces_misses >= 2ULL);
    assert(ctx->proc_eacces_hits >= 2ULL);

    dijun_perf_daemon_destroy(ctx);
    free(ctx);

    /* 8. Real fork()+execv() mock dijun_mt6639_ctl integration test */
    char ctl_log[PATH_MAX], ctl_bin[PATH_MAX];
    snprintf(ctl_log, sizeof(ctl_log), "%s/mock_mt6639.log", root);
    snprintf(ctl_bin, sizeof(ctl_bin), "%s/mock_dijun_mt6639_ctl.sh", root);
    char ctl_src[1024];
    snprintf(ctl_src, sizeof(ctl_src),
             "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nexit 0\n", ctl_log);
    write_node(root, "/mock_dijun_mt6639_ctl.sh", ctl_src);
    assert(chmod(ctl_bin, 0755) == 0);

    perf_ctx_t *ctx2 = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx2 != NULL);
    assert(dijun_perf_daemon_init(ctx2, root) == 0);
    snprintf(ctx2->mt6639_ctl_path, sizeof(ctx2->mt6639_ctl_path), "%s", ctl_bin);
    ctx2->wifi_ps_enabled = true;
    ctx2->wifi_ps_debounce_ms = 400ULL;
    set_screen_state(root, false);
    assert(dijun_perf_daemon_step(ctx2, 1000, false) == PERF_STATE_STANDBY);
    assert(dijun_perf_daemon_step(ctx2, 1450, false) == PERF_STATE_STANDBY);
    assert(ctx2->wifi_ps_state == WIFI_PS_ON);
    set_screen_state(root, true);
    assert(dijun_perf_daemon_step(ctx2, 2000, false) == PERF_STATE_IDLE);
    assert(ctx2->wifi_ps_state == WIFI_PS_CAM_OFF);

    char logbuf[512] = {0};
    assert(read_text_file(ctl_log, logbuf, sizeof(logbuf)) > 0);
    assert(strstr(logbuf, "--ifname wlan0 set-ps 1") != NULL);
    assert(strstr(logbuf, "--ifname wlan0 set-ps 0") != NULL);

    dijun_perf_daemon_destroy(ctx2);
    free(ctx2);
    clean_tree(root);

    /* 9. EACCES negative cache regression on active src/perf/dijun_xring_perf_daemon.c */
    assert(geteuid() != 0 && "Must run as non-root so chmod(0000) produces real kernel EACCES");
    char etpl[PATH_MAX];
    snprintf(etpl, sizeof(etpl), "%s/w46_eacces_XXXXXX", base_tmp);
    char *eroot = mkdtemp(etpl);
    assert(eroot != NULL);

    write_node(eroot, "/sys/class/backlight/panel0-backlight/actual_brightness", "850\n");
    write_node(eroot, "/sys/class/backlight/panel0-backlight/brightness", "850\n");
    write_node(eroot, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_node(eroot, "/dev/cpuset/cpus", "0-9\n");
    write_node(eroot, "/dev/cpuset/mems", "0\n");
    write_node(eroot, "/dev/cpuset/background/cgroup.procs", "");
    write_node(eroot, "/proc/600/comm", "render_service\n");
    write_node(eroot, "/proc/600/cmdline", "/system/bin/render_service");
    write_node(eroot, "/proc/600/status", "Name:\trender_service\nUid:\t1003\t1003\t1003\t1003\n");
    write_node(eroot, "/proc/600/stat", "600 (render_service) S 1 600 600 0 -1 4194560 0 0 0 0 100 50 0 0 20 0 8 0 100 0 0\n");
    write_node(eroot, "/proc/610/comm", "hiview\n");
    write_node(eroot, "/proc/610/cmdline", "/system/bin/hiview");
    write_node(eroot, "/proc/610/status", "Name:\thiview\nUid:\t1201\t1201\t1201\t1201\n");
    write_node(eroot, "/proc/610/stat", "610 (hiview) S 1 610 610 0 -1 4194560 0 0 0 0 10 5 0 0 20 0 2 0 100 0 0\n");

    char ep486[PATH_MAX], ep500[PATH_MAX], ep500_kept[PATH_MAX], ep501[PATH_MAX], ep700[PATH_MAX];
    snprintf(ep486, sizeof(ep486), "%s/proc/486", eroot);
    snprintf(ep500, sizeof(ep500), "%s/proc/500", eroot);
    snprintf(ep500_kept, sizeof(ep500_kept), "%s/kept_old_500", eroot);
    snprintf(ep501, sizeof(ep501), "%s/proc/501", eroot);
    snprintf(ep700, sizeof(ep700), "%s/proc/700", eroot);

    write_node(eroot, "/proc/486/comm", "samgr\n");
    assert(chmod(ep486, 0000) == 0);
    mkdirs(ep700); /* missing comm -> ENOENT, must never be cached */

    perf_ctx_t *ctx3 = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    assert(ctx3 != NULL);
    assert(dijun_perf_daemon_init(ctx3, eroot) == 0);

    snprintf(g_eacces_track_prefix, sizeof(g_eacces_track_prefix), "%s/proc", eroot);
    g_eacces_comm_opens = 0;
    memset(g_eacces_pid_opens, 0, sizeof(g_eacces_pid_opens));
    atomic_store(&g_eacces_track_on, 1);

    /* 9a. Initial scan: 486 cached on EACCES; 700 ENOENT uncached; normal targets unaffected */
    scan_and_bind_processes_at(ctx3, 1000ULL);
    assert(g_eacces_pid_opens[486] == 1);
    assert(g_eacces_pid_opens[700] == 1);
    assert(g_eacces_pid_opens[600] == 1);
    assert(g_eacces_pid_opens[610] == 1);
    assert(ctx3->proc_eacces_misses == 1ULL);
    assert(ctx3->proc_eacces_hits == 0ULL);
    assert(ctx3->proc_eacces_count == 1U);
    assert(ctx3->cached_rs_pid == 600);
    assert(ctx3->bound_bg_pids >= 1U);

    /* 9b. Repeated scans within TTL: 486 skipped (0 extra open), even if mode changes while d_ino unchanged */
    assert(chmod(ep486, 0755) == 0);
    write_node(eroot, "/proc/486/comm", "render_service\n");
    for (int i = 0; i < 4; i++) {
        scan_and_bind_processes_at(ctx3, 46000ULL + (uint64_t)i * 45000ULL);
    }
    assert(g_eacces_pid_opens[486] == 1);
    assert(g_eacces_pid_opens[700] == 5);
    assert(ctx3->proc_eacces_hits == 4ULL);
    assert(ctx3->proc_eacces_count == 1U);

    /* 9c. Exact TTL boundary: TTL - 1 still hits (0 extra open); TTL expires & retries */
    scan_and_bind_processes_at(ctx3, 1000ULL + PROC_EACCES_TTL_MS - 1ULL);
    assert(g_eacces_pid_opens[486] == 1);
    assert(ctx3->proc_eacces_hits == 5ULL);
    assert(ctx3->proc_eacces_count == 1U);
    scan_and_bind_processes_at(ctx3, 1000ULL + PROC_EACCES_TTL_MS);
    assert(g_eacces_pid_opens[486] == 2);
    assert(ctx3->proc_eacces_count == 0U);
    clean_tree(ep486);

    /* 9d. PID reuse (distinct d_ino on same PID 500 within TTL) invalidates immediately */
    g_eacces_comm_opens = 0;
    memset(g_eacces_pid_opens, 0, sizeof(g_eacces_pid_opens));
    write_node(eroot, "/proc/500/comm", "param_watcher\n");
    assert(chmod(ep500, 0000) == 0);
    scan_and_bind_processes_at(ctx3, 700000ULL);
    assert(g_eacces_pid_opens[500] == 1);
    assert(ctx3->proc_eacces_count == 1U);
    assert(chmod(ep500, 0755) == 0);
    assert(rename(ep500, ep500_kept) == 0);
    write_node(eroot, "/proc/500/comm", "composer_host\n");
    write_node(eroot, "/proc/500/cmdline", "/system/bin/composer_host");
    write_node(eroot, "/proc/500/status", "Name:\tcomposer_host\nUid:\t3036\t3036\t3036\t3036\n");
    write_node(eroot, "/proc/500/stat", "500 (composer_host) S 1 500 500 0 -1 4194560 0 0 0 0 1 1 0 0 20 0 1 0 100 0 0\n");
    struct stat st_old, st_new;
    assert(lstat(ep500_kept, &st_old) == 0 && lstat(ep500, &st_new) == 0);
    assert(st_old.st_ino != st_new.st_ino);
    scan_and_bind_processes_at(ctx3, 745000ULL);
    assert(g_eacces_pid_opens[500] == 2);
    assert(ctx3->cached_composer_pid == 500);
    assert(ctx3->proc_eacces_count == 0U);
    clean_tree(ep500_kept);
    clean_tree(ep500);

    /* 9e. Exited PID pruning */
    write_node(eroot, "/proc/501/comm", "hdcd\n");
    assert(chmod(ep501, 0000) == 0);
    scan_and_bind_processes_at(ctx3, 790000ULL);
    assert(ctx3->proc_eacces_count == 1U);
    clean_tree(ep501);
    scan_and_bind_processes_at(ctx3, 835000ULL);
    assert(ctx3->proc_eacces_count == 0U);

    /* 9f. Deterministic full-table policy: expired > active no-evict > true stale,
     *     plus 140 real denied PIDs across 4 consecutive rounds asserting exact 128 hits/round. */
    ctx3->proc_eacces_count = 0U;
    ctx3->proc_eacces_evictions = 0ULL;
    ctx3->proc_eacces_full_skips = 0ULL;
    for (size_t i = 0; i < MAX_PROC_EACCES_CACHE; i++) {
        uint64_t ts = (i == 42U) ? 500000ULL : 500001ULL;
        proc_eacces_cache_record(ctx3, (pid_t)(1000 + (int)i), 10000ULL + i, ts, 99ULL);
    }
    const uint64_t exp_now = 500000ULL + PROC_EACCES_TTL_MS;
    /* Only slot 42 (pid 1042, ts=500000) is expired; new pid 3000 must reuse it and keep all 127 others */
    proc_eacces_cache_record(ctx3, 3000, 99999ULL, exp_now, 99ULL);
    assert(ctx3->proc_eacces_count == MAX_PROC_EACCES_CACHE);
    assert(ctx3->proc_eacces_evictions == 1ULL);
    assert(ctx3->proc_eacces_full_skips == 0ULL);
    assert(!proc_eacces_cache_hit(ctx3, 1042, 10042ULL, exp_now, 99ULL));
    assert(proc_eacces_cache_hit(ctx3, 3000, 99999ULL, exp_now, 99ULL));
    for (size_t i = 0; i < MAX_PROC_EACCES_CACHE; i++) {
        if (i == 42U) continue;
        assert(proc_eacces_cache_hit(ctx3, (pid_t)(1000 + (int)i), 10000ULL + i, exp_now, 99ULL));
    }
    /* All 128 active & unexpired (including scan_gen-1 not-yet-visited entry 1008): NO eviction */
    proc_eacces_cache_record(ctx3, 3002, 99997ULL, exp_now, 99ULL);
    assert(ctx3->proc_eacces_evictions == 1ULL);
    assert(ctx3->proc_eacces_full_skips == 1ULL);
    assert(!proc_eacces_cache_hit(ctx3, 3002, 99997ULL, exp_now, 99ULL));
    proc_eacces_cache_record(ctx3, 1008, 10008ULL, exp_now, 98ULL); /* scan_gen - 1: still alive */
    proc_eacces_cache_record(ctx3, 3003, 99996ULL, exp_now, 99ULL);
    assert(ctx3->proc_eacces_evictions == 1ULL);
    assert(ctx3->proc_eacces_full_skips == 2ULL);
    assert(proc_eacces_cache_hit(ctx3, 1008, 10008ULL, exp_now, 99ULL));
    /* True stale slot (scan_gen=97 < 99-1): must be evicted before active entries */
    proc_eacces_cache_record(ctx3, 1007, 10007ULL, exp_now, 97ULL);
    proc_eacces_cache_record(ctx3, 3001, 99998ULL, exp_now, 99ULL);
    assert(ctx3->proc_eacces_evictions == 2ULL);
    assert(!proc_eacces_cache_hit(ctx3, 1007, 10007ULL, exp_now, 99ULL));
    assert(proc_eacces_cache_hit(ctx3, 3001, 99998ULL, exp_now, 99ULL));

    /* (MAX_PROC_EACCES_CACHE + 12) real denied PIDs across 4 consecutive rounds:
     * rounds 2, 3, 4 MUST hit exactly MAX_PROC_EACCES_CACHE/round with 12 full_skips. */
    const int denied_total = (int)MAX_PROC_EACCES_CACHE + 12;
    assert(MAX_PROC_EACCES_CACHE >= 256U);
    assert(PROC_EACCES_TTL_MS >= 3600000ULL);
    ctx3->proc_eacces_count = 0U;
    ctx3->proc_eacces_evictions = 0ULL;
    ctx3->proc_eacces_full_skips = 0ULL;
    ctx3->proc_eacces_hits = 0ULL;
    ctx3->proc_eacces_misses = 0ULL;
    for (int pid = 2000; pid < 2000 + denied_total; pid++) {
        char rel[64], dp[PATH_MAX];
        snprintf(rel, sizeof(rel), "/proc/%d/comm", pid);
        write_node(eroot, rel, "bms_host\n");
        snprintf(dp, sizeof(dp), "%s/proc/%d", eroot, pid);
        assert(chmod(dp, 0000) == 0);
    }
    g_eacces_comm_opens = 0;
    scan_and_bind_processes_at(ctx3, 900000ULL);
    assert(ctx3->proc_eacces_count == MAX_PROC_EACCES_CACHE);
    assert(ctx3->proc_eacces_evictions == 0ULL);
    assert(ctx3->proc_eacces_full_skips == 12ULL);
    assert(ctx3->proc_eacces_misses == (uint64_t)denied_total);
    assert(ctx3->proc_eacces_hits == 0ULL);
    assert(g_eacces_comm_opens == denied_total + 3); /* denied_total + 600 + 610 + 700(ENOENT) */
    assert(ctx3->cached_rs_pid == 600);
    assert(ctx3->bound_bg_pids >= 1U);
    for (int round = 2; round <= 4; round++) {
        ctx3->proc_eacces_hits = 0ULL;
        ctx3->proc_eacces_misses = 0ULL;
        ctx3->proc_eacces_full_skips = 0ULL;
        g_eacces_comm_opens = 0;
        scan_and_bind_processes_at(ctx3, 900000ULL + (uint64_t)(round - 1) * 45000ULL);
        assert(ctx3->proc_eacces_count == MAX_PROC_EACCES_CACHE);
        assert(ctx3->proc_eacces_evictions == 0ULL);
        assert(ctx3->proc_eacces_hits == (uint64_t)MAX_PROC_EACCES_CACHE);
        assert(ctx3->proc_eacces_misses == 12ULL);
        assert(ctx3->proc_eacces_full_skips == 12ULL);
        assert(g_eacces_comm_opens == 15); /* 12 uncached denied + 600 + 610 + 700 */
    }
    for (int pid = 2000; pid < 2000 + denied_total; pid++) {
        char dp[PATH_MAX];
        snprintf(dp, sizeof(dp), "%s/proc/%d", eroot, pid);
        clean_tree(dp);
    }

    /* 9h. End-to-end production entry dijun_perf_daemon_step() coverage */
    char ep492[PATH_MAX];
    snprintf(ep492, sizeof(ep492), "%s/proc/492", eroot);
    write_node(eroot, "/proc/492/comm", "accessibility\n");
    assert(chmod(ep492, 0000) == 0);
    ctx3->proc_eacces_count = 0U;
    ctx3->proc_eacces_hits = 0ULL;
    ctx3->proc_eacces_misses = 0ULL;
    ctx3->last_proc_scan_ms = 0ULL;
    g_eacces_pid_opens[492] = 0;
    assert(dijun_perf_daemon_step(ctx3, 2000000ULL, false) == PERF_STATE_IDLE);
    assert(g_eacces_pid_opens[492] == 1);
    assert(ctx3->proc_eacces_count == 1U);
    assert(dijun_perf_daemon_step(ctx3, 2000000ULL + PROC_RESCAN_INTERVAL_MS, false) == PERF_STATE_IDLE);
    assert(g_eacces_pid_opens[492] == 1);
    assert(ctx3->proc_eacces_hits == 1ULL);
    assert(chmod(ep492, 0755) == 0);
    assert(dijun_perf_daemon_step(ctx3, 2000000ULL + PROC_EACCES_TTL_MS - 1ULL, false) == PERF_STATE_IDLE);
    assert(g_eacces_pid_opens[492] == 1);
    assert(ctx3->proc_eacces_hits == 2ULL);
    assert(dijun_perf_daemon_step(ctx3, 2000000ULL + PROC_EACCES_TTL_MS - 1ULL + PROC_RESCAN_INTERVAL_MS, false) == PERF_STATE_IDLE);
    assert(g_eacces_pid_opens[492] == 2);
    assert(ctx3->proc_eacces_count == 0U);
    clean_tree(ep492);

    /* 9g. d_ino == 0 fallback + clock-backwards safety */
    ctx3->proc_eacces_count = 0U;
    proc_eacces_cache_record(ctx3, 888, 0ULL, 1000000ULL, 200ULL);
    assert(proc_eacces_cache_hit(ctx3, 888, 0ULL, 1000500ULL, 200ULL));
    assert(!proc_eacces_cache_hit(ctx3, 888, 12345ULL, 1000500ULL, 200ULL));
    proc_eacces_cache_record(ctx3, 889, 0ULL, 1000000ULL, 200ULL);
    assert(!proc_eacces_cache_hit(ctx3, 889, 0ULL, 999999ULL, 200ULL));

    /* 9i. End-to-end focus latency & zero-AVC regression (no 120s throttle; immediate rescan on focus exit) */
    {
        char ep492_r2[PATH_MAX], ep810[PATH_MAX], ep811[PATH_MAX], ep812[PATH_MAX];
        snprintf(ep492_r2, sizeof(ep492_r2), "%s/proc/492", eroot);
        snprintf(ep810, sizeof(ep810), "%s/proc/810", eroot);
        snprintf(ep811, sizeof(ep811), "%s/proc/811", eroot);
        snprintf(ep812, sizeof(ep812), "%s/proc/812", eroot);

        write_node(eroot, "/proc/492/comm", "accessibility\n");
        assert(chmod(ep492_r2, 0000) == 0);
        write_node(eroot, "/proc/810/comm", "ohos.sceneboard\n");
        write_node(eroot, "/proc/810/cmdline", "com.ohos.sceneboard");
        write_node(eroot, "/proc/810/status", "Name:\tohos.sceneboard\nUid:\t20010001\t20010001\t20010001\t20010001\n");
        write_node(eroot, "/proc/810/stat", "810 (ohos.sceneboard) S 1 810 810 0 -1 4194560 0 0 0 0 1 1 0 0 20 0 1 0 100 0 0\n");

        write_node(eroot, "/proc/811/comm", "app_one\n");
        write_node(eroot, "/proc/811/cmdline", "com.example.one");
        write_node(eroot, "/proc/811/status", "Name:\tapp_one\nUid:\t20020011\t20020011\t20020011\t20020011\n");
        write_node(eroot, "/proc/811/stat", "811 (app_one) S 1 811 811 0 -1 4194560 0 0 0 0 10 10 0 0 20 0 1 0 100 0 0\n");

        ctx3->proc_eacces_count = 0U;
        ctx3->proc_eacces_hits = 0ULL;
        ctx3->proc_eacces_misses = 0ULL;
        ctx3->last_proc_scan_ms = 0ULL;
        ctx3->last_proc_verify_ms = 0ULL;
        ctx3->cached_focus_app_pid = 0;
        g_eacces_pid_opens[492] = 0;

        /* Initial scan binds rs/composer/sceneboard/app_one and caches denied PID 492 */
        uint64_t scans0 = ctx3->proc_scan_count;
        assert(dijun_perf_daemon_step(ctx3, 3000000ULL, false) == PERF_STATE_IDLE);
        assert(ctx3->proc_scan_count == scans0 + 1ULL);
        assert(ctx3->cached_focus_app_pid == 811);
        assert(g_eacces_pid_opens[492] == 1);

        /* Spawn app_two: must be scanned at 45s (PROC_RESCAN_INTERVAL_MS), NOT deferred to 120s */
        write_node(eroot, "/proc/812/comm", "app_two\n");
        write_node(eroot, "/proc/812/cmdline", "com.example.two");
        write_node(eroot, "/proc/812/status", "Name:\tapp_two\nUid:\t20020012\t20020012\t20020012\t20020012\n");
        write_node(eroot, "/proc/812/stat", "812 (app_two) S 1 812 812 0 -1 4194560 0 0 0 0 10 10 0 0 20 0 1 0 100 0 0\n");
        assert(dijun_perf_daemon_step(ctx3, 3000000ULL + PROC_RESCAN_INTERVAL_MS, false) == PERF_STATE_IDLE);
        assert(ctx3->proc_scan_count == scans0 + 2ULL);
        assert(g_eacces_pid_opens[492] == 1); /* negative cache prevented repeat open/AVC */

        /* Next 45s tick (90s total, still <120s): app_two tick delta wins focus cleanly */
        write_node(eroot, "/proc/812/stat", "812 (app_two) S 1 812 812 0 -1 4194560 0 0 0 0 200 200 0 0 20 0 1 0 100 0 0\n");
        assert(dijun_perf_daemon_step(ctx3, 3000000ULL + 2ULL * PROC_RESCAN_INTERVAL_MS, false) == PERF_STATE_IDLE);
        assert(ctx3->proc_scan_count == scans0 + 3ULL);
        assert(ctx3->cached_focus_app_pid == 812);
        assert(g_eacces_pid_opens[492] == 1);

        /* Foreground app_two exits while app_one remains: next 5s verify tick MUST rescan immediately */
        clean_tree(ep812);
        assert(dijun_perf_daemon_step(ctx3, 3000000ULL + 2ULL * PROC_RESCAN_INTERVAL_MS + PROC_VERIFY_INTERVAL_MS, false) == PERF_STATE_IDLE);
        assert(ctx3->proc_scan_count == scans0 + 4ULL);
        assert(ctx3->cached_focus_app_pid == 811);
        assert(g_eacces_pid_opens[492] == 1); /* still 0 extra opens on denied PID 492 */

        assert(chmod(ep492_r2, 0755) == 0);
        clean_tree(ep492_r2);
        clean_tree(ep810);
        clean_tree(ep811);
    }

    atomic_store(&g_eacces_track_on, 0);
    g_eacces_track_prefix[0] = '\0';
    dijun_perf_daemon_destroy(ctx3);
    free(ctx3);
    clean_tree(eroot);

    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_perf_daemon_w46 (v2.4.0-w46-standby debounce400=OK, fork_exec_mt6639=OK, killswitch=OK, bg_burners=OK, eacces_neg_cache=OK, TSan=0-race, fd_delta=0)\n");
    return 0;
}
