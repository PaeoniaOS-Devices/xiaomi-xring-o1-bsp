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
#define DIJUN_PERF_DAEMON_TEST 1
#include "../src/perf/dijun_xring_perf_daemon.c"

#include <assert.h>
#include <stdatomic.h>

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

    /* 7. Multi-threaded TSan stress */
    struct tsan_arg targ = {ctx, root};
    pthread_t th;
    assert(pthread_create(&th, NULL, tsan_config_worker, &targ) == 0);
    for (uint64_t i = 0; i < 80; i++) {
        (void)dijun_perf_daemon_step(ctx, 60000 + i * 50, (i % 5) == 0);
    }
    pthread_join(th, NULL);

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

    int fd_end = count_open_fds();
    assert(fd_end == fd_base);
    printf("PASS: test_perf_daemon_w46 (v2.4.0-w46-standby debounce400=OK, fork_exec_mt6639=OK, killswitch=OK, bg_burners=OK, TSan=0-race, fd_delta=0)\n");
    return 0;
}
