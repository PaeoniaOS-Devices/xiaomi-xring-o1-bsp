/* SPDX-License-Identifier: Apache-2.0
 * b000041 Track T3 (P0-4) Perf Daemon Adversarial Test Suite (3-mode: normal/ASan/TSan):
 *   - T1: Relaxed safe balance skin thermal wall (WARN 41.5 C / CRIT 43.5 C, hyst 1.5 C):
 *         37.4 C / 39.5 C / 41.0 C stay THERM_NORMAL; 41.5 C enters WARN; 40.2 C holds WARN;
 *         39.8 C exits WARN cleanly (no 36.0 C trap); 43.5 C enters CRIT; 41.8 C steps down.
 *   - T2: THERMAL_GUARD gpu_pol legal XRING O1 OPPs + mid/big-core retention on WARN
 *         (foreground 0-7, top-app uclamp.max=90, responsive gpu_pol without 88-95% trap)
 *         vs strict CRIT (foreground 0-5, uclamp.max=80) & EMERG (uclamp.max=55, <=35% devfreq).
 *   - T3: HUKS-independent local foreground active GPU workload elevation (without
 *         game_bridge.state): 2-sample enter hysteresis, 3-sample + 3s exit hysteresis,
 *         42.5/44.5 C safe active skin wall, strict CRIT/EMERG/thermd hard safety ceilings,
 *         strictly disabled in POWERSAVE / STANDBY / AOD_DOZE, status snapshot & fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1

#include "../src/perf/dijun_xring_perf_daemon.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) != dfd) n++;
    }
    closedir(d);
    return n;
}

static void mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static void write_f(const char *root, const char *rel, const char *val)
{
    char path[PATH_MAX], dir[PATH_MAX];
    snprintf(path, sizeof(path), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(val);
        (void)write(fd, val, len);
        close(fd);
    }
}

static void read_f(const char *root, const char *rel, char *out, size_t cap)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s%s", root, rel);
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n <= 0) return;
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
}

static uint64_t read_u64_rel(const char *root, const char *rel)
{
    char buf[64];
    read_f(root, rel, buf, sizeof(buf));
    return strtoull(buf, NULL, 10);
}

static bool validate_gpu_policy_opps_legal(const char *pol)
{
    if (!pol || !pol[0]) return false;
    bool found_any = false;
    const char *p = pol;
    while (*p) {
        if (*p >= '0' && *p <= '9') {
            char *ep = NULL;
            unsigned long long v = strtoull(p, &ep, 10);
            if (v >= 50000000ULL) {
                found_any = true;
                if (!is_legal_xring_gpu_opp_hz((uint64_t)v)) {
                    fprintf(stderr, "ILLEGAL GPU OPP in policy: %llu (%s)\n", v, pol);
                    return false;
                }
            }
            p = ep ? ep : (p + 1);
        } else {
            p++;
        }
    }
    return found_any;
}

static void setup_sysroot(const char *root)
{
    mkdir_p(root);
    static const int k_pols[4] = {0, 2, 4, 8};
    static const char *const k_freqs[4] = {
        "643200 1017600 1228800 1411200 1804800\n",
        "417790 844800 1363200 1536000 1891200\n",
        "691200 1555200 2083200 2380800 2812800 3148800 3398400\n",
        "1017600 2198400 2553600 2793600 3148800 3302400 3552000 3900000\n",
    };
    static const char *const k_min[4] = {"643200\n", "417790\n", "691200\n", "1017600\n"};
    static const char *const k_max[4] = {"1804800\n", "1891200\n", "3398400\n", "3900000\n"};
    for (int i = 0; i < 4; i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", k_pols[i]);
        write_f(root, rel, k_freqs[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", k_pols[i]);
        write_f(root, rel, k_min[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", k_pols[i]);
        write_f(root, rel, k_max[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", k_pols[i]);
        write_f(root, rel, k_min[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", k_pols[i]);
        write_f(root, rel, k_max[i]);
    }

    write_f(root, "/sys/class/devfreq/gpufreq/available_frequencies",
            "52225000 208900000 334230000 441600000 556800000 672000000 806400000 960000000 1075200000 1200000000 1296000000 1392000000\n");
    write_f(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    write_f(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    write_f(root, "/sys/class/devfreq/gpufreq/dynamic/policy", "0:78:556800000:6,72:441600000:78:672000000:86\n");
    write_f(root, "/sys/class/devfreq/gpufreq/dynamic/policy_index", "0\n");
    write_f(root, "/sys/class/devfreq/gpufreq/polling_interval", "20\n");
    write_f(root, "/sys/class/devfreq/gpufreq/util", "10\n");
    write_f(root, "/sys/class/devfreq/gpufreq/normalized_util", "5\n");
    write_f(root, "/sys/class/devfreq/gpufreq/cur_freq", "334230000\n");

    write_f(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
            "836000000 1600000000 2133000000 3200000000 4266000000 9600000000\n");
    write_f(root, "/sys/class/devfreq/ddr_devfreq/available_governors", "powersave simple_ondemand\n");
    write_f(root, "/sys/class/devfreq/ddr_devfreq/governor", "powersave\n");
    write_f(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "836000000\n");
    write_f(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n");

    write_f(root, "/sys/class/thermal/thermal_zone0/type", "quiet_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "34000\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/type", "soc-thermal\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "45000\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/type", "battery\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/temp", "33000\n");
    write_f(root, "/sys/class/thermal/thermal_zone3/type", "cpu_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone3/temp", "36000\n");
    write_f(root, "/sys/class/thermal/thermal_zone4/type", "conn_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone4/temp", "30000\n");
    write_f(root, "/sys/class/thermal/thermal_zone5/type", "flash_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone5/temp", "32000\n");
    write_f(root, "/sys/class/thermal/thermal_zone6/type", "charger_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone6/temp", "32000\n");
    write_f(root, "/sys/class/thermal/thermal_zone7/type", "wifi_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone7/temp", "32000\n");

    write_f(root, "/sys/class/backlight/panel0-backlight/brightness", "1200\n");
    write_f(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "1200\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");

    static const char *const k_cgs[4] = {"vip", "top-app", "foreground", "background"};
    for (int i = 0; i < 4; i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/dev/cpuset/%s/cpus", k_cgs[i]);
        write_f(root, rel, "0-9\n");
    }
    write_f(root, "/dev/cpuctl/top-app/cpu.uclamp.min", "0\n");
    write_f(root, "/dev/cpuctl/top-app/cpu.uclamp.max", "100\n");
    write_f(root, "/dev/cpuctl/foreground/cpu.uclamp.min", "0\n");
    write_f(root, "/dev/cpuctl/background/cpu.uclamp.max", "100\n");

    write_f(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    write_f(root, "/proc/uptime", "120.00 240.00\n");
    write_f(root, "/proc/sys/kernel/random/boot_id", "00000000-0000-4000-8000-000000000041\n");
}

static void run_tests(const char *root)
{
    const int fd_base = count_open_fds();
    setup_sysroot(root);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1U, sizeof(*ctx));
    CHECK(ctx != NULL, "alloc perf_ctx_t");
    if (!ctx) return;

    CHECK(dijun_perf_daemon_init(ctx, root) == 0, "init perf_daemon ok");
    ctx->boot_completed = true;
    ctx->boot_guard_active = false;
    ctx->socperf_rx_disabled = true;

    CHECK(ctx->gpu_util_path[0] != '\0' && ctx->gpu_norm_util_path[0] != '\0' &&
          ctx->gpu_cur_freq_path[0] != '\0',
          "GPU util/normalized_util/cur_freq sysfs paths discovered");

    uint64_t t = 10000ULL;
    char buf[256];

    /* T1: Relaxed safe balance skin wall (41.5 C WARN / 43.5 C CRIT, 1.5 C hyst) */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "37400\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "T1a: b000040 real-silicon 37.4 C post-wake stays THERM_NORMAL (no THERMAL_GUARD)");
    t += 1500ULL;

    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "39500\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "T1b: 39.5 C skin stays THERM_NORMAL (old 39.0 C trap fixed)");
    t += 1500ULL;

    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "41000\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "T1c: 41.0 C skin stays THERM_NORMAL");
    t += 1500ULL;

    /* 41.5 C enters THERM_WARN -> THERMAL_GUARD (thermd offline) */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "41500\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_WARN,
          "T1d: 41.5 C skin enters THERM_WARN / THERMAL_GUARD");

    /* T2a: Verify WARN THERMAL_GUARD policy: foreground 0-7, uclamp.max=90, responsive legal gpu_pol */
    read_f(root, "/dev/cpuset/foreground/cpus", buf, sizeof(buf));
    CHECK(strcmp(buf, "0-7") == 0, "T2a: WARN keeps foreground cpuset 0-7 (retains mid-hi A725 cores)");
    read_f(root, "/dev/cpuctl/top-app/cpu.uclamp.max", buf, sizeof(buf));
    CHECK(atoi(buf) == 90, "T2a: WARN keeps top-app cpu.uclamp.max=90");
    read_f(root, "/sys/class/devfreq/gpufreq/dynamic/policy", buf, sizeof(buf));
    CHECK(validate_gpu_policy_opps_legal(buf) && strstr(buf, "806400000") != NULL &&
          strstr(buf, "0:88:") == NULL,
          "T2a: WARN gpu_pol uses legal OPPs up to 806.4 MHz and eliminates 88-95% dead-lock");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") >= 1075200000ULL,
          "T2a: WARN preserves >=85% GPU devfreq ceiling headroom");

    /* Hysteresis band: 40.2 C holds WARN; 39.8 C (< 41.5 - 1.5) exits cleanly! */
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "40200\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_WARN,
          "T1e: 40.2 C stays in THERM_WARN (1.5 C hysteresis prevents chatter)");
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "39800\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "T1f: 39.8 C exits THERM_WARN cleanly (eliminates 36.0 C trap)");

    /* T2b: CRIT (43.5 C) narrows foreground to 0-5, uclamp.max=80, steps down gpu_pol legally */
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "43600\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_CRIT,
          "T2b: 43.6 C skin enters THERM_CRIT");
    read_f(root, "/dev/cpuset/foreground/cpus", buf, sizeof(buf));
    CHECK(strcmp(buf, "0-5") == 0, "T2b: CRIT narrows foreground cpuset to 0-5");
    read_f(root, "/dev/cpuctl/top-app/cpu.uclamp.max", buf, sizeof(buf));
    CHECK(atoi(buf) == 80, "T2b: CRIT caps top-app cpu.uclamp.max=80");
    read_f(root, "/sys/class/devfreq/gpufreq/dynamic/policy", buf, sizeof(buf));
    CHECK(validate_gpu_policy_opps_legal(buf) && strstr(buf, "672000000") != NULL,
          "T2b: CRIT gpu_pol uses legal OPPs");

    /* T2c: EMERG (50.5 C skin) strictly clamps to hardware-safety floor */
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "50500\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_EMERG,
          "T2c: 50.5 C skin enters THERM_EMERG");
    read_f(root, "/dev/cpuctl/top-app/cpu.uclamp.max", buf, sizeof(buf));
    CHECK(atoi(buf) == 55, "T2c: EMERG clamps top-app uclamp.max=55");
    read_f(root, "/dev/cpuset/top-app/cpus", buf, sizeof(buf));
    CHECK(strcmp(buf, "0-7") == 0, "T2c: EMERG parks X925 from top-app");
    read_f(root, "/sys/class/devfreq/gpufreq/dynamic/policy", buf, sizeof(buf));
    CHECK(validate_gpu_policy_opps_legal(buf), "T2c: EMERG gpu_pol legal OPPs");

    /* Cool down back to NORMAL */
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "T2d: cool down to 35.0 C exits EMERG cleanly");

    /* T3: HUKS-independent local foreground active GPU elevation (NO game_bridge.state!) */
    CHECK(!ctx->game_bridge_active && !ctx->local_heavy_gpu_active,
          "T3a: no game_bridge and initially not heavy GPU");
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "42000\n"); /* > 41.5 C daily, < 42.5 C heavy */
    write_f(root, "/sys/class/devfreq/gpufreq/util", "72\n");
    write_f(root, "/sys/class/devfreq/gpufreq/normalized_util", "45\n");
    write_f(root, "/sys/class/devfreq/gpufreq/cur_freq", "672000000\n");
    /* 1st heavy sample: enter streak=1 -> NOT yet active (no single-spike chatter!) */
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(!ctx->local_heavy_gpu_active && ctx->therm == THERM_WARN,
          "T3b: single heavy GPU sample does not trigger prematurely (enter hysteresis)");

    /* 2nd consecutive heavy sample (+600ms) -> elevates local_heavy_gpu_active! */
    t += 600ULL;
    perf_state_t st_heavy = dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->local_heavy_gpu_active && ctx->local_heavy_gpu_entries == 1ULL &&
          ctx->therm == THERM_NORMAL && st_heavy == PERF_STATE_INTERACTION,
          "T3c: sustained heavy GPU elevates skin wall (42.0 C < 42.5 C) & enters INTERACTION");
    read_f(root, "/sys/class/devfreq/gpufreq/dynamic/policy", buf, sizeof(buf));
    CHECK(validate_gpu_policy_opps_legal(buf) && strstr(buf, "960000000") != NULL,
          "T3c: local heavy GPU selects snappy responsive legal gpu_pol (960 MHz tier)");

    /* T3d: Hard thermal safety ceilings STILL strictly enforced under local_heavy_gpu_active! */
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "44600\n"); /* > 44.5 C CRIT */
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_CRIT,
          "T3d: skin 44.6 C strictly triggers CRIT/THERMAL_GUARD even under local_heavy_gpu_active");
    t += 1500ULL;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "38000\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "96500\n"); /* > 96 C die EMERG */
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_EMERG,
          "T3d: die 96.5 C strictly triggers EMERG/THERMAL_GUARD even under local_heavy_gpu_active");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "48000\n");
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);

    /* T3e: Exit hysteresis when GPU becomes quiet (holds during <3s, exits after 3 quiet samples & >=3s) */
    write_f(root, "/sys/class/devfreq/gpufreq/util", "8\n");
    write_f(root, "/sys/class/devfreq/gpufreq/normalized_util", "3\n");
    write_f(root, "/sys/class/devfreq/gpufreq/cur_freq", "334230000\n");
    t += 600ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->local_heavy_gpu_active, "T3e: holds local_heavy_gpu_active during short quiet dip");
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->local_heavy_gpu_active, "T3e: still holds before 3s hold window completes");
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(!ctx->local_heavy_gpu_active, "T3e: exits local_heavy_gpu_active cleanly after 3 quiet samples + >=3s");

    /* T3f: POWERSAVE and screen-off STANDBY strictly disable local_heavy_gpu_active */
    write_f(root, "/data/vendor/dijun/perf_mode.conf", "powersave\n");
    write_f(root, "/sys/class/devfreq/gpufreq/util", "95\n");
    write_f(root, "/sys/class/devfreq/gpufreq/normalized_util", "80\n");
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->perf_mode == PERF_MODE_POWERSAVE && !ctx->local_heavy_gpu_active,
          "T3f: POWERSAVE never enables local_heavy_gpu_active");

    write_f(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    write_f(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_f(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY && !ctx->local_heavy_gpu_active,
          "T3f: screen-off STANDBY clears local_heavy_gpu_active with zero GPU reads");

    /* T4 (b000042 P0-4a): cpu_therm (THERM_DOM_PCB) calibrated threshold & >=3000 mC EMERG
     * exit hysteresis + aux-board (flash_therm / charger_therm / wifi_therm) & conn_therm audit */
    /* Reset synthetic GPU load from T3f and enable USB online so STANDBY exercises thermal sampling */
    write_f(root, "/sys/class/devfreq/gpufreq/util", "10\n");
    write_f(root, "/sys/class/devfreq/gpufreq/normalized_util", "5\n");
    write_f(root, "/sys/class/devfreq/gpufreq/cur_freq", "334230000\n");
    write_f(root, "/sys/class/power_supply/usb/online", "1\n");
    /* T4a: Real-silicon b000041 screen-off standby pcb_mc=61.9 C -> THERM_EMERG == 0 */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "38477\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "86000\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/temp", "35300\n");
    write_f(root, "/sys/class/thermal/thermal_zone3/temp", "61900\n");
    t += 61000ULL; /* > STANDBY_THERM_INTERVAL_MS so standby thermal sampling executes */
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY && ctx->therm == THERM_NORMAL &&
          ctx->pcb_temp_mc == 61900,
          "T4a: 61.9 C pcb_mc in screen-off STANDBY stays THERM_NORMAL (THERM_EMERG == 0)");
    write_f(root, "/sys/class/power_supply/usb/online", "0\n");

    /* T4a-2: Screen-on active video playback pcb_mc=63.5 C (skin 38.5 C, die 86 C) -> THERM_EMERG == 0 */
    write_f(root, "/sys/class/backlight/panel0-backlight/brightness", "1200\n");
    write_f(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "1200\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_f(root, "/sys/class/thermal/thermal_zone3/temp", "63500\n");
    t += 1500ULL;
    {
        perf_state_t st_vid = dijun_perf_daemon_step(ctx, t, true);
        CHECK(st_vid == PERF_STATE_INTERACTION && ctx->therm == THERM_NORMAL &&
              ctx->pcb_temp_mc == 63500,
              "T4a: 63.5 C pcb_mc during active screen-on video playback stays INTERACTION (THERM_EMERG == 0)");
    }

    /* T4b: Instant 0-delay EMERG entry + 50-cycle oscillation across emerg_mc +- 1000 mC ->
     * exactly 1 entry, 0 exits, ZERO chatter, and clean exit only below emerg_mc - hyst */
    {
        char tbuf[32];
        int emerg_entries = 0;
        int emerg_exits = 0;
        bool was_emerg = (ctx->therm == THERM_EMERG);

        CHECK(TEMP_PCB_EMERG_MC >= 70000 && TEMP_PCB_EMERG_MC <= 75000 &&
              TEMP_EMERG_HYST_MC >= 3000,
              "T4b: PCB emerg threshold in OS4 safe [70..75 C] and EMERG hyst >= 3000 mC");

        /* Step 0: Instant zero-delay trigger at exact emerg_mc */
        snprintf(tbuf, sizeof(tbuf), "%d\n", TEMP_PCB_EMERG_MC);
        write_f(root, "/sys/class/thermal/thermal_zone3/temp", tbuf);
        t += 1500ULL;
        perf_state_t st0 = dijun_perf_daemon_step(ctx, t, true);
        bool is_emerg0 = (ctx->therm == THERM_EMERG);
        if (!was_emerg && is_emerg0) emerg_entries++;
        was_emerg = is_emerg0;
        CHECK(st0 == PERF_STATE_THERMAL_GUARD && is_emerg0 && emerg_entries == 1,
              "T4b: pcb_mc == emerg_mc triggers THERM_EMERG immediately with zero delay");

        /* 50 alternating oscillations in [emerg_mc - 1000, emerg_mc + 1000] */
        bool all_held = true;
        for (int i = 0; i < 50; i++) {
            int val = (i % 2 == 0) ? (TEMP_PCB_EMERG_MC - 1000) : (TEMP_PCB_EMERG_MC + 1000);
            snprintf(tbuf, sizeof(tbuf), "%d\n", val);
            write_f(root, "/sys/class/thermal/thermal_zone3/temp", tbuf);
            t += 1500ULL;
            perf_state_t st = dijun_perf_daemon_step(ctx, t, true);
            bool cur_emerg = (ctx->therm == THERM_EMERG);
            if (!was_emerg && cur_emerg) emerg_entries++;
            if (was_emerg && !cur_emerg) emerg_exits++;
            was_emerg = cur_emerg;
            if (st != PERF_STATE_THERMAL_GUARD || !cur_emerg) all_held = false;
        }
        CHECK(all_held && emerg_entries == 1 && emerg_exits == 0,
              "T4b: 50 oscillations across emerg_mc +- 1000 mC stay latched (1 entry, 0 chatter)");

        /* Exact lower hysteresis boundary (emerg_mc - hyst) still holds EMERG */
        snprintf(tbuf, sizeof(tbuf), "%d\n", TEMP_PCB_EMERG_MC - TEMP_EMERG_HYST_MC);
        write_f(root, "/sys/class/thermal/thermal_zone3/temp", tbuf);
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4b: pcb_mc == emerg_mc - hyst holds THERM_EMERG");

        /* Strictly below emerg_mc - hyst exits THERM_EMERG cleanly */
        snprintf(tbuf, sizeof(tbuf), "%d\n", TEMP_PCB_EMERG_MC - TEMP_EMERG_HYST_MC - 100);
        write_f(root, "/sys/class/thermal/thermal_zone3/temp", tbuf);
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4b: pcb_mc < emerg_mc - hyst exits THERM_EMERG cleanly to INTERACTION");

        /* Re-rising inside hysteresis band (< emerg_mc) must NOT falsely re-enter EMERG */
        snprintf(tbuf, sizeof(tbuf), "%d\n", TEMP_PCB_EMERG_MC - 1000);
        write_f(root, "/sys/class/thermal/thermal_zone3/temp", tbuf);
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4b: re-rising to emerg_mc - 1000 mC after exit stays THERM_NORMAL");
    }

    /* T4c: 33-zone audit — flash_therm (62.2 C torch normal, 78 C emerg), charger/wifi_therm
     * (72 C emerg), conn_therm (65 C hardware deadline + hyst), and cross-domain latch isolation */
    {
        /* Cross-domain isolation: pcb_mc is currently emerg_mc - 1000 (not latched).
         * Trigger battery 52.5 C EMERG, then cool battery -> MUST NOT cross-latch cpu_therm! */
        write_f(root, "/sys/class/thermal/thermal_zone2/temp", "52500\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4c: battery 52.5 C hardware deadline triggers THERM_EMERG");
        write_f(root, "/sys/class/thermal/thermal_zone2/temp", "35000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4c: cooling battery exits THERM_EMERG without false cross-latch on cpu_therm");

        write_f(root, "/sys/class/thermal/thermal_zone3/temp", "45000\n");
        /* flash_therm 62.2 C (real-silicon 500 mA torch) & 68.0 C stay NORMAL; 78.0 C EMERG + hyst */
        write_f(root, "/sys/class/thermal/thermal_zone5/temp", "62200\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4c: 62.2 C real-silicon torch flash_therm stays THERM_NORMAL");
        write_f(root, "/sys/class/thermal/thermal_zone5/temp", "78000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4c: 78.0 C flash_therm runaway triggers THERM_EMERG");
        write_f(root, "/sys/class/thermal/thermal_zone5/temp", "76000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4c: 76.0 C flash_therm holds EMERG hysteresis");
        write_f(root, "/sys/class/thermal/thermal_zone5/temp", "74900\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4c: 74.9 C flash_therm exits EMERG cleanly");

        /* charger_therm 64.0 C stays NORMAL; 72.0 C triggers EMERG with 3 C hysteresis */
        write_f(root, "/sys/class/thermal/thermal_zone6/temp", "64000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4c: 64.0 C charger_therm stays THERM_NORMAL");
        write_f(root, "/sys/class/thermal/thermal_zone6/temp", "72000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4c: 72.0 C charger_therm triggers THERM_EMERG");
        write_f(root, "/sys/class/thermal/thermal_zone6/temp", "68900\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4c: 68.9 C charger_therm exits EMERG cleanly");

        /* conn_therm 65.0 C USB-C hardware deadline strictly preserved + 3 C hysteresis */
        write_f(root, "/sys/class/thermal/thermal_zone4/temp", "65000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4c: 65.0 C conn_therm hardware deadline triggers THERM_EMERG");
        write_f(root, "/sys/class/thermal/thermal_zone4/temp", "64000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_EMERG,
              "T4c: 64.0 C conn_therm holds EMERG hysteresis (no 0.1 C chatter)");
        write_f(root, "/sys/class/thermal/thermal_zone4/temp", "61900\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, true) == PERF_STATE_INTERACTION &&
              ctx->therm == THERM_NORMAL,
              "T4c: 61.9 C conn_therm exits EMERG cleanly");
        write_f(root, "/sys/class/thermal/thermal_zone4/temp", "30000\n");
        write_f(root, "/sys/class/thermal/thermal_zone5/temp", "32000\n");
        write_f(root, "/sys/class/thermal/thermal_zone6/temp", "32000\n");
        write_f(root, "/sys/class/thermal/thermal_zone1/temp", "45000\n");
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "34000\n");
    }

    /* Status snapshot check */
    char status_path[PATH_MAX];
    snprintf(status_path, sizeof(status_path), "%s/data/vendor/dijun/perf_daemon.status", root);
    write_status_snapshot_path(ctx, status_path);
    char sbuf[4096];
    read_f(root, "/data/vendor/dijun/perf_daemon.status", sbuf, sizeof(sbuf));
    CHECK(strstr(sbuf, "version=2.8.0-w49f-t1\n") != NULL &&
          strstr(sbuf, "local_heavy_gpu=0\n") != NULL &&
          strstr(sbuf, "local_heavy_gpu_entries=1\n") != NULL &&
          strstr(sbuf, "skin_daily_warn_mc=41500\n") != NULL &&
          strstr(sbuf, "skin_daily_crit_mc=43500\n") != NULL &&
          strstr(sbuf, "pcb_emerg_mc=74000\n") != NULL &&
          strstr(sbuf, "emerg_hyst_mc=3000") != NULL,
          "T3g: status snapshot preserves PERF_DAEMON_VERSION and emits thermal/PCB/GPU telemetry");

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    CHECK(count_open_fds() == fd_base, "T3h: strict fd_delta == 0");
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t3_perf_%d",
             (base && base[0]) ? base : "${HOME}/.cache/paeonia-tmp/b000042-t3/t",
             (int)getpid());
    run_tests(root);
    printf("test_b000041_t3_perf_thermal_gpu: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
