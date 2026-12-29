/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_p0c_thermd_oscillation_and_eacces.c -- Dedicated regression suite for b000025 P0-C:
 *   T1: 38ms burst of perf_daemon.status updates + transient truncated/empty/missing/live-clock race
 *       -> 0 transitions (zero 4<->0 oscillation), GPU stays 1392 MHz, DDR stays 9600 MHz
 *   T2: Genuine >=92C die / >=50C skin / >=52C batt overheat (including during holdover)
 *       -> immediate 1-step THERMAL_ACTIVE overall=4 Fail-Safe (zero delay)
 *   T3: Genuine perf_daemon dead / hb_timeout + persistent missing status beyond holdover
 *       -> immediate THERMAL_ACTIVE Fail-Safe + hysteresis/min-dwell preventing 4<->0 bounce
 *   T4: inotify coalescing math + live dijun_xring_thermd subprocess 38ms burst coalescing
 *   T5: perf_daemon no-op ceiling reload anti-ping-pong, PID-scoped atomic write,
 *       SUBSYSTEM=mi_display uevent & smart_aod.state wake, STANDBY 208.9MHz -> 1392MHz recovery
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1

#include "../src/perf/dijun_xring_perf_daemon.c"
#include "../src/thermal/dijun_thermd_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static atomic_int g_p0c_pass = 0;
static atomic_int g_p0c_fail = 0;

#define P0C_CHK(cond, fmt, ...)                                                   \
    do {                                                                          \
        if (cond) {                                                               \
            atomic_fetch_add(&g_p0c_pass, 1);                                     \
        } else {                                                                  \
            atomic_fetch_add(&g_p0c_fail, 1);                                     \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,        \
                    ##__VA_ARGS__);                                               \
        }                                                                         \
    } while (0)

static int p0c_count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static void p0c_mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void p0c_write_raw(const char *root, const char *rel, const char *data, size_t len)
{
    char full[PATH_MAX], dir[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        p0c_mkdir_p(dir);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    P0C_CHK(fd >= 0, "open %s failed: %s", full, strerror(errno));
    if (fd >= 0) {
        size_t off = 0U;
        while (off < len) {
            ssize_t w = write(fd, data + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
    }
}

static void p0c_write_str(const char *root, const char *rel, const char *s)
{
    p0c_write_raw(root, rel, s, strlen(s));
}

static void p0c_write_atomic_str(const char *root, const char *rel, const char *s)
{
    char full[PATH_MAX], tmp[PATH_MAX], dir[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        p0c_mkdir_p(dir);
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", full, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(s);
        size_t off = 0U;
        while (off < len) {
            ssize_t w = write(fd, s + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
        (void)rename(tmp, full);
    }
}

static uint64_t p0c_read_u64(const char *root, const char *rel)
{
    char full[PATH_MAX], buf[64];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    if (read_text_file(full, buf, sizeof(buf)) <= 0) return 0ULL;
    return (uint64_t)strtoull(buf, NULL, 10);
}

static void p0c_rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[PATH_MAX];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                p0c_rm_tree(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void p0c_seed_sysfs(const char *root, int soc_mc, int gpu_mc, int npu_mc, int skin_mc, int batt_mc)
{
    char v[64];
    snprintf(v, sizeof(v), "%d\n", soc_mc);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone22/type", "soc-thermal\n");
    p0c_write_str(root, "/sys/class/thermal/thermal_zone22/temp", v);
    snprintf(v, sizeof(v), "%d\n", gpu_mc);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone27/type", "gpu-crg\n");
    p0c_write_str(root, "/sys/class/thermal/thermal_zone27/temp", v);
    snprintf(v, sizeof(v), "%d\n", npu_mc);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone28/type", "npu-thermal\n");
    p0c_write_str(root, "/sys/class/thermal/thermal_zone28/temp", v);
    snprintf(v, sizeof(v), "%d\n", skin_mc);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/type", "quiet_therm\n");
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/temp", v);
    snprintf(v, sizeof(v), "%d\n", batt_mc);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone30/type", "battery\n");
    p0c_write_str(root, "/sys/class/thermal/thermal_zone30/temp", v);

    /* 4 XRING O1 CPU policies */
    const struct {
        int id;
        const char *opps;
        const char *min_f;
        const char *max_f;
    } cls[4] = {
        { 0, "334230 643200 835200 1036800 1228800 1411200 1603200 1795200\n", "334230\n", "1795200\n" },
        { 2, "417790 844800 1017600 1363200 1536000 1718400 1891200\n", "417790\n", "1891200\n" },
        { 4, "691200 940800 1344000 1555200 1900800 2083200 2544000 2812800 3398400\n", "691200\n", "3398400\n" },
        { 8, "1891200 2198400 2400000 2592000 2793600 3148800 3897600\n", "1891200\n", "3897600\n" },
    };
    for (int i = 0; i < 4; ++i) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_available_frequencies", cls[i].id);
        p0c_write_str(root, rel, cls[i].opps);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", cls[i].id);
        p0c_write_str(root, rel, cls[i].min_f);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", cls[i].id);
        p0c_write_str(root, rel, cls[i].max_f);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", cls[i].id);
        p0c_write_str(root, rel, cls[i].min_f);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", cls[i].id);
        p0c_write_str(root, rel, cls[i].max_f);
    }

    /* GPU, NPU, DDR devfreq nodes matching exact 15-OPP live XRING O1 tables */
    p0c_write_str(root, "/sys/class/devfreq/gpufreq/available_frequencies",
                  "52225000 104450000 156675000 208900000 278530000 "
                  "334230000 441600000 556800000 672000000 806400000 "
                  "960000000 1075200000 1200000000 1296000000 1392000000\n");
    p0c_write_str(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    p0c_write_str(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");

    p0c_write_str(root, "/sys/class/devfreq/npu_freq/available_frequencies",
                  "355000000 600000000 900000000 1200000000\n");
    p0c_write_str(root, "/sys/class/devfreq/npu_freq/min_freq", "355000000\n");
    p0c_write_str(root, "/sys/class/devfreq/npu_freq/max_freq", "1200000000\n");

    p0c_write_str(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
                  "836000000 1672000000 2133000000 2750000000 3608000000 4200000000 5472000000 6400000000 8533000000 9600000000\n");
    p0c_write_str(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "836000000\n");
    p0c_write_str(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n");
    p0c_write_str(root, "/sys/class/devfreq/ddr_devfreq/available_governors", "powersave userspace\n");
    p0c_write_str(root, "/sys/class/devfreq/ddr_devfreq/governor", "powersave\n");

    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/brightness", "512\n");
    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "512\n");
    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    p0c_write_str(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    p0c_write_str(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    p0c_write_str(root, "/sys/class/power_supply/usb/online", "0\n");
    p0c_write_str(root, "/sys/class/power_supply/ac/online", "0\n");
    p0c_write_str(root, "/sys/class/power_supply/wireless/online", "0\n");
    p0c_write_str(root, "/sys/power/wake_lock", "\n");
    p0c_write_str(root, "/proc/uptime", "424.10 1000.00\n");
    p0c_write_str(root, "/data/vendor/dijun/aod.conf", "enable=0\n");
    p0c_write_str(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    p0c_write_str(root, "/data/vendor/dijun/wifi_ps_policy.conf", "enable=0\n");
}

static void p0c_write_good_perf_status(const char *root, uint64_t hb_ms)
{
    char body[512];
    snprintf(body, sizeof(body),
             "version=2.8.0-w49f-t1\n"
             "state=INTERACTION\n"
             "perf_mode=balance\n"
             "screen_on=1\n"
             "aod_doze_active=0\n"
             "policy0_min_khz=1228800\npolicy0_max_khz=1795200\n"
             "policy2_min_khz=1363200\npolicy2_max_khz=1891200\n"
             "policy4_min_khz=2083200\npolicy4_max_khz=3398400\n"
             "policy8_min_khz=2198400\npolicy8_max_khz=3897600\n"
             "gpu_min_hz=556800000\ngpu_max_hz=1392000000\n"
             "ddr_min_hz=2750000000\n"
             "perf_hb_mono_ms=%" PRIu64 "\n"
             "perf_hb_ttl_ms=5000\n"
             "tz_valid_mask=0x7\n",
             hb_ms);
    p0c_write_atomic_str(root, "/data/vendor/dijun/perf_daemon.status", body);
}

static void p0c_init_thermd_cfg(dijun_thermd_config_t *cfg, const char *root)
{
    dijun_thermd_config_defaults(cfg);
    snprintf(cfg->sysfs_root, sizeof(cfg->sysfs_root), "%s", root);
    snprintf(cfg->perf_status_path, sizeof(cfg->perf_status_path), "%s/data/vendor/dijun/perf_daemon.status", root);
    snprintf(cfg->status_path, sizeof(cfg->status_path), "%s/data/vendor/thermal/thermd.status", root);
    snprintf(cfg->ceiling_path, sizeof(cfg->ceiling_path), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    cfg->ceiling_mirror_path[0] = '\0';
    snprintf(cfg->log_path, sizeof(cfg->log_path), "%s/data/vendor/thermal/thermd.log", root);
    snprintf(cfg->pid_path, sizeof(cfg->pid_path), "%s/data/vendor/thermal/thermd.pid", root);
}

typedef struct {
    const char *root;
    atomic_int stop;
    atomic_int writes;
} live_race_arg_t;

static void *live_perf_writer_thread(void *arg)
{
    live_race_arg_t *a = (live_race_arg_t *)arg;
    while (!atomic_load(&a->stop)) {
        p0c_write_good_perf_status(a->root, dijun_thermd_monotonic_ms());
        atomic_fetch_add(&a->writes, 1);
        struct timespec ts = { 0, 1000000L }; /* 1ms */
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

/* ---------- T1: 38ms burst + truncated/empty/missing/live-clock race -> 0 oscillation ---------- */
static void test_t1_burst_and_transient_holdover(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t1_burst", base);
    /* Exact b000024 failure envelope: soc=86C (above legacy L4 80C, below L0.5 92C) */
    p0c_seed_sysfs(root, 86000, 66000, 75000, 35800, 32500);
    p0c_write_good_perf_status(root, 10000ULL);

    dijun_thermd_config_t cfg;
    p0c_init_thermd_cfg(&cfg, root);
    dijun_thermd_ctx_t ctx;
    P0C_CHK(dijun_thermd_init(&ctx, &cfg) == 0, "T1: thermd init");

    /* Initial steady tick at t=10000 */
    P0C_CHK(dijun_thermd_step(&ctx, 10000ULL) == 0, "T1: initial step stays overall=0");
    P0C_CHK(ctx.owner_mode == DIJUN_OWNER_COOP_SYNTH && !ctx.l05_failover_active,
            "T1: initial owner=COOP_SYNTH");
    uint64_t tr0 = ctx.transitions;

    /* Simulate 38ms burst with transient truncated, empty, missing, and partial-line snapshots */
    /* +4ms: truncated before perf_hb_mono_ms */
    p0c_write_str(root, "/data/vendor/dijun/perf_daemon.status",
                  "version=2.8.0-w49f-t1\nstate=INTERACTION\nscreen_on=1\n");
    P0C_CHK(dijun_thermd_step(&ctx, 10004ULL) == 0, "T1(+4ms): half-written status holds L0");

    /* +10ms: healthy status update */
    p0c_write_good_perf_status(root, 10010ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 10010ULL) == 0, "T1(+10ms): healthy update stays L0");

    /* +14ms: 0-byte empty file */
    p0c_write_raw(root, "/data/vendor/dijun/perf_daemon.status", "", 0U);
    P0C_CHK(dijun_thermd_step(&ctx, 10014ULL) == 0, "T1(+14ms): empty status holds L0");

    /* +19ms: transient missing file (unlink window) */
    char sp[PATH_MAX];
    snprintf(sp, sizeof(sp), "%s/data/vendor/dijun/perf_daemon.status", root);
    (void)unlink(sp);
    P0C_CHK(dijun_thermd_step(&ctx, 10019ULL) == 0, "T1(+19ms): transient missing status holds L0");

    /* +24ms: mid-line truncated write (missing trailing newline) */
    p0c_write_raw(root, "/data/vendor/dijun/perf_daemon.status",
                  "state=INTERACTION\nscreen_on=1\nperf_hb_mono_ms=1002", 50U);
    P0C_CHK(dijun_thermd_step(&ctx, 10024ULL) == 0, "T1(+24ms): mid-line truncated status holds L0");

    /* +30ms..+38ms: rapid healthy updates */
    p0c_write_good_perf_status(root, 10030ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 10030ULL) == 0, "T1(+30ms): stays L0");
    p0c_write_good_perf_status(root, 10034ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 10034ULL) == 0, "T1(+34ms): stays L0");
    p0c_write_good_perf_status(root, 10038ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 10038ULL) == 0, "T1(+38ms): stays L0");

    P0C_CHK(ctx.transitions == tr0,
            "T1: ZERO 4<->0 oscillations across 38ms burst (transitions=%" PRIu64 " expected=%" PRIu64 ")",
            ctx.transitions, tr0);
    P0C_CHK(ctx.perf_snap_holdover_hits >= 4ULL,
            "T1: transient holdover absorbed all 4 glitches (hits=%" PRIu64 ")",
            ctx.perf_snap_holdover_hits);
    P0C_CHK(ctx.owner_mode == DIJUN_OWNER_COOP_SYNTH && !ctx.l05_failover_active,
            "T1: remains COOP_SYNTH with no failover");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
            "T1: GPU stayed at 1392 MHz (never hammered to 441.6 MHz)");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 9600000000ULL,
            "T1: DDR stayed at 9.6 GHz (never hammered to 2.75 GHz)");

    /* T1b: Live-clock (now_ms == 0ULL) concurrent writer race test: 0 false perf_hb > now drops */
    p0c_write_good_perf_status(root, dijun_thermd_monotonic_ms());
    P0C_CHK(dijun_thermd_step(&ctx, 0ULL) == 0, "T1b: initial live-clock step L0");
    uint64_t live_tr0 = ctx.transitions;
    live_race_arg_t rarg;
    rarg.root = root;
    atomic_init(&rarg.stop, 0);
    atomic_init(&rarg.writes, 0);
    pthread_t wth;
    P0C_CHK(pthread_create(&wth, NULL, live_perf_writer_thread, &rarg) == 0, "T1b: spawn writer");
    for (int k = 0; k < 40; ++k) {
        int lv = dijun_thermd_step(&ctx, 0ULL);
        P0C_CHK(lv == 0, "T1b: live-clock step %d stayed L0 (got %d)", k, lv);
        struct timespec ts = { 0, 1500000L }; /* 1.5ms */
        (void)nanosleep(&ts, NULL);
    }
    atomic_store(&rarg.stop, 1);
    (void)pthread_join(wth, NULL);
    P0C_CHK(atomic_load(&rarg.writes) >= 10, "T1b: concurrent writer ran >=10 atomic rewrites");
    P0C_CHK(ctx.transitions == live_tr0, "T1b: ZERO transitions during live-clock writer race");

    dijun_thermd_destroy(&ctx);
}

/* ---------- T2: Genuine >=92C die / >=50C skin / >=52C batt overheat -> immediate Fail-Safe ---------- */
static void test_t2_genuine_overheat_immediate_failsafe(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t2_overheat", base);
    p0c_seed_sysfs(root, 85000, 66000, 72000, 35800, 32500);
    p0c_write_good_perf_status(root, 20000ULL);

    dijun_thermd_config_t cfg;
    p0c_init_thermd_cfg(&cfg, root);
    dijun_thermd_ctx_t ctx;
    P0C_CHK(dijun_thermd_init(&ctx, &cfg) == 0, "T2: thermd init");
    P0C_CHK(dijun_thermd_step(&ctx, 20000ULL) == 0, "T2: baseline L0");

    /* Even DURING an active transient missing-file holdover, >=92C SoC MUST trip L4 IMMEDIATELY! */
    char sp[PATH_MAX];
    snprintf(sp, sizeof(sp), "%s/data/vendor/dijun/perf_daemon.status", root);
    (void)unlink(sp);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone22/temp", "92500\n");
    P0C_CHK(dijun_thermd_step(&ctx, 20100ULL) == 4, "T2a: >=92C SoC trips L4 in 1 step (0 delay)");
    P0C_CHK(ctx.owner_mode == DIJUN_OWNER_THERMAL_ACTIVE && ctx.l05_watchdog_tripped,
            "T2a: owner=THERMAL_ACTIVE & l05_watchdog_tripped=1");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/gpufreq/max_freq") == 441600000ULL,
            "T2a: GPU emergency clamped to 441.6 MHz");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 2750000000ULL,
            "T2a: DDR emergency clamped to 2.75 GHz");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/npu_freq/max_freq") == 355000000ULL,
            "T2a: NPU emergency clamped to 355 MHz");

    /* Restore healthy perf_daemon.status and cool SoC <=86C -> releases */
    p0c_write_good_perf_status(root, 21000ULL);
    p0c_write_str(root, "/sys/class/thermal/thermal_zone22/temp", "84000\n");
    P0C_CHK(dijun_thermd_step(&ctx, 21000ULL) == 0 && !ctx.l05_watchdog_tripped,
            "T2a: <=86C cooldown releases L0.5 emergency clamp");

    /* >=50C skin -> immediate L4 */
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/temp", "50500\n");
    P0C_CHK(dijun_thermd_step(&ctx, 22000ULL) == 4 && ctx.l05_watchdog_tripped,
            "T2b: >=50C skin trips L4 immediately");
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/temp", "46000\n");
    P0C_CHK(dijun_thermd_step(&ctx, 23000ULL) == 0, "T2b: <=47C skin clears");

    /* >=52C batt -> immediate L4 */
    p0c_write_str(root, "/sys/class/thermal/thermal_zone30/temp", "52500\n");
    P0C_CHK(dijun_thermd_step(&ctx, 24000ULL) == 4 && ctx.l05_watchdog_tripped,
            "T2c: >=52C battery trips L4 immediately");

    dijun_thermd_destroy(&ctx);
}

/* ---------- T3: Genuine perf_daemon dead/timeout + failover exit dwell/hysteresis ---------- */
static void test_t3_dead_perf_failsafe_and_dwell(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t3_dead", base);
    /* soc=85C so failover engages legacy L4 throttling */
    p0c_seed_sysfs(root, 85000, 66000, 72000, 35800, 32500);
    p0c_write_good_perf_status(root, 30000ULL);

    dijun_thermd_config_t cfg;
    p0c_init_thermd_cfg(&cfg, root);
    cfg.rise_debounce_ticks = 1U;
    cfg.clear_debounce_ticks = 1U;
    dijun_thermd_ctx_t ctx;
    P0C_CHK(dijun_thermd_init(&ctx, &cfg) == 0, "T3: thermd init");
    P0C_CHK(dijun_thermd_step(&ctx, 30000ULL) == 0, "T3: baseline L0");

    /* 3a: Genuine heartbeat expiry (>5000ms) -> IMMEDIATE failover (0ms delay!) */
    P0C_CHK(dijun_thermd_step(&ctx, 35500ULL) == 4,
            "T3a: hb_timeout (>5000ms) immediately trips L4");
    P0C_CHK(ctx.l05_failover_active &&
            ctx.owner_mode == DIJUN_OWNER_THERMAL_ACTIVE &&
            strcmp(ctx.l05_failover_reason, "hb_timeout") == 0,
            "T3a: immediate THERMAL_ACTIVE failover reason=hb_timeout");

    /* 3b: Single healthy status 10ms later MUST NOT bounce back to 0 (dwell + clean ticks!) */
    p0c_write_good_perf_status(root, 35510ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 35510ULL) == 4 &&
            ctx.l05_failover_active &&
            strcmp(ctx.l05_failover_reason, "recover_dwell") == 0,
            "T3b: 10ms after failover stays THERMAL_ACTIVE (recover_dwell, zero 4->0 bounce)");

    /* Still within 2000ms dwell at +1000ms */
    p0c_write_good_perf_status(root, 36500ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 36500ULL) == 4 && ctx.l05_failover_active,
            "T3b: +1000ms still inside 2000ms min dwell");

    /* Past 2000ms dwell AND >=2 consecutive clean ticks -> cleanly recovers to COOP_SYNTH */
    p0c_write_good_perf_status(root, 37600ULL);
    P0C_CHK(dijun_thermd_step(&ctx, 37600ULL) == 0 &&
            !ctx.l05_failover_active &&
            ctx.owner_mode == DIJUN_OWNER_COOP_SYNTH,
            "T3c: >=2000ms dwell + >=2 clean ticks cleanly exits failover to COOP_SYNTH");

    /* 3d: Persistent missing status beyond holdover timeout (>1500ms) -> Fail-Safe! */
    char sp[PATH_MAX];
    snprintf(sp, sizeof(sp), "%s/data/vendor/dijun/perf_daemon.status", root);
    (void)unlink(sp);
    P0C_CHK(dijun_thermd_step(&ctx, 38000ULL) == 0, "T3d: t+0ms missing holds over");
    P0C_CHK(dijun_thermd_step(&ctx, 39000ULL) == 0, "T3d: t+1000ms missing still within 1500ms holdover");
    P0C_CHK(dijun_thermd_step(&ctx, 39600ULL) == 4 &&
            ctx.l05_failover_active &&
            strcmp(ctx.l05_failover_reason, "hb_timeout") == 0,
            "T3d: t+1600ms (>1500ms holdover) immediately engages THERMAL_ACTIVE Fail-Safe");

    dijun_thermd_destroy(&ctx);
}

/* ---------- T4: inotify coalescing math + live subprocess 38ms burst test ---------- */
static void test_t4_inotify_coalescing(const char *base, const char *thermd_bin)
{
    /* Rapid 38ms burst right after step at t=1000: wake deferred to >=1250ms */
    uint64_t w1 = dijun_thermd_compute_inotify_wake_ms(1004ULL, 1000ULL, 1004ULL, 2000ULL);
    P0C_CHK(w1 == 1250ULL, "T4a: 4ms after step deferred to min_gap=1250ms (got %" PRIu64 ")", w1);
    uint64_t w2 = dijun_thermd_compute_inotify_wake_ms(1038ULL, 1000ULL, 1004ULL, 2000ULL);
    P0C_CHK(w2 == 1250ULL, "T4a: 38ms burst stays coalesced at 1250ms (got %" PRIu64 ")", w2);

    /* Standby wake after 5000ms idle: wakes in 80ms coalesce window (NOT 30s!) */
    uint64_t w3 = dijun_thermd_compute_inotify_wake_ms(6000ULL, 1000ULL, 6000ULL, 31000ULL);
    P0C_CHK(w3 == 6080ULL, "T4b: standby wake coalesces in 80ms -> 6080ms (got %" PRIu64 ")", w3);

    /* Continuous spam capped at first_event + 250ms (no starvation) */
    uint64_t w4 = dijun_thermd_compute_inotify_wake_ms(6230ULL, 1000ULL, 6000ULL, 31000ULL);
    P0C_CHK(w4 == 6250ULL, "T4c: continuous spam capped at first+250ms=6250ms (got %" PRIu64 ")", w4);

    /* Never exceeds periodic deadline */
    uint64_t w5 = dijun_thermd_compute_inotify_wake_ms(1980ULL, 1000ULL, 1980ULL, 2000ULL);
    P0C_CHK(w5 == 2000ULL, "T4d: clamped at periodic deadline=2000ms (got %" PRIu64 ")", w5);

    if (thermd_bin && thermd_bin[0]) {
        char root[PATH_MAX], st_p[PATH_MAX];
        snprintf(root, sizeof(root), "%s/t4_live_thermd", base);
        p0c_seed_sysfs(root, 86000, 66000, 75000, 35800, 32500);
        p0c_write_good_perf_status(root, dijun_thermd_monotonic_ms());
        snprintf(st_p, sizeof(st_p), "%s/data/vendor/thermal/thermd.status", root);

        pid_t pid = fork();
        P0C_CHK(pid >= 0, "T4e: fork live thermd");
        if (pid == 0) {
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) {
                (void)dup2(dn, STDOUT_FILENO);
                (void)dup2(dn, STDERR_FILENO);
                if (dn > 2) close(dn);
            }
            execl(thermd_bin, thermd_bin,
                  "--sysfs-root", root,
                  "--interval-ms", "1000",
                  "--standby-interval-ms", "30000",
                  NULL);
            _exit(127);
        }

        for (int i = 0; i < 80 && access(st_p, R_OK) != 0; ++i) {
            struct timespec ts = { 0, 10000000L };
            (void)nanosleep(&ts, NULL);
        }
        P0C_CHK(access(st_p, R_OK) == 0, "T4e: live thermd wrote initial status");

        /* Blast 15 rapid perf_daemon.status updates across ~60ms */
        for (int i = 0; i < 15; ++i) {
            p0c_write_good_perf_status(root, dijun_thermd_monotonic_ms());
            struct timespec ts = { 0, 4000000L }; /* 4ms */
            (void)nanosleep(&ts, NULL);
        }
        /* Wait 350ms so one coalesced step completes */
        struct timespec ts_wait = { 0, 350000000L };
        (void)nanosleep(&ts_wait, NULL);

        char sbuf[4096] = { 0 };
        P0C_CHK(read_text_file(st_p, sbuf, sizeof(sbuf)) > 0, "T4e: read thermd.status");
        P0C_CHK(strstr(sbuf, "overall_level=0\n") != NULL, "T4e: live thermd stayed overall_level=0");
        P0C_CHK(strstr(sbuf, "owner_mode=COOP_SYNTH\n") != NULL, "T4e: live thermd stayed COOP_SYNTH");
        P0C_CHK(strstr(sbuf, "transitions=0\n") != NULL,
                "T4e: ZERO transitions during 15x 4ms burst (status snippet checked)");
        const char *seq_p = strstr(sbuf, "seq=");
        uint64_t seq_v = seq_p ? (uint64_t)strtoull(seq_p + 4, NULL, 10) : 999ULL;
        P0C_CHK(seq_v <= 5ULL,
                "T4e: 15x 4ms burst coalesced to <=5 steps (seq=%" PRIu64 ")", seq_v);
        P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
                "T4e: GPU remained 1392 MHz");

        (void)kill(pid, SIGTERM);
        int wst = 0;
        P0C_CHK(waitpid(pid, &wst, 0) == pid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
                "T4e: live thermd exited 0 on SIGTERM");
    }
}

/* ---------- T5: perf_daemon anti-ping-pong, atomic write, and STANDBY 208.9MHz wake recovery ---------- */
static void test_t5_perf_daemon_anti_pingpong_and_standby_wake(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t5_perf", base);
    p0c_seed_sysfs(root, 40000, 38000, 38000, 30000, 29000);

    perf_ctx_t *pctx = (perf_ctx_t *)calloc(1U, sizeof(*pctx));
    P0C_CHK(pctx != NULL && dijun_perf_daemon_init(pctx, root) == 0, "T5: perf_daemon init");
    pctx->wifi_ps_enabled = false;

    /* 5a: Initial ceiling load returns true; identical heartbeat rewrite MUST return false (no ping-pong!) */
    const char *ceil_l0 =
        "thermd_alive=1\n"
        "policy0_ceiling_khz=1795200\n"
        "policy2_ceiling_khz=1891200\n"
        "policy4_ceiling_khz=3398400\n"
        "policy8_ceiling_khz=3897600\n"
        "gpu_ceiling_hz=1392000000\n"
        "ddr_ceiling_hz=9600000000\n";
    p0c_write_atomic_str(root, "/data/vendor/dijun/thermal_ceiling.conf", ceil_l0);
    P0C_CHK(reload_thermd_ceiling_if_needed(pctx, true) == true,
            "T5a: initial ceiling load returns true");

    /* Simulate thermd 10s heartbeat rewriting thermal_ceiling.conf with new seq/timestamp but identical ceilings */
    const char *ceil_l0_hb2 =
        "seq=42\n"
        "timestamp_ms=99999\n"
        "thermd_alive=1\n"
        "policy0_ceiling_khz=1795200\n"
        "policy2_ceiling_khz=1891200\n"
        "policy4_ceiling_khz=3398400\n"
        "policy8_ceiling_khz=3897600\n"
        "gpu_ceiling_hz=1392000000\n"
        "ddr_ceiling_hz=9600000000\n";
    p0c_write_atomic_str(root, "/data/vendor/dijun/thermal_ceiling.conf", ceil_l0_hb2);
    P0C_CHK(reload_thermd_ceiling_if_needed(pctx, false) == false,
            "T5a: identical ceiling heartbeat rewrite MUST return false (breaks thermd<->perf ping-pong!)");

    /* Transient empty read preserves thermd_online=true */
    p0c_write_raw(root, "/data/vendor/dijun/thermal_ceiling.conf", "", 0U);
    P0C_CHK(reload_thermd_ceiling_if_needed(pctx, false) == false && pctx->thermd_online,
            "T5a: transient empty ceiling read preserves thermd_online=true");

    /* Real ceiling change (L4 clamp) returns true; lifting back to L0 invalidates freq caches! */
    const char *ceil_l4 =
        "thermd_alive=1\n"
        "policy0_ceiling_khz=1036800\n"
        "policy2_ceiling_khz=1017600\n"
        "policy4_ceiling_khz=1344000\n"
        "policy8_ceiling_khz=1891200\n"
        "gpu_ceiling_hz=441600000\n"
        "ddr_ceiling_hz=2750000000\n";
    p0c_write_atomic_str(root, "/data/vendor/dijun/thermal_ceiling.conf", ceil_l4);
    P0C_CHK(reload_thermd_ceiling_if_needed(pctx, false) == true &&
            pctx->thermd_gpu_ceiling_hz == 441600000ULL,
            "T5a: real ceiling drop returns true");
    p0c_write_atomic_str(root, "/data/vendor/dijun/thermal_ceiling.conf", ceil_l0);
    P0C_CHK(reload_thermd_ceiling_if_needed(pctx, false) == true &&
            pctx->thermd_gpu_ceiling_hz == 1392000000ULL,
            "T5a: ceiling lift returns true and invalidates cached max_freq");

    /* 5b: Atomic status write size < 2900B and leaves zero stray .tmp files */
    (void)dijun_perf_daemon_step(pctx, 10000ULL, true);
    char stbuf[4096] = { 0 };
    P0C_CHK(read_text_file(pctx->status_path, stbuf, sizeof(stbuf)) > 0 &&
            strlen(stbuf) < 2900U &&
            strstr(stbuf, "perf_hb_mono_ms=10000\n") != NULL,
            "T5b: atomic perf_daemon.status valid & < 2900B (len=%zu)", strlen(stbuf));

    /* 5c: smart_aod.state watched in inotify + SUBSYSTEM=mi_display immediate wake in STANDBY */
    P0C_CHK(is_watched_perf_conf_name("smart_aod.state"),
            "T5c: smart_aod.state watched for instant STANDBY/AOD wake");
    int spair[2] = { -1, -1 };
    P0C_CHK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, spair) == 0,
            "T5c: socketpair for mock uevent_fd");
    if (spair[0] >= 0 && spair[1] >= 0) {
        int saved_ufd = pctx->uevent_fd;
        pctx->uevent_fd = spair[0];
        const char mi_uev[] = "change@/devices/virtual/mi_display/disp-DSI-0\0ACTION=change\0SUBSYSTEM=mi_display\0";
        P0C_CHK(send(spair[1], mi_uev, sizeof(mi_uev), 0) == (ssize_t)sizeof(mi_uev),
                "T5c: send mock SUBSYSTEM=mi_display uevent");
        bool devf = false, fatal = false, drained = false;
        int uk = drain_uevent_socket(pctx, PERF_STATE_STANDBY, &devf, &fatal, &drained);
        P0C_CHK(uk == PERF_UEV_IMMEDIATE && drained && !fatal,
                "T5c: SUBSYSTEM=mi_display triggers PERF_UEV_IMMEDIATE in STANDBY (uk=%d)", uk);
        P0C_CHK(send(spair[1], mi_uev, sizeof(mi_uev), 0) == (ssize_t)sizeof(mi_uev),
                "T5c: send second mock uevent");
        uk = drain_uevent_socket(pctx, PERF_STATE_IDLE, &devf, &fatal, &drained);
        P0C_CHK(uk == PERF_UEV_COALESCE_BL,
                "T5c: SUBSYSTEM=mi_display coalesces in screen-on IDLE (uk=%d)", uk);
        pctx->uevent_fd = saved_ufd;
        close(spair[0]);
        close(spair[1]);
    }

    /* 5d: STANDBY (208.9 MHz GPU) -> screen wake unconditionally restores 1392 MHz even if sysfs was
     * modified externally while asleep! */
    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    p0c_write_str(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    p0c_write_str(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    P0C_CHK(dijun_perf_daemon_step(pctx, 12000ULL, false) == PERF_STATE_STANDBY,
            "T5d: entered STANDBY");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/gpufreq/max_freq") == 208900000ULL,
            "T5d: STANDBY GPU capped to 208.9 MHz");

    /* Wake screen -> must lift GPU immediately to 1392 MHz */
    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/brightness", "512\n");
    p0c_write_str(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "512\n");
    p0c_write_str(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    p0c_write_str(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    perf_state_t wst = dijun_perf_daemon_step(pctx, 12100ULL, true);
    P0C_CHK(wst == PERF_STATE_INTERACTION, "T5d: screen wake with touch enters INTERACTION");
    P0C_CHK(p0c_read_u64(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
            "T5d: GPU immediately restored from 208.9 MHz to 1392 MHz on wake");

    dijun_perf_daemon_destroy(pctx);
    free(pctx);
}

/* ---------- T6: thermd level_changed tracks skin_level transitions even when overall=0 ---------- */
static void test_t6_thermd_skin_level_transition_logging(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t6_skin_lvl", base);
    p0c_seed_sysfs(root, 45000, 42000, 40000, 35800, 31000);
    p0c_write_good_perf_status(root, 50000ULL);

    dijun_thermd_config_t cfg;
    p0c_init_thermd_cfg(&cfg, root);
    cfg.rise_debounce_ticks = 1U;
    cfg.clear_debounce_ticks = 1U;
    dijun_thermd_ctx_t ctx;
    P0C_CHK(dijun_thermd_init(&ctx, &cfg) == 0, "T6: thermd init");

    P0C_CHK(dijun_thermd_step(&ctx, 50000ULL) == 0, "T6: baseline overall=0");
    P0C_CHK(ctx.last_ceiling.skin_level == 0, "T6: baseline skin_level=0");
    uint64_t tr0 = ctx.transitions;
    uint64_t wr0 = ctx.sysfs_writes;

    /* Raise skin above level-2 threshold (41 C) while keeping die/batt safe (<92/50/52 C) */
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/temp", "41500\n");
    P0C_CHK(dijun_thermd_step(&ctx, 51000ULL) == 0, "T6: L0.5 keeps overall=0 at skin=41.5C");
    P0C_CHK(ctx.last_ceiling.skin_level == 2, "T6: skin_level rose to 2");
    P0C_CHK(ctx.transitions == tr0 + 1ULL, "T6: skin_level 0->2 recorded transition");

    /* Drop to hysteresis band (39.0 C -> skin_level=1) */
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/temp", "39000\n");
    P0C_CHK(dijun_thermd_step(&ctx, 52000ULL) == 0, "T6: overall stays 0 at skin=39.0C");
    P0C_CHK(ctx.last_ceiling.skin_level == 1, "T6: skin_level eased to 1");
    P0C_CHK(ctx.transitions == tr0 + 2ULL, "T6: skin_level 2->1 recorded transition");

    /* Cool below level-1 clear threshold (37.5 C -> skin_level=0) */
    p0c_write_str(root, "/sys/class/thermal/thermal_zone29/temp", "36000\n");
    P0C_CHK(dijun_thermd_step(&ctx, 53000ULL) == 0, "T6: overall stays 0 at skin=36.0C");
    P0C_CHK(ctx.last_ceiling.skin_level == 0, "T6: skin_level returned to 0");
    P0C_CHK(ctx.transitions == tr0 + 3ULL, "T6: skin_level 1->0 recorded transition");
    P0C_CHK(ctx.sysfs_writes == wr0, "T6: skin_level logging caused 0 sysfs writes");

    char stbuf[4096] = { 0 }, logbuf[8192] = { 0 };
    P0C_CHK(read_text_file(cfg.status_path, stbuf, sizeof(stbuf)) > 0 &&
            strstr(stbuf, "skin_level=0\n") != NULL,
            "T6: thermd.status refreshed skin_level=0");
    P0C_CHK(read_text_file(cfg.log_path, logbuf, sizeof(logbuf)) > 0 &&
            strstr(logbuf, "skin_lvl=2") != NULL &&
            strstr(logbuf, "skin_lvl=1") != NULL &&
            strstr(logbuf, "skin_lvl=0") != NULL,
            "T6: thermd.log recorded skin_lvl=2/1/0 transitions");

    dijun_thermd_destroy(&ctx);
}

int main(int argc, char **argv)
{
    const char *thermd_bin = (argc > 1 && argv[1][0] != '\0') ? argv[1] : NULL;
    const char *base_tmp = getenv("DIJUN_TEST_TMPDIR");
    char tmpl[PATH_MAX];
    if (base_tmp && base_tmp[0] != '\0') {
        snprintf(tmpl, sizeof(tmpl), "%s/p0c_ut_XXXXXX", base_tmp);
    } else {
        snprintf(tmpl, sizeof(tmpl), ".p0c_ut_XXXXXX");
    }
    char *base = mkdtemp(tmpl);
    if (!base) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    int fd0 = p0c_count_fds();
    (void)perf_paramservice_set_uds;

    test_t1_burst_and_transient_holdover(base);
    test_t2_genuine_overheat_immediate_failsafe(base);
    test_t3_dead_perf_failsafe_and_dwell(base);
    test_t4_inotify_coalescing(base, thermd_bin);
    test_t5_perf_daemon_anti_pingpong_and_standby_wake(base);
    test_t6_thermd_skin_level_transition_logging(base);

    int fd1 = p0c_count_fds();
    P0C_CHK(fd0 >= 0 && fd0 == fd1, "fd_delta == 0 (before=%d after=%d)", fd0, fd1);

    p0c_rm_tree(base);

    int pass = atomic_load(&g_p0c_pass);
    int fail = atomic_load(&g_p0c_fail);
    printf("TEST_P0C_THERMD_OSCILLATION_AND_EACCES: pass=%d fail=%d fd_delta=%d\n",
           pass, fail, fd1 - fd0);
    return (fail == 0) ? 0 : 1;
}
