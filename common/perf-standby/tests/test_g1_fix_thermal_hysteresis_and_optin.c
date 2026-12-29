/* SPDX-License-Identifier: Apache-2.0
 * Wave G1-FIX Track 4 (NEW-Q) Adversarial Regression Suite (3-mode: Normal/ASan/TSan):
 *   - Q1: Reversible ThermalAware OPT_IN contract (default OFF -> runtime opt-in -> rollback)
 *   - Q2: Sub-second thermal debounce window suppresses <1000ms (<1400ms OPT_IN) WARN/CRIT chatter
 *         while preserving 0-delay instant THERM_EMERG hard safety preemption
 *   - Q3: Widened skin CRIT hysteresis deadband (2.0 C default / 2.5 C OPT_IN) eliminates
 *         44.3 C sustained high-load CRIT<->WARN sawtooth oscillation
 *   - Q4: Stepped CPU/GPU ceiling ramp smoothing on CRIT entry/recovery vs instant EMERG clamp
 *   - Q5: SocPerf socperf_therm_clamps deduplication (zero 50ms idle-poll counter inflation)
 *   - Q6: FAS thermal-wall anti-sawtooth damping (zero fas_jank_jumps runaway under CRIT/EMERG)
 *   - Q7: Strict fd_delta == 0 & single hardware writer contract preserved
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
        (void)write(fd, val, strlen(val));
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

static void setup_sysroot(const char *root)
{
    mkdir_p(root);
    static const int k_pols[4] = {0, 2, 4, 8};
    static const char *const k_freqs[4] = {
        "643200 1017600 1228800 1411200 1804800\n",
        "417790 844800 1363200 1536000 1891200\n",
        "691200 1555200 2083200 2380800 2812800 3148800 3398400\n",
        "1017600 2198400 2553600 2793600 3148800 3302400 3552000 3897600\n",
    };
    static const char *const k_min[4] = {"643200\n", "417790\n", "691200\n", "1017600\n"};
    static const char *const k_max[4] = {"1804800\n", "1891200\n", "3398400\n", "3897600\n"};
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
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/type", "soc-thermal\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "45000\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/type", "battery\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/temp", "33000\n");
    write_f(root, "/sys/class/thermal/thermal_zone3/type", "cpu_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone3/temp", "36000\n");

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
    write_f(root, "/proc/sys/kernel/random/boot_id", "00000000-0000-4000-8000-000000000044\n");
}

static void write_ft_page(const char *root, uint64_t commits, uint64_t present_ns,
                          uint64_t actual_ns, uint32_t hz, uint32_t jank_streak)
{
    char path[PATH_MAX], dir[PATH_MAX];
    snprintf(path, sizeof(path), "%s%s", root, DEFAULT_FRAME_TELEM_PATH);
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(dir);
    }
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return;
    if (ftruncate(fd, 4096) != 0) {
        close(fd);
        return;
    }
    struct dijun_frame_telemetry_page pg;
    memset(&pg, 0, sizeof(pg));
    pg.magic = DIJUN_FRAME_TELEMETRY_MAGIC;
    pg.version = DIJUN_FRAME_TELEMETRY_VERSION;
    pg.seq = (uint32_t)(commits * 2ULL + 2ULL);
    pg.commit_ts_ns = present_ns;
    pg.present_ts_ns = present_ns;
    pg.actual_frame_ns = actual_ns;
    pg.target_period_ns = 1000000000ULL / (uint64_t)hz;
    pg.active_refresh_hz = hz;
    pg.jank_streak = jank_streak;
    pg.display_power_on = 1U;
    pg.total_commits = commits;
    (void)pwrite(fd, &pg, sizeof(pg), 0);
    close(fd);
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

    uint64_t t = 10000ULL;
    CHECK(!ctx->thermal_aware_opt_in, "Q1a: ThermalAware OPT_IN defaults OFF (donor baseline)");
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "Q1a: initial steady state IDLE/NORMAL");

    /* Q1b: Enable ThermalAware OPT_IN via runtime file -> widens CRIT hyst to 2500 mC */
    write_f(root, "/data/vendor/dijun/thermal_aware.optin", "thermal_aware_opt_in=1\n");
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(ctx->thermal_aware_opt_in, "Q1b: runtime thermal_aware.optin=1 activates OPT_IN");

    /* Rollback via file removal restores default OFF cleanly */
    {
        char opt_p[PATH_MAX];
        snprintf(opt_p, sizeof(opt_p), "%s/data/vendor/dijun/thermal_aware.optin", root);
        (void)unlink(opt_p);
    }
    t += 1500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK(!ctx->thermal_aware_opt_in, "Q1c: removing thermal_aware.optin cleanly rolls back to OFF");

    /* Q2: Sub-second debounce suppresses <1000ms WARN/CRIT chatter; THERM_EMERG preempts in 0ms */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "41800\n"); /* enter WARN */
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_WARN,
          "Q2a: 41.8 C enters THERM_WARN");
    uint64_t deb_before = ctx->therm_debounce_skips;
    /* Brief +400ms noisy spike to 43.8 C (CRIT) & drop to 39.0 C -> debounced! */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "43800\n");
    t += 400ULL;
    sample_thermal(ctx, t);
    CHECK(ctx->therm == THERM_WARN && ctx->therm_debounce_skips == deb_before + 1ULL,
          "Q2b: +400ms transient CRIT spike debounced (zero sub-second chatter)");
    /* Instant 0-delay THERM_EMERG preemption ONLY +100ms later (inside 1000ms debounce window)! */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "50200\n");
    t += 100ULL;
    ctx->last_therm_sample_ms = 0ULL; /* force thermal poll at dt=500ms < 1000ms debounce */
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_EMERG,
          "Q2c: THERM_EMERG bypasses debounce with 0ms delay (hard safety wall)");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") <= 556800000ULL,
          "Q2c: THERM_EMERG slams GPU safety ceiling immediately without ramp delay");

    /* Cool down cleanly to NORMAL */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && ctx->therm == THERM_NORMAL,
          "Q2d: clean exit from EMERG to NORMAL");
    /* Allow recovery ramp to settle at 1392 MHz */
    for (int i = 0; i < 6; i++) {
        t += 1100ULL;
        (void)dijun_perf_daemon_step(ctx, t, false);
    }
    CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
          "Q2e: GPU ceiling smoothly recovered to 1392 MHz");

    /* Q3 + Q4: b000043 44.3 C sustained high-load CRIT hysteresis & stepped ceiling ramp */
    uint64_t ramps_before = ctx->therm_ramp_steps;
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "44300\n"); /* b000043 quiet_mc=44.3C */
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_CRIT,
          "Q3a: 44.3 C enters THERM_CRIT");
    uint64_t gpu_step1 = read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq");
    CHECK(gpu_step1 > 960000000ULL && gpu_step1 < 1392000000ULL &&
          ctx->therm_ramp_steps > ramps_before,
          "Q4a: CRIT entry ramps GPU ceiling smoothly in steps (no 432 MHz cliff drop)");
    t += 1100ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    uint64_t gpu_step2 = read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq");
    CHECK(gpu_step2 <= 960000000ULL && gpu_step2 < gpu_step1,
          "Q4b: subsequent ramp tick settles smoothly to CRIT GPU target ceiling");

    /* 2.0 C widened CRIT hysteresis holds 41.8 C (old 1.5 C exited at 42.0 C and bounced!) */
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "41800\n");
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_CRIT,
          "Q3b: 41.8 C stays latched in CRIT under 2.0 C deadband (zero 42C bounce)");
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "41400\n"); /* < 43.5 - 2.0 */
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_WARN,
          "Q3c: 41.4 C steps down cleanly from CRIT to WARN");

    /* ThermalAware OPT_IN widens CRIT exit deadband further to 2.5 C (holds 41.2 C!) */
    write_f(root, "/data/vendor/dijun/thermal_aware.optin", "1\n");
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "44300\n");
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD &&
          ctx->therm == THERM_CRIT && ctx->thermal_aware_opt_in,
          "Q3d: OPT_IN active & latched in CRIT at 44.3 C");
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "41200\n"); /* >= 43.5 - 2.5 = 41.0 */
    t += 1500ULL;
    CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD && ctx->therm == THERM_CRIT,
          "Q3e: OPT_IN 2.5 C CRIT deadband holds 41.2 C smoothly");

    /* Q5: SocPerf socperf_therm_clamps deduplication across 100 idle 50ms repolls under CRIT */
    {
        dijun_socperf_pkt_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.magic = DIJUN_SOCPERF_PROTO_MAGIC;
        pkt.version = DIJUN_SOCPERF_PROTO_VERSION;
        pkt.msg_type = DIJUN_SP_MSG_RES_BATCH;
        pkt.seq = 1U;
        pkt.sent_mono_ms = t;
        pkt.item_count = 1U;
        pkt.u.items[0].res_id = DIJUN_SP_RES_GLOBAL_BOOST;
        pkt.u.items[0].value = 120LL;
        pkt.u.items[0].ttl_ms = 20000LL;
        size_t wlen = dijun_socperf_pkt_wire_len(&pkt);
        pkt.crc32 = dijun_socperf_pkt_compute_crc32(&pkt, wlen);

        ctx->socperf_rx.ignore_clock_skew_for_test = true;
        bool chg = false;
        CHECK(dijun_socperf_rx_ingest_packet(&ctx->socperf_rx, &pkt, wlen,
                                             getuid(), t, &chg),
              "Q5a: ingest SocPerf boost packet ok");
        uint64_t clamps0 = ctx->socperf_rx.rx_therm_clamps;
        dijun_socperf_arb_target_t out;
        for (int i = 0; i < 100; i++) {
            t += 50ULL;
            (void)dijun_socperf_rx_arbitrate(&ctx->socperf_rx, t, (int)THERM_CRIT,
                                             (int)PERF_MODE_BALANCE, true, false, &out);
            CHECK(out.therm_clamped, "Q5a: out.therm_clamped stays true on every CRIT tick");
        }
        CHECK(ctx->socperf_rx.rx_therm_clamps == clamps0 + 1ULL,
              "Q5b: 100 idle 50ms polls under CRIT record exactly 1 clamp (zero 6395 inflation)");
    }

    /* Q6: FAS thermal-wall anti-sawtooth damping under CRIT (zero fas_jank_jumps inflation) */
    {
        uint64_t janks_before = ctx->fas_jank_jumps;
        uint64_t supp_before = ctx->fas_therm_suppressed_jumps;
        for (uint64_t f = 1ULL; f <= 10ULL; f++) {
            t += 50ULL;
            write_ft_page(root, f, t * 1000000ULL, 22000000ULL /* 22ms jank on 120Hz */, 120U, 3U);
            (void)sample_and_update_pure_p_fas(ctx, t);
        }
        CHECK(ctx->fas_jank_jumps == janks_before &&
              ctx->fas_therm_suppressed_jumps == supp_before + 10ULL &&
              ctx->fas_opp_offset <= 0,
              "Q6: 10 thermal-capped jank frames under CRIT produce 0 sawtooth fas_jank_jumps & offset<=0");
    }

    /* Q8 (P0-3): Ramp + thermd/ztt hard ceiling overlay MUST NEVER exceed hard ceiling */
    {
        /* Cool cleanly back to NORMAL and settle GPU=1392MHz, CPU policy8=3900MHz */
        char opt_p[PATH_MAX];
        snprintf(opt_p, sizeof(opt_p), "%s/data/vendor/dijun/thermal_aware.optin", root);
        (void)unlink(opt_p);
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
        t += 2500ULL;
        (void)dijun_perf_daemon_step(ctx, t, false);
        for (int i = 0; i < 12; i++) {
            t += 2100ULL;
            (void)dijun_perf_daemon_step(ctx, t, false);
        }
        CHECK(ctx->therm == THERM_NORMAL && ctx->ztt_gpu_ceil_hz == 0ULL &&
              read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL &&
              read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL,
              "Q8a: reset to NORMAL full ceilings before thermd/ztt overlay ramp test");

        /* Case A: thermd hard ceiling (GPU=1075.2MHz, policy8=3148.8MHz) sits ABOVE CRIT target
         * (GPU=960MHz, policy8=2793.6MHz) -> step-1 ramp from 1392MHz/3900MHz MUST NOT overshoot
         * thermd hard ceiling (R1 bug jumped to 1200MHz > 1075.2MHz!). */
        ctx->thermd_online = true;
        ctx->thermd_gpu_ceiling_hz = 1075200000ULL;
        ctx->thermd_cpu_ceiling_khz[2] = 2812800ULL;
        ctx->thermd_cpu_ceiling_khz[3] = 3148800ULL;
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "44300\n");
        t += 2500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_CRIT,
              "Q8b: enter CRIT under thermd hard ceiling overlay");
        uint64_t g_cap1 = read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq");
        uint64_t p4_cap1 = read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq");
        uint64_t p8_cap1 = read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq");
        CHECK(g_cap1 <= 1075200000ULL && p4_cap1 <= 2812800ULL && p8_cap1 <= 3148800ULL,
              "Q8b: tick 0 ramped GPU/CPU ceilings strictly <= thermd hard ceiling");

        /* Case B: ZTT hard ceiling tighter than thermd (GPU=806.4MHz, policy8=2553.6MHz) ->
         * immediate clamp <= ZTT ceiling on the very same tick! */
        ctx->ztt_gpu_ceil_hz = 806400000ULL;
        ctx->ztt_cpu_ceil_khz[3] = 2553600ULL;
        ctx->ztt_ceil_dirty = true;
        t += 100ULL;
        (void)dijun_perf_daemon_step(ctx, t, false);
        CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") <= 806400000ULL &&
              read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") <= 2553600ULL,
              "Q8c: ZTT hard ceiling overlay immediately clamps ramped GPU/CPU ceilings <= ZTT cap");

        ctx->thermd_online = false;
        ctx->thermd_gpu_ceiling_hz = 0ULL;
        ctx->thermd_cpu_ceiling_khz[2] = 0ULL;
        ctx->thermd_cpu_ceiling_khz[3] = 0ULL;
        ctx->ztt_gpu_ceil_hz = 0ULL;
        ctx->ztt_cpu_ceil_khz[3] = 0ULL;
        ctx->ztt_ceil_dirty = true;
    }

    /* Q9 (P1-1): High-frequency 50ms frame updates MUST NOT defeat 1000ms ramp cadence */
    {
        /* Enable OPT_IN (1 OPP/s step) and reset cleanly to NORMAL @ 1392 MHz */
        write_f(root, "/data/vendor/dijun/thermal_aware.optin", "1\n");
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
        t += 2500ULL;
        (void)dijun_perf_daemon_step(ctx, t, false);
        for (int i = 0; i < 12; i++) {
            t += 2100ULL;
            (void)dijun_perf_daemon_step(ctx, t, false);
        }
        CHECK(ctx->thermal_aware_opt_in && ctx->therm == THERM_NORMAL &&
              ctx->ztt_gpu_ceil_hz == 0ULL &&
              read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
              "Q9a: OPT_IN active at NORMAL 1392 MHz before 50ms ramp-rate test");

        /* Enter CRIT: 1st step moves GPU 1392 -> 1296 MHz (1 OPP) and sets ramp_pending */
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "44300\n");
        t += 2500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_THERMAL_GUARD &&
              ctx->therm == THERM_CRIT,
              "Q9b: enter CRIT under OPT_IN");
        uint64_t gpu_after_s1 = read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq");
        uint64_t steps_after_s1 = ctx->therm_ramp_steps;
        CHECK(gpu_after_s1 == 1296000000ULL && ctx->therm_ramp_pending,
              "Q9b: CRIT tick 0 steps exactly 1 OPP (1392->1296 MHz) and marks ramp pending");

        /* Fire 15 high-frequency 50ms steps (750ms < 1000ms) with FAS/touch forcing apply_perf_profile */
        for (int i = 1; i <= 15; i++) {
            t += 50ULL;
            write_ft_page(root, 100ULL + (uint64_t)i, t * 1000000ULL, 10000000ULL, 120U, 0U);
            (void)dijun_perf_daemon_step(ctx, t, true);
        }
        CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == gpu_after_s1 &&
              ctx->therm_ramp_steps == steps_after_s1 && ctx->therm_ramp_pending,
              "Q9c: 15 consecutive 50ms frame ticks (750ms < 1000ms) advance 0 ramp steps");

        /* Cross 1000ms boundary (+300ms -> 1050ms elapsed): advances exactly 1 OPP (1296 -> 1200 MHz)! */
        t += 300ULL;
        (void)dijun_perf_daemon_step(ctx, t, false);
        CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 1200000000ULL &&
              ctx->therm_ramp_steps > steps_after_s1,
              "Q9d: crossing 1000ms cadence advances GPU exactly 1 OPP (1296->1200 MHz)");
    }

    /* Q10 (P1-2): Missing critical thermal sensor (!tz_critical_valid) bypasses debounce -> 0ms WARN */
    {
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
        t += 1500ULL;
        CHECK(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE &&
              ctx->therm == THERM_NORMAL,
              "Q10a: transition cleanly to NORMAL (arms 1400ms OPT_IN debounce window)");
        uint64_t deb_before_missing = ctx->therm_debounce_skips;

        /* Only +200ms later (well inside 1400ms debounce window!), remove quiet_therm sensor node */
        char tz0_p[PATH_MAX];
        snprintf(tz0_p, sizeof(tz0_p), "%s/sys/class/thermal/thermal_zone0/temp", root);
        (void)unlink(tz0_p);
        t += 200ULL;
        sample_thermal(ctx, t);
        CHECK(!ctx->tz_critical_valid && ctx->therm == THERM_WARN &&
              ctx->therm_debounce_skips == deb_before_missing,
              "Q10b: missing critical sensor (!tz_critical_valid) enters Fail-Closed WARN in 0ms (exempt from debounce)");

        /* Restore sensor node so cleanup/status stays tidy */
        write_f(root, "/sys/class/thermal/thermal_zone0/temp", "35000\n");
    }

    /* Status snapshot verification */
    {
        char st_p[PATH_MAX];
        snprintf(st_p, sizeof(st_p), "%s/data/vendor/dijun/perf_daemon.status", root);
        write_status_snapshot_path(ctx, st_p);
        char sbuf[8192];
        read_f(root, "/data/vendor/dijun/perf_daemon.status", sbuf, sizeof(sbuf));
        CHECK(strstr(sbuf, "therm_smooth=1,2500,1400,") != NULL &&
              strlen(sbuf) < 2900U,
              "Q7a: status snapshot compact (<2900B) and exports NEW-Q therm_smooth telemetry");
    }

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    CHECK(count_open_fds() == fd_base, "Q7b: strict fd_delta == 0");
}

int main(void)
{
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = getenv("TMPDIR");
    const char *home = getenv("HOME");
    char root[PATH_MAX];
    if (base && base[0]) {
        snprintf(root, sizeof(root), "%s/g1_fix_perf_%d", base, (int)getpid());
    } else if (home && home[0]) {
        snprintf(root, sizeof(root), "%s/.cache/paeonia-tmp/g1_fix_perf_%d", home, (int)getpid());
    } else {
        snprintf(root, sizeof(root), "./g1_fix_perf_%d", (int)getpid());
    }
    run_tests(root);
    printf("test_g1_fix_thermal_hysteresis_and_optin: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
