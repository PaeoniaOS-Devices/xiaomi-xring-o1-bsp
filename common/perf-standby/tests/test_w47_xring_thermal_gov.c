/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_w47_xring_thermal_gov.c -- Comprehensive 3-Mode Host Stress Suite
 * (Normal -O2, ASan+UBSan+LSan, TSan) for W47-XRING-THERMAL-GOV.
 *
 * Covers:
 *   T1. Fake shell-thermal=95000 / soc-lowtemp / virtual zone strictly ignored
 *   T2. Multi-domain OPP hysteresis & anti-bounce debounce (CPU 4 clusters + GPU + NPU 5 OPPs + DDR 10 OPPs)
 *   T3. Independent NPU-only thermal escalation across all 5 OPPs (1200->855->538->355->177 MHz)
 *   T4. Race-free perf_daemon coordination (STANDBY_YIELD=0 writes, COOP_SYNTH min(perf, thermal),
 *       boosted scaling_min_freq safe lowering before scaling_max_freq, DTPC-v1 ceiling roundtrip)
 *   T5. Strict allowlist write gate blocks unauthorized paths + zero charger write enforcement
 *   T6. SIGTERM graceful baseline restore + pidfile cleanup + thermd_alive=0 (subprocess test)
 *   T7. Multi-threaded TSan concurrency stress (step + status reader + mock perf_daemon writer)
 *   T8. Strict fd_delta == 0 invariant across full run
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_thermd_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            g_pass++;                                                              \
        } else {                                                                   \
            g_fail++;                                                              \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));      \
        }                                                                          \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static void mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_str(const char *root, const char *rel, const char *content)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(dir);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(content);
        ssize_t w = write(fd, content, len);
        (void)w;
        close(fd);
    }
}

static uint64_t read_u64_rel(const char *root, const char *rel)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    int fd = open(full, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0ULL;
    }
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) {
        return 0ULL;
    }
    buf[n] = '\0';
    return (uint64_t)strtoull(buf, NULL, 10);
}

static bool read_file_rel(const char *root, const char *rel, char *buf, size_t cap)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    int fd = open(full, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return false;
    }
    buf[n] = '\0';
    return true;
}

static void setup_mock_xring_sysfs(const char *root)
{
    /* Thermal zones including emulated shell-thermal=95000 & soc-lowtemp=1000 */
    write_file_str(root, "/sys/class/thermal/thermal_zone0/type", "shell-thermal\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone0/temp", "95000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone1/type", "soc-lowtemp\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone1/temp", "1000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone2/type", "VIRTUAL-SENSOR0\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone2/temp", "99000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone22/type", "soc-thermal\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "42000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone27/type", "npu-ss-max\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone27/temp", "38000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone28/type", "gpu-ss-max\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone28/temp", "36000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone29/type", "quiet_therm\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone29/temp", "28000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone30/type", "cpu_therm\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone30/temp", "34000\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone38/type", "battery\n");
    write_file_str(root, "/sys/class/thermal/thermal_zone38/temp", "27000\n");

    /* CPU 4 clusters (policy0/2/4/8, with policy8 DTS listing 4003200 but cpuinfo_max=3897600) */
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq", "334230\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq", "1795200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq", "334230\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", "1795200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_available_frequencies",
                   "334230 417790 557060 643200 835200 1036800 1228800 1411200 1603200 1795200\n");

    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_min_freq", "417790\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/cpuinfo_max_freq", "1891200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_min_freq", "417790\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq", "1891200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_available_frequencies",
                   "417790 557060 691200 844800 1017600 1200000 1363200 1536000 1718400 1891200\n");

    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_min_freq", "691200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/cpuinfo_max_freq", "3398400\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq", "691200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq", "3398400\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_available_frequencies",
                   "691200 816000 940800 1142400 1344000 1555200 1728000 1900800 2083200 2236800 2380800 2544000 2678400 2812800 2928000 3043200 3120000 3196800 3398400\n");

    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_min_freq", "1891200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_max_freq", "3897600\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "1891200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", "3897600\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_available_frequencies",
                   "1891200 2044800 2198400 2400000 2592000 2793600 2976000 3148800 3264000 3398400 3542400 3696000 3792000 3897600 4003200\n");

    /* GPU devfreq (15 live OPPs) */
    write_file_str(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    write_file_str(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    write_file_str(root, "/sys/class/devfreq/gpufreq/available_frequencies",
                   "52225000 104450000 156675000 208900000 278530000 334230000 441600000 556800000 672000000 806400000 960000000 1075200000 1200000000 1296000000 1392000000\n");

    /* NPU devfreq (5 exact OPPs from O1_npu_freq.dtsi) */
    write_file_str(root, "/sys/class/devfreq/npu_freq/min_freq", "177000000\n");
    write_file_str(root, "/sys/class/devfreq/npu_freq/max_freq", "1200000000\n");
    write_file_str(root, "/sys/class/devfreq/npu_freq/available_frequencies",
                   "177000000 355000000 538000000 855000000 1200000000\n");

    /* DDR devfreq (10 exact live FDT OPPs) */
    write_file_str(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "836000000\n");
    write_file_str(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n");
    write_file_str(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
                   "836000000 1672000000 2133000000 2750000000 3608000000 4200000000 5472000000 6400000000 8533000000 9600000000\n");

    /* Panel backlight node for Contract C P0-07 readability gate */
    write_file_str(root, "/sys/class/backlight/panel0-backlight/brightness", "512\n");
}

static void init_cfg_for_root(dijun_thermd_config_t *cfg, const char *root)
{
    dijun_thermd_config_defaults(cfg);
    snprintf(cfg->sysfs_root, sizeof(cfg->sysfs_root), "%s", root);
    snprintf(cfg->log_path, sizeof(cfg->log_path), "%s/data/vendor/thermal/thermd.log", root);
    snprintf(cfg->pid_path, sizeof(cfg->pid_path), "%s/data/vendor/thermal/thermd.pid", root);
    snprintf(cfg->status_path, sizeof(cfg->status_path), "%s/data/vendor/thermal/thermd.status", root);
    snprintf(cfg->ceiling_path, sizeof(cfg->ceiling_path), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    snprintf(cfg->ceiling_mirror_path, sizeof(cfg->ceiling_mirror_path), "%s/data/vendor/thermal/thermal_ceiling.conf", root);
    snprintf(cfg->perf_status_path, sizeof(cfg->perf_status_path), "%s/data/vendor/dijun/perf_daemon.status", root);
}

static void test_t1_t2_t3_multi_domain_hysteresis(const char *base_dir)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t123", base_dir);
    setup_mock_xring_sysfs(root);

    dijun_thermd_config_t cfg;
    init_cfg_for_root(&cfg, root);
    cfg.rise_debounce_ticks = 2U;
    cfg.clear_debounce_ticks = 2U;

    dijun_thermd_ctx_t ctx;
    CHECK(dijun_thermd_init(&ctx, &cfg) == 0, "T1 init");
    CHECK(ctx.ignored_emulated_zones == 3U, "T1 skipped shell-thermal + soc-lowtemp + VIRTUAL-SENSOR0");
    CHECK(ctx.present_cpu_clusters == 4U, "T1 4 CPU clusters present");
    CHECK(ctx.present_devfreqs == 3U, "T1 3 devfreq domains (GPU/NPU/DDR) present");

    /* T1: Fake shell-thermal=95000 & VIRTUAL=99000 must stay at L0 */
    int lvl = dijun_thermd_step(&ctx, 1000ULL);
    CHECK(lvl == 0, "T1 fake shell-thermal=95000 ignored -> L0");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL, "T1 p8 full");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/npu_freq/max_freq") == 1200000000ULL, "T1 npu full");

    /* T2a: Single-sample transient spike (69C for 1 tick, then back to 42C) rejected by debounce=2 */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "69000\n");
    lvl = dijun_thermd_step(&ctx, 2000ULL);
    CHECK(lvl == 0, "T2a 1-tick transient 69C spike absorbed by rise_debounce=2");
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "42000\n");
    lvl = dijun_thermd_step(&ctx, 3000ULL);
    CHECK(lvl == 0, "T2a spike cleared back to L0 without write");

    /* T2b: Sustained SoC rise L1(63C)->L2(69C)->L3(75C)->L4(82C) across CPU+GPU+NPU+DDR */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "63000\n");
    (void)dijun_thermd_step(&ctx, 4000ULL);
    lvl = dijun_thermd_step(&ctx, 5000ULL);
    CHECK(lvl == 1, "T2b sustained 63C -> L1");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3398400ULL, "T2b L1 p8");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 960000000ULL, "T2b L1 gpu");

    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "69000\n");
    (void)dijun_thermd_step(&ctx, 6000ULL);
    lvl = dijun_thermd_step(&ctx, 7000ULL);
    CHECK(lvl == 2, "T2b sustained 69C -> L2");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 2793600ULL, "T2b L2 p8");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/npu_freq/max_freq") == 855000000ULL, "T2b L2 npu coupled");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 8533000000ULL, "T2b L2 ddr coupled");

    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "82000\n");
    (void)dijun_thermd_step(&ctx, 8000ULL);
    lvl = dijun_thermd_step(&ctx, 9000ULL);
    CHECK(lvl == 4, "T2b sustained 82C -> L4");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq") == 1036800ULL, "T2b L4 p0");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq") == 1017600ULL, "T2b L4 p2");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq") == 1344000ULL, "T2b L4 p4");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 1891200ULL, "T2b L4 p8");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 441600000ULL, "T2b L4 gpu");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 2750000000ULL, "T2b L4 ddr");

    /* Hysteresis hold at 78C (>=76C clear threshold): must remain L4 */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "78000\n");
    (void)dijun_thermd_step(&ctx, 10000ULL);
    lvl = dijun_thermd_step(&ctx, 11000ULL);
    CHECK(lvl == 4, "T2b hysteresis holds L4 at 78C");

    /* Cooldown to 50C -> returns to L0 after clear_debounce=2 */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "50000\n");
    lvl = dijun_thermd_step(&ctx, 12000ULL);
    CHECK(lvl == 4, "T2b 1st cool tick held by clear_debounce=2");
    lvl = dijun_thermd_step(&ctx, 13000ULL);
    CHECK(lvl == 0, "T2b 2nd cool tick restores L0");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL, "T2b L0 p8 restored");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 9600000000ULL, "T2b L0 ddr restored");

    /* T3: Independent NPU-only 5-OPP thermal ladder (1200 -> 855 -> 538 -> 355 -> 177 MHz) */
    static const struct { const char *t; uint64_t exp_npu; } k_npu_steps[4] = {
        { "63000\n", 855000000ULL },
        { "69000\n", 538000000ULL },
        { "75000\n", 355000000ULL },
        { "81000\n", 177000000ULL },
    };
    uint64_t ts = 14000ULL;
    for (int i = 0; i < 4; ++i) {
        write_file_str(root, "/sys/class/thermal/thermal_zone27/temp", k_npu_steps[i].t);
        (void)dijun_thermd_step(&ctx, ts); ts += 1000ULL;
        (void)dijun_thermd_step(&ctx, ts); ts += 1000ULL;
        CHECK(read_u64_rel(root, "/sys/class/devfreq/npu_freq/max_freq") == k_npu_steps[i].exp_npu,
              "T3 NPU 5-OPP step exact match");
    }
    /* Emergency bypass >=85C on SoC triggers immediately in 1 tick */
    write_file_str(root, "/sys/class/thermal/thermal_zone27/temp", "40000\n");
    (void)dijun_thermd_step(&ctx, ts); ts += 1000ULL;
    (void)dijun_thermd_step(&ctx, ts); ts += 1000ULL;
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "86000\n");
    lvl = dijun_thermd_step(&ctx, ts);
    CHECK(lvl == 4, "T3 emergency >=85C bypasses rise_debounce in 1 tick");

    dijun_thermd_restore_baselines(&ctx);
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL, "T3 restore p8");
    CHECK(read_u64_rel(root, "/sys/class/devfreq/npu_freq/max_freq") == 1200000000ULL, "T3 restore npu");
    dijun_thermd_destroy(&ctx);
}

static void test_t4_t5_perf_coop_and_security(const char *base_dir)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t45", base_dir);
    setup_mock_xring_sysfs(root);

    /* Simulate perf_daemon in STANDBY with low standby caps */
    write_file_str(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", "835200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq", "1017600\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq", "1344000\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", "1891200\n");
    write_file_str(root, "/sys/class/devfreq/gpufreq/max_freq", "278530000\n");
    write_file_str(root, "/data/vendor/dijun/perf_daemon.status",
                   "version=2.8.0-w49f-t1\n"
                   "state=STANDBY\n"
                   "perf_mode=balance\n"
                   "screen_on=0\n"
                   "aod_doze_active=0\n"
                   "perf_hb_mono_ms=1000\n"
                   "perf_hb_ttl_ms=45000\n"
                   "tz_valid_mask=0x7\n"
                   "policy0_min_khz=334230\n"
                   "policy0_max_khz=835200\n"
                   "policy2_min_khz=417790\n"
                   "policy2_max_khz=1017600\n"
                   "policy4_min_khz=691200\n"
                   "policy4_max_khz=1344000\n"
                   "policy8_min_khz=1891200\n"
                   "policy8_max_khz=1891200\n"
                   "gpu_min_hz=52225000\n"
                   "gpu_max_hz=278530000\n"
                   "ddr_min_hz=836000000\n");

    dijun_thermd_config_t cfg;
    init_cfg_for_root(&cfg, root);
    cfg.rise_debounce_ticks = 1U;
    cfg.clear_debounce_ticks = 1U;
    cfg.l05_watchdog_mode = false; /* Exercise legacy cooperative clamp synthesis */

    dijun_thermd_ctx_t ctx;
    CHECK(dijun_thermd_init(&ctx, &cfg) == 0, "T4 init");

    /* T4a: STANDBY_YIELD must emit ZERO CPU/GPU writes and NEVER raise standby ceiling */
    (void)dijun_thermd_step(&ctx, 1000ULL);
    CHECK(ctx.owner_mode == DIJUN_OWNER_STANDBY_YIELD, "T4a owner_mode=STANDBY_YIELD");
    CHECK(ctx.sysfs_writes == 0ULL, "T4a zero sysfs writes during STANDBY_YIELD");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 1891200ULL,
          "T4a standby p8 preserved");

    /* T4b: Screen wakes -> perf_daemon enters INTERACTION (powersave caps + boosted scaling_min_freq) */
    write_file_str(root, "/sys/class/backlight/panel0-backlight/brightness", "512\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", "1411200\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy2/scaling_max_freq", "1536000\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq", "2380800\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq", "2592000\n");
    write_file_str(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", "3897600\n");
    write_file_str(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    write_file_str(root, "/data/vendor/dijun/perf_daemon.status",
                   "version=2.8.0-w49f-t1\n"
                   "state=INTERACTION\n"
                   "perf_mode=powersave\n"
                   "screen_on=1\n"
                   "aod_doze_active=0\n"
                   "perf_hb_mono_ms=2000\n"
                   "perf_hb_ttl_ms=5000\n"
                   "tz_valid_mask=0x7\n"
                   "policy0_min_khz=835200\n"
                   "policy0_max_khz=1411200\n"
                   "policy2_min_khz=1017600\n"
                   "policy2_max_khz=1536000\n"
                   "policy4_min_khz=1728000\n"
                   "policy4_max_khz=2380800\n"
                   "policy8_min_khz=2592000\n"
                   "policy8_max_khz=3897600\n"
                   "gpu_min_hz=556800000\n"
                   "gpu_max_hz=1392000000\n"
                   "ddr_min_hz=2133000000\n");

    /* Heat SoC to L3 (75C): thermal p0=1228800 (<perf 1411200), p8=2198400 (<perf min 2592000 & max 3897600)!
     * Must lower p8 scaling_min_freq -> 2198400 first, then scaling_max_freq -> 2198400!
     * And for p4: min(perf=2380800, therm=1900800) = 1900800! */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "75000\n");
    int lvl = dijun_thermd_step(&ctx, 2000ULL);
    CHECK(lvl == 3, "T4b L3 thermal active");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_min_freq") == 2198400ULL,
          "T4b lowered boosted p8 scaling_min_freq <= ceiling");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 2198400ULL,
          "T4b p8 capped to 2198400");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq") == 1900800ULL,
          "T4b p4 min(perf 2380800, therm 1900800)=1900800");
    uint64_t writes_after_l3 = ctx.sysfs_writes;

    /* Next steady tick at same L3: ZERO redundant writes (no oscillation!) */
    (void)dijun_thermd_step(&ctx, 3000ULL);
    CHECK(ctx.sysfs_writes == writes_after_l3, "T4b zero ping-pong writes on steady L3");

    /* Verify DTPC-v1 ceiling file roundtrip parse (as perf_daemon consumer would read it) */
    char ceil_buf[2048];
    CHECK(read_file_rel(root, "/data/vendor/dijun/thermal_ceiling.conf", ceil_buf, sizeof(ceil_buf)),
          "T4c ceiling file published");
    dijun_thermal_ceiling_t parsed;
    CHECK(dijun_parse_thermal_ceiling_text(ceil_buf, &parsed), "T4c DTPC-v1 parse ok");
    CHECK(parsed.thermd_alive && parsed.overall_level == 3 && parsed.cpu_ceiling_khz[3] == 2198400ULL,
          "T4c DTPC-v1 fields exact");
    CHECK(dijun_synthesize_ceiling_u64(3897600ULL, parsed.cpu_ceiling_khz[3], 3897600ULL) == 2198400ULL,
          "T4c perf_daemon synthesis helper min(perf, therm)");

    /* Cooldown to L0 while perf_daemon is in powersave (p0_max=1411200, p4_max=2380800):
     * thermd must restore to min(perf_target, hw_max) and NEVER overshoot powersave! */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "45000\n");
    lvl = dijun_thermd_step(&ctx, 4000ULL);
    CHECK(lvl == 0, "T4d cooldown to L0");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq") == 1411200ULL,
          "T4d L0 cooldown respects perf_daemon powersave cap 1411200");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq") == 2380800ULL,
          "T4d L0 cooldown respects perf_daemon powersave cap 2380800");

    /* T5: Strict allowlist write gate blocks traversal & non-whitelisted paths */
    CHECK(!dijun_thermd_is_whitelisted_write_path(&ctx, "/sys/class/thermal/thermal_zone0/temp"),
          "T5 reject thermal_zone write");
    CHECK(!dijun_thermd_is_whitelisted_write_path(&ctx, "/etc/passwd"), "T5 reject /etc/passwd");
    CHECK(!dijun_thermd_is_whitelisted_write_path(&ctx, "/sys/devices/system/cpu/../thermal/x"),
          "T5 reject dotdot traversal");
    CHECK(dijun_thermd_safe_write_freq(&ctx, "/tmp/unauthorized_node", 1000ULL, 2000ULL) == -EPERM,
          "T5 safe_write_freq returns -EPERM on non-whitelisted path");
    CHECK(ctx.blocked_writes == 1ULL, "T5 blocked_writes counter incremented");

    dijun_thermd_destroy(&ctx);

    /* T4e: R4P10-W5 default L0.5 watchdog mode (>=92C Die / >=50C Skin hard survival only) */
    {
        char wroot[PATH_MAX];
        snprintf(wroot, sizeof(wroot), "%s/t4e_l05", base_dir);
        setup_mock_xring_sysfs(wroot);
        write_file_str(wroot, "/data/vendor/dijun/perf_daemon.status",
                       "version=2.8.0-w49f-t1\nstate=INTERACTION\nperf_mode=performance\n"
                       "screen_on=1\naod_doze_active=0\n"
                       "perf_hb_mono_ms=1000\nperf_hb_ttl_ms=5000\ntz_valid_mask=0x7\n"
                       "policy0_min_khz=1228800\npolicy0_max_khz=1795200\n"
                       "policy2_min_khz=1363200\npolicy2_max_khz=1891200\n"
                       "policy4_min_khz=2544000\npolicy4_max_khz=3398400\n"
                       "policy8_min_khz=2793600\npolicy8_max_khz=3897600\n"
                       "gpu_min_hz=672000000\ngpu_max_hz=1392000000\nddr_min_hz=2750000000\n");

        dijun_thermd_config_t wcfg;
        init_cfg_for_root(&wcfg, wroot);
        CHECK(wcfg.l05_watchdog_mode == true, "T4e default l05_watchdog_mode is true");

        dijun_thermd_ctx_t wctx;
        CHECK(dijun_thermd_init(&wctx, &wcfg) == 0, "T4e init");

        /* 75C SoC + 85C GPU + 44C skin while perf_daemon alive -> ZERO sysfs writes, L0! */
        write_file_str(wroot, "/sys/class/thermal/thermal_zone22/temp", "75000\n");
        write_file_str(wroot, "/sys/class/thermal/thermal_zone28/temp", "85000\n");
        write_file_str(wroot, "/sys/class/thermal/thermal_zone29/temp", "44000\n");
        CHECK(dijun_thermd_step(&wctx, 1000ULL) == 0, "T4e L0.5 stays L0 at 85C die / 44C skin");
        CHECK(wctx.sysfs_writes == 0ULL, "T4e L0.5 emits 0 sysfs writes below 92C/50C");
        CHECK(read_u64_rel(wroot, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL,
              "T4e cooler-clip / gaming full X925 preserved");

        /* >=92C Die -> immediate L4 survival clamp in 1 tick */
        write_file_str(wroot, "/sys/class/thermal/thermal_zone22/temp", "92500\n");
        CHECK(dijun_thermd_step(&wctx, 2000ULL) == 4, "T4e >=92C die trips L0.5 L4 immediately");
        CHECK(wctx.l05_watchdog_tripped == true, "T4e l05_watchdog_tripped=1");
        CHECK(read_u64_rel(wroot, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 1891200ULL,
              "T4e L0.5 emergency clamped policy8");

        /* Cooldown <=86C Die & <=47C Skin -> releases cleanly */
        write_file_str(wroot, "/sys/class/thermal/thermal_zone22/temp", "84000\n");
        write_file_str(wroot, "/sys/class/thermal/thermal_zone28/temp", "80000\n");
        CHECK(dijun_thermd_step(&wctx, 3000ULL) == 0, "T4e <=86C die clears L0.5");
        CHECK(wctx.l05_watchdog_tripped == false, "T4e l05_watchdog_tripped=0");

        /* >=50C Skin -> immediate L4 survival clamp */
        write_file_str(wroot, "/sys/class/thermal/thermal_zone29/temp", "50500\n");
        CHECK(dijun_thermd_step(&wctx, 4000ULL) == 4, "T4e >=50C skin trips L0.5 L4 immediately");
        CHECK(wctx.l05_watchdog_tripped == true, "T4e skin trip flag set");

        dijun_thermd_destroy(&wctx);
    }
}

/* ---------- T7: Multi-threaded TSan Concurrency Stress ---------- */

typedef struct {
    dijun_thermd_ctx_t *ctx;
    const char *root;
    atomic_int stop;
    atomic_int reads;
} tsan_args_t;

static void *tsan_reader_thread(void *arg)
{
    tsan_args_t *a = (tsan_args_t *)arg;
    char buf[2048];
    while (!atomic_load(&a->stop)) {
        size_t n = dijun_thermd_format_status(a->ctx, buf, sizeof(buf));
        if (n > 0U) {
            atomic_fetch_add(&a->reads, 1);
        }
        struct timespec ts = { 0, 1000000L }; /* 1ms */
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

static void *tsan_temp_mutator_thread(void *arg)
{
    tsan_args_t *a = (tsan_args_t *)arg;
    static const char *const k_seq[] = { "45000\n", "65000\n", "75000\n", "82000\n", "50000\n" };
    int idx = 0;
    while (!atomic_load(&a->stop)) {
        write_file_str(a->root, "/sys/class/thermal/thermal_zone22/temp", k_seq[idx % 5]);
        write_file_str(a->root, "/sys/class/thermal/thermal_zone27/temp", k_seq[(idx + 2) % 5]);
        idx++;
        struct timespec ts = { 0, 2000000L }; /* 2ms */
        (void)nanosleep(&ts, NULL);
    }
    return NULL;
}

static void test_t7_tsan_concurrency(const char *base_dir)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t7", base_dir);
    setup_mock_xring_sysfs(root);

    dijun_thermd_config_t cfg;
    init_cfg_for_root(&cfg, root);
    cfg.rise_debounce_ticks = 1U;
    cfg.clear_debounce_ticks = 1U;

    dijun_thermd_ctx_t ctx;
    CHECK(dijun_thermd_init(&ctx, &cfg) == 0, "T7 init");

    tsan_args_t a;
    a.ctx = &ctx;
    a.root = root;
    atomic_init(&a.stop, 0);
    atomic_init(&a.reads, 0);

    pthread_t th_r1, th_r2, th_mut;
    CHECK(pthread_create(&th_r1, NULL, tsan_reader_thread, &a) == 0, "T7 spawn reader1");
    CHECK(pthread_create(&th_r2, NULL, tsan_reader_thread, &a) == 0, "T7 spawn reader2");
    CHECK(pthread_create(&th_mut, NULL, tsan_temp_mutator_thread, &a) == 0, "T7 spawn mutator");

    for (uint64_t step = 0ULL; step < 60ULL; ++step) {
        (void)dijun_thermd_step(&ctx, 1000ULL + step * 500ULL);
        struct timespec ts = { 0, 1500000L };
        (void)nanosleep(&ts, NULL);
    }

    atomic_store(&a.stop, 1);
    pthread_join(th_r1, NULL);
    pthread_join(th_r2, NULL);
    pthread_join(th_mut, NULL);

    CHECK(atomic_load(&a.reads) >= 10, "T7 concurrent status reads completed");
    dijun_thermd_restore_baselines(&ctx);
    dijun_thermd_destroy(&ctx);
}

/* ---------- T6: End-to-End Subprocess CLI + SIGTERM Restore Test ---------- */

static void test_t6_cli_and_sigterm(const char *base_dir, const char *daemon_bin)
{
    if (!daemon_bin || daemon_bin[0] == '\0') {
        return;
    }
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t6", base_dir);
    setup_mock_xring_sysfs(root);

    /* 1) --dry-run --once at 83C must write ZERO sysfs changes */
    write_file_str(root, "/sys/class/thermal/thermal_zone22/temp", "83000\n");
    pid_t p = fork();
    if (p == 0) {
        execl(daemon_bin, daemon_bin, "--sysfs-root", root, "--dry-run", "--once", "--status", (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "T6 --dry-run --once --status exit 0");
    CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL,
          "T6 --dry-run wrote 0 sysfs");

    /* 2) Continuous daemon -> throttle to L4 -> SIGTERM -> auto restore + pidfile removed + thermd_alive=0 */
    char pid_path[PATH_MAX];
    snprintf(pid_path, sizeof(pid_path), "%s/data/vendor/thermal/thermd.pid", root);

    pid_t dp = fork();
    if (dp == 0) {
        execl(daemon_bin, daemon_bin,
              "--sysfs-root", root,
              "--interval-ms", "50",
              "--rise-debounce", "1",
              "--clear-debounce", "1",
              (char *)NULL);
        _exit(127);
    }
    CHECK(dp > 0, "T6 fork daemon");
    if (dp > 0) {
        bool hit_l4 = false;
        for (int tries = 0; tries < 60; ++tries) {
            struct stat pst;
            if (stat(pid_path, &pst) == 0 &&
                read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 1891200ULL &&
                read_u64_rel(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 2750000000ULL) {
                hit_l4 = true;
                break;
            }
            struct timespec ts = { 0, 25000000L }; /* 25ms */
            (void)nanosleep(&ts, NULL);
        }
        CHECK(hit_l4, "T6 live daemon throttled p8=1891200 + ddr=2750000000 & wrote pidfile");

        kill(dp, SIGTERM);
        int dst = 0;
        waitpid(dp, &dst, 0);
        CHECK(WIFEXITED(dst) && WEXITSTATUS(dst) == 0, "T6 SIGTERM clean exit 0");

        struct stat pst;
        CHECK(stat(pid_path, &pst) != 0, "T6 pidfile removed on SIGTERM");
        CHECK(read_u64_rel(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL,
              "T6 SIGTERM restored policy8=3897600");
        CHECK(read_u64_rel(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
              "T6 SIGTERM restored gpufreq=1392000000");
        CHECK(read_u64_rel(root, "/sys/class/devfreq/npu_freq/max_freq") == 1200000000ULL,
              "T6 SIGTERM restored npu_freq=1200000000");
        CHECK(read_u64_rel(root, "/sys/class/devfreq/ddr_devfreq/max_freq") == 9600000000ULL,
              "T6 SIGTERM restored ddr_devfreq=9600000000");

        char sbuf[2048];
        CHECK(read_file_rel(root, "/data/vendor/thermal/thermd.status", sbuf, sizeof(sbuf)),
              "T6 thermd.status readable after exit");
        CHECK(strstr(sbuf, "thermd_alive=0") != NULL, "T6 thermd_alive=0 published on clean exit");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <tmp_dir> [host_thermd_bin]\n", argv[0]);
        return 2;
    }
    const char *tmp_dir = argv[1];
    const char *daemon_bin = (argc >= 3) ? argv[2] : NULL;

    int fd_before = count_open_fds();
    test_t1_t2_t3_multi_domain_hysteresis(tmp_dir);
    test_t4_t5_perf_coop_and_security(tmp_dir);
    test_t7_tsan_concurrency(tmp_dir);
    test_t6_cli_and_sigterm(tmp_dir, daemon_bin);
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -1;
    CHECK(fd_delta == 0, "T8 fd_delta == 0");

    printf("TEST_W47_XRING_THERMAL_GOV pass=%d fail=%d fd_delta=%d status=%s\n",
           g_pass, g_fail, fd_delta, (g_fail == 0) ? "PASS" : "FAIL");
    return (g_fail == 0) ? 0 : 1;
}
