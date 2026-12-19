/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r8r8_lane_a_perf_thermal.c -- Regression tests for R8-r8 Lane A
 * persistent shell-thermal guard in dijun_thermd_core.c.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_thermd_core.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static void mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    int n = snprintf(buf, sizeof(buf), "%s", path);
    assert(n > 0 && (size_t)n < sizeof(buf));
    for (char *p = buf + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    assert(mkdir(buf, 0755) == 0 || errno == EEXIST);
}

static void write_file(const char *root, const char *rel, const char *content, mode_t mode)
{
    char path[PATH_MAX];
    char dir[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s%s", root, rel);
    assert(n > 0 && (size_t)n < sizeof(path));
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    assert(sl != NULL);
    *sl = '\0';
    mkdir_p(dir);
    (void)chmod(path, 0644);
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t len = strlen(content);
    assert(write(fd, content, len) == (ssize_t)len);
    assert(close(fd) == 0);
    assert(chmod(path, mode) == 0);
}

static void read_file_trim(const char *root, const char *rel, char *buf, size_t cap)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s%s", root, rel);
    assert(n > 0 && (size_t)n < sizeof(path));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(fd >= 0);
    ssize_t r = read(fd, buf, cap - 1U);
    assert(r >= 0);
    buf[r] = '\0';
    close(fd);
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r')) {
        buf[--r] = '\0';
    }
}

static void populate_base_fixture(const char *sr, bool include_skin,
                                  int soc_mc, int gpu_mc, int skin_mc, int batt_mc)
{
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%d\n", soc_mc);
    write_file(sr, "/sys/class/thermal/thermal_zone0/type", "soc-thermal\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone0/temp", tmp, 0444);
    snprintf(tmp, sizeof(tmp), "%d\n", gpu_mc);
    write_file(sr, "/sys/class/thermal/thermal_zone1/type", "gpu-crg\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone1/temp", tmp, 0444);
    if (include_skin) {
        snprintf(tmp, sizeof(tmp), "%d\n", skin_mc);
        write_file(sr, "/sys/class/thermal/thermal_zone2/type", "quiet_therm\n", 0444);
        write_file(sr, "/sys/class/thermal/thermal_zone2/temp", tmp, 0444);
    }
    snprintf(tmp, sizeof(tmp), "%d\n", batt_mc);
    write_file(sr, "/sys/class/thermal/thermal_zone3/type", "battery\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone3/temp", tmp, 0444);

    write_file(sr, "/sys/class/thermal/thermal_zone25/type", "shell-thermal\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone25/temp", "35000\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone25/emul_temp", "35000\n", 0664);
    write_file(sr, "/sys/class/thermal/thermal_zone25/mode", "enabled\n", 0664);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_type", "passive\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", "25000\n", 0664);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_1_type", "passive\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_1_temp", "35000\n", 0664);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_2_type", "critical\n", 0444);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_2_temp", "110000\n", 0664);

    static const char *const k_ctypes[4] = {
        "cpufreq-cpu0\n", "cpufreq-cpu2\n", "cpufreq-cpu4\n", "cpufreq-cpu8\n"
    };
    for (int i = 0; i < 4; ++i) {
        char rel[96];
        snprintf(rel, sizeof(rel), "/sys/class/thermal/cooling_device%d/type", i);
        write_file(sr, rel, k_ctypes[i], 0444);
        snprintf(rel, sizeof(rel), "/sys/class/thermal/cooling_device%d/cur_state", i);
        write_file(sr, rel, "2\n", 0664);
    }

    write_file(sr, "/sys/class/backlight/panel0-backlight/brightness", "1200\n", 0444);
    write_file(sr, "/data/vendor/dijun/perf_daemon.status",
               "state=IDLE\nscreen_on=1\nperf_hb_mono_ms=10000\nperf_hb_ttl_ms=60000\ntz_valid_mask=0x7\n",
               0644);
}

static dijun_thermd_ctx_t *init_ctx(const char *sr, bool dry_run)
{
    dijun_thermd_ctx_t *ctx = calloc(1, sizeof(*ctx));
    assert(ctx != NULL);
    dijun_thermd_config_t cfg;
    dijun_thermd_config_defaults(&cfg);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", sr);
    snprintf(cfg.log_path, sizeof(cfg.log_path), "%s/thermd.log", sr);
    snprintf(cfg.pid_path, sizeof(cfg.pid_path), "%s/thermd.pid", sr);
    snprintf(cfg.status_path, sizeof(cfg.status_path), "%s/thermd.status", sr);
    snprintf(cfg.ceiling_path, sizeof(cfg.ceiling_path), "%s/thermd.ceiling", sr);
    snprintf(cfg.ceiling_mirror_path, sizeof(cfg.ceiling_mirror_path), "%s/thermd.mirror", sr);
    snprintf(cfg.perf_status_path, sizeof(cfg.perf_status_path), "%s/data/vendor/dijun/perf_daemon.status", sr);
    cfg.dry_run = dry_run;
    assert(dijun_thermd_init(ctx, &cfg) == 0);
    return ctx;
}

static void t01_room_temp_repair_and_isolation(const char *base)
{
    char sr[PATH_MAX], buf[64], probe[PATH_MAX];
    snprintf(sr, sizeof(sr), "%s/t01", base);
    populate_base_fixture(sr, true, 32000, 31000, 23200, 21700);

    dijun_thermd_ctx_t *ctx = init_ctx(sr, false);
    assert(ctx->shell_thermal_present);
    assert(ctx->ignored_emulated_zones >= 1U);
    for (size_t i = 0; i < ctx->zone_count; ++i) {
        assert(strcmp(ctx->zones[i].zone_type, "shell-thermal") != 0);
    }

    /* Strict freq-write allowlist remains unchanged (never exposes thermal_zone/cdev) */
    snprintf(probe, sizeof(probe), "%s/sys/class/thermal/thermal_zone25/trip_point_0_temp", sr);
    assert(!dijun_thermd_is_whitelisted_write_path(ctx, probe));
    assert(dijun_thermd_safe_write_freq(ctx, probe, 40000ULL, 100000ULL) == -EPERM);
    snprintf(probe, sizeof(probe), "%s/sys/class/thermal/thermal_zone25/trip_point_2_temp", sr);
    assert(!dijun_thermd_is_whitelisted_write_path(ctx, probe));
    snprintf(probe, sizeof(probe), "%s/sys/class/thermal/thermal_zone25/emul_temp", sr);
    assert(!dijun_thermd_is_whitelisted_write_path(ctx, probe));
    snprintf(probe, sizeof(probe), "%s/sys/class/thermal/cooling_device0/cur_state", sr);
    assert(!dijun_thermd_is_whitelisted_write_path(ctx, probe));

    assert(dijun_thermd_step(ctx, 10000ULL) == 0);
    assert(ctx->dom_temp_mc[THERM_SENSOR_SKIN] == 23200);
    assert(ctx->shell_guard_repairs == 1ULL);
    assert(ctx->shell_guard_cdev_clears == 4ULL);

    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "40000") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_1_temp", buf, sizeof(buf));
    assert(strcmp(buf, "45000") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/mode", buf, sizeof(buf));
    assert(strcmp(buf, "enabled") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_2_temp", buf, sizeof(buf));
    assert(strcmp(buf, "110000") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/emul_temp", buf, sizeof(buf));
    assert(strcmp(buf, "35000") == 0);
    for (int i = 0; i < 4; ++i) {
        char rel[96];
        snprintf(rel, sizeof(rel), "/sys/class/thermal/cooling_device%d/cur_state", i);
        read_file_trim(sr, rel, buf, sizeof(buf));
        assert(strcmp(buf, "0") == 0);
    }

    /* T01b: rate-limit interval (10000 ms) */
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", "25000\n", 0664);
    write_file(sr, "/sys/class/thermal/cooling_device0/cur_state", "2\n", 0664);
    assert(dijun_thermd_step(ctx, 15000ULL) == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "25000") == 0);
    assert(dijun_thermd_step(ctx, 20000ULL) == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "40000") == 0);
    read_file_trim(sr, "/sys/class/thermal/cooling_device0/cur_state", buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);
    assert(ctx->shell_guard_repairs == 2ULL);

    dijun_thermd_destroy(ctx);
    free(ctx);
}

static void t02_hot_zones_and_missing_sensor_skip(const char *base)
{
    char sr[PATH_MAX], buf[64];
    const int cases[4][4] = {
        { 32000, 31000, 39500, 22000 }, /* hot skin */
        { 76000, 31000, 25000, 22000 }, /* hot soc */
        { 32000, 71000, 25000, 22000 }, /* hot gpu */
        { 32000, 31000, 25000, 44000 }, /* hot batt */
    };
    for (int c = 0; c < 4; ++c) {
        snprintf(sr, sizeof(sr), "%s/t02_hot_%d", base, c);
        populate_base_fixture(sr, true, cases[c][0], cases[c][1], cases[c][2], cases[c][3]);
        dijun_thermd_ctx_t *ctx = init_ctx(sr, false);
        (void)dijun_thermd_step(ctx, 10000ULL);
        assert(ctx->shell_guard_repairs == 0ULL);
        read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
        assert(strcmp(buf, "25000") == 0);
        read_file_trim(sr, "/sys/class/thermal/cooling_device0/cur_state", buf, sizeof(buf));
        assert(strcmp(buf, "2") == 0);
        dijun_thermd_destroy(ctx);
        free(ctx);
    }

    snprintf(sr, sizeof(sr), "%s/t02_noskin", base);
    populate_base_fixture(sr, false, 32000, 31000, 23000, 22000);
    dijun_thermd_ctx_t *ctx = init_ctx(sr, false);
    (void)dijun_thermd_step(ctx, 10000ULL);
    assert(ctx->shell_guard_repairs == 0ULL);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "25000") == 0);
    dijun_thermd_destroy(ctx);
    free(ctx);
}

static void t03_non_passive_trip_refused(const char *base)
{
    char sr[PATH_MAX], buf[64];
    snprintf(sr, sizeof(sr), "%s/t03", base);
    populate_base_fixture(sr, true, 32000, 31000, 23000, 22000);
    write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_type", "critical\n", 0444);

    dijun_thermd_ctx_t *ctx = init_ctx(sr, false);
    (void)dijun_thermd_step(ctx, 10000ULL);
    assert(ctx->shell_guard_repairs == 0ULL);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "25000") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/mode", buf, sizeof(buf));
    assert(strcmp(buf, "enabled") == 0);
    read_file_trim(sr, "/sys/class/thermal/cooling_device0/cur_state", buf, sizeof(buf));
    assert(strcmp(buf, "2") == 0);
    dijun_thermd_destroy(ctx);
    free(ctx);
}

static void t04_readonly_fallback_and_transient_eacces(const char *base)
{
    char sr[PATH_MAX], buf[64], p0[PATH_MAX], p1[PATH_MAX];
    if (geteuid() == 0) {
        return; /* DAC permission enforcement tests require non-root euid */
    }

    /* 0444 (no write bits) -> fallback mode=disabled */
    snprintf(sr, sizeof(sr), "%s/t04_ro", base);
    populate_base_fixture(sr, true, 32000, 31000, 23000, 22000);
    snprintf(p0, sizeof(p0), "%s/sys/class/thermal/thermal_zone25/trip_point_0_temp", sr);
    snprintf(p1, sizeof(p1), "%s/sys/class/thermal/thermal_zone25/trip_point_1_temp", sr);
    assert(chmod(p0, 0444) == 0);
    assert(chmod(p1, 0444) == 0);

    dijun_thermd_ctx_t *ctx = init_ctx(sr, false);
    (void)dijun_thermd_step(ctx, 10000ULL);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/mode", buf, sizeof(buf));
    assert(strcmp(buf, "disabled") == 0);
    assert(ctx->shell_guard_repairs == 1ULL);
    assert(ctx->shell_guard_cdev_clears == 4ULL);
    dijun_thermd_destroy(ctx);
    free(ctx);
    (void)chmod(p0, 0644);
    (void)chmod(p1, 0644);

    /* 0464 (group-write bit set, owner read-only) -> transient EACCES, keep mode=enabled and retry */
    snprintf(sr, sizeof(sr), "%s/t04_eacces", base);
    populate_base_fixture(sr, true, 32000, 31000, 23000, 22000);
    snprintf(p0, sizeof(p0), "%s/sys/class/thermal/thermal_zone25/trip_point_0_temp", sr);
    snprintf(p1, sizeof(p1), "%s/sys/class/thermal/thermal_zone25/trip_point_1_temp", sr);
    assert(chmod(p0, 0464) == 0);
    assert(chmod(p1, 0464) == 0);

    ctx = init_ctx(sr, false);
    (void)dijun_thermd_step(ctx, 10000ULL);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/mode", buf, sizeof(buf));
    assert(strcmp(buf, "enabled") == 0);
    assert(ctx->shell_guard_eacces_retries >= 1ULL);
    read_file_trim(sr, "/sys/class/thermal/cooling_device0/cur_state", buf, sizeof(buf));
    assert(strcmp(buf, "2") == 0);

    /* Grant write bit (simulates dijun_early_hw_once.sh chown/chmod) and advance 10s */
    assert(chmod(p0, 0664) == 0);
    assert(chmod(p1, 0664) == 0);
    (void)dijun_thermd_step(ctx, 20000ULL);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "40000") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_1_temp", buf, sizeof(buf));
    assert(strcmp(buf, "45000") == 0);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/mode", buf, sizeof(buf));
    assert(strcmp(buf, "enabled") == 0);
    read_file_trim(sr, "/sys/class/thermal/cooling_device0/cur_state", buf, sizeof(buf));
    assert(strcmp(buf, "0") == 0);
    dijun_thermd_destroy(ctx);
    free(ctx);
}

static void t05_symlink_dryrun_and_noncpufreq(const char *base)
{
    char sr[PATH_MAX], buf[64], victim[PATH_MAX], lnk[PATH_MAX];
    snprintf(sr, sizeof(sr), "%s/t05", base);
    populate_base_fixture(sr, true, 32000, 31000, 23000, 22000);
    write_file(sr, "/victim", "UNTOUCHED\n", 0644);
    snprintf(victim, sizeof(victim), "%s/victim", sr);
    snprintf(lnk, sizeof(lnk), "%s/sys/class/thermal/thermal_zone25/trip_point_0_temp", sr);
    assert(unlink(lnk) == 0);
    assert(symlink(victim, lnk) == 0);
    /* Put a numeric file behind symlink so read_signed_i32_sysfs parses 25000 */
    write_file(sr, "/victim", "25000\n", 0644);
    /* Replace cooling_device2 with non-cpufreq type */
    write_file(sr, "/sys/class/thermal/cooling_device2/type", "cpu-hotplug\n", 0444);
    write_file(sr, "/sys/class/thermal/cooling_device2/cur_state", "1\n", 0664);

    dijun_thermd_ctx_t *ctx = init_ctx(sr, false);
    (void)dijun_thermd_step(ctx, 10000ULL);
    read_file_trim(sr, "/victim", buf, sizeof(buf));
    assert(strcmp(buf, "25000") == 0); /* O_NOFOLLOW prevented write through symlink */
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/mode", buf, sizeof(buf));
    assert(strcmp(buf, "enabled") == 0);
    read_file_trim(sr, "/sys/class/thermal/cooling_device2/cur_state", buf, sizeof(buf));
    assert(strcmp(buf, "1") == 0); /* non-cpufreq cooling device untouched */
    dijun_thermd_destroy(ctx);
    free(ctx);

    /* dry_run writes nothing */
    snprintf(sr, sizeof(sr), "%s/t05_dry", base);
    populate_base_fixture(sr, true, 32000, 31000, 23000, 22000);
    ctx = init_ctx(sr, true);
    (void)dijun_thermd_step(ctx, 10000ULL);
    read_file_trim(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", buf, sizeof(buf));
    assert(strcmp(buf, "25000") == 0);
    dijun_thermd_destroy(ctx);
    free(ctx);
}

typedef struct {
    dijun_thermd_ctx_t *ctx;
    atomic_int stop;
} reader_arg_t;

static void *status_reader_fn(void *arg)
{
    reader_arg_t *ra = (reader_arg_t *)arg;
    char buf[4096];
    while (!atomic_load(&ra->stop)) {
        (void)dijun_thermd_format_status(ra->ctx, buf, sizeof(buf));
    }
    return NULL;
}

static void t06_tsan_concurrent_guard(const char *base)
{
    char sr[PATH_MAX];
    snprintf(sr, sizeof(sr), "%s/t06", base);
    populate_base_fixture(sr, true, 32000, 31000, 23000, 22000);
    dijun_thermd_ctx_t *ctx = init_ctx(sr, false);

    reader_arg_t ra = { .ctx = ctx };
    atomic_init(&ra.stop, 0);
    pthread_t th;
    assert(pthread_create(&th, NULL, status_reader_fn, &ra) == 0);

    for (uint64_t i = 0; i < 40ULL; ++i) {
        if ((i % 4ULL) == 0ULL) {
            write_file(sr, "/sys/class/thermal/thermal_zone25/trip_point_0_temp", "25000\n", 0664);
            write_file(sr, "/sys/class/thermal/cooling_device0/cur_state", "2\n", 0664);
        }
        (void)dijun_thermd_step(ctx, 10000ULL + i * 5000ULL);
    }
    atomic_store(&ra.stop, 1);
    assert(pthread_join(th, NULL) == 0);
    assert(ctx->shell_guard_repairs >= 5ULL);

    dijun_thermd_destroy(ctx);
    free(ctx);
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0] != '\0') ? argv[1] : getenv("TMPDIR");
    assert(base != NULL && base[0] != '\0');
    mkdir_p(base);

    t01_room_temp_repair_and_isolation(base);
    t02_hot_zones_and_missing_sensor_skip(base);
    t03_non_passive_trip_refused(base);
    t04_readonly_fallback_and_transient_eacces(base);
    t05_symlink_dryrun_and_noncpufreq(base);
    t06_tsan_concurrent_guard(base);

    printf("TEST_R8R8_LANE_A_PERF_THERMAL=PASS 6/6\n");
    return 0;
}
