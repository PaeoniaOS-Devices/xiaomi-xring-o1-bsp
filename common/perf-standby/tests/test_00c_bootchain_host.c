/* SPDX-License-Identifier: Apache-2.0
 * test_00c_bootchain_host.c - Host unit tests (Normal / ASan+UBSan+LSan / TSan)
 * for #00-C declarative boot helpers, User Ruling #4 power/brightness policy,
 * and Developer Options USB Debugging state transitions.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIJUN_KMOD_LOADER_UNIT_TEST 1
#include "../src/dijun_kmod_loader.c"

#define DIJUN_DATA_SEED_UNIT_TEST 1
#include "../src/dijun_data_seed.c"

static void cleanup_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[1024];
        snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            cleanup_tree_safe(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static void write_fixture(const char *root, const char *rel, const char *content, mode_t mode)
{
    char p[1024];
    join_root(p, sizeof(p), root, rel);
    ensure_parent(p);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t len = strlen(content);
    if (len > 0) {
        ssize_t w = write(fd, content, len);
        assert(w == (ssize_t)len);
    }
    (void)fchmod(fd, mode);
    close(fd);
}

/* T01: Blacklist guard & multithreaded wave dry-run under TSan */
static void test_t01_kmod_parallel_and_blacklist(const char *tmp)
{
    assert(run_blacklist_selftest() == 0);
    assert(kmod_is_blacklisted("tcpc_sc660x.ko"));
    assert(kmod_is_blacklisted("/vendor_dlkm/lib/modules/mca_xring_usb.ko"));
    assert(!kmod_is_blacklisted("xring-drm.ko"));
    assert(kmod_find_stage2_wave("dijun_hmos_code_decrypt") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_ucollection") == 0);
    assert(kmod_find_stage2_wave("dijun_hmos_dubai") == 0);
    assert(kmod_find_stage2_wave("xhee2kvm") == -1);

    char root[512], mod_dir[600], rdy_p[600];
    snprintf(root, sizeof(root), "%s/t01", tmp);
    snprintf(mod_dir, sizeof(mod_dir), "%s/vendor_dlkm/lib/modules", root);
    write_fixture(root, "/sys/module/firmware_class/parameters/path", "stale\n", 0644);
    sanitize_firmware_path(root, false);

    const size_t total = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    for (size_t i = 0; i < 16 && i < total; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel), "/vendor_dlkm/lib/modules/%s", k_stage2_mods[i].ko_file);
        write_fixture(root, rel, "\x7f""ELF_DUMMY_KO", 0644);
    }
    write_fixture(root, "/proc/modules", "dse 16384 0 - Live 0x0\n", 0444);

    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = root;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = true;
    pthread_mutex_init(&ctx.mu, NULL);

    size_t pos = 0;
    while (pos < total) {
        unsigned w = k_stage2_mods[pos].wave;
        size_t end = pos + 1;
        while (end < total && k_stage2_mods[end].wave == w) end++;
        ctx.next_idx = pos;
        ctx.wave_end = end;
        pthread_t th[4];
        unsigned nt = (end - pos > 4) ? 4 : (unsigned)(end - pos);
        for (unsigned t = 0; t < nt; t++) {
            int rc = pthread_create(&th[t], NULL, wave_worker, &ctx);
            assert(rc == 0);
        }
        for (unsigned t = 0; t < nt; t++) {
            pthread_join(th[t], NULL);
        }
        pos = end;
    }
    snprintf(rdy_p, sizeof(rdy_p), "%s/kmod.ready", root);
    assert(write_ready_marker(rdy_p, &ctx) == 0);
    pthread_mutex_destroy(&ctx.mu);

    assert(ctx.blocked == 0);
    assert(ctx.already == 1);
    assert(ctx.loaded == 15);
    assert(ctx.loaded + ctx.already + ctx.absent + ctx.skipped_cond == total);
}

/* T02: Idempotent config seed, inode preservation, 0-byte .so cleanup & zero 0666/0777 */
static void test_t02_data_seed_and_ruling4(const char *tmp)
{
    char r_daily[512], r_unatt[512];
    snprintf(r_daily, sizeof(r_daily), "%s/t02_daily", tmp);
    snprintf(r_unatt, sizeof(r_unatt), "%s/t02_unatt", tmp);

    /* Daily default: persist.dijun.unattended_mode unset -> false (100% stock charge) */
    write_fixture(r_daily, "/vendor/etc/dijun/aod_default.conf", "aod_enabled=1\n", 0644);
    write_fixture(r_daily, "/data/vendor/dijun/aod.conf", "wave43_aod_default_off=1\n", 0644);
    write_fixture(r_daily, "/data/vendor/dijun/mali_hybris/fallback/zero.so", "", 0644);
    write_fixture(r_daily, "/data/vendor/dijun/mali_hybris/fallback/valid.so", "ELFDATA", 0644);

    assert(detect_unattended_mode(r_daily, -1) == false);
    struct stat st_before, st_after;
    char aod_dst[600], aod_src[600];
    join_root(aod_src, sizeof(aod_src), r_daily, "/vendor/etc/dijun/aod_default.conf");
    join_root(aod_dst, sizeof(aod_dst), r_daily, "/data/vendor/dijun/aod.conf");
    assert(stat(aod_dst, &st_before) == 0);
    assert(copy_file_preserve_inode(aod_src, aod_dst, 0666) == 0); /* 0666 must be masked to 0664! */
    assert(stat(aod_dst, &st_after) == 0);
    assert(st_before.st_ino == st_after.st_ino);
    assert((st_after.st_mode & 0002) == 0);

    assert(purge_zero_byte_mali_fallbacks(r_daily) == 1);
    write_fixture(r_daily, "/proc/sys/kernel/random/uuid", "a1b2c3d4-0000\n", 0444);
    seed_hotspot_conf_if_needed(r_daily, false);
    assert(prune_stale_huks_keys_once(r_daily) == 0);
    char zero_p[600], valid_p[600];
    join_root(zero_p, sizeof(zero_p), r_daily, "/data/vendor/dijun/mali_hybris/fallback/zero.so");
    join_root(valid_p, sizeof(valid_p), r_daily, "/data/vendor/dijun/mali_hybris/fallback/valid.so");
    assert(access(zero_p, F_OK) != 0);
    assert(access(valid_p, F_OK) == 0);

    /* Unattended mode persisted in public_persist_parameters -> true (80% bypass) */
    write_fixture(
        r_unatt,
        "/data/service/el1/startup/parameters/public_persist_parameters",
        "persist.hdc.mode.usb=disable\npersist.dijun.unattended_mode=1\n",
        0644
    );
    assert(detect_unattended_mode(r_unatt, -1) == true);
    assert(detect_unattended_mode(r_unatt, 0) == false);
}

/* T03: dijun_early_hw_once.sh respects User Ruling #4 (daily vs unattended brightness & charge) */
static void test_t03_early_hw_once_script(const char *tmp, const char *script_path)
{
    char sr[512], sc_p[640], bri_p[640], buf[128];
    snprintf(sr, sizeof(sr), "%s/t03_hw", tmp);
    write_fixture(sr, "/sys/class/xm_power/charger/smart_charge/smart_chg", "0\n", 0644);
    write_fixture(sr, "/sys/class/backlight/panel0-backlight/brightness", "2048\n", 0644);
    write_fixture(sr, "/sys/devices/system/cpu/cpufreq/policy8/scaling_available_governors", "performance xres\n", 0444);
    write_fixture(sr, "/sys/devices/system/cpu/cpufreq/policy8/cpuinfo_max_freq", "3900000\n", 0444);
    write_fixture(sr, "/sys/devices/system/cpu/cpufreq/policy8/scaling_governor", "schedutil\n", 0644);
    write_fixture(sr, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq", "1891200\n", 0644);

    join_root(sc_p, sizeof(sc_p), sr, "/sys/class/xm_power/charger/smart_charge/smart_chg");
    join_root(bri_p, sizeof(bri_p), sr, "/sys/class/backlight/panel0-backlight/brightness");

    /* 1. Daily interactive mode: smart_chg=5242896 (100% normal), brightness stays 2048! */
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        execl("/bin/sh", "sh", script_path, "--sysroot", sr, "--mode", "daily", (char *)NULL);
        _exit(127);
    }
    int wstatus = 0;
    assert(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    assert(slurp_bounded(sc_p, buf, sizeof(buf)) > 0 && strncmp(buf, "5242896", 7) == 0);
    assert(slurp_bounded(bri_p, buf, sizeof(buf)) > 0 && strncmp(buf, "2048", 4) == 0);

    /* 2. Unattended mode: smart_chg=5242897 (80% bypass), brightness set to 0! */
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        execl("/bin/sh", "sh", script_path, "--sysroot", sr, "--mode", "unattended", "--unattended-bri-zero", (char *)NULL);
        _exit(127);
    }
    assert(waitpid(pid, &wstatus, 0) == pid && WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
    assert(slurp_bounded(sc_p, buf, sizeof(buf)) > 0 && strncmp(buf, "5242897", 7) == 0);
    assert(slurp_bounded(bri_p, buf, sizeof(buf)) > 0 && strncmp(buf, "0", 1) == 0);
}

int main(int argc, char **argv)
{
    const char *script_path = (argc > 1)
        ? argv[1]
        : "bsp/perf-standby/scripts/dijun_early_hw_once.sh";

    const char *tbase = getenv("TMPDIR");
    if (!tbase || !tbase[0]) tbase = "/tmp";
    char tmpl[512];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s/test_00c_host_XXXXXX", tbase);
    assert(tn > 0 && (size_t)tn < sizeof(tmpl));
    char *tmp = mkdtemp(tmpl);
    assert(tmp != NULL);

    test_t01_kmod_parallel_and_blacklist(tmp);
    test_t02_data_seed_and_ruling4(tmp);
    test_t03_early_hw_once_script(tmp, script_path);

    cleanup_tree_safe(tmp);
    (void)rmdir(tmp);
    printf("TEST_00C_BOOTCHAIN_HOST=PASS T01..T03 OK\n");
    return 0;
}
